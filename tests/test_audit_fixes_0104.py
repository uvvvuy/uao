"""Regression tests for the independent audit findings F-01..F-06
and LOW items, fixed in 0.10.4 alongside M-01.

F-01 documented inbox/capabilities commands did not run as written;
F-02 capabilities crashed with a bare TypeError / NoOwnerEnrolled;
F-03 public placeholder sample keys authenticated in the service;
F-04 status/health called MAC-tampered state healthy;
F-05 tail deletion without an anchor was silently "valid";
F-06 no committed SBOM (licence stays an owner decision);
LOW developer path in docs, /tmp leftovers, serve failing late.
"""

import glob
import io
import json
import os
import re
import secrets
import socket
import time
import urllib.request
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import warnings
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

ROOT = Path(__file__).resolve().parents[1]


def _run_cli(*argv: str) -> tuple[int, str]:
    from uao.cli import main as cli_main
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = cli_main(list(argv))
    return code, buffer.getvalue()


class DocumentedCommandsTests(unittest.TestCase):
    def test_readme_inbox_sequence_runs_literally_from_scratch(self):
        # F-01: extract the documented bash block from README itself
        # so docs and code cannot drift apart silently.
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        blocks = re.findall(r"```bash\n(.*?)```", readme, re.S)
        sequence = [b for b in blocks if "inbox scan" in b]
        self.assertEqual(len(sequence), 1, "inbox block not found once")
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["UAO_DEMO_DIR"] = str(Path(tmp) / "demo")
            env.pop("UAO_KERNEL_KEY_FILE", None)
            env.pop("UAO_WRAPPER_KEY_DIR", None)
            proc = subprocess.run(
                ["bash", "-e", "-c", sequence[0]],
                cwd=ROOT, env=env, capture_output=True, text=True,
                timeout=300)
            self.assertEqual(
                proc.returncode, 0,
                proc.stdout[-3000:] + proc.stderr[-3000:])
            self.assertIn('"state": "ENABLED"', proc.stdout)
            self.assertIn("قدرات UAO المرتبطة محليًا", proc.stdout)
            # V-03: step 4 of the non-technical path must actually
            # serve on this state (runtime:service enrolled by the
            # sequence), not merely be named in the README.
            demo = Path(tmp) / "demo"
            identities = Path(tmp) / "identities.json"
            identities.write_text(json.dumps({
                "operator-1": {
                    "key": secrets.token_hex(32),
                    "roles": ["operator"]}}), encoding="utf-8")
            identities.chmod(0o600)
            probe = socket.socket()
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            probe.close()
            serve_env = dict(env)
            serve_env.update({
                "UAO_STATE": str(demo / "state" / "state.db"),
                "UAO_QUEUE": str(Path(tmp) / "queue.db"),
                "UAO_API_IDENTITIES_FILE": str(identities),
                "UAO_KERNEL_KEY_FILE": str(demo / "kernel.key"),
                "UAO_WRAPPER_KEY_DIR": str(demo / "wrapper-keys"),
                "UAO_PORT": str(port),
            })
            server = subprocess.Popen(
                ["sh", "scripts/run-local.sh"], cwd=ROOT,
                env=serve_env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True)
            try:
                deadline = time.time() + 60
                health = None
                while time.time() < deadline:
                    if server.poll() is not None:
                        break
                    try:
                        with urllib.request.urlopen(
                                f"http://127.0.0.1:{port}/api/health",
                                timeout=2) as response:
                            health = json.loads(response.read())
                        break
                    except OSError:
                        time.sleep(0.5)
                self.assertIsNotNone(
                    health,
                    "run-local.sh did not serve; output: "
                    + (server.stdout.read()[-3000:]
                       if server.poll() is not None else "still running"))
                self.assertTrue(health.get("ok"), health)
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()

    def test_no_developer_path_in_user_docs(self):
        for rel in ("README.md", "docs/USER_GUIDE_AR.md"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("~/workspace/projects", text, rel)


class CapabilitiesEarlyErrorTests(unittest.TestCase):
    def test_capabilities_without_state_is_clear_not_typeerror(self):
        code, out = _run_cli("capabilities")
        self.assertEqual(code, 1)
        self.assertIn("capabilities requires --state", out)
        self.assertNotIn("TypeError", out)

    def test_capabilities_on_demo_state_explains_no_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "demo.db")
            code, _ = _run_cli("demo", "--state", state)
            self.assertEqual(code, 0)
            code, out = _run_cli("capabilities", "--state", state)
            self.assertEqual(code, 1)
            self.assertTrue(
                "no enrolled owner" in out
                or "bootstrap document" in out, out[-2000:])


class PlaceholderKeyTests(unittest.TestCase):
    def test_service_refuses_shipped_placeholder_keys(self):
        from uao.errors import ValidationError
        from uao.service import ApiIdentity
        example = json.loads(
            (ROOT / "deploy" / "config" / "identities.example.json")
            .read_text(encoding="utf-8"))
        for identity_id, entry in example.items():
            with self.assertRaises(ValidationError, msg=identity_id):
                ApiIdentity(identity_id, entry["key"].encode(),
                            frozenset(entry["roles"]))
        for weak in (b"REPLACE-with-a-long-random-local-key-9",
                     b"Op3rator-Local-Key!2026",
                     b"placeholder-key-1234567890",
                     b"your-key-here-1234567890ab"):
            with self.assertRaises(ValidationError, msg=weak):
                ApiIdentity("operator-1", weak, frozenset({"operator"}))

    def test_cluster_refuses_placeholder_keys(self):
        from uao.cluster import ClusterCoordinator
        from uao.errors import ValidationError
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValidationError):
                ClusterCoordinator(
                    path=Path(tmp) / "c.db",
                    operator_key=b"REPLACE-with-a-long-random-key-1")
            with self.assertRaises(ValidationError):
                ClusterCoordinator(
                    path=Path(tmp) / "c.db",
                    operator_key=b"a" * 8 + b"OperatorKey!2026xyz",
                    node_keys={"node-1": b"placeholder-node-key-123"})

    def test_separator_case_repetition_variants_refused(self):
        # Audit LOW on 0.10.4: CHANGE_ME_... evaded a literal
        # "change-me" list.  The class is normalised matching:
        # separators, case, letter runs and phrase repetition of
        # every weak word, in the service and the cluster alike.
        from uao.cluster import _refuse_placeholder_key
        from uao.errors import ValidationError
        from uao.service import ApiIdentity
        weak = (
            b"CHANGE_ME_CHANGE_ME_CHANGE_ME_1234",
            b"change.me.change.me.123456",
            b"ChangeMeChangeMe123456",
            b"change__me--change__me--1234",
            b"REPLACE_ME_REPLACE_ME_123456",
            b"replace.me.replace.me.123456",
            b"sample.sample.sample.123456",
            b"SAMPLE_KEY_SAMPLE_KEY_123456",
            b"default.default.12345678",
            b"DeFaUlT_KeY_1234567890ab",
            b"pass_word_pass_word_123",
            b"passsword1234567890",
            b"EXAMPLE--EXAMPLE--123456",
            b"place_holder_place_holder_1",
            b"your_key_here_1234567890",
            b"abcabcabcabcabcabc",
            # Digit marker split by separators: only the alnum
            # (separator-dropping) form sees "12345678"; the
            # leet form folds the digits to letters and cannot
            # rescue this case if separator folding is disabled.
            b"1234-5678-1234-5678",
            b"1234.5678.1234.5678",
            # Single split digit marker, no repetition: only
            # separator-dropping normalisation sees "12345678"
            # here (the structural detectors added later catch
            # the repeated forms above on their own).
            b"1234-5678-xq7v",
        )
        for key in weak:
            with self.subTest(key=key):
                with self.assertRaises(ValidationError):
                    ApiIdentity("operator-1", key, frozenset({"operator"}))
                with self.assertRaises(ValidationError):
                    _refuse_placeholder_key("cluster operator", key)

    def test_leet_dictionary_and_suffixed_repetition_refused(self):
        # Audit N-02 on 0.10.5: the denylist had no leetspeak
        # folding and no common dictionary words, so these
        # passed.  The class is leet-folded matching plus
        # dictionary words plus repeated-unit-with-suffix, in
        # the service and the cluster alike.
        from uao.cluster import _refuse_placeholder_key
        from uao.errors import ValidationError
        from uao.service import ApiIdentity
        weak = (
            # The auditor's five, verbatim.
            b"ch4nge-m3-ch4nge-m3",
            b"Pa55word-Pa55word",
            b"secretsecretsecret1",
            b"adminadminadmin1234",
            b"hunter2hunter2hunter21234",
            # Adjacent leet/dictionary/suffix forms.
            b"P@55w0rd-P@55w0rd",
            b"53cr37-53cr37-53cr37",
            b"4dm1n4dm1n4dm1n",
            b"4dm1n-Xq7vR2mZ9",
            b"Xq7vR2mZ9-l0g1n",
            b"w31c0m3-w31c0m3-1234",
            b"m4573r-m4573r-1234",
            b"hun73r-hun73r-hun73r",
            b"dr4g0n-dr4g0n-123456",
            b"5un5h1n3-5un5h1n3",
            b"sup3rm4n-sup3rm4n",
            b"computercomputer1",
            b"1n73rn37-1n73rn37",
            b"xyzxyzxyz123",
            b"abcabcabcabc!",
            # Isolation (0.10.11): a long leet word only the
            # whole-form leet fold sees; bounded short-word
            # matching does not cover it (mutation m166).
            b"p455w0rd1234",
        )
        for key in weak:
            with self.subTest(key=key):
                with self.assertRaises(ValidationError):
                    ApiIdentity("operator-1", key, frozenset({"operator"}))
                with self.assertRaises(ValidationError):
                    _refuse_placeholder_key("cluster operator", key)
        # Generated adjacent variants: every dictionary word,
        # leet-folded, repeated with a digit suffix.
        leet = str.maketrans({"a": "4", "e": "3", "i": "1", "l": "1",
                              "o": "0", "s": "5", "t": "7"})
        for word in ("secret", "admin", "hunter", "welcome", "login",
                     "master", "dragon", "monkey", "sunshine",
                     "iloveyou", "princess", "superman", "starwars",
                     "freedom", "whatever", "shadow", "computer",
                     "internet", "password", "changeme"):
            folded = word.translate(leet)
            for key in (f"{folded}-{folded}-1234".encode(),
                        f"{word}{word}{word}1".encode()):
                with self.subTest(key=key):
                    with self.assertRaises(ValidationError):
                        ApiIdentity("operator-1", key,
                                    frozenset({"operator"}))
                    with self.assertRaises(ValidationError):
                        _refuse_placeholder_key("cluster operator", key)

    def test_keyboard_walk_sequence_and_root_refused(self):
        # Audit N-03 on 0.10.6: keyboard walks and root
        # repetition passed the word list, while a bare "xxxx"
        # substring refused random keys.  The class is
        # structural: walks (rows, columns, diagonals, either
        # reading order), ascending/descending sequences, a
        # repeated unit of any length with a suffix, short
        # dictionary words repeated/anchored, and placeholder
        # x's only when they dominate the key.
        from uao.cluster import _refuse_placeholder_key
        from uao.errors import ValidationError
        from uao.service import ApiIdentity
        weak = (
            # The auditor's four, verbatim.
            b"qazwsxedcrfv-1234",
            b"1q2w3e4r5t6y7u8i",
            b"root-root-root-root-1",
            b"abcabcabcabcabcabcabc9",
            # Adjacent walks: rows, columns, diagonals, reverse.
            b"poiuytrewq123",
            b"lkjhgfdsazx1",
            b"mnbvcxz0987",
            b"1qaz2wsx3edc4rfv",
            b"zaq1xsw2cde3vfr4",
            b"plokmijnuhb123",
            b"asdfghjkl12345",
            b"2wsx3edc4rfv5tgb",
            # Isolation (0.10.11): a diagonal walk behind a
            # random prefix, below segmented dominance; only
            # the walk detector sees it (mutation m167).
            b"x9k2qazwsxedc",
            # Adjacent sequences, both directions and step 2.
            b"abcdefghij12",
            b"klmnopqrst12",
            b"zyxwvutsrq12",
            b"9876543210ab",
            b"xyzabcdefgh1",
            b"acegikmoqs12",
            b"135791357912",
            b"zxvtrpnljh12",
            # Isolation (0.10.11): a sequence behind a random
            # prefix, below segmented dominance; only the
            # sequence detector sees it (mutation m168).
            b"x9k2abcdefghij",
            # Short dictionary words repeated or anchored.
            b"root1234567890",
            b"r00t-r00t-r00t",
            # Anchored short words with a random-looking tail:
            # only the short-marker check catches these.
            b"rootXq7vR2mZ9pL4",
            b"Xq7vR2mZ9pL4root",
            b"userXq7vR2mZ9pL4",
            b"useruseruser1",
            b"guestguest1234",
            # Repeated unit of any length, suffix no rescue.
            b"abcdabcdabcdabcd9",
            b"a1b2a1b2a1b2a1b2x",
            # Placeholder x's dominating the key.
            b"xxxx-xxxx-xxxx-xxxx",
            b"XXXXXXXXXXXXXXXXXXXX",
            b"key-xxxxxxxxxxxxxxxx",
            b"xxxx1234xxxx5678",
        )
        for key in weak:
            with self.subTest(key=key):
                with self.assertRaises(ValidationError):
                    ApiIdentity("operator-1", key, frozenset({"operator"}))
                with self.assertRaises(ValidationError):
                    _refuse_placeholder_key("cluster operator", key)
        # Generated adjacent variants: every keyboard row and
        # column block, forward and reverse, and alphabet /
        # digit sequence slices in both directions.
        rows = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")
        cols = ("1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn",
                "7ujm", "8ik", "9ol")
        generated = []
        for row in rows:
            generated += [row + "123", row[::-1] + "123"]
        for i in range(0, 6, 2):
            block = cols[i:i + 4]
            generated += ["".join(block),
                          "".join(c[::-1] for c in block),
                          "".join(block)[::-1]]
        for source in ("abcdefghijklmnopqrstuvwxyz", "0123456789"):
            for i in range(0, len(source) - 9, 5):
                generated += [source[i:i + 10] + "12",
                              source[i:i + 10][::-1] + "12"]
        for text in generated:
            key = text.encode()
            with self.subTest(key=key):
                with self.assertRaises(ValidationError):
                    ApiIdentity("operator-1", key, frozenset({"operator"}))
                with self.assertRaises(ValidationError):
                    _refuse_placeholder_key("cluster operator", key)
        # A bare "xxxx" inside a longer random-looking key is
        # not a placeholder (16 of the auditor's 400,000 random
        # keys were refused for exactly that substring).
        for key in (b"Xq7vR2xxxxmZ9pL4nB8wS3yT6",
                    b"mZ9pL4nB8wS3yT6Xq7vR2xxxx"):
            ApiIdentity("operator-1", key, frozenset({"operator"}))
            _refuse_placeholder_key("cluster operator", key)

    def test_twice_repeated_phrase_doubled_and_symbol_walk_refused(self):
        # Audit N-04 on 0.10.7: a long unit repeated only
        # twice, a doubled-letter sequence, and a keyboard
        # walk through the symbol keys all passed.  The class:
        # two repetitions of a long unit (separated phrase
        # included, digits inside tokens aside), doubled-
        # character sequences, walks over the symbol keys with
        # shifted symbols folded, and greeting/phrase words.
        from uao.cluster import _refuse_placeholder_key
        from uao.errors import ValidationError
        from uao.service import ApiIdentity
        weak = (
            # The auditor's four, verbatim.
            b"hello-world-hello-world-1",
            b"1234abcd1234abcd",
            b"aabbccddeeffgghhii",
            b"asdfghjkl;'-asdfghjkl",
            # Long unit twice, with/without suffix/separators.
            b"abcdefabcdef",
            b"xyzxyzxyzxyz",
            b"correct-horse-correct-horse-9",
            b"zebra-mango-zebra-mango",
            b"alpha-beta-gamma-alpha-beta-gamma",
            # Isolation (0.10.11): a long unit twice with no
            # dictionary word inside; only the two-repeat
            # rule sees it (mutation m172).
            b"x9k2m7q4x9k2m7q4",
            # Separated phrase, digits changing inside tokens:
            # only the token-phrase detector sees these.
            b"zebra1-mango-zebra2-mango",
            b"mango7-zebra-mango9-zebra-42",
            # Doubled-character sequences, both directions.
            b"aaabbbcccdddeee",
            # Irregular run lengths: only the doubled-
            # sequence detector sees this one (the woven
            # streams do not pattern), so m174 stays killed.
            b"aabbbccccdddddeeeeee1",
            b"112233445566",
            b"zzyyxxwwvvuu",
            b"aabbccddeeff12",
            b"99aabbccddeeff",
            # Walks through the symbol keys, shifted folded.
            b'asdfghjkl:"-asdfghjkl',
            # Only the symbol-key walk sees this one: the
            # alphanumeric walk is 9 of 16, below threshold.
            b"asdfghjkl;'-x9k2mzq7",
            b"poiuytrewq[]",
            b"qwertyuiop[]\\123",
            b"zxcvbnm,./zxcvbnm",
            # Greeting/phrase words, leet and separated.
            b"hellohellohello1",
            b"world-world-1234",
            b"h3ll0-w0rld-h3ll0-w0rld",
            b"football-football-1",
        )
        for key in weak:
            with self.subTest(key=key):
                with self.assertRaises(ValidationError):
                    ApiIdentity("operator-1", key, frozenset({"operator"}))
                with self.assertRaises(ValidationError):
                    _refuse_placeholder_key("cluster operator", key)
        # Isolation (0.10.13): the digit-changing separated
        # phrases are refused by weak_key_marker only via
        # _repeated_phrase; since 0.10.13 human_phrase_key
        # also refuses them as identity/cluster keys, which
        # masked mutation m173 (disabling _repeated_phrase
        # survived).  Assert the marker directly.
        from uao.canonical import weak_key_marker
        for key in (b"zebra1-mango-zebra2-mango",
                    b"mango7-zebra-mango9-zebra-42"):
            with self.subTest(key=key):
                self.assertEqual(weak_key_marker(key),
                                 "repeated-phrase")
        # Generated adjacent variants: doubled slices of the
        # alphabet/digits in both directions, and every
        # keyboard row extended through its symbol keys.
        generated = []
        for source in ("abcdefghijklmnopqrstuvwxyz", "0123456789"):
            for i in range(0, len(source) - 5, 4):
                chunk = source[i:i + 6]
                generated += ["".join(c * 2 for c in chunk),
                              "".join(c * 2 for c in chunk[::-1])]
        for row in ("qwertyuiop[]", "asdfghjkl;'", "zxcvbnm,./",
                    "1234567890-="):
            generated += [row + "123", row[::-1] + "123"]
        for text in generated:
            key = text.encode()
            with self.subTest(key=key):
                with self.assertRaises(ValidationError):
                    ApiIdentity("operator-1", key, frozenset({"operator"}))
                with self.assertRaises(ValidationError):
                    _refuse_placeholder_key("cluster operator", key)

    def test_doubled_letter_walk_and_sequence_refused(self):
        # Audit N-05 on 0.10.8: a keyboard walk with every
        # letter doubled (qqwweerrttyyuuii) passed, because
        # each repeated letter breaks the walk's steps.  The
        # class: runs collapsed to one letter before the walk
        # and sequence detectors, but only when the doubling
        # is systematic (6+ distinct keys/values, at least 2/3
        # of runs doubled, dominating the key) -- naive
        # collapsing refused 166 of 100,000 random 12-char
        # alphanumeric keys against 91 for the plain walk.
        from uao.cluster import _refuse_placeholder_key
        from uao.errors import ValidationError
        from uao.service import ApiIdentity
        weak = (
            # The auditor's form, verbatim, and kin.
            b"qqwweerrttyyuuii",
            b"qqwweerrttyy",
            b"aassddffgghhjjkk",
            b"qqqwwweeerrrtttyyy",
            b"qqwweerrttyy1234",
            b"qq-ww-ee-rr-tt-yy",
            b"aassddffgghhjjkk;;''",
            # Collapsed sequences: step 2 doubled (only the
            # collapsed-sequence detector sees it), step 1
            # with a single-letter tail.
            b"aacceeggiikk",
            # Single-letter tail: only the collapsed-
            # sequence detector sees this one, so m177
            # stays killed.
            b"aacceeggiik1",
            b"aabbccddeefg",
            b"1122334455667788",
        )
        for key in weak:
            with self.subTest(key=key):
                with self.assertRaises(ValidationError):
                    ApiIdentity("operator-1", key, frozenset({"operator"}))
                with self.assertRaises(ValidationError):
                    _refuse_placeholder_key("cluster operator", key)
        # Generated adjacent variants: every keyboard row and
        # column walk doubled, both reading directions.
        generated = []
        for source in ("qwertyuiop", "asdfghjkl", "zxcvbnm",
                       "1234567890", "qazwsxedcrfv", "1qaz2wsx3edc"):
            generated += ["".join(c * 2 for c in source),
                          "".join(c * 2 for c in source[::-1])]
        for text in generated:
            key = text.encode()
            with self.subTest(key=key):
                with self.assertRaises(ValidationError):
                    ApiIdentity("operator-1", key, frozenset({"operator"}))
                with self.assertRaises(ValidationError):
                    _refuse_placeholder_key("cluster operator", key)

    def test_numpad_interleaved_diagonal_and_reversed_refused(self):
        # Proactive attack on 0.10.9: numpad traversals
        # (7894561230 / 741852963 / 147258369), the
        # interleaved walk q1w2e3r4t5y6u7 (its reverse was
        # caught), the diagonal-doubled zzaaxxsswwddeeff and
        # the reversed dictionary word nimdanimda all
        # passed.  The class: canonical numpad reading
        # orders (rows/columns/snake/perimeter/diagonals,
        # through the wide 0 key, digits doubled), two or
        # three patterned streams interleaved or
        # concatenated, diagonal streams systematically
        # doubled, and dictionary words spelled backwards
        # (repeated, anchored, leet, short words included).
        # Broadening the plain walk's step to the physical
        # stagger diagonal was measured and rejected: it
        # triples short-key false refusals (alnum12
        # 91 -> 313 per 100,000); the broad step is used
        # only where every interleaved stream must pattern.
        from uao.canonical import _WEAK_KEY_WORDS, weak_key_marker
        from uao.cluster import _refuse_placeholder_key
        from uao.errors import ValidationError
        from uao.service import ApiIdentity
        weak = (
            # The attack's forms, verbatim (padded only
            # where the service length/class floor needs it;
            # the marker itself is asserted below too).
            b"7894561230x9",
            b"741852963x9k",
            b"147258369x9k",
            b"q1w2e3r4t5y6u7",
            b"zzaaxxsswwddeeff1",
            b"nimdanimda1x",
            # Numpad orders: snake, perimeter, diagonals,
            # through 0, reversed, prefixed/suffixed, doubled.
            b"7896541230x9",
            b"741258963x9k",
            b"147852369x9k",
            b"369258147x9k",
            b"963852741x9k",
            b"789632147x9k",
            b"741236987x9k",
            b"1597530x9k2m",
            b"9513570x9k2m",
            b"7410852963x9",
            b"x97894561230",
            b"77889944556611223300",
            # Interleaved streams, both orders, period 3,
            # numpad/letter weave.
            b"1q2w3e4r5t6y7u8i",
            b"a1s2d3f4g5h6j7",
            b"1a2s3d4f5g6h7j",
            b"z1x2c3v4b5n6m7",
            b"p0o9i8u7y6t5r4",
            b"q1aw2se3dr4ft5g",
            b"7a8s9d4f5g6h1x",
            # Diagonal streams systematically doubled.
            b"aazzssxxddccffgg1",
            b"xxsswwddeeffrrgg1",
            # Reversed dictionary words: repeated, anchored,
            # leet, short words.
            b"nimda-nimda-1",
            b"nimd4nimd4x9",
            b"terces-terces-1",
            b"drowssap1x9k",
            b"olleh-olleh-1",
            b"toor-toor-1x",
            b"resu-resu-1x",
            b"x9nimdax7k2m",
            # Reversed row segments separated by punctuation
            # (audit N-06 on 0.10.9), partial segments too.
            b"mnbvcxz-lkjhgfdsa-poiuy",
            b"nbvcxz-lkjhgf-poiuyt",
            b"mnbvc-lkjhg-poiu-0987",
            b"vcxz-hgfd-ytre-4321",
            b"bvcxz-hgfds-oiuytr",
            b"trewq-gfdsa-vcxz-9876",
            b"zxcv-asdf-qwer-1234",
            b"mnbv-lkjh-poiu-0987",
            b"poiuyt-lkjhgf-nbvcxz",
            # Isolation forms (0.10.11): the composite /
            # offset detectors cover the forms above, so
            # these keep m179/m182 honest -- a period-3
            # weave no other detector names, and row
            # segments at 4/5 coverage under the composite
            # detector's 9/10 dominance.
            b"qa1ws2ed3rf4tg5yh6",
            b"nbvcxz-lkjhgf-poiuytq9k",
        )
        for key in weak:
            with self.subTest(key=key):
                self.assertIsNotNone(weak_key_marker(key), key)
                with self.assertRaises(ValidationError):
                    ApiIdentity("operator-1", key, frozenset({"operator"}))
                with self.assertRaises(ValidationError):
                    _refuse_placeholder_key("cluster operator", key)
        # The attack's exact short forms at the marker level.
        for text in ("7894561230", "741852963", "147258369",
                     "q1w2e3r4t5y6u7", "zzaaxxsswwddeeff",
                     "nimdanimda"):
            self.assertIsNotNone(
                weak_key_marker(text.encode()), text)
        # Generated adjacent variants: every numpad row /
        # column order and its reverse with a suffix, every
        # keyboard row woven with the digit sequence in both
        # orders, diagonal pairs doubled across the board,
        # and every dictionary word reversed and repeated.
        generated = []
        for order in ("789456123", "987654321", "123456789",
                      "321654987", "741852963", "147258369",
                      "963852741", "369258147", "789654123",
                      "741258963", "789632147", "741236987"):
            generated += [order + "0x9", order[::-1] + "0x9"]
        for row in ("qwertyu", "asdfghj", "zxcvbnm", "poiuytr"):
            digits = "1234567"
            generated += [
                "".join(a + b for a, b in zip(row, digits)),
                "".join(a + b for a, b in zip(digits, row)),
                "".join(a + b for a, b in zip(row, digits[::-1])),
            ]
        for pairs in ("za xs wd ef rg th", "az sx dw fe gr ht",
                      "qa ws ed rf tg yh"):
            generated.append(
                "".join(ch * 2 for ch in pairs.replace(" ", ""))
                + "1")
        for word in _WEAK_KEY_WORDS:
            generated.append(word[::-1] * 2 + "1x")
        # Row-segment triples, forward and reversed, every
        # row order, separated and concatenated.
        rows = ("qwertyuiop", "asdfghjkl", "zxcvbnm",
                "1234567890")
        for order in (rows, rows[::-1]):
            for flip in (False, True):
                segments = [(row[::-1] if flip else row)[:7]
                            for row in order[:3]]
                generated.append("-".join(segments))
                generated.append("".join(segments))
        for text in generated:
            key = text.encode()
            with self.subTest(key=key):
                self.assertIsNotNone(weak_key_marker(key), key)
                with self.assertRaises(ValidationError):
                    ApiIdentity("operator-1", key, frozenset({"operator"}))
                with self.assertRaises(ValidationError):
                    _refuse_placeholder_key("cluster operator", key)

    def test_composite_offset_counter_unicode_alt_layout_refused(self):
        # Proactive attack on 0.10.10 (200 forms: 158
        # refused, 42 passing, many inside the declared
        # limit): a short walk plus a digit sequence
        # (qwert12345 / asdfg12345, while qwerty1234 was
        # caught by the word list), reversed alphabet
        # segments (dcba-hgfe-lkji), the offset weave
        # 2q3w4e5r6t (1q2w3e... was caught), numpad
        # diagonals 159357456, a unit with an incrementing
        # counter (abc1abc2abc3), dictionary words in
        # Cyrillic-lookalike / full-width letters, and
        # QWERTZ / Dvorak row walks all passed.  The class:
        # Unicode folding (NFKC, combining marks,
        # homoglyphs) before matching; patterned segments
        # concatenated dominating the key (walk / sequence
        # / alternate-layout row segments, numpad-line
        # triples); alternate-layout rows (QWERTZ, AZERTY,
        # Dvorak) as row walks, doubled included -- full
        # alternate geometry was measured and rejected
        # (alnum12 alt-geometry walk alone 205 per 100,000
        # against 111 for every 0.10.10 detector); offset
        # weaves of two 5-long streams, canonical forms
        # only (both fully patterned, or digit stream woven
        # with letter stream -- any two 5-runs at 4/5
        # coverage refused 97 of 100,000 alnum12); and a
        # unit repeated with an incrementing counter.
        from uao.canonical import weak_key_marker
        from uao.cluster import _refuse_placeholder_key
        from uao.errors import ValidationError
        from uao.service import ApiIdentity
        weak = (
            # The attack's forms, verbatim (padded only
            # where the service length/class floor needs it;
            # the marker itself is asserted below too).
            b"qwert12345x9",
            b"asdfg12345x9",
            b"dcba-hgfe-lkji",
            b"2q3w4e5r6tx9",
            b"159357456123",
            b"abc1abc2abc3",
            "p\u0430ssword1234".encode(),
            "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44"
            "123".encode(),
            b"qwertz12345x",
            b"aoeuidhtnsx9",
            # Alternate-layout rows with suffixes, doubled.
            b"aoeuidhtnsx9k2",
            b"qwertzuiop1234",
            b"pyfgcrl123x9",
            b"wxcvbn1234x9",
            b"yxcvbnm123x9",
            b"qqwweerrttzz12",
            # Offset weaves and counter units.
            b"9o8i7u6y5tx9",
            b"a1s2d3f4g5x9",
            b"xyz1xyz2xyz3",
            b"ab12ab13ab14",
            b"abcxabcyabcz",
            # Very short row segments (audit N-07 INFO on
            # 0.10.10): one 2-key row pair beside longer
            # segments, dominating the key.
            b"yuiop-hjkl-nm-1234",
            b"poiuy-lkjh-bv-4321",
            b"qwer-asdf-zx-1234",
            b"tyui-ghjk-bn-5678",
        )
        for key in weak:
            with self.subTest(key=key):
                self.assertIsNotNone(weak_key_marker(key), key)
                with self.assertRaises(ValidationError):
                    ApiIdentity("operator-1", key, frozenset({"operator"}))
                with self.assertRaises(ValidationError):
                    _refuse_placeholder_key("cluster operator", key)
        # The attack's exact short forms at the marker level.
        for text in ("qwert12345", "asdfg12345",
                     "dcba-hgfe-lkji", "2q3w4e5r6t",
                     "159357456", "abc1abc2abc3",
                     "p\u0430ssword1234",
                     "\uff50\uff41\uff53\uff53\uff57"
                     "\uff4f\uff52\uff44123",
                     "qwertzuiop", "aoeuidhtns", "pyfgcrl123"):
            self.assertIsNotNone(
                weak_key_marker(text.encode()), text)
        # Generated adjacent variants: every row walk plus
        # digit sequence in both orders and directions,
        # alphabet segment triples, numpad line triples,
        # every alternate-layout row with digits, reversed
        # and doubled, offset weaves of every row with
        # digit sequences, counter units, and dictionary
        # words in lookalike/full-width/accented letters.
        generated = []
        for row in ("qwert", "asdfg", "zxcvb", "poiuy",
                    "lkjhg", "mnbvc"):
            generated += [row + "12345", "12345" + row,
                          row + "54321", "54321" + row,
                          row + "1234"]
        for segments in (("dcba", "hgfe", "lkji"),
                         ("abcd", "efgh", "ijkl"),
                         ("mnop", "qrst", "uvwx"),
                         ("zyxw", "vuts", "rqpo"),
                         ("4321", "8765", "2109")):
            generated += ["-".join(segments), "".join(segments)]
        for segments in (("159", "357", "456"),
                         ("951", "753", "654"),
                         ("357", "159", "789"),
                         ("741", "852", "963"),
                         ("159", "753", "123")):
            generated += ["".join(segments), "-".join(segments)]
        for row in ("qwertzuiop", "yxcvbnm", "azertyuiop",
                    "qsdfghjklm", "wxcvbn", "pyfgcrl",
                    "aoeuidhtns", "qjkxbmwvz"):
            generated += [row + "1234", row[::-1] + "1234",
                          row[:6] + "12345",
                          "".join(ch * 2 for ch in row[:7])]
        for row in ("qwerty", "asdfgh", "zxcvbn", "poiuyt"):
            for digits in ("123456", "234567", "987654"):
                generated.append(
                    "".join(a + b for a, b in zip(digits, row)))
                generated.append(
                    "".join(a + b for a, b in zip(row, digits)))
        generated += ["0246813579", "1357924680",
                      "2q3w4e5r6tx9"]
        for unit in ("abc", "xyz", "qwe", "pass", "key", "ab"):
            generated.append(
                "".join(unit + str(i) for i in (1, 2, 3, 4)))
            generated.append(
                "".join(str(i) + unit for i in (1, 2, 3)))
        generated += ["ab12ab13ab14", "abc9abc8abc7",
                      "abcxabcyabcz",
                      "p\u0430ssword1234",
                      "\u0430dmin1234567",
                      "s\u0435cret123456",
                      "\uff43\uff48\uff41\uff4e\uff47"
                      "\uff45\uff4d\uff45123",
                      "p\u00e1ssword1234",
                      "\u0440\u0430ssword1234",
                      "\u03bfrange123456"]
        for text in generated:
            key = text.encode()
            with self.subTest(key=key):
                self.assertIsNotNone(weak_key_marker(key), key)
                with self.assertRaises(ValidationError):
                    ApiIdentity("operator-1", key, frozenset({"operator"}))
                with self.assertRaises(ValidationError):
                    _refuse_placeholder_key("cluster operator", key)

        # Legitimate compounds containing a short dictionary
        # word inside a longer word pass weak_key_marker
        # (audit N-07: the auditor's dragonfly-2026-marmalade
        # was refused for the dragon inside dragonfly); the
        # same words at a word boundary above are refused.
        # Since 0.10.13 (audit N-04 on 0.10.12) identity and
        # cluster keys must additionally be generated, not
        # human phrases, so these passphrases are refused in
        # those two roles while weak_key_marker itself --
        # the shared denylist/pattern check -- still passes
        # them.  The N-07 boundary fix is unchanged.
        for key in (b"dragonfly-2026-marmalade",
                    b"guesthouse-2026-marmalade",
                    b"loginpage-2026-marmalade",
                    b"rootbeer-2026-marmalade-9",
                    b"orangejuice-2026-marmalade",
                    b"summerhouse-2026-marmalade",
                    b"dragonfly2026-marmalade9"):
            with self.subTest(key=key):
                self.assertIsNone(weak_key_marker(key), key)
                with self.assertRaises(ValidationError):
                    ApiIdentity("operator-1", key,
                                frozenset({"operator"}))
                with self.assertRaises(ValidationError):
                    _refuse_placeholder_key("cluster operator", key)

    def test_large_random_sample_false_refusal_rate(self):
        # Structural detectors + dictionary words must not
        # become a blanket refusal, and the rate is per key
        # class with an explicit definition per class, not
        # one number generalised (audit N-04: the 0.10.7
        # long-key rate matched the auditor's 24-char sample
        # but not 20-char lowercase; audit N-05: 12-char
        # alphanumeric refused 227 of 200,000 = 0.11% at the
        # auditor, above the published short-key rate whose
        # definition -- 16-char hex/base64url prefixes -- was
        # a different class).  Measured on this deterministic
        # sample, 100,000 keys per class, all derived from
        # 50,000 sha256 digests of "uao-weak-key-test-{i}":
        #   long:     hex (64) and base64url (44), full
        #   24:       their 24-char prefixes
        #   hex32:    both 32-char halves of the hex form
        #   lower20:  base-26 of each digest half, 20 letters
        #   short16:  16-char prefixes of hex/base64url
        #   digits16: each digest half mod 10**16, zero-padded
        #   alnum12:  base-62 (0-9a-zA-Z) of each digest half,
        #             12 chars -- the auditor's class
        #   long 43-64 chars: 15 refused (0.015%)
        #   24 chars:         24 refused (0.024%)
        #   hex32:             4 refused (0.004%)
        #   20 lowercase:     20 refused (0.020%)
        #   short 16 chars:   90 refused (0.090%)
        #   digits16:          5 refused (0.005%)
        #   alnum12:         135 refused (0.135%)
        # (0.10.11 composite/offset/counter/unicode/
        # alternate-layout/short-row-segment/bounded-
        # short-word detectors included: long 10 -> 15,
        # 24 chars 21 -> 24, short16 82 -> 90 and
        # alnum12 111 -> 135, every other class
        # unchanged; the split-half variant was
        # measured at short16 143 and alnum12 276 per
        # 100,000 and rejected, as was broadening the
        # plain walk step, alnum12 313, and full
        # alternate-layout geometry, alnum12 alt-geometry
        # walk alone 205.)
        # (0.10.12 role/company words and digit-run
        # sequence detector re-measured on the same sample:
        # every class unchanged from the table above.)
        # mostly dictionary substrings on long keys and chance
        # keyboard walks on short ones; "xxxx"-caused refusals
        # 0 in every class.  Tightening the walk threshold
        # for keys of 12 chars or fewer (walk >= 9) would cut
        # alnum12 to 19 of 100,000 (0.019%) but opens the
        # 8-key walk plus suffix (asdfghjk1234); the threshold
        # stays and the class rate is published instead.
        # Bounds below carry headroom over the measured
        # numbers, not a claim of zero.
        import base64
        import hashlib
        from collections import Counter

        from uao.canonical import weak_key_marker
        refused = {name: Counter() for name in
                   ("long", "24", "hex32", "lower20", "short16",
                    "digits16", "alnum12")}
        alnum_alphabet = ("0123456789abcdefghijklmnopqrstuvwxyz"
                          "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        for i in range(50000):
            digest = hashlib.sha256(
                f"uao-weak-key-test-{i}".encode()).digest()
            for key in (digest.hex().encode(),
                        base64.urlsafe_b64encode(digest)):
                for name, sample in (("long", key), ("24", key[:24]),
                                     ("short16", key[:16])):
                    marker = weak_key_marker(sample)
                    if marker:
                        refused[name][marker] += 1
            hex_form = digest.hex()
            for sample in (hex_form[:32], hex_form[32:]):
                marker = weak_key_marker(sample.encode())
                if marker:
                    refused["hex32"][marker] += 1
            for half in (digest[:16], digest[16:]):
                value = int.from_bytes(half, "big")
                for name, base, length, alphabet in (
                        ("lower20", 26, 20, "abcdefghijklmnopqrstuvwxyz"),
                        ("alnum12", 62, 12, alnum_alphabet)):
                    rest = value % base ** length
                    chars = []
                    for _ in range(length):
                        chars.append(alphabet[rest % base])
                        rest //= base
                    marker = weak_key_marker("".join(chars).encode())
                    if marker:
                        refused[name][marker] += 1
                marker = weak_key_marker(
                    f"{value % 10 ** 16:016d}".encode())
                if marker:
                    refused["digits16"][marker] += 1
        bounds = {"long": 20, "24": 40, "hex32": 10, "lower20": 40,
                  "short16": 120, "digits16": 12, "alnum12": 170}
        for name, counter in refused.items():
            self.assertEqual(counter.get("xxxx", 0), 0, (name, counter))
            self.assertLessEqual(sum(counter.values()), bounds[name],
                                 (name, counter))

    def test_random_keys_not_refused(self):
        # Normalisation must not become a blanket refusal: random
        # keys (hex and base64url, deterministic here) and keys
        # merely containing a fragment of a weak word pass.
        import base64
        import hashlib

        from uao.cluster import _refuse_placeholder_key
        from uao.errors import ValidationError
        from uao.service import ApiIdentity
        accepted = 0
        for i in range(200):
            digest = hashlib.sha256(f"uao-weak-key-test-{i}".encode()).digest()
            for key in (digest.hex().encode(),
                        base64.urlsafe_b64encode(digest)):
                ApiIdentity("operator-1", key, frozenset({"operator"}))
                _refuse_placeholder_key("cluster operator", key)
                accepted += 1
        self.assertEqual(accepted, 400)
        for key in (b"Ch4nge!Xq7vR2mZ9pL4nB8wS",
                    b"Xq7!vR2#mZ9$pL4&nB8*wS3yT"):
            ApiIdentity("operator-1", key, frozenset({"operator"}))
            _refuse_placeholder_key("cluster operator", key)
        # 0.10.13 (audit N-04): a human passphrase, however
        # long, is refused as an identity/cluster key; those
        # roles require generated keys.
        with self.assertRaises(ValidationError):
            ApiIdentity("operator-1",
                        b"correct-horse-battery-staple-9",
                        frozenset({"operator"}))
        with self.assertRaises(ValidationError):
            _refuse_placeholder_key(
                "cluster operator",
                b"correct-horse-battery-staple-9")


class TamperedStateHealthTests(unittest.TestCase):
    def _demo_state(self, tmp: str) -> Path:
        state = Path(tmp) / "state.db"
        code, _ = _run_cli("demo", "--state", str(state))
        self.assertEqual(code, 0)
        return state

    def test_status_and_health_name_mac_tampering(self):
        from uao.ops import health_report
        from uao.storage import SQLiteStore
        with tempfile.TemporaryDirectory() as tmp:
            state = self._demo_state(tmp)
            conn = sqlite3.connect(str(state))
            try:
                conn.execute(
                    "UPDATE approvals SET status='pending' "
                    "WHERE status='consumed'")
                conn.commit()
            finally:
                conn.close()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with SQLiteStore(state, read_only=True) as store:
                    summary = store.summary()
            self.assertIs(summary["authority_mac_verified"], False)
            self.assertIn("approvals", summary["authority_mac_error"])
            health = health_report(state)
            self.assertFalse(health["healthy"], health["alerts"])
            self.assertIn(
                "authority_mac_invalid",
                [a["code"] for a in health["alerts"]])
            code, out = _run_cli("status", "--state", str(state))
            self.assertEqual(code, 1, out[-1000:])

    def test_anchor_absence_is_explicit_not_silent_valid(self):
        from uao.ops import health_report
        from uao.storage import SQLiteStore
        with tempfile.TemporaryDirectory() as tmp:
            state = self._demo_state(tmp)
            # Copy the DB alone: no anchor directory/key beside it.
            copy = Path(tmp) / "copy" / "state.db"
            copy.parent.mkdir()
            copy.write_bytes(state.read_bytes())
            for suffix in (".kernel.key",):
                src = Path(str(state) + suffix)
                if src.is_file():
                    Path(str(copy) + suffix).write_bytes(
                        src.read_bytes())
                    Path(str(copy) + suffix).chmod(0o600)
            conn = sqlite3.connect(str(copy))
            try:
                conn.execute(
                    "DELETE FROM audit_events WHERE sequence > "
                    "(SELECT MAX(sequence) - 3 FROM audit_events)")
                conn.commit()
            finally:
                conn.close()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with SQLiteStore(copy, read_only=True) as store:
                    summary = store.summary()
            # Chain hashes of the remaining prefix still verify, but
            # the summary must say tail deletion is undetectable here.
            self.assertEqual(
                summary["audit_verification"], "chain_only_no_anchor")
            self.assertIs(summary["audit_tail_protected"], False)
            health = health_report(copy)
            self.assertIn(
                "audit_anchor_absent",
                [a["code"] for a in health["alerts"]])


class SbomTests(unittest.TestCase):
    def test_committed_sbom_matches_deterministic_regeneration(self):
        proc = subprocess.run(
            [sys.executable, "scripts/gen-sbom.py", "--check"],
            cwd=ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        document = json.loads(
            (ROOT / "sbom.cdx.json").read_text(encoding="utf-8"))
        self.assertEqual(document["bomFormat"], "CycloneDX")
        self.assertEqual(document["components"], [])
        self.assertFalse((ROOT / "LICENSE").exists(),
                         "licence is an owner decision; never invented")


class LowFixesTests(unittest.TestCase):
    def test_universal_system_close_leaves_no_temp_data_db(self):
        # W-04: globbing shared /tmp raced parallel suites
        # creating their own uao-acceptance-* files.  Point
        # tempfile at a private directory for this test only.
        from uao.scenarios import build_universal_system
        with tempfile.TemporaryDirectory() as tmp:
            old_tempdir = tempfile.tempdir
            tempfile.tempdir = tmp
            try:
                system = build_universal_system()
                system.close()
            finally:
                tempfile.tempdir = old_tempdir
            self.assertEqual(
                glob.glob(os.path.join(tmp, "uao-acceptance-*")), [])

    def test_serve_on_demo_state_fails_early_with_guidance(self):
        from uao.errors import ValidationError
        from uao.service import ApiIdentity, ServiceConfig, serve
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "demo.db")
            code, _ = _run_cli("demo", "--state", state)
            self.assertEqual(code, 0)
            config = ServiceConfig(
                state_path=state, port=0,
                identities={"operator-1": ApiIdentity(
                    "operator-1",
                    b"Xk9Qw8Er7Ty6Ui5Op4As3DfGhJkLz9Qw",
                    frozenset({"operator"}))})
            with self.assertRaises(ValidationError) as caught:
                serve(config)
            self.assertIn("refusing to serve", str(caught.exception))
            self.assertIn("uao init", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
