"""Acceptance tests for the exec-bit sibling doors (0.10.32 audit LOW-01
plus the proactive attack on the 0.10.32 fix surface).

The 0.10.32 guard only scanned README and the Arabic user guide, and
treated a bare backticked script path mid-line as a noun mention, so
the exact shape that broke 0.10.31 passed it, and current instructions
inside the scripts themselves (usage comments, printed usage, error
messages) still invoked scripts directly with no interpreter, which
fails literally on a fresh clone (all scripts are 100644 in git).

The widened guard scans the whole current tree.  The only exclusions
are explicitly dated historical records, whose rewriting would falsify
the record: docs/HARDENING_DIRECTIVE*.md, docs/evidence/**, and the
dated CHANGELOG log.  A bare path mention (noun) stays allowed; a path
in command position does not: line start (after comment/bullet/label/
env-assignment stripping), a backticked span with arguments, a bare
backticked path on a line carrying an imperative verb, and
``run scripts/...`` in prose or error strings (including string
literals split across lines).
"""
import re
import unicodedata
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Dated historical records: excluded explicitly, by name.
HISTORICAL = re.compile(
    r"^(?:docs/HARDENING_DIRECTIVE(?:_\d+)?\.md|docs/evidence/.*|"
    r"CHANGELOG\.md)$")
# The guard tests themselves carry the forbidden phrases as literals.
SELF = {"tests/test_audit_fixes_01032.py",
        "tests/test_audit_fixes_01033.py",
        "tests/test_audit_fixes_01034.py",
        "tests/test_audit_fixes_01035.py",
        "tests/test_audit_fixes_01036.py",
        "tests/test_audit_fixes_01037.py"}

# A script path with any prefix (./, ../, $PWD/, /srv/uao/) and any
# executable-script extension, not only this tree's sh/py.
SCRIPT = (r"(?:[^\s`\"'()\[\]{}|;&<>]*/)?scripts/[\w.-]+"
          r"\.(?:sh|bash|zsh|fish|py|ps1|bat|cmd|rb|pl|js|ts|php|lua|R|jl|groovy)\b")
SCRIPT_WIN = r"(?:\.\\)?scripts\\[\w.-]+\.(?:ps1|bat|cmd|sh|py)\b"
# Command wrappers: the script after one of these is executed, and no
# interpreter intervenes.  Ambiguous English words (time/command/
# exec/watch) are included; a descriptive verb after the script
# ("time scripts/x takes minutes") is excluded by _DESCRIPTIVE.
# An option argument is never the script itself nor an interpreter
# invocation of it (screen -dm sh scripts/x stays allowed).
_NOT_SCRIPT = (r"(?!['\"`]?(?:\./)?scripts/|['\"]?(?:sh|bash|zsh|"
               r"dash|ksh|python3?|perl|ruby|node)\s+"
               r"['\"`]?(?:\./)?scripts/)")
_OPT = (r"(?:\s+(?:-\w+(?:\{\})?|--[\w-]+)"
        r"(?:=\S+|\s+" + _NOT_SCRIPT + r"\S+)?)")
_WRAPPER = (
    r"(?:(?:/[\w.-]+)*/)?"
    r"(?:sudo" + _OPT + r"*|doas" + _OPT + r"*|time" + _OPT + r"*|nohup|"
    r"setsid(?:\s+(?:-\w+|--[\w-]+))*|"
    r"command(?:\s+(?:-p|--))?|exec" + _OPT + r"*|eval|"
    r"coproc(?:\s+(?!(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby|"
    r"node)\s)[A-Za-z_]\w*)?|pkexec" + _OPT + r"*|"
    r"run0" + _OPT + r"*|numactl" + _OPT + r"*|"
    r"(?:mpirun|mpiexec|orterun|srun|aprun|jsrun|prun)" + _OPT + r"*|"
    r"chpst" + _OPT + r"*|(?:setuidgid|envuidgid)\s+\S+|"
    r"softlimit" + _OPT + r"*|fakechroot" + _OPT + r"*|"
    r"schroot" + _OPT + r"*(?:\s+--)?|systemd-nspawn" + _OPT + r"*|"
    r"(?:incus|lxc)\s+exec" + _OPT + r"*\s+\S+(?:\s+--)?|"
    r"bpftrace" + _OPT + r"*|truss" + _OPT + r"*|dtruss" + _OPT + r"*|"
    r"noglob|nocorrect|"
    r"xargs" + _OPT + r"*|"
    r"watch" + _OPT + r"*|"
    r"env(?:\s+\w+=\S+|" + _OPT + r")*|"
    # 0.10.35 audit INFO-01: timeout options carry values
    # (-s KILL, --signal KILL) before the duration; the class is
    # option-with-value for every wrapper, via _OPT above.
    r"timeout" + _OPT + r"*(?:\s+--)?\s+\d+(?:\.\d+)?[smhd]?|"
    r"nice" + _OPT + r"*|"
    r"ionice" + _OPT + r"*|stdbuf" + _OPT + r"*|"
    r"flock(?:\s+--?[\w-]+(?:=\S+|\s+" + _NOT_SCRIPT + r"\S+)?)*"
    r"\s+\S+\s+(?:-c|--command)|"
    r"flock" + _OPT + r"*\s+\S+|"
    r"systemd-run" + _OPT + r"*|"
    r"ssh" + _OPT + r"*\s+\S+|"
    r"docker\s+exec" + _OPT + r"*\s+\S+|"
    r"podman\s+exec" + _OPT + r"*\s+\S+|"
    r"kubectl\s+exec" + _OPT + r"*\s+\S+(?:\s+--)?|"
    r"chroot\s+\S+|unshare(?:\s+-\w+)*|"
    # 0.10.34 audit INFO-01 fourteen shapes plus generated siblings
    # (owner direction 2026-12-31: LOW=0 and INFO=0).
    r"strace" + _OPT + r"*|ltrace" + _OPT + r"*|"
    r"valgrind" + _OPT + r"*|screen" + _OPT + r"*|"
    r"tmux\s+(?:new|new-session|new-window|split-window|run-shell)"
    + _OPT + r"*|"
    r"su(?:\s+(?:-\w+|--[\w-]+)(?:\s+" + _NOT_SCRIPT + r"\S+)?"
    r"|\s+" + _NOT_SCRIPT + r"[\w-]+)*|"
    r"runuser(?:\s+(?:-\w+|--[\w-]+)(?:\s+" + _NOT_SCRIPT + r"\S+)?)*"
    r"\s*(?:--)?|"
    r"chrt" + _OPT + r"*|"
    r"taskset(?:\s+-\w+(?:\s+[\d,-]+)?|\s+[\da-fx,-]+)*|"
    r"parallel(?:\s+(?:--?[\w-]+)(?:=\S+|\s+" + _NOT_SCRIPT + r"\S+)?)*"
    r"(?:\s+(?:'\{\}'|\"\{\}\"|\{\})\s+:::)?|"
    r"(?:docker-compose|docker\s+compose|podman-compose)\s+run"
    + _OPT + r"*\s+(?!(?:sh|bash|zsh|dash|ksh|python3?)\s)\S+|"
    r"gdb(?:\s+--args|\s+-\w+(?:\s+\S+)?)*|"
    r"perf\s+(?:record|stat|trace)" + _OPT + r"*|"
    r"nsenter" + _OPT + r"*|prlimit" + _OPT + r"*|"
    r"setarch\s+\S+|fakeroot" + _OPT + r"*|eatmydata|"
    r"proxychains|torsocks|tsocks|unbuffer|catchsegv|heaptrack|"
    r"firejail" + _OPT + r"*|"
    r"(?:bwrap|bubblewrap)(?:\s+--?[\w-]+(?:=\S+|"
    r"\s+" + _NOT_SCRIPT + r"\S+)?|\s+/\S*)*|"
    r"proot" + _OPT + r"*|cgexec" + _OPT + r"*|rr\s+record|"
    r"hyperfine" + _OPT + r"*|watchexec" + _OPT + r"*|"
    r"forever\s+start" + _OPT + r"*|"
    r"ansible\s+\S+(?:\s+-\w+(?:\s+" + _NOT_SCRIPT + r"\S+)?)*\s+-a|"
    # Second generated sweep: container/VM/terminal/task runners.
    r"(?:docker|podman|nerdctl)\s+run" + _OPT
    + r"*\s+(?!(?:sh|bash|zsh|dash|ksh|python3?)\s)\S+|"
    r"kubectl\s+run(?:\s+" + _NOT_SCRIPT + r"\S+)?" + _OPT
    + r"*(?:\s+--)?|"
    r"(?:singularity|apptainer)\s+exec" + _OPT + r"*\s+\S+|"
    r"(?:flatpak|snap)\s+run" + _OPT + r"*\s+\S+|"
    r"nix\s+run\s+\S+(?:\s+--)?|guix\s+shell" + _OPT + r"*(?:\s+--)?|"
    r"(?:mise|asdf|volta)\s+(?:exec|run)(?:\s+--)?|"
    r"npx" + _OPT + r"*|cargo\s+run(?:\s+--)?|"
    # 0.10.35 audit INFO-02: make/just/task/fab/cap name a target or
    # recipe, they do not execute a script path; not wrappers.
    r"salt\s+\S+\s+cmd\.run|"
    r"vagrant\s+ssh" + _OPT + r"*\s+-c|"
    r"multipass\s+exec\s+\S+(?:\s+--)?|limactl\s+shell\s+\S+|"
    r"colima\s+ssh(?:\s+--)?|orbctl\s+run|wsl" + _OPT + r"*|"
    r"wezterm(?:\s+start)?" + _OPT + r"*(?:\s+--)?|"
    # INFO-02: terminals that only execute after -e/--command/--;
    # a bare name before a script is prose, not execution.
    r"(?:gnome-terminal|konsole|alacritty|xterm|st)"
    r"(?:\s+(?:-e|--command|--))|"
    # Positional-command terminals and session runners do execute.
    r"(?:foot|kitty|dbus-run-session|xvfb-run|vncserver)" + _OPT
    + r"*(?:\s+--)?|"
    # open only executes via an application; bare open reads/opens.
    r"open\s+(?:-a\s+\S+|--application(?:=\S+|\s+\S+))|"
    r"entr|nodemon|pm2\s+start)")
_DESCRIPTIVE = (r"(?!\s+(?:is|are|was|were|takes|contains|documents|"
                r"verifies|shows|means)\b)")
# Argument-like token after a bare script path: flags, placeholders,
# numbers, brackets -- a command, not a noun followed by prose.
_ARG_LIKE = r"(?:--[\w-]+|-\w\b|\[|<|\$\w|\d|[A-Z][A-Z0-9_]{2,}\b)"
# Words after which a script path is read/mentioned, not executed, and
# interpreters whose presence makes the invocation bit-independent.
_NON_EXEC_PREFIX = {
    "sh", "bash", "zsh", "dash", "ksh", "python", "python3", "perl",
    "ruby", "node", "source", ".", "cat", "less", "more", "head",
    "tail", "grep", "rg", "ls", "file", "stat", "chmod", "chown",
    "cp", "mv", "rm", "touch", "open", "code", "vim", "nano"}
# Standalone imperative tokens only: descriptive يشغّل/ينفّذ (third
# person, "it runs") is a noun mention, not an instruction, and a verb
# joined into a filename or identifier (run-local, run_local,
# execute-check.py, شغل-محلي) is part of a name, not an imperative
# (0.10.33 audit LOW-01).  Joiners are word characters, slash, hyphen,
# and a dot followed by a word character (an extension).
IMPERATIVE = re.compile(
    r"(?<![\u0621-\u064A\w./-])"
    r"(?:شغّلوا|شغلوا|شغّلي|شغلي|شغّل|شغل|نفّذوا|نفذوا|نفّذي|نفذي|نفّذ|نفذ|استدعوا|استدعي|استدعِ|استدع)"
    r"(?![\u0621-\u064A\w/-]|\.(?=\w))"
    r"|(?<![\w./-])(?:run|execute|invoke)(?![\w/-]|\.(?=\w))",
    re.IGNORECASE)
_VERB_SUBSTRING = re.compile(
    r"run|execute|invoke|شغّلي|شغلي|شغّل|شغل|نفّذي|نفذي|نفّذ|نفذ|"
    r"استدعي|استدعِ|استدع", re.IGNORECASE)
# Descriptive noun uses of "run" ("the run finished", "run output").
_RUN_NOUN = re.compile(
    r"\b(?:the|a|an|this|that|each|every|last|next|first|second|"
    r"previous|current|latest)\s+run\b"
    r"|\brun\s+(?:finished|failed|passed|output|log|id|number|time|"
    r"duration|mode|status|of)\b", re.IGNORECASE)


def _imperative_in_line(line):
    """True if *line* carries a standalone imperative verb.

    Script paths, filename/path tokens, and compound identifiers
    containing a verb are masked first, so a verb that is merely part
    of a name never counts; descriptive noun "run" is masked too.
    """
    # A verb mentioned as a word in backticks (`run`) is a noun too.
    masked = re.sub(
        r"`\s*(?:run|execute|invoke|شغّلوا|شغلوا|شغّلي|شغلي|شغّل|شغل|نفّذوا|نفذوا|نفّذي|نفذي|"
        r"نفّذ|نفذ|استدعوا|استدعي|استدعِ|استدع)\s*`",
        " ", line, flags=re.IGNORECASE)
    masked = re.sub(SCRIPT, " ", masked)

    def _mask_token(match):
        token = match.group(0)
        core = token.strip("`\"'()[]{}<>,;:!?")
        if "/" in core or re.search(r"\w\.\w", core):
            return " "
        if ("-" in core or "_" in core) and _VERB_SUBSTRING.search(core):
            return " "
        return token

    masked = re.sub(r"\S+", _mask_token, masked)
    masked = _RUN_NOUN.sub(" ", masked)
    return bool(IMPERATIVE.search(masked))
# Adjacent string-literal joins: "run " <newline> "scripts/x.py --write"
STRING_JOIN = re.compile(r"""(["'])\s*\n\s*\1""")


def _join_split_strings(text):
    return STRING_JOIN.sub("", text)


def _command_position(line):
    """Strip decorations that can precede a command on a line."""
    s = _strip_decorations(line)
    s = re.sub(r"""^echo\s+["']""", "", s)
    s = re.sub(r"^(?:usage|command|run|execute|invoke|kill|budget|"
               r"and run|(?:run|execute|invoke)\s+(?:this|it|the "
               r"following)|step\s+\S+|الأمر|التنفيذ|التشغيل|شغّل|شغل|"
               r"نفّذ|نفذ|الخطوة\s+\S+)\s*:\s*",
               "", s, flags=re.IGNORECASE)
    s = re.sub(r"^(?:\w+=\S+\s+)+", "", s)  # env assignments
    return s.strip("`\"' ")


_HTML_COMMENT = re.compile(r"<!--.*?-->\s*")
_HTML_LABEL_ELEMENT = re.compile(
    r"<([A-Za-z][\w-]*)[^>]*>(?:(?!scripts/)[^<]){0,60}</\1>\s*[:.)-]?\s*")
_HTML_TAG = re.compile(r"</?[A-Za-z][^>]*>\s*")
_HTML_ENTITY = re.compile(r"&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z]+);\s*")
_CHECKBOX = re.compile(r"\[[ xX]\]\s+")
_BRACKET_LABEL = re.compile(
    r"[\(\[\{][^\s\(\)\[\]\{\}/]{1,12}[\)\]\}]\s*[:.)-]?\s+")
_NUMBERING = re.compile(
    r"(?:\d+|[٠-٩]+|[۰-۹]+|[०-९]+|[ivxlcdmIVXLCDM]{1,6}|[^\W\d_])"
    r"\s*[.):-]\s+")
_KEYCAP = re.compile(r"(?:\d|#|\*)\uFE0F?\u20E3\s*")


def _strip_decorations(line):
    """Strip line-position decorations before a command, by category.

    0.10.34 audit LOW-01: a wrapper inside a list item escaped the
    wrapper rule.  0.10.35 audit LOW-01: the decoration set was a
    closed symbol list, so typographic bullets, HTML tags, and
    parenthesised numbering passed.  The class is now categorical:
    HTML tags/entities, checkboxes, bracketed/lettered/numbered
    labels in any digit script, keycap sequences, and any leading
    run of Unicode punctuation/symbol characters (bullets, arrows,
    dingbats, comment markers, table pipes, prompts), repeatedly
    (``> ‣ [ ] ...``).  Quotes and backticks are not decorations:
    they carry the noun/command distinction the other rules decide.
    """
    s = line.strip()
    while s:
        if re.match(r"\.\s+(?:\./)?scripts/", s):
            # Dot-sourcing reads the file in this shell; the dot is
            # the act itself, not a decoration before a command.
            return s
        for pattern in (_HTML_COMMENT, _HTML_LABEL_ELEMENT, _HTML_TAG,
                        _HTML_ENTITY, _CHECKBOX, _BRACKET_LABEL,
                        _NUMBERING, _KEYCAP):
            match = pattern.match(s)
            if match:
                s = s[match.end():].strip()
                break
        else:
            i = 0
            while i < len(s) and s[i] not in "`\"'":
                category = unicodedata.category(s[i])
                if category[0] in "PSN" or category in ("Mn", "Me"):
                    i += 1
                else:
                    break
            if not i:
                return s
            if i < len(s) and s[i] in "`\"'":
                # A symbol glued to a quoted span ("(`scripts/x`)")
                # is prose punctuation around a mention, not a
                # decoration before a command.
                return s
            s = s[i:].strip()
    return s


def direct_invocations(text):
    """Lines in *text* invoking a script with no interpreter."""
    hits = []
    for lineno, raw in enumerate(
            _join_split_strings(text).splitlines(), 1):
        line = raw.strip()
        undecorated = _strip_decorations(line)
        if undecorated != line and direct_invocations(undecorated):
            hits.append((lineno, raw.strip()))
        # Backticked spans: with arguments it is a command; bare path
        # on an imperative line is the 0.10.31 shape.
        for span in re.findall(r"`([^`]+)`", line):
            if (_strip_decorations(span) != span.strip()
                    and direct_invocations(_strip_decorations(span))):
                hits.append((lineno, raw.strip()))
            stripped = span.strip()
            m = re.match(rf"(?:\w+=\S+\s+)*({SCRIPT})", stripped)
            if not m:
                continue
            rest = stripped[m.end():].strip()
            # An env assignment before the script is command position
            # by itself, imperative or not.
            env_prefix = stripped[:m.start(1)].strip()
            if rest or env_prefix or _imperative_in_line(line):
                hits.append((lineno, raw.strip()))
        # Command position at line start (comments, usage, docstrings).
        # A bare backticked path opening a line is a noun mention
        # (sentence continuation); the backtick rule above decides it
        # by arguments/imperative.
        pos = _command_position(line)
        bare_backtick = re.match(
            rf"`{SCRIPT}`(?P<rest>\s+\S.*)?$",
            _strip_decorations(line))
        prose_continuation = bare_backtick and not re.match(
            r"\s+(?:--|\[|\d)", bare_backtick.group("rest") or "")
        if (re.match(rf"{SCRIPT}{_DESCRIPTIVE}", pos)
                and not prose_continuation):
            hits.append((lineno, raw.strip()))
        # Imperative prose / error strings: "run scripts/x.py --write"
        # (but not "run via scripts/..." noun, nor after an interpreter).
        for m in re.finditer(rf"\b(?:run|execute|invoke)\s+({SCRIPT})",
                             line, re.IGNORECASE):
            before = line[:m.start()].rstrip()
            prev = re.search(r"([\w.-]+)$", before)
            if prev and prev.group(1).lower() in {
                    "deno", "bun", "uv", "poetry", "pipenv", "hatch",
                    "pdm", "rye", "go", "npm", "yarn", "pnpm"}:
                continue
            hits.append((lineno, raw.strip()))
        if re.search(
                rf"(?<![\u0621-\u064A])"
                rf"(?:شغّلوا|شغلوا|شغّلي|شغلي|شغّل|شغل|نفّذوا|نفذوا|نفّذي|نفذي|نفّذ|نفذ|"
                rf"استدعوا|استدعي|استدعِ|استدع)\s+`?{SCRIPT}",
                     line):
            hits.append((lineno, raw.strip()))
        # Wrapper prefixes and shell chaining (0.10.33 audit INFO-01
        # five forms plus generated siblings, owner direction
        # 2026-12-31): sudo/time/env/timeout/... before the script,
        # &&/||/;/|/$(...) before it, shell keywords, redirections,
        # find -exec, and shell -c strings.  An interpreter between
        # wrapper and script (sudo sh scripts/x) stays allowed
        # because the script must follow the wrapper directly.
        if re.search(
                rf"(?:^|[`(\"';&|{{]\s*|:\s+|\b(?:then|do|else|and|"
                rf"please|run|execute|invoke)\s+)"
                rf"(?:\w+=\S+\s+)*(?:{_WRAPPER}\s+)+(?:\w+=\S+\s+)*['\"]?{SCRIPT}"
                rf"{_DESCRIPTIVE}", line, re.IGNORECASE):
            hits.append((lineno, raw.strip()))
        if re.search(
                rf"(?:&&|\|\||\$\()\s*(?:{_WRAPPER}\s+)*"
                rf"(?:\w+=\S+\s+)*['\"]?{SCRIPT}{_DESCRIPTIVE}",
                line, re.IGNORECASE):
            hits.append((lineno, raw.strip()))
        if re.search(
                rf"(?:;|\|)\s*(?:{_WRAPPER}\s+)*(?:\w+=\S+\s+)*"
                rf"['\"]?{SCRIPT}{_DESCRIPTIVE}", line, re.IGNORECASE):
            hits.append((lineno, raw.strip()))
        if re.search(
                rf"\b(?:if|while|until|then|do|else|elif)\s+(?:!\s+)?"
                rf"(?:{_WRAPPER}\s+)*['\"]?{SCRIPT}{_DESCRIPTIVE}",
                line, re.IGNORECASE):
            hits.append((lineno, raw.strip()))
        if re.search(rf"(?:^|[\s`(\"';&|])!\s+{SCRIPT}", line):
            hits.append((lineno, raw.strip()))
        if re.search(rf"\(\s*{SCRIPT}\s+{_ARG_LIKE}", line):
            hits.append((lineno, raw.strip()))
        if re.search(rf"{{\s*{SCRIPT}\s*(?:;|\}}|\s+{_ARG_LIKE})",
                     line):
            hits.append((lineno, raw.strip()))
        if re.search(
                rf"(?:^|[;&|]\s*)(?:\d*>>?\S+\s+|\d*>&\d\s+)+{SCRIPT}",
                line):
            hits.append((lineno, raw.strip()))
        if re.search(rf"-exec(?:dir)?\s+(?:{_WRAPPER}\s+)*['\"]?{SCRIPT}",
                     line, re.IGNORECASE):
            hits.append((lineno, raw.strip()))
        if re.search(
                rf"\b(?:sh|bash|zsh|dash|ksh|python3?)(?:\s+--?[\w-]+)*"
                rf"\s+-\w*c\w*\s+[\"']?\s*"
                rf"(?:{_WRAPPER}\s+)*(?:\w+=\S+\s+)*{SCRIPT}",
                line, re.IGNORECASE) or re.search(
                rf"\b(?:perl|ruby|node|bun|lua|Rscript|julia)"
                rf"(?:\s+--?[\w-]+)*\s+-\w*e\w*\s+[\"']?\s*{SCRIPT}"
                rf"|\bphp(?:\s+--?[\w-]+)*\s+-\w*r\w*\s+[\"']?\s*"
                rf"{SCRIPT}|\bdeno\s+eval\s+[\"']?\s*{SCRIPT}",
                line, re.IGNORECASE):
            hits.append((lineno, raw.strip()))
        # Exec APIs in Python/JS/Go/Ruby shapes: script as first
        # list element or first string argument.  Interpreter-first
        # lists (["sh", "scripts/x"], [sys.executable, ...]) pass
        # because the script is not in first position.
        if re.search(
                rf"\b(?:subprocess\.(?:run|Popen|call|check_call|"
                rf"check_output|getoutput|getstatusoutput)|Popen|"
                rf"check_call|check_output|os\.system|os\.popen|"
                rf"os\.exec\w*|os\.spawn\w*|os\.posix_spawn|commands\.getoutput|"
                rf"pty\.spawn|asyncio\.create_subprocess_exec|"
                rf"execSync|execFileSync|execFile|spawnSync|spawn|"
                rf"exec\.Command|system|exec)"
                rf"\s*\(\s*\[?\s*[\"'`]{SCRIPT}[\"'`]",
                line) or re.search(
                rf"exec\.CommandContext\s*\(\s*[\w.]+\s*,\s*"
                rf"[\"']{SCRIPT}[\"']", line):
            hits.append((lineno, raw.strip()))
        # Config labels: CI run/command/entrypoint, Dockerfile
        # RUN/CMD/ENTRYPOINT, systemd ExecStart, cron lines.
        if re.search(
                rf"^\s*-?\s*(?:run|command|entrypoint|exec|execute|"
                rf"invoke|shell|script|الأمر|التنفيذ|التشغيل)"
                rf"\s*:\s*\[?\s*[\"']?(?:{_WRAPPER}\s+)?"
                rf"[\"']?{SCRIPT}",
                line, re.IGNORECASE):
            hits.append((lineno, raw.strip()))
        if re.search(
                rf"^\s*(?:RUN|CMD|ENTRYPOINT)\s+\[?\s*[\"']?"
                rf"(?:{_WRAPPER}\s+)?[\"']?{SCRIPT}",
                line):
            hits.append((lineno, raw.strip()))
        if re.search(
                rf"\bExecStart(?:Pre|Post)?\s*=\s*[-+!@]*\s*"
                rf"(?:[\w./-]*/)?(?:{_WRAPPER}\s+)?[\"']?{SCRIPT}",
                line):
            hits.append((lineno, raw.strip()))
        if re.search(rf"^\s*(?:[\d\*/,-]+\s+){{5}}(?:{_WRAPPER}\s+)?{SCRIPT}", line):
            hits.append((lineno, raw.strip()))
        # Windows backslash paths in command position.
        if re.search(
                rf"(?:^|[`(\"';&|]\s*|\b(?:sudo|run|execute|invoke)\s+)"
                rf"{SCRIPT_WIN}", line, re.IGNORECASE):
            hits.append((lineno, raw.strip()))
        if re.search(rf"\balias\s+\w+=[\"']{SCRIPT}", line):
            hits.append((lineno, raw.strip()))
        if re.search(
                rf"^\s*@(?:daily|reboot|hourly|weekly|monthly|"
                rf"yearly|annually|midnight)\s+(?:{_WRAPPER}\s+)?"
                rf"{SCRIPT}", line):
            hits.append((lineno, raw.strip()))
        if re.search(rf"^\s*command\s*=\s*(?:{_WRAPPER}\s+)?{SCRIPT}", line,
                     re.IGNORECASE):
            hits.append((lineno, raw.strip()))
        if re.search(
                rf"\b(?:echo|printf)\s+[\"']?{SCRIPT}[\"']?\s*\|\s*"
                rf"(?:sh|bash|zsh|dash)\b", line):
            hits.append((lineno, raw.strip()))
        if re.search(
                rf"\bat\s+\S+(?:\s+\S+)*?\s*<<<\s*[\"']?{SCRIPT}",
                line) or re.search(
                rf"\b(?:echo|printf)\s+[\"']?{SCRIPT}[\"']?\s*\|\s*"
                rf"(?:at|batch)\b", line) or re.search(
                rf"--start={SCRIPT}", line):
            hits.append((lineno, raw.strip()))
        if re.search(rf"%x[({{]\s*{SCRIPT}", line):
            hits.append((lineno, raw.strip()))
        if re.search(rf"\bsystem\s+[\"']{SCRIPT}[\"']", line):
            hits.append((lineno, raw.strip()))
        # Bare script path followed by argument-like tokens anywhere
        # (quoted command strings, mid-line prose commands), unless
        # an interpreter or reading/mention word precedes it.
        for m in re.finditer(SCRIPT, line):
            if not re.match(rf"\s+{_ARG_LIKE}", line[m.end():]):
                continue
            before = line[:m.start()].rstrip()
            if before.endswith(("`", '"', "'")):
                # Backticked spans are decided above; a quoted
                # command string starting with the script flags.
                if before.endswith(("`",)):
                    continue
                hits.append((lineno, raw.strip()))
                continue
            prev = re.search(r"([\w.-]+)$", before)
            if prev and prev.group(1).lower() in _NON_EXEC_PREFIX:
                continue
            # An interpreter carrying options (python3 -u, node
            # --flag=v, ruby -I lib) is bit-independent like the
            # bare interpreter; -c is excluded because it takes a
            # command string, not a file.  command -v/-V only
            # prints the path.
            if re.search(
                    r"\b(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby|"
                    r"node|deno|bun|php|lua|tclsh|Rscript|julia|pwsh|"
                    r"powershell)(?:\s+--?(?![a-z]*c(?:\s|=|$))"
                    r"[\w-]+(?:=\S+|\s+(?!['\"`]?(?:\./)?scripts/)"
                    r"\S+)?)*\s*$", before, re.IGNORECASE):
                continue
            if re.search(r"\bcommand\s+-[vV]\s*$", before):
                continue
            # 0.10.35 audit INFO-03: the package-runner exception
            # (uv/deno/poetry/... run <script>) must hold with
            # arguments too, not only for the bare form.
            if re.search(
                    r"\b(?:deno|bun|uv|poetry|pipenv|hatch|pdm|rye|"
                    r"go|npm|yarn|pnpm)\b[^\n]*?\brun"
                    r"(?:\s+--[\w-]+(?:=\S+|\s+\S+)?)*\s*$",
                    before, re.IGNORECASE):
                continue
            hits.append((lineno, raw.strip()))
    # De-duplicate, keep order.
    seen, out = set(), []
    for hit in hits:
        if hit not in seen:
            seen.add(hit)
            out.append(hit)
    return out


def current_tree_files():
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if ".git" in path.parts or "__pycache__" in path.parts:
            continue
        if HISTORICAL.match(rel) or rel in SELF:
            continue
        yield rel, path


class GuardShapeTests(unittest.TestCase):
    """The scanner itself: shapes that must flag and must not."""

    def test_old_step_one_shape_flags(self):
        line = ("1. ثبّت Python 3.11+ … شغّل `scripts/release-check.sh` "
                "وتأكد أنه أخضر")
        self.assertTrue(direct_invocations(line))

    def test_interpreter_shapes_pass(self):
        for line in (
                "1. شغّل `sh scripts/release-check.sh` وتأكد أنه أخضر",
                "`python3 scripts/gen-sbom.py --write`",
                "UAO_STATE=<state.db> sh scripts/run-local.sh",
                "# Usage: sh scripts/red-proof.sh [7|6|5]",
                'print("run python3 scripts/gen-sbom.py --write")'):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])

    def test_sibling_shapes_flag(self):
        for line in (
                "# and run: UAO_API_IDENTITIES_FILE=~/.uao/identities.json"
                " scripts/run-local.sh",
                "# Usage: scripts/red-proof.sh [7|6|5]",
                "#   scripts/red-proof.sh --classify OUTPUT_FILE STATUS",
                'echo "usage: scripts/red-proof.sh [7|6|5]" >&2',
                'echo "command: scripts/red-proof.sh $ARG"',
                '"run scripts/gen-sbom.py --write"',
                '["STATUS.md has no generated block; run "\n'
                ' "scripts/gen-status.py --write"]',
                "- kill: scripts/scale-kill-check.py at full size;",
                "scripts/red-proof.sh 2620021 reproduces the red run",
                "`UAO_STATE=<state.db> scripts/run-local.sh`",
                "`scripts/release-check.sh --help`"):
            with self.subTest(line=line):
                self.assertTrue(direct_invocations(line), line)

    def test_noun_mentions_pass(self):
        for line in (
                "بوابة طفرات (`scripts/mutation-gate.py`) تحرس فحوصًا",
                "يرفض `scripts/check-status-truth.py` أي عبارة ممنوعة",
                "وفحص واحد `scripts/release-check.sh`.",
                "Full stages run via scripts/concurrency-probe.py; these",
                "algorithm in scripts/check-status-truth.py verifies it",
                '["sh", "scripts/red-proof.sh", "2620021"]',
                '[sys.executable, "scripts/gen-sbom.py", "--check"]'):
            with self.subTest(line=line):
                self.assertEqual(direct_invocations(line), [])


class WholeTreeGuardTests(unittest.TestCase):
    def test_no_direct_script_invocation_in_current_tree(self):
        offenders = []
        for rel, path in current_tree_files():
            text = path.read_text(encoding="utf-8", errors="ignore")
            for lineno, line in direct_invocations(text):
                offenders.append(f"{rel}:{lineno}: {line[:160]}")
        self.assertEqual(offenders, [])

    def test_no_executable_claim_in_current_tree(self):
        claims = ["كلها قابلة " + "للتنفيذ",
                  "scripts/ قابلة " + "للتنفيذ",
                  "وسكربتات قابلة " + "للتنفيذ",
                  "scripts are " + "executable",
                  "executable " + "scripts/"]
        offenders = []
        for rel, path in current_tree_files():
            text = path.read_text(encoding="utf-8", errors="ignore")
            for claim in claims:
                if claim in text:
                    offenders.append(f"{rel}: {claim!r}")
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
