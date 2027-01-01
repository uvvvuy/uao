#!/usr/bin/env python3
"""Mutation gate (P0): prove named killer tests kill named mutations.

For each entry in tests/mutations.json this copies the tree to a temporary
directory, applies the mutation (``original`` must occur exactly once,
verbatim), and runs only that entry's killer test.  Running the full suite
per mutation would be stronger but the suite is measured in tens of
minutes, not seconds (L-03: the old "~85s" here was wrong -- 973 tests
took 1249.020s on the auditor's 2-vCPU host and the unit_tests stage
took 1624.6s in the 0.10.21 release-check on the development host, so
full-suite-per-mutation would be that x N); the killer-only mode is
the documented trade-off and still proves the named test detects the
removed safeguard.  Scope (M-02): survived=0 means every mutation on
this selected list was killed by its one named killer test; it does
not measure the suite against mutations nobody listed.  A mutation
whose killer test passes has SURVIVED and the gate exits non-zero.

Unless --skip-clean-check is given, each distinct killer test is first run
once against the unmutated tree, so a killer that was already red cannot
masquerade as a kill.

Usage:
    python3 scripts/mutation-gate.py [--only ID ...] [--list]
                                     [--timeout SECONDS] [--skip-clean-check]
Standard library only.  Never modifies the working tree.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def _strict_json_loads(text):
    """canonical.strict_json_loads, loaded by path (no package import)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "uao_canonical", ROOT / "src" / "uao" / "canonical.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.strict_json_loads(text)

IGNORE = shutil.ignore_patterns(
    ".git", "__pycache__", "*.pyc", "*.db", "*.db-*", "*.nonces.json",
    "*.nonces.lock", ".pytest_cache",
)


def load_mutations() -> list[dict]:
    data = _strict_json_loads((ROOT / "tests" / "mutations.json").read_text(encoding="utf-8"))
    mutations = data["mutations"]
    ids = [m["id"] for m in mutations]
    if len(ids) != len(set(ids)):
        raise SystemExit("duplicate mutation ids in tests/mutations.json")
    return mutations


def run_killer(tree: Path, killer: str, timeout: int) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=str(tree / "src"))
    return subprocess.run(
        [sys.executable, "-m", "unittest", killer, "-v"],
        cwd=tree, env=env, capture_output=True, text=True, timeout=timeout,
    )


def tail(text: str, lines: int = 15) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", action="append", default=[],
                        help="run only this mutation id (repeatable)")
    parser.add_argument("--list", action="store_true", help="list mutations and exit")
    parser.add_argument("--timeout", type=int, default=300,
                        help="per-killer timeout in seconds (default 300)")
    parser.add_argument("--skip-clean-check", action="store_true",
                        help="do not first verify killers pass unmutated")
    args = parser.parse_args(argv)

    mutations = load_mutations()
    if args.only:
        wanted = set(args.only)
        unknown = wanted - {m["id"] for m in mutations}
        if unknown:
            print(f"unknown mutation ids: {sorted(unknown)}", file=sys.stderr)
            return 2
        mutations = [m for m in mutations if m["id"] in wanted]
    if args.list:
        for m in mutations:
            print(f"{m['id']}\t{m['file']}\t{m['killer_test']}")
        return 0

    if not args.skip_clean_check:
        for killer in sorted({m["killer_test"] for m in mutations}):
            result = run_killer(ROOT, killer, args.timeout)
            if result.returncode != 0:
                print(f"CLEAN-CHECK FAILED (killer red before mutation): {killer}")
                print(tail(result.stdout + result.stderr))
                return 1
            print(f"clean-ok  {killer}")

    survived: list[str] = []
    for mutation in mutations:
        with tempfile.TemporaryDirectory(prefix="uao-mutation-") as tmp:
            tree = Path(tmp) / "tree"
            shutil.copytree(ROOT, tree, ignore=IGNORE)
            target = tree / mutation["file"]
            text = target.read_text(encoding="utf-8")
            count = text.count(mutation["original"])
            if count != 1:
                print(f"ERROR     {mutation['id']}: original occurs {count} times "
                      f"in {mutation['file']} (must be exactly 1); "
                      "update tests/mutations.json")
                survived.append(mutation["id"])
                continue
            target.write_text(
                text.replace(mutation["original"], mutation["mutant"], 1),
                encoding="utf-8",
            )
            try:
                result = run_killer(tree, mutation["killer_test"], args.timeout)
            except subprocess.TimeoutExpired:
                print(f"KILLED    {mutation['id']} (killer timed out under mutation)")
                continue
            if result.returncode == 0:
                print(f"SURVIVED  {mutation['id']}: {mutation['killer_test']} passed")
                survived.append(mutation["id"])
            else:
                print(f"KILLED    {mutation['id']}")
    print(f"mutations: {len(mutations)}, survived: {len(survived)}"
          + (f" ({', '.join(survived)})" if survived else ""))
    return 1 if survived else 0


if __name__ == "__main__":
    raise SystemExit(main())
