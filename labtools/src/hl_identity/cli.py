"""hl-identity check|revocations|review-template <dir>. Read-only; output goes to stdout."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from hl_detect.errors import FixtureError

from .checks import run_checks
from .review import generate, to_csv
from .revocation import verify
from .scenario import load


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hl-identity")
    ap.add_argument("cmd", choices=("check", "revocations", "review-template"))
    ap.add_argument("path", type=Path)
    args = ap.parse_args(argv)
    try:
        sc = load(args.path)
    except (FixtureError, ValueError, KeyError, OSError) as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 2
    if args.cmd == "check":
        findings = run_checks(sc.dataset)
        for f in findings:
            print(f"{f.check_id}\t{f.severity}\t{f.subject}\t{f.detail}")
        got = sorted((f.check_id, f.subject) for f in findings)
        ok = got == sorted(sc.expected_findings)
        print(f"{len(findings)} findings; expected set {'MATCHES' if ok else 'DIFFERS'}")
        return 0 if ok else 1
    if args.cmd == "revocations":
        bad = 0
        for rev, expected in sc.revocations:
            res = verify(rev, sc.snapshots)
            bad += res.verdict.value != expected
            print(
                json.dumps(
                    {
                        "id": res.revocation_id,
                        "verdict": res.verdict.value,
                        "expected": expected,
                        "detail": res.detail,
                    }
                )
            )
        return 1 if bad else 0
    print(to_csv(generate(sc.dataset)), end="")
    return 0
