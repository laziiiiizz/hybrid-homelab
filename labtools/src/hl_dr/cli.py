"""hl-dr verify-set <set-dir> | run <fixtures/dr>. Read-only."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

from hl_detect.errors import FixtureError
from hl_detect.windows import parse_ts

from .backupset import SetReport, check_required, check_retention, check_rpo, verify_set
from .restore import evaluate_restore


def _matches(problems: tuple[str, ...] | list[str], expected: list[str]) -> bool:
    if not expected:
        return not problems
    return bool(problems) and all(any(e in p for p in problems) for e in expected)


def run_dr(root: Path) -> tuple[bool, list[str]]:
    sc: dict[str, Any] = json.loads((root / "scenario.json").read_text(encoding="utf-8"))
    if sc.get("synthetic") is not True:
        raise FixtureError("scenario.json: synthetic must be true")
    as_of = parse_ts(sc["as_of"], "as_of")
    lines: list[str] = []
    ok = True
    reports: dict[str, SetReport] = {}
    for set_id, expected in sorted(sc["expected_sets"].items()):
        rep = verify_set(root / "sets" / set_id)
        if rep.ok:
            missing = check_required(rep, sc.get("required_paths", []))
            if missing:
                rep = replace(rep, problems=tuple(missing))
        reports[set_id] = rep
        passed = _matches(rep.problems, expected)
        ok &= passed
        lines.append(f"{'PASS' if passed else 'FAIL'} set {set_id}: {list(rep.problems)}")
    good = [r for r in reports.values() if r.ok and r.created_at]
    if not good:
        raise FixtureError("no verified backup set: RPO cannot be met")
    newest = max(good, key=lambda r: r.created_at or as_of)
    rpo = check_rpo(newest, as_of, timedelta(hours=sc["rpo_hours"]))
    ok &= not rpo
    lines.append(f"{'PASS' if not rpo else 'FAIL'} rpo newest={newest.set_id} {rpo}")
    missing_days = check_retention(
        [r.created_at for r in good if r.created_at], as_of, sc["retention_days"]
    )
    want = [f"no verified set for {d}" for d in sc["expected_retention_missing"]]
    ok &= missing_days == want
    lines.append(f"{'PASS' if missing_days == want else 'FAIL'} retention {missing_days}")
    for rid, expected in sorted(sc["expected_restores"].items()):
        rec = json.loads((root / "restores" / f"{rid}.json").read_text(encoding="utf-8"))
        src = reports.get(rec.get("source_set", ""))
        if src is None or not src.ok:
            raise FixtureError(f"{rid}: source set is not a verified set")
        restored = root / "restored" / rid
        evidence = root / "evidence" / rid
        # use the entries verify_set hashed, never a second read of the manifest
        v = evaluate_restore(
            rec,
            list(src.entries),
            restored if restored.is_dir() else None,
            timedelta(minutes=sc["rto_minutes"]),
            frozenset(sc["mandatory_checks"]),
            evidence if evidence.is_dir() else None,
        )
        passed = _matches(v.reasons, expected)
        ok &= passed
        lines.append(
            f"{'PASS' if passed else 'FAIL'} restore {rid}: "
            f"{'ACCEPTED' if v.accepted else 'REJECTED'} {list(v.reasons)}"
        )
    return ok, lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hl-dr")
    ap.add_argument("cmd", choices=("verify-set", "run"))
    ap.add_argument("path", type=Path)
    args = ap.parse_args(argv)
    if not args.path.is_dir():
        print(f"INVALID: {args.path} is not a directory", file=sys.stderr)
        return 2
    if args.cmd == "verify-set":
        rep = verify_set(args.path)
        for p in rep.problems:
            print(f"PROBLEM {p}")
        print(f"{'VERIFIED' if rep.ok else 'FAILED'} {rep.set_id}: {rep.files_ok} files ok")
        return 0 if rep.ok else 1
    try:
        ok, lines = run_dr(args.path)
    except (FixtureError, ValueError, KeyError, TypeError, AttributeError, OSError) as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 2
    print("\n".join(lines))
    return 0 if ok else 1
