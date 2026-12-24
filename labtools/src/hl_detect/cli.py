"""hl-detect validate|run|catalog <path>. Read-only: prints results, writes nothing."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import load_dir, run_scenario
from .errors import FixtureError
from .rules import RULES


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hl-detect")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("validate", "run"):
        sp = sub.add_parser(name)
        sp.add_argument("path", type=Path)
    sub.add_parser("catalog")
    args = ap.parse_args(argv)

    if args.cmd == "catalog":
        for r in RULES:
            print(f"{r.rule_id}\t{r.severity}\t{r.response}\t{r.status}\t{r.title}")
        return 0
    try:
        scenarios = load_dir(args.path)
    except (FixtureError, json.JSONDecodeError) as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 2
    if args.cmd == "validate":
        print(f"VALID: {len(scenarios)} scenarios, {sum(len(s.events) for s in scenarios)} events")
        return 0
    failed = 0
    for sc in scenarios:
        res = run_scenario(sc)
        print(f"{'PASS' if res.passed else 'FAIL'} {sc.scenario_id} alerts={len(res.alerts)}")
        for p in res.problems:
            print(f"    {p}")
        failed += not res.passed
    print(f"{len(scenarios) - failed}/{len(scenarios)} scenarios passed")
    return 1 if failed else 0
