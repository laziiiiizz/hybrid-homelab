"""CLI: python -m hl_ir {exercise,timeline}."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from hl_evidence import bundle

from . import exercise, timeline


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="hl_ir")
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("exercise", help="write a synthetic incident exercise bundle")
    e.add_argument("--out", type=Path, required=True)
    e.add_argument("--variant", choices=exercise.VARIANTS, default="complete")
    t = sub.add_parser("timeline", help="build the incident timeline from an evidence bundle")
    t.add_argument("--bundle", type=Path, required=True)
    t.add_argument(
        "--incident", type=Path, help="incident.json (member, group, decision time, verified)"
    )
    t.add_argument("--member-sid")
    t.add_argument("--group-sid")
    t.add_argument("--markdown", type=Path)
    args = p.parse_args(argv)
    if args.cmd == "exercise":
        made = exercise.make(args.out, args.variant, datetime(2027, 1, 24, 15, 0, tzinfo=UTC))
        print(json.dumps(made, indent=1))
        return 0
    problems = bundle.verify(args.bundle)
    if problems:
        print(
            "ERROR: evidence bundle fails its SHA256SUMS check: " + "; ".join(problems),
            file=sys.stderr,
        )
        return 2
    info = json.loads(args.incident.read_text(encoding="utf-8")) if args.incident else {}
    member = args.member_sid or info.get("member_sid")
    group = args.group_sid or info.get("group_sid")
    if not member or not group:
        print("ERROR: need --member-sid and --group-sid or --incident", file=sys.stderr)
        return 2
    decided = info.get("decided_at")
    result = timeline.build(
        args.bundle,
        member,
        group,
        decided_at=timeline._t(decided) if decided else None,
        member_sam=info.get("member_sam"),
        verified=info.get("verified"),
    )
    md = timeline.render(result, info.get("variant", args.bundle.name))
    print(md)
    if args.markdown:
        args.markdown.write_text(md, encoding="utf-8")
    return 0 if not result.gaps else 1


if __name__ == "__main__":
    sys.exit(main())
