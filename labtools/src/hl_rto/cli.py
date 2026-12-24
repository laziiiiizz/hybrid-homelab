"""CLI: python -m hl_rto validate <record.json>."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .validate import validate_file


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="hl_rto")
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate", help="validate an RTO drill record and print the RTO")
    v.add_argument("record", type=Path)
    v.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    res = validate_file(args.record)
    if args.json:
        print(
            json.dumps(
                {
                    "ok": res.ok,
                    "rto_s": res.rto_s,
                    "phases_s": res.phases_s,
                    "problems": res.problems,
                },
                indent=1,
            )
        )
    else:
        print(res.summary())
        for x in res.problems:
            print(f"  - {x}")
    return 0 if res.ok else 1


if __name__ == "__main__":
    sys.exit(main())
