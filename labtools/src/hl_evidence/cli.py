"""CLI: python -m hl_evidence {collect,verify}."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from . import bundle, collect


def _utc(text: str) -> datetime:
    if not text.endswith("Z"):
        raise argparse.ArgumentTypeError("use UTC ending in Z, e.g. 2027-01-24T14:00:00Z")
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="hl_evidence")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect", help="HL-08: collect one drill's evidence bundle")
    c.add_argument("--out", type=Path, required=True)
    c.add_argument("--drill-id", required=True)
    c.add_argument("--start", type=_utc, required=True)
    c.add_argument("--end", type=_utc, required=True)
    c.add_argument("--loki", default="http://127.0.0.1:3100")
    c.add_argument("--tenant")
    c.add_argument("--selector", default='{source="windowsevent"}')
    c.add_argument("--alertmanager")
    c.add_argument("--webhook")
    c.add_argument("--config", type=Path, action="append", default=[])
    c.add_argument("--image", action="append", default=[], help="name@sha256:digest")
    c.add_argument("--clock-peer", action="append", default=[], help="host[:port] answering SNTP")
    c.add_argument("--dc-log", type=Path, help="XML from ad/Export-LabSecurityLog.ps1")
    v = sub.add_parser("verify", help="check a bundle against its SHA256SUMS")
    v.add_argument("bundle", type=Path)
    args = p.parse_args(argv)

    if args.cmd == "verify":
        problems = bundle.verify(args.bundle)
        for x in problems:
            print(f"FAIL  {x}")
        print("RESULT: PASS" if not problems else f"RESULT: FAIL ({len(problems)} problems)")
        return 0 if not problems else 1
    src = collect.Sources(
        loki=args.loki,
        dc_log=args.dc_log,
        alertmanager=args.alertmanager,
        webhook=args.webhook,
        tenant=args.tenant,
        selector=args.selector,
        configs=args.config,
        images=args.image,
        clock_peers=args.clock_peer,
    )
    scope = collect.collect(src, args.start, args.end, args.out, args.drill_id)
    print(json.dumps(scope, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
