"""CLI: python -m hl_replay {rule-test,routes,replay}."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import drill, failsim, logqltest, replay, routes


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="hl_replay")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("rule-test", help="HL-03: LogQL rule tests against a running Loki")
    r.add_argument("test_file", type=Path)
    r.add_argument("--loki", default="http://127.0.0.1:3100")
    a = sub.add_parser("routes", help="HL-09: amtool config check and routing tests")
    a.add_argument("test_file", type=Path)
    a.add_argument("--amtool", help="local amtool command; default runs the pinned image in docker")
    e = sub.add_parser("replay", help="HL-01: end-to-end replay against a fresh stack")
    e.add_argument("fixtures", type=Path)
    e.add_argument("--report", type=Path)
    e.add_argument(
        "--correlator", type=Path, help="identity-governance-lab checkout; runs its correlator"
    )
    d = sub.add_parser("drill", help="HL-07 offline rehearsal: plan through the stack, then score")
    d.add_argument("plan", type=Path)
    d.add_argument("--out", type=Path, required=True)
    d.add_argument(
        "--no-collection-loss", action="store_true", help="skip the 5-7 minute silence test"
    )
    d.add_argument(
        "--correlator", type=Path, help="identity-governance-lab checkout; runs its correlator"
    )
    f = sub.add_parser(
        "failsim", help="monitoring failure simulations (stops and starts containers)"
    )
    f.add_argument("compose_file", type=Path)
    f.add_argument("--report", type=Path)
    args = p.parse_args(argv)

    if args.cmd == "failsim":
        results = failsim.run(replay.Endpoints(), args.compose_file)
        for fr in results:
            print(f"{'PASS' if fr.ok else 'FAIL'}  {fr.scenario}: {json.dumps(fr.observations)}")
        if args.report:
            body = json.dumps([fr.__dict__ for fr in results], indent=1) + "\n"
            args.report.write_text(body, encoding="utf-8")
        return 0 if all(fr.ok for fr in results) else 1

    if args.cmd == "drill":
        plan = json.loads(args.plan.read_text(encoding="utf-8"))
        rec = drill.run(
            plan,
            replay.Endpoints(),
            args.out,
            collection_loss=not args.no_collection_loss,
            correlator=args.correlator,
        )
        print(
            f"drill record {args.out / 'drill-record.json'} ({len(rec['changes'])} changes); "
            f"score with: python -m hl_drill score --record {args.out / 'drill-record.json'} "
            f"--deliveries {args.out / 'received.jsonl'} --offset-s 0"
        )
        return 0

    if args.cmd == "rule-test":
        res = logqltest.run_file(args.test_file, args.loki)
        for x in res:
            print(
                f"{'PASS' if x.ok else 'FAIL'}  {x.test} @ {x.eval_time} [{x.alertname}] {x.detail}"
            )
        ok = all(x.ok for x in res)
        print(f"{sum(x.ok for x in res)}/{len(res)} rule cases passed")
    elif args.cmd == "routes":
        rres = routes.run_file(args.test_file, args.amtool)
        for y in rres:
            print(f"{'PASS' if y.ok else 'FAIL'}  {y.name}" + ("" if y.ok else f"\n{y.detail}"))
        ok = all(y.ok for y in rres)
        print(f"{sum(y.ok for y in rres)}/{len(rres)} routing checks passed")
    else:
        rep = replay.run(args.fixtures, replay.Endpoints(), correlator=args.correlator)
        for c in rep.checks:
            print(
                f"{'PASS' if c['ok'] else 'FAIL'}  {c['check']}"
                + (f" ({c['detail']})" if c["detail"] and not c["ok"] else "")
            )
        ok = rep.ok
        print(f"{sum(c['ok'] for c in rep.checks)}/{len(rep.checks)} replay checks passed")
        if args.report:
            args.report.write_text(json.dumps(rep.checks, indent=1), encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
