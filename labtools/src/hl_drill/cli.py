"""CLI: python -m hl_drill {plan,record,score,silence}."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from hl_evidence import dc_log

from . import silence
from .live import build_record
from .plan import make_plan
from .score import load_deliveries, render, score

__all__ = ["load_deliveries", "main", "offset_from_bundle"]


def offset_from_bundle(bundle: Path, peer: str | None) -> float | None:
    rows = list(csv.DictReader((bundle / "inputs" / "clock-offsets.csv").open(encoding="utf-8")))
    rows = [r for r in rows if r["offset_s"] and (peer is None or r["peer"] == peer)]
    if len(rows) > 1 and peer is None:
        raise ValueError("bundle has several clock peers; pass --peer")
    return float(rows[0]["offset_s"]) if rows else None


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="hl_drill")
    sub = p.add_subparsers(dest="cmd", required=True)
    pl = sub.add_parser("plan", help="write a synthetic drill plan")
    pl.add_argument("--out", type=Path, required=True)
    pl.add_argument("--authorized", type=int, default=20)
    pl.add_argument("--unauthorized", type=int, default=20)
    pl.add_argument("--seed", type=int, default=20261220)
    re = sub.add_parser("record", help="build a live drill record from DC01's own log")
    re.add_argument("--drill-id", required=True)
    re.add_argument("--changes", type=Path, required=True, help="the operator's list of changes")
    re.add_argument("--sids", type=Path, required=True, help="Kind,Name,SID from the DC")
    re.add_argument("--dc-log", type=Path, required=True, help="Export-LabSecurityLog.ps1 output")
    re.add_argument("--collection-stop", help="ISO UTC time Alloy was stopped")
    re.add_argument("--out", type=Path, required=True)
    sc = sub.add_parser("score", help="score a drill record against webhook deliveries")
    sc.add_argument("--record", type=Path, required=True)
    sc.add_argument("--deliveries", type=Path, required=True, help="received.jsonl")
    g = sc.add_mutually_exclusive_group()
    g.add_argument("--offset-s", type=float, help="DC clock minus LNX01 clock, seconds")
    g.add_argument(
        "--evidence-bundle", type=Path, help="read the offset from an hl_evidence bundle"
    )
    sc.add_argument("--peer")
    sc.add_argument("--live", action="store_true", help="label the report as a live drill")
    sc.add_argument("--json", type=Path)
    sc.add_argument("--markdown", type=Path)
    si = sub.add_parser("silence", help="HL-03 false alerts from quiet periods (export or model)")
    src = si.add_mutually_exclusive_group(required=True)
    src.add_argument("--export", type=Path, help="loki-export.jsonl from hl_evidence")
    src.add_argument("--rate", type=float, help="steady Poisson rate, events per minute")
    src.add_argument("--profile", help="24 comma-separated hourly rates, events per minute")
    src.add_argument("--max-per-day", type=float, help="print the steady rate needed for this")
    si.add_argument("--start", help="ISO UTC start of the export window (adds the first gap)")
    si.add_argument("--end", help="ISO UTC end of the export window (adds the last gap)")
    si.add_argument("--window-s", type=float, default=300)
    si.add_argument("--eval-s", type=float, default=60, help="ruler evaluation interval")
    args = p.parse_args(argv)
    if args.cmd == "silence":
        return _silence(args)
    if args.cmd == "plan":
        plan = make_plan(args.authorized, args.unauthorized, args.seed)
        args.out.write_text(json.dumps(plan, indent=1) + "\n", encoding="utf-8")
        print(f"wrote {len(plan['changes'])} changes to {args.out}")
        return 0
    if args.cmd == "record":
        return _record(args)
    try:
        rec = json.loads(args.record.read_text(encoding="utf-8"))
        offset = args.offset_s
        if args.evidence_bundle:
            offset = offset_from_bundle(args.evidence_bundle, args.peer)
        s = score(rec, load_deliveries(args.deliveries), offset).summary()
    except (ValueError, OSError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    md = render(s, str(rec.get("drill_id", "?")), args.live)
    print(md)
    if args.json:
        args.json.write_text(json.dumps(s, indent=1) + "\n", encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(md, encoding="utf-8")
    return 0 if s["acceptance"] else 1


def _rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def _record(args: argparse.Namespace) -> int:
    try:
        events = dc_log.read(args.dc_log.read_text(encoding="utf-8-sig"))
        rec = build_record(
            args.drill_id, _rows(args.changes), _rows(args.sids), events, args.collection_stop
        )
        with args.out.open("x", encoding="utf-8") as f:
            f.write(json.dumps(rec, indent=1) + "\n")
    except (ValueError, OSError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"matched {len(rec['changes'])} changes to the log; wrote {args.out}")
    return 0


def _silence(args: argparse.Namespace) -> int:
    w, e = args.window_s, args.eval_s
    try:
        if args.export:
            rep = silence.gaps(
                silence.times_from_export(args.export),
                w,
                e,
                silence.iso_to_s(args.start) if args.start else None,
                silence.iso_to_s(args.end) if args.end else None,
            )
            out = {**rep.__dict__, "expected_alerts_per_day": round(rep.per_day(), 3)}
        elif args.max_per_day is not None:
            out = {
                "max_alerts_per_day": args.max_per_day,
                "required_rate_per_min": round(silence.required_rate(args.max_per_day, w, e), 3),
            }
        else:
            rates = (
                [args.rate] * 24
                if args.rate is not None
                else [float(x) for x in args.profile.split(",")]
            )
            out = {
                "expected_alerts_per_day": round(silence.profile_alerts_per_day(rates, w, e), 3),
                "firing_fraction": round(
                    sum(silence.poisson_firing_fraction(r, w) for r in rates) / 24, 6
                ),
            }
    except (ValueError, OSError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"window_s": w, "eval_s": e, **out}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
