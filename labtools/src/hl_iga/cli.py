"""CLI: python -m hl_iga {check,proof,membership-check,adproof-verify,plan,campaign,
restore-check}."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import adproof, campaign, checks, data, membership, proof, reconcile, restore


def _world(d: Path, ad_name: str) -> checks.World:
    cols = data.load_columns(d / "columns.json")
    cfg = data.load_config(d / "config.json")
    return checks.World(data.load_hr(d / "hr.csv", cols), data.load_ad(d / ad_name, cols), cfg)


def _print(findings: list[checks.Finding], as_json: bool) -> None:
    if as_json:
        print(json.dumps([f.__dict__ for f in findings], indent=1))
        return
    for f in findings:
        print(f"{f.check}  {f.severity:<8}  {f.subject:<14}  {f.detail}")
    print(f"{len(findings)} findings")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="hl_iga")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="lifecycle and privileged-access checks LC-01..05, PA-01..05")
    c.add_argument("dir", type=Path)
    c.add_argument("--ad", default="ad.csv", help="snapshot file name inside dir")
    c.add_argument("--only", nargs="*")
    c.add_argument("--json", action="store_true")
    r = sub.add_parser("proof", help="RV-01 revocations and RV-02 repeat-sync stability")
    r.add_argument("dir", type=Path)
    r.add_argument("--json", action="store_true")
    m = sub.add_parser("membership-check", help="one HL-10 rebuild check; exit 0 when it passes")
    m.add_argument("id", choices=membership.IDS)
    m.add_argument("dir", type=Path)
    m.add_argument("--ad", default="ad.csv")
    m.add_argument(
        "--expected", type=Path, help="M2/M3 in MidPoint mode: one account name per line"
    )
    v = sub.add_parser("adproof-verify", help="check an ad-proof evidence folder")
    v.add_argument("dir", type=Path)
    pl = sub.add_parser(
        "plan", help="reference sync model: steps that would bring AD in line with HR"
    )
    pl.add_argument("dir", type=Path)
    pl.add_argument("--ad", default="ad.csv")
    cp = sub.add_parser("campaign", help="generate an access certification campaign")
    cp.add_argument("dir", type=Path)
    cp.add_argument("--id", required=True)
    cp.add_argument("--security-reviewer", required=True)
    cp.add_argument("--ad", default="ad.csv")
    cp.add_argument("--out", type=Path, required=True)
    rs = sub.add_parser(
        "restore-check", help="RS-01..06: a Recycle Bin restore brought the account back intact"
    )
    rs.add_argument("dir", type=Path, help="ad-before.csv, ad-after.csv, optional ad-deleted.csv")
    rs.add_argument("--sam", action="append", required=True)
    rs.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        if args.cmd == "restore-check":
            d = args.dir
            cols = data.load_columns(d / "columns.json")
            deleted = d / "ad-deleted.csv"
            hr = d / "hr.csv"
            found = restore.check(
                args.sam,
                data.load_ad(d / "ad-before.csv", cols),
                data.load_ad(d / "ad-after.csv", cols),
                data.load_ad(deleted, cols) if deleted.exists() else None,
                data.load_hr(hr, cols) if hr.exists() else None,
            )
            _print(found, args.json)
            return 1 if found else 0
        if args.cmd == "check":
            found = checks.run_all(_world(args.dir, args.ad), args.only)
            _print(found, args.json)
            return 1 if found else 0
        if args.cmd == "proof":
            d = args.dir
            cols = data.load_columns(d / "columns.json")
            cfg = data.load_config(d / "config.json")
            before = data.load_ad(d / "ad-before.csv", cols)
            after = data.load_ad(d / "ad-after.csv", cols)
            repeats = [data.load_ad(f, cols) for f in sorted(d.glob("ad-repeat*.csv"))]
            found = proof.rv01_revocations(
                data.load_decisions(d / "decisions.csv", cols), before, after
            )
            found += proof.rv02_repeat_stability(cfg, after, repeats)
            _print(sorted(found), args.json)
            return 1 if found else 0
        if args.cmd == "membership-check":
            exp = None
            if args.expected:
                exp = {
                    x.strip()
                    for x in args.expected.read_text(encoding="utf-8").splitlines()
                    if x.strip()
                }
            found = membership.check(_world(args.dir, args.ad), args.id, exp)
            _print(found, False)
            return 1 if found else 0
        if args.cmd == "plan":
            w = _world(args.dir, args.ad)
            steps = reconcile.plan(w.people, w.accounts, w.cfg)
            for st in steps:
                print(st)
            print(
                f"{len(steps)} steps (reference model; Sync-LabDirectory.ps1 is the implementation)"
            )
            return 0
        if args.cmd == "campaign":
            items = campaign.generate(_world(args.dir, args.ad), args.id, args.security_reviewer)
            args.out.write_text(campaign.items_csv(items), encoding="utf-8")
            blocked = sum(i.reviewer == campaign.UNASSIGNED for i in items)
            print(f"{len(items)} items written to {args.out}; {blocked} without a reviewer")
            return 1 if blocked else 0
        problems = adproof.verify(args.dir)
        for x in problems:
            print(f"FAIL  {x}")
        print("RESULT: PASS" if not problems else f"RESULT: FAIL ({len(problems)} problems)")
        return 1 if problems else 0
    except (data.DataError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
