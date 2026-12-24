"""RV-01 revocation proof and RV-02 repeat-sync stability (the IGA ad-proof idea, Homelab side).

RV-01: every REVOKE decision is gone from the after-snapshot, every KEEP is still there.
RV-02: in MidPoint mode the HR sync must not re-add or remove payment memberships: each
repeat snapshot taken after further sync runs holds the same payment memberships as the
after-snapshot (README: "planned 0 changes three times").
"""

from __future__ import annotations

from .checks import CRITICAL, HIGH, Finding
from .data import Account, Config, Decision


def _members(snapshot: list[Account], group: str) -> set[str]:
    return {a.sam.lower() for a in snapshot if group in a.groups}


def rv01_revocations(
    decisions: list[Decision], before: list[Account], after: list[Account]
) -> list[Finding]:
    out = []
    seen: dict[tuple[str, str], str] = {}
    for d in decisions:
        key = (d.member_sam.lower(), d.group)
        if key in seen and seen[key] != d.decision:
            out.append(Finding("RV-01", d.member_sam, HIGH, f"conflicting decisions for {d.group}"))
            continue
        seen[key] = d.decision
        was = key[0] in _members(before, d.group)
        now = key[0] in _members(after, d.group)
        if not was:
            out.append(
                Finding(
                    "RV-01",
                    d.member_sam,
                    HIGH,
                    f"decision on {d.group}, but not a member before the review",
                )
            )
        elif d.decision == "REVOKE" and now:
            out.append(
                Finding("RV-01", d.member_sam, CRITICAL, f"REVOKE on {d.group} not carried out")
            )
        elif d.decision == "KEEP" and not now:
            out.append(
                Finding(
                    "RV-01", d.member_sam, HIGH, f"KEEP on {d.group}, but membership was removed"
                )
            )
    return sorted(out)


def rv02_repeat_stability(
    cfg: Config, after: list[Account], repeats: list[list[Account]]
) -> list[Finding]:
    if cfg.payment_group_owner != "MidPoint":
        return []
    out = []
    names = {a.sam.lower(): a.sam for snap in [after, *repeats] for a in snap}
    for n, snap in enumerate(repeats, 1):
        for g in cfg.payment_groups:
            base, rep = _members(after, g), _members(snap, g)
            for sam in sorted(rep - base):
                out.append(Finding("RV-02", names[sam], CRITICAL, f"repeat sync {n} re-added {g}"))
            for sam in sorted(base - rep):
                out.append(Finding("RV-02", names[sam], HIGH, f"repeat sync {n} removed {g}"))
    return sorted(out)
