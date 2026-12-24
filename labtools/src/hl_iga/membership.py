"""The four membership checks after a rebuild (proposed).

M1 Linux-Admins, M2 Payments-Initiate, M3 Payments-Approve, M4 department groups. In MidPoint
mode the expected payment holders come from midPoint, so M2/M3 need that list passed in.
"""

from __future__ import annotations

from .checks import MEDIUM, Finding, World, _role_group

IDS = ("M1", "M2", "M3", "M4")


def check(w: World, cid: str, expected: set[str] | None = None) -> list[Finding]:
    if cid == "M1":
        return _role_group(w, "M1", "Linux-Admins")
    if cid in ("M2", "M3"):
        group = w.cfg.payment_groups[0 if cid == "M2" else 1]
        if w.cfg.payment_group_owner == "HR":
            return _role_group(w, cid, group)
        if expected is None:
            raise ValueError(f"{cid} in MidPoint mode needs the expected holders from midPoint")
        have = {a.sam.lower() for a in w.members(group)}
        want = {s.lower() for s in expected}
        out = [
            Finding(cid, s, MEDIUM, f"in {group}, midPoint does not grant it")
            for s in sorted(have - want)
        ]
        out += [
            Finding(cid, s, MEDIUM, f"midPoint grants {group}, not a member")
            for s in sorted(want - have)
        ]
        return out
    if cid == "M4":
        pre = w.cfg.department_group_prefix
        out = []
        for p in w.people:
            if not p.active:
                continue
            for a in w.acct_by_emp.get(p.employee_id, []):
                got = sorted(g for g in a.groups if g.startswith(pre))
                if got != [pre + p.department]:
                    out.append(
                        Finding(
                            "M4",
                            a.sam,
                            MEDIUM,
                            f"department groups {got}, HR says {pre}{p.department}",
                        )
                    )
            if not w.acct_by_emp.get(p.employee_id):
                out.append(
                    Finding("M4", p.employee_id, MEDIUM, "active employee has no account yet")
                )
        return sorted(out)
    raise ValueError(f"unknown membership check {cid}")
