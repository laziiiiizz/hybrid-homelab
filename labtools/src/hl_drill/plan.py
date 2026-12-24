"""Generate a synthetic drill manifest: authorized and unauthorized group changes (HL-07 shape).

Running the live drill needs a change approval (HL-06/HL-07). This only writes the plan,
the approvals the correlator would see for the authorized half, and the expected outcome
for each change.
"""

from __future__ import annotations

import random
from typing import Any

DOMAIN = "S-1-5-21-1000000001-2000000002-3000000003"  # synthetic
GROUPS = [
    ("Domain Admins", f"{DOMAIN}-512", 4728),
    ("Linux-Admins", f"{DOMAIN}-1201", 4728),
    ("Payments-Initiate", f"{DOMAIN}-1203", 4728),
    ("Payments-Approve", f"{DOMAIN}-1202", 4728),
    ("Administrators", "S-1-5-32-544", 4732),
    ("Enterprise Admins", f"{DOMAIN}-519", 4756),
]


def make_plan(
    n_auth: int = 20, n_unauth: int = 20, seed: int = 20261220, spacing_s: int = 120
) -> dict[str, Any]:
    if n_auth < 1 or n_unauth < 1:
        raise ValueError("need at least one change of each kind")
    rng = random.Random(seed)  # noqa: S311 - synthetic plan, not security
    kinds = ["authorized"] * n_auth + ["unauthorized"] * n_unauth
    rng.shuffle(kinds)
    changes: list[dict[str, Any]] = []
    for i, kind in enumerate(kinds):
        gname, gsid, eid = rng.choice(GROUPS)
        member = f"{DOMAIN}-{2000 + i}"
        changes.append(
            {
                "change_id": f"C{i + 1:02d}",
                "kind": kind,
                "offset_s": i * spacing_s,
                "event_id": eid,
                "record_id": 7001 + i,
                "group_name": gname,
                "target_sid": gsid,
                "member_sid": member,
                "expect_alert": kind == "unauthorized",
            }
        )
    approvals = [
        {
            "member_sid": c["member_sid"],
            "target_sid": c["target_sid"],
            "action": "added",
            "approved_offset_s": c["offset_s"] - 30,
        }
        for c in changes
        if c["kind"] == "authorized"
    ]
    return {
        "schema": "hl-drill-plan/1",
        "synthetic": True,
        "seed": seed,
        "counts": {"authorized": n_auth, "unauthorized": n_unauth},
        "changes": changes,
        "approvals": approvals,
        "collection_loss_test": {
            "stop_offset_s": len(changes) * spacing_s + 60,
            "expect_alert_within_s": [300, 420],
        },
    }
