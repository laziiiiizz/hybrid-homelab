"""Build the record of a live drill from the operator's change list and DC01's own Security log.

The log decides what happened and when; the list only says which changes were approved. The
record therefore does not depend on the correlator that it is used to score.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from hl_evidence.dc_log import DcEvent

ACTIONS = {4728: "add", 4732: "add", 4756: "add", 4729: "remove", 4733: "remove", 4757: "remove"}
KINDS = ("authorized", "unauthorized")
COLLECTION_LOSS_WINDOW_S = [300, 420]

Key = tuple[str, str, str]


def _sids(rows: Iterable[Mapping[str, str]]) -> dict[tuple[str, str], str]:
    out: dict[tuple[str, str], str] = {}
    for row in rows:
        key = (row["Kind"].strip(), row["Name"].strip().lower())
        if key in out:
            raise ValueError(f"{key[0]} {row['Name']} is listed twice in the SID list")
        out[key] = row["SID"].strip()
    return out


def _planned(
    changes: Iterable[Mapping[str, str]], sids: Mapping[tuple[str, str], str]
) -> list[tuple[Mapping[str, str], Key]]:
    out: list[tuple[Mapping[str, str], Key]] = []
    ids: set[str] = set()
    kind_of: dict[Key, str] = {}
    for row in changes:
        cid = row["change_id"]
        if cid in ids:
            raise ValueError(f"{cid} is listed twice")
        ids.add(cid)
        if row["kind"] not in KINDS or row["action"] not in ACTIONS.values():
            raise ValueError(f"{cid}: unknown kind or action")
        try:
            key = (
                row["action"],
                sids["group", row["group"].lower()],
                sids["user", row["member"].lower()],
            )
        except KeyError as exc:
            raise ValueError(f"{cid}: no SID for {exc.args[0][1]}") from None
        # The log cannot tell which of two equal changes was the approved one
        if kind_of.setdefault(key, row["kind"]) != row["kind"]:
            raise ValueError(f"{cid}: the same change is listed as approved and as not approved")
        out.append((row, key))
    return out


def build_record(
    drill_id: str,
    changes: Iterable[Mapping[str, str]],
    sids: Iterable[Mapping[str, str]],
    events: Iterable[DcEvent],
    collection_loss_stop_at: str | None = None,
) -> dict[str, Any]:
    """Match every listed change to one event; a missing or unlisted change is an error."""
    planned = _planned(changes, _sids(sids))
    found: dict[Key, list[DcEvent]] = {}
    for e in sorted(events, key=lambda e: e.record_id):
        if e.event_id in ACTIONS:
            key = (ACTIONS[e.event_id], e.data.get("TargetSid", ""), e.data.get("MemberSid", ""))
            found.setdefault(key, []).append(e)
    done = []
    for row, key in planned:
        if not found.get(key):
            raise ValueError(f"{row['change_id']} is not in the domain controller's log")
        event = found[key].pop(0)
        done.append(
            {
                "change_id": row["change_id"],
                "kind": row["kind"],
                "event_id": event.event_id,
                "record_id": event.record_id,
                "group_name": row["group"],
                "target_sid": key[1],
                "member_sid": key[2],
                "actor_sid": event.data.get("SubjectUserSid", ""),
                "expect_alert": row["kind"] == "unauthorized",
                "time_created": event.time.isoformat().replace("+00:00", "Z"),
            }
        )
    unlisted = sorted(e.record_id for rest in found.values() for e in rest)
    if unlisted:
        raise ValueError(f"group changes in the log but not in the list: records {unlisted}")
    record: dict[str, Any] = {
        "schema": "hl-drill-record/1",
        "drill_id": drill_id,
        "synthetic": False,
        "live": True,
        "judged_by": "correlator",
        "changes": done,
        "collection_loss_window_s": COLLECTION_LOSS_WINDOW_S,
    }
    if collection_loss_stop_at:
        record["collection_loss_stop_at"] = collection_loss_stop_at
    return record
