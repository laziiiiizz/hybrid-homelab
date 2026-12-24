"""Load a fixtures/identity directory into a Dataset plus revocation inputs."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from hl_detect.errors import FixtureError
from hl_detect.windows import parse_ts

from .checks import Dataset
from .model import Membership, load_accounts, load_employees, load_memberships, load_registry
from .revocation import Revocation, Snapshot


@dataclass(frozen=True)
class IdentityScenario:
    dataset: Dataset
    expected_findings: list[tuple[str, str]]
    snapshots: list[Snapshot]
    revocations: list[tuple[Revocation, str]]


def load(directory: Path) -> IdentityScenario:
    meta_path = directory / "scenario.json"
    if meta_path.is_symlink() or not meta_path.is_file():
        raise FixtureError(f"{meta_path}: missing")
    meta: dict[str, Any] = json.loads(meta_path.read_text(encoding="utf-8"))
    if meta.get("synthetic") is not True:
        raise FixtureError("scenario.json: synthetic must be true")
    ds = Dataset(
        employees=load_employees(directory / "employees.csv"),
        accounts=load_accounts(directory / "directory_users.csv"),
        memberships=load_memberships(directory / "group_members.csv"),
        registry=load_registry(directory / "account_registry.csv"),
        as_of=date.fromisoformat(meta["as_of"]),
        watched_group_sids=frozenset(meta.get("watched_group_sids", [])),
    )
    snaps = [
        Snapshot.build(
            parse_ts(s["taken_at"], "snapshot"),
            [Membership(m["GroupSID"], m["GroupName"], m["MemberSID"]) for m in s["memberships"]],
            frozenset(s["known_groups"]),
            frozenset(s["known_members"]),
        )
        for s in meta.get("snapshots", [])
    ]
    revs = [
        (
            Revocation(
                r["revocation_id"],
                r["member_sid"],
                r["group_sid"],
                parse_ts(r["decided_at"], r["revocation_id"]),
            ),
            r["expected"],
        )
        for r in meta.get("revocations", [])
    ]
    expected = [(f["check_id"], f["subject"]) for f in meta.get("expected_findings", [])]
    return IdentityScenario(ds, expected, snaps, revs)
