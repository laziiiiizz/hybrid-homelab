"""Verify that a revocation reached the directory and stayed gone across later exports.

Fails closed: the membership must be shown present in the newest export before the decision,
and gone, directly and through nesting, in enough exports taken far enough apart afterwards.
Anything less is PENDING or a failure verdict, never APPLIED.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from .graph import effective_members
from .model import Membership


class Verdict(StrEnum):
    APPLIED_AND_HELD = "APPLIED_AND_HELD"
    NOT_APPLIED = "NOT_APPLIED"
    STILL_EFFECTIVE = "STILL_EFFECTIVE"  # direct link gone, access remains through nesting
    RESTORED = "RESTORED"
    PENDING = "PENDING"
    NO_BASELINE = "NO_BASELINE"
    UNKNOWN_TARGET = "UNKNOWN_TARGET"


@dataclass(frozen=True)
class Revocation:
    revocation_id: str
    member_sid: str
    group_sid: str
    decided_at: datetime


@dataclass(frozen=True)
class Snapshot:
    taken_at: datetime
    direct: frozenset[tuple[str, str]]  # (group_sid, member_sid)
    effective: frozenset[tuple[str, str]]
    known_groups: frozenset[str]  # every group in this export, empty ones included
    known_members: frozenset[str]  # every account in this export

    @classmethod
    def build(
        cls,
        taken_at: datetime,
        rows: list[Membership],
        known_groups: frozenset[str],
        known_members: frozenset[str],
    ) -> Snapshot:
        direct = frozenset((m.group_sid, m.member_sid) for m in rows)
        eff = frozenset((g, m) for g, ms in effective_members(direct).items() for m in ms)
        return cls(taken_at, direct, eff, known_groups | {g for g, _ in direct}, known_members)


@dataclass(frozen=True)
class RevocationResult:
    revocation_id: str
    verdict: Verdict
    checked_snapshots: int
    detail: str


def verify(
    rev: Revocation,
    snapshots: list[Snapshot],
    grace: timedelta = timedelta(minutes=15),
    min_snapshots: int = 2,
    min_gap: timedelta = timedelta(minutes=30),
) -> RevocationResult:
    def result(v: Verdict, n: int, detail: str) -> RevocationResult:
        return RevocationResult(rev.revocation_id, v, n, detail)

    ordered = sorted(snapshots, key=lambda s: s.taken_at)
    later = [s for s in ordered if s.taken_at >= rev.decided_at + grace]
    if not later:
        return result(Verdict.PENDING, 0, "no export after the grace period")
    newest = later[-1]
    if rev.group_sid not in newest.known_groups or rev.member_sid not in newest.known_members:
        return result(
            Verdict.UNKNOWN_TARGET, len(later), "group or member absent from the newest export"
        )
    pair = (rev.group_sid, rev.member_sid)
    before = [s for s in ordered if s.taken_at <= rev.decided_at]
    if not before or pair not in before[-1].effective:
        return result(
            Verdict.NO_BASELINE,
            len(later),
            "membership not shown in the newest export before the decision",
        )
    direct = [pair in s.direct for s in later]
    eff = [pair in s.effective for s in later]
    if all(direct):
        return result(Verdict.NOT_APPLIED, len(later), "still a direct member in every export")
    first_gone = direct.index(False)
    if any(direct[first_gone:]):
        back = later[first_gone + direct[first_gone:].index(True)].taken_at
        return result(
            Verdict.RESTORED, len(later), f"removed, then present again at {back.isoformat()}"
        )
    if eff[-1]:
        return result(
            Verdict.STILL_EFFECTIVE,
            len(later),
            "direct membership removed; access remains through a nested group",
        )
    # count exports after removal that are at least min_gap apart (distinct sync cycles)
    cycles: list[datetime] = []
    for s, present in zip(later[first_gone:], eff[first_gone:], strict=True):
        if present:
            cycles = []  # access reappeared through nesting; start counting again
            continue
        if not cycles or s.taken_at - cycles[-1] >= min_gap:
            cycles.append(s.taken_at)
    if len(cycles) < min_snapshots:
        return result(
            Verdict.PENDING,
            len(later),
            f"gone in {len(cycles)} export cycle(s); {min_snapshots} required",
        )
    return result(
        Verdict.APPLIED_AND_HELD,
        len(later),
        f"gone in {len(cycles)} export cycles at least {min_gap} apart",
    )
