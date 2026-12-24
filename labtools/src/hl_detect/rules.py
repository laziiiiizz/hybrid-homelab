"""Detection rules. Each rule reads deduplicated, time-ordered events and returns alerts."""

from __future__ import annotations

import hashlib
from collections import defaultdict, deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from itertools import pairwise

from .config import DetectionConfig
from .model import Action, NormalizedEvent, Source
from .privileged import is_privileged_linux_group, is_privileged_windows_sid

SEVERITIES = ("info", "low", "medium", "high", "critical")
# 4719 AuditPolicyChanges message ids: %%8448 Success removed, %%8450 Failure removed.
AUDIT_REMOVED_TOKENS = ("%%8448", "%%8450")


@dataclass(frozen=True)
class Alert:
    rule_id: str
    severity: str
    classification: str
    response: str
    ts: datetime
    host: str
    key: str
    evidence: tuple[str, ...]
    mitre: str | None = None

    @property
    def fingerprint(self) -> str:
        raw = "|".join((self.rule_id, self.host, self.key, self.ts.isoformat(), *self.evidence))
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    classification: str
    response: str
    mitre: str | None
    evaluate: Callable[[Sequence[NormalizedEvent], DetectionConfig, datetime | None], list[Alert]]
    # pending = logic depends on an open ownership or design question
    status: str = "candidate"


def _member_key(e: NormalizedEvent) -> str:
    if e.target is None:
        return "?"
    return e.target.sid or e.target.name


def _account(e: NormalizedEvent) -> str:
    # Windows names are case-insensitive and may carry a domain prefix or UPN suffix.
    name = e.target.name if e.target else "?"
    if e.source is Source.WINDOWS_SECURITY:
        name = name.split("\\")[-1].split("@")[0].lower()
    return name


def _is_privileged_group(e: NormalizedEvent, cfg: DetectionConfig) -> bool:
    if e.group is None or e.detail.get("shadow"):
        return False
    if e.source is Source.WINDOWS_SECURITY:
        return is_privileged_windows_sid(e.group.sid, cfg.extra_privileged_sids)
    return is_privileged_linux_group(e.group.name, cfg.linux_privileged_groups)


def _is_watched_group(e: NormalizedEvent, cfg: DetectionConfig) -> bool:
    if e.group is None or e.detail.get("shadow"):
        return False
    if e.source is Source.WINDOWS_SECURITY:
        return e.group.sid in cfg.watched_group_sids
    return e.group.name in cfg.watched_linux_groups


def _alert(
    rule_id: str,
    sev: str,
    cls: str,
    resp: str,
    e: NormalizedEvent,
    key: str,
    evidence: Sequence[str],
    mitre: str | None,
) -> Alert:
    return Alert(rule_id, sev, cls, resp, e.ts, e.host, key, tuple(evidence), mitre)


def priv_added(
    evs: Sequence[NormalizedEvent], cfg: DetectionConfig, _: datetime | None
) -> list[Alert]:
    return [
        _alert(
            "HL-DET-001",
            "high",
            "privileged-access-change",
            "page",
            e,
            f"{e.group.sid or e.group.name}:{_member_key(e)}",
            [e.fixture_id],
            "T1098.007",
        )
        for e in evs
        if e.action is Action.GROUP_MEMBER_ADDED and e.group and _is_privileged_group(e, cfg)
    ]


def priv_removed(
    evs: Sequence[NormalizedEvent], cfg: DetectionConfig, _: datetime | None
) -> list[Alert]:
    return [
        _alert(
            "HL-DET-002",
            "low",
            "privileged-access-revocation",
            "notify",
            e,
            f"{e.group.sid or e.group.name}:{_member_key(e)}",
            [e.fixture_id],
            None,
        )
        for e in evs
        if e.action is Action.GROUP_MEMBER_REMOVED and e.group and _is_privileged_group(e, cfg)
    ]


def watched_change(
    evs: Sequence[NormalizedEvent], cfg: DetectionConfig, _: datetime | None
) -> list[Alert]:
    out = []
    for e in evs:
        if e.action not in (Action.GROUP_MEMBER_ADDED, Action.GROUP_MEMBER_REMOVED):
            continue
        if e.group is None or _is_privileged_group(e, cfg) or not _is_watched_group(e, cfg):
            continue
        out.append(
            _alert(
                "HL-DET-003",
                "medium",
                "requires-approval-check",
                "handoff-correlator",
                e,
                f"{e.action.value}:{e.group.sid or e.group.name}:{_member_key(e)}",
                [e.fixture_id],
                "T1098.007" if e.action is Action.GROUP_MEMBER_ADDED else None,
            )
        )
    return out


def audit_policy(
    evs: Sequence[NormalizedEvent], cfg: DetectionConfig, _: datetime | None
) -> list[Alert]:
    out = []
    for e in evs:
        if e.action is not Action.AUDIT_POLICY_CHANGED:
            continue
        # Any removed auditing is high whoever did it; SYSTEM-only additions are policy refresh.
        changes = e.detail.get("AuditPolicyChanges", "")
        removed = any(tok in changes for tok in AUDIT_REMOVED_TOKENS)
        by_system = e.actor is not None and e.actor.sid in cfg.system_sids and not removed
        sev, cls = ("low", "policy-refresh-review") if by_system else ("high", "defense-evasion")
        out.append(
            _alert(
                "HL-DET-004",
                sev,
                cls,
                "ticket" if by_system else "page",
                e,
                e.detail.get("SubcategoryGuid", "?"),
                [e.fixture_id],
                "T1562.002",
            )
        )
    return out


def log_cleared(
    evs: Sequence[NormalizedEvent], cfg: DetectionConfig, _: datetime | None
) -> list[Alert]:
    return [
        _alert(
            "HL-DET-005",
            "critical",
            "defense-evasion",
            "page",
            e,
            e.actor.sid if e.actor and e.actor.sid else "?",
            [e.fixture_id],
            "T1070.001",
        )
        for e in evs
        if e.action is Action.AUDIT_LOG_CLEARED
    ]


def dsrm(evs: Sequence[NormalizedEvent], cfg: DetectionConfig, _: datetime | None) -> list[Alert]:
    return [
        _alert(
            "HL-DET-006",
            "high",
            "privileged-credential-change",
            "page",
            e,
            e.actor.sid if e.actor and e.actor.sid else "?",
            [e.fixture_id],
            "T1098",
        )
        for e in evs
        if e.action is Action.DSRM_PASSWORD_SET
    ]


def new_account_privileged(
    evs: Sequence[NormalizedEvent], cfg: DetectionConfig, _: datetime | None
) -> list[Alert]:
    created: dict[tuple[str, str, str], NormalizedEvent] = {}
    out = []
    for e in evs:
        # Linux accounts are local to a host; Windows SIDs are domain-wide.
        host = e.host if e.source is Source.LINUX_AUTH else ""
        key = (e.source.value, host, _member_key(e))
        if e.action is Action.ACCOUNT_CREATED:
            created[key] = e
        elif e.action is Action.GROUP_MEMBER_ADDED and _is_privileged_group(e, cfg):
            c = created.get(key)
            if c and 0 <= (e.ts - c.ts).total_seconds() <= cfg.new_account_window_s:
                out.append(
                    _alert(
                        "HL-DET-007",
                        "critical",
                        "privileged-access-change",
                        "page",
                        e,
                        key[2],
                        [c.fixture_id, e.fixture_id],
                        "T1136.002" if e.source is Source.WINDOWS_SECURITY else "T1136.001",
                    )
                )
    return out


# Wrong password or unknown account; lockout, disabled and expired codes are not guesses
_KERBEROS_GUESS = frozenset({"0x18"})
_NTLM_GUESS = frozenset({"0xc000006a", "0xc0000064"})


def _is_guess(e: NormalizedEvent) -> bool:
    status = e.detail.get("Status", "").lower()
    if e.action is Action.KERBEROS_PREAUTH_FAILURE:
        return status in _KERBEROS_GUESS
    if e.action is Action.CREDENTIAL_VALIDATION:
        return status in _NTLM_GUESS
    return e.action is Action.LOGON_FAILURE


def password_guessing(
    evs: Sequence[NormalizedEvent], cfg: DetectionConfig, _: datetime | None
) -> list[Alert]:
    # Counted per event type: a DC writes 4625 and 4776 for the same bad logon
    windows: dict[tuple[str, str, int | None], deque[NormalizedEvent]] = defaultdict(deque)
    out = []
    for e in evs:
        if e.target is None or not _is_guess(e):
            continue
        key = (e.host, _account(e), e.event_id)
        q = windows[key]
        q.append(e)
        while (e.ts - q[0].ts).total_seconds() > cfg.brute_force_window_s:
            q.popleft()
        if len(q) >= cfg.brute_force_threshold:
            out.append(
                _alert(
                    "HL-DET-008",
                    "medium",
                    "credential-access",
                    "ticket",
                    e,
                    key[1],
                    [x.fixture_id for x in q],
                    "T1110.001",
                )
            )
            q.clear()  # one alert per burst
    return out


def sudo_denied(
    evs: Sequence[NormalizedEvent], cfg: DetectionConfig, _: datetime | None
) -> list[Alert]:
    return [
        _alert(
            "HL-DET-009",
            "medium",
            "privilege-escalation-attempt",
            "ticket",
            e,
            f"{e.actor.name if e.actor else '?'}:{e.detail.get('reason', '?')}",
            [e.fixture_id],
            "T1548.003",
        )
        for e in evs
        if e.action is Action.PRIV_ESCALATION_FAILURE
    ]


def collection_gap(
    evs: Sequence[NormalizedEvent], cfg: DetectionConfig, until: datetime | None
) -> list[Alert]:
    by_stream: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for e in evs:
        by_stream[(e.host, e.source.value)].append(e)
    out = []
    for (host, src), stream in sorted(by_stream.items()):
        # Record-id gaps mean loss only when the collector ships every record of the channel,
        # so the check is opt-in per stream. A decrease is a reset (log recreated), not a gap.
        if f"{host}|{src}" in cfg.record_gap_streams:
            recs = [e for e in stream if e.record_id is not None]
            for prev, cur in pairwise(recs):
                if prev.record_id is None or cur.record_id is None:
                    continue
                if cur.record_id > prev.record_id + 1:
                    first, last = prev.record_id + 1, cur.record_id - 1
                    out.append(
                        _alert(
                            "HL-DET-010",
                            "medium",
                            "collection-loss",
                            "ticket",
                            cur,
                            f"{src}:records:{first}-{last}:{last - first + 1}",
                            [prev.fixture_id, cur.fixture_id],
                            None,
                        )
                    )
        # Silence is judged only on streams that carry collector heartbeats; a quiet auth log
        # is not collection loss.
        if not any(e.action is Action.HEARTBEAT for e in stream):
            continue
        for prev, cur in pairwise(stream):
            if (cur.ts - prev.ts).total_seconds() >= cfg.silence_threshold_s:
                out.append(
                    _alert(
                        "HL-DET-010",
                        "medium",
                        "collection-loss",
                        "ticket",
                        cur,
                        f"{src}:silence:{prev.ts.isoformat()}",
                        [prev.fixture_id, cur.fixture_id],
                        None,
                    )
                )
        last_ev = stream[-1]
        if until is not None and (until - last_ev.ts).total_seconds() >= cfg.silence_threshold_s:
            out.append(
                Alert(
                    "HL-DET-010",
                    "medium",
                    "collection-loss",
                    "ticket",
                    until,
                    host,
                    f"{src}:silence:{last_ev.ts.isoformat()}",
                    (last_ev.fixture_id,),
                    None,
                )
            )
    return out


def _engine_level(
    evs: Sequence[NormalizedEvent], cfg: DetectionConfig, _: datetime | None
) -> list[Alert]:
    return []  # conflicts are only visible before dedupe; see engine.dedupe_with_conflicts


RULES: tuple[Rule, ...] = (
    Rule(
        "HL-DET-001",
        "Member added to a privileged group",
        "high",
        "privileged-access-change",
        "page",
        "T1098.007",
        priv_added,
    ),
    Rule(
        "HL-DET-002",
        "Member removed from a privileged group",
        "low",
        "privileged-access-revocation",
        "notify",
        None,
        priv_removed,
    ),
    Rule(
        "HL-DET-003",
        "Watched group membership changed (approval check by correlator)",
        "medium",
        "requires-approval-check",
        "handoff-correlator",
        "T1098.007",
        watched_change,
    ),
    Rule(
        "HL-DET-004",
        "System audit policy changed",
        "high",
        "defense-evasion",
        "page",
        "T1562.002",
        audit_policy,
    ),
    Rule(
        "HL-DET-005",
        "Security audit log cleared",
        "critical",
        "defense-evasion",
        "page",
        "T1070.001",
        log_cleared,
    ),
    Rule(
        "HL-DET-006",
        "DSRM administrator password set attempt",
        "high",
        "privileged-credential-change",
        "page",
        "T1098",
        dsrm,
    ),
    Rule(
        "HL-DET-007",
        "New account added to a privileged group within the window",
        "critical",
        "privileged-access-change",
        "page",
        "T1136.001/T1136.002",
        new_account_privileged,
    ),
    Rule(
        "HL-DET-008",
        "Repeated logon failures for one account on one host",
        "medium",
        "credential-access",
        "ticket",
        "T1110.001",
        password_guessing,
    ),
    Rule(
        "HL-DET-009",
        "sudo denied",
        "medium",
        "privilege-escalation-attempt",
        "ticket",
        "T1548.003",
        sudo_denied,
    ),
    Rule(
        "HL-DET-011",
        "Conflicting duplicate: same record id, different content",
        "high",
        "evidence-integrity",
        "ticket",
        None,
        _engine_level,
        status="candidate (raised by the engine during dedupe)",
    ),
    Rule(
        "HL-DET-010",
        "Collection loss: record-id gap or silence",
        "medium",
        "collection-loss",
        "ticket",
        None,
        collection_gap,
        status="pending (owner of the check not decided)",
    ),
)
