"""Parse Linux auth log fixture lines (sshd, sudo, shadow-utils) into NormalizedEvent."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .errors import FixtureError
from .model import Action, NormalizedEvent, Principal, Source
from .windows import parse_ts

SUDOERS_LOG_FORMAT = "https://sudo.ws/man/1.9.5/sudoers.man.html (LOG FORMAT)"

_SUDO_DENY = (
    r"\d+ incorrect password attempts?|user NOT in sudoers|user NOT authorized on host"
    r"|command not allowed|a password is required"
)


@dataclass(frozen=True)
class LinePattern:
    name: str
    regex: re.Pattern[str]
    action: Action
    # verified = format read in a primary doc; representative = upstream wording, confirm on host
    grounding: str
    source: str


def _p(name: str, rx: str, action: Action, grounding: str, source: str) -> LinePattern:
    return LinePattern(name, re.compile(rx), action, grounding, source)


PATTERNS: tuple[LinePattern, ...] = (
    _p(
        "sshd_accepted",
        r"^sshd(?:-session)?\[\d+\]: Accepted (?P<method>\S+) for (?P<user>\S+) "
        r"from (?P<ip>\S+) port \d+ ssh2(?:: [A-Z0-9-]+ SHA256:[A-Za-z0-9+/]+)?$",
        Action.LOGON_SUCCESS,
        "representative",
        "OpenSSH sshd auth log",
    ),
    _p(
        "sshd_failed",
        r"^sshd(?:-session)?\[\d+\]: Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) "
        r"from (?P<ip>\S+) port \d+ ssh2$",
        Action.LOGON_FAILURE,
        "representative",
        "OpenSSH sshd auth log",
    ),
    _p(
        "sudo_denied",
        r"^sudo(?:\[\d+\])?: +(?P<user>\S+) : (?P<reason>" + _SUDO_DENY + r") ; TTY=\S+ ; "
        r"PWD=[^;]+ ; USER=(?P<runas>\S+) ;.*COMMAND=(?P<cmd>.+)$",
        Action.PRIV_ESCALATION_FAILURE,
        "verified",
        SUDOERS_LOG_FORMAT,
    ),
    _p(
        "sudo_accepted",
        r"^sudo(?:\[\d+\])?: +(?P<user>\S+) : TTY=\S+ ; PWD=[^;]+ ; USER=(?P<runas>\S+) ;"
        r".*COMMAND=(?P<cmd>.+)$",
        Action.PRIV_ESCALATION_SUCCESS,
        "verified",
        SUDOERS_LOG_FORMAT,
    ),
    _p(
        "usermod_add",
        r"^usermod\[\d+\]: add '(?P<user>[^']+)' to (?P<shadow>shadow )?group '(?P<group>[^']+)'$",
        Action.GROUP_MEMBER_ADDED,
        "representative",
        "shadow-utils usermod",
    ),
    _p(
        "usermod_del",
        r"^usermod\[\d+\]: delete '(?P<user>[^']+)' from (?P<shadow>shadow )?"
        r"group '(?P<group>[^']+)'$",
        Action.GROUP_MEMBER_REMOVED,
        "representative",
        "shadow-utils usermod",
    ),
    _p(
        "gpasswd_add",
        r"^gpasswd\[\d+\]: user (?P<user>\S+) added by (?P<actor>\S+) to group (?P<group>\S+)$",
        Action.GROUP_MEMBER_ADDED,
        "representative",
        "shadow-utils gpasswd",
    ),
    _p(
        "gpasswd_del",
        r"^gpasswd\[\d+\]: user (?P<user>\S+) removed by (?P<actor>\S+) from group (?P<group>\S+)$",
        Action.GROUP_MEMBER_REMOVED,
        "representative",
        "shadow-utils gpasswd",
    ),
    _p(
        "useradd",
        r"^useradd\[\d+\]: new user: name=(?P<user>[^,]+), UID=\d+, GID=\d+,.*$",
        Action.ACCOUNT_CREATED,
        "representative",
        "shadow-utils useradd",
    ),
)


def _principal(m: re.Match[str], key: str) -> Principal | None:
    value = m.groupdict().get(key)
    return Principal(value) if value else None


_BUILDERS: dict[Action, Callable[[re.Match[str]], dict[str, Any]]] = {
    Action.GROUP_MEMBER_ADDED: lambda m: {
        "target": _principal(m, "user"),
        "group": _principal(m, "group"),
        "actor": _principal(m, "actor"),
    },
    Action.GROUP_MEMBER_REMOVED: lambda m: {
        "target": _principal(m, "user"),
        "group": _principal(m, "group"),
        "actor": _principal(m, "actor"),
    },
    Action.PRIV_ESCALATION_SUCCESS: lambda m: {
        "actor": _principal(m, "user"),
        "target": _principal(m, "runas"),
    },
    Action.PRIV_ESCALATION_FAILURE: lambda m: {
        "actor": _principal(m, "user"),
        "target": _principal(m, "runas"),
        "detail": {"reason": m["reason"]},
    },
    Action.LOGON_SUCCESS: lambda m: {"target": _principal(m, "user"), "src_ip": m["ip"]},
    Action.LOGON_FAILURE: lambda m: {"target": _principal(m, "user"), "src_ip": m["ip"]},
    Action.ACCOUNT_CREATED: lambda m: {"target": _principal(m, "user")},
}


def parse_linux(raw: dict[str, Any]) -> NormalizedEvent:
    fid = str(raw.get("fixture_id", "?"))
    line = raw.get("line")
    host = raw.get("host")
    if not isinstance(line, str) or not line or len(line) > 2048:
        raise FixtureError(f"{fid}: line must be a non-empty string up to 2048 chars")
    if not isinstance(host, str) or not host:
        raise FixtureError(f"{fid}: host (unique host name) required")
    seq = raw.get("seq")
    if seq is not None and (not isinstance(seq, int) or isinstance(seq, bool) or seq < 1):
        raise FixtureError(f"{fid}: seq must be a positive integer when present")
    for pat in PATTERNS:
        m = pat.regex.match(line)
        if m:
            fields = _BUILDERS[pat.action](m)
            detail = {"pattern": pat.name, **fields.pop("detail", {})}
            if m.groupdict().get("shadow"):
                # gshadow twin of a group line; membership rules ignore it to avoid double alerts
                detail["shadow"] = "1"
            return NormalizedEvent(
                fixture_id=fid,
                ts=parse_ts(raw.get("ts"), fid),
                source=Source.LINUX_AUTH,
                host=host,
                action=pat.action,
                record_id=seq,
                detail=detail,
                **fields,
            )
    raise FixtureError(f"{fid}: line matches no known pattern")


def parse_heartbeat(raw: dict[str, Any]) -> NormalizedEvent:
    fid = str(raw.get("fixture_id", "?"))
    host = raw.get("host")
    src = raw.get("source")
    if not isinstance(host, str) or not host or src not in {s.value for s in Source}:
        raise FixtureError(f"{fid}: heartbeat needs host and a known source")
    return NormalizedEvent(
        fixture_id=fid,
        ts=parse_ts(raw.get("ts"), fid),
        source=Source(src),
        host=host,
        action=Action.HEARTBEAT,
    )
