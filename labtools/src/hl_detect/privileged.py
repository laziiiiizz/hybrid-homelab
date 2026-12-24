"""Privileged group definitions. Windows SIDs per Microsoft 'Security identifiers' docs."""

from __future__ import annotations

# Domain-relative RIDs: Domain Admins 512, Domain Controllers 516, Schema Admins 518,
# Enterprise Admins 519, Group Policy Creator Owners 520, Read-only DCs 521, Key Admins 526,
# Enterprise Key Admins 527. DnsAdmins has no fixed RID: add it via extra_privileged_sids.
PRIVILEGED_DOMAIN_RIDS: frozenset[int] = frozenset({512, 516, 518, 519, 520, 521, 526, 527})

# Builtin domain-local groups.
PRIVILEGED_BUILTIN_SIDS: frozenset[str] = frozenset(
    {
        "S-1-5-32-544",  # Administrators
        "S-1-5-32-548",  # Account Operators
        "S-1-5-32-549",  # Server Operators
        "S-1-5-32-550",  # Print Operators
        "S-1-5-32-551",  # Backup Operators
        "S-1-5-32-552",  # Replicator
        "S-1-5-32-578",  # Hyper-V Administrators
    }
)

DEFAULT_LINUX_PRIVILEGED_GROUPS: frozenset[str] = frozenset(
    # docker and lxd membership is root-equivalent on most hosts.
    {"sudo", "wheel", "admin", "root", "docker", "lxd", "disk", "shadow"}
)


def is_privileged_windows_sid(sid: str | None, extra: frozenset[str] = frozenset()) -> bool:
    if not sid:
        return False
    if sid in PRIVILEGED_BUILTIN_SIDS or sid in extra:
        return True
    if sid.startswith("S-1-5-21-"):
        tail = sid.rsplit("-", 1)[-1]
        return tail.isdigit() and int(tail) in PRIVILEGED_DOMAIN_RIDS
    return False


def is_privileged_linux_group(
    name: str | None, groups: frozenset[str] = DEFAULT_LINUX_PRIVILEGED_GROUPS
) -> bool:
    return name is not None and name in groups
