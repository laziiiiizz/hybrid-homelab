from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .errors import FixtureError
from .privileged import DEFAULT_LINUX_PRIVILEGED_GROUPS


@dataclass(frozen=True)
class DetectionConfig:
    extra_privileged_sids: frozenset[str] = frozenset()
    linux_privileged_groups: frozenset[str] = DEFAULT_LINUX_PRIVILEGED_GROUPS
    # Groups whose changes the IGA correlator must check against approvals (e.g. payment groups).
    watched_group_sids: frozenset[str] = frozenset()
    watched_linux_groups: frozenset[str] = frozenset()
    brute_force_threshold: int = 5
    brute_force_window_s: int = 300
    new_account_window_s: int = 3600
    silence_threshold_s: int = 300
    # "host|source" streams shipped unfiltered, where a record-id gap means lost events.
    record_gap_streams: frozenset[str] = frozenset()
    system_sids: frozenset[str] = field(default_factory=lambda: frozenset({"S-1-5-18"}))

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> DetectionConfig:
        allowed = set(cls.__dataclass_fields__)
        unknown = set(raw) - allowed
        if unknown:
            raise FixtureError(f"unknown config keys {sorted(unknown)}")
        kwargs: dict[str, Any] = {}
        for key, value in raw.items():
            if isinstance(value, list):
                if not all(isinstance(v, str) for v in value):
                    raise FixtureError(f"config {key} must be a list of strings")
                kwargs[key] = frozenset(value)
            elif isinstance(value, int) and not isinstance(value, bool) and value > 0:
                kwargs[key] = value
            else:
                raise FixtureError(f"config {key} has an invalid value")
        return cls(**kwargs)
