"""Transitive group membership. Nested groups are members whose SID is itself a group."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable


def effective_members(pairs: Iterable[tuple[str, str]]) -> dict[str, dict[str, tuple[str, ...]]]:
    """Map group -> {member: path of groups from the outer group down to the member}."""
    direct: dict[str, set[str]] = defaultdict(set)
    for group, member in pairs:
        direct[group].add(member)
    out: dict[str, dict[str, tuple[str, ...]]] = {}
    for top in direct:
        found: dict[str, tuple[str, ...]] = {}
        stack: list[tuple[str, tuple[str, ...]]] = [(top, (top,))]
        while stack:
            group, path = stack.pop()
            for m in sorted(direct.get(group, ())):
                if m in found or m == top:
                    continue  # also stops membership cycles
                found[m] = path
                if m in direct:
                    stack.append((m, (*path, m)))
        out[top] = found
    return out
