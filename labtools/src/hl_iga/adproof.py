"""Check an IGA ad-proof evidence folder: files present, SHA256SUMS intact.

File contents are not interpreted here until the real headers are known.
"""

from __future__ import annotations

from pathlib import Path

from hl_evidence import bundle

TOP = (
    "SHA256SUMS",
    "conflicts.csv",
    "report.md",
    "review.csv",
    "revocations.csv",
    "scope.json",
    "sign-off.md",
)
INPUTS = (
    "access.csv",
    "ad-after.csv",
    "ad-before.csv",
    "ad-repeat1.csv",
    "ad-repeat2.csv",
    "after.csv",
    "campaign.json",
    "decisions.csv",
    "hr.csv",
)


def verify(root: Path) -> list[str]:
    problems = [f"missing {n}" for n in TOP if not (root / n).is_file()]
    problems += [f"missing inputs/{n}" for n in INPUTS if not (root / "inputs" / n).is_file()]
    problems += [p for p in bundle.verify(root) if not p.startswith("missing ")]
    return problems
