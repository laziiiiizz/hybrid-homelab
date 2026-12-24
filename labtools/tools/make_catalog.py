"""Write docs/detection-catalog.md from the rule and spec tables."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from hl_detect.linux import PATTERNS  # noqa: E402
from hl_detect.rules import RULES  # noqa: E402
from hl_detect.specs import SPECS  # noqa: E402


def render() -> str:
    lines = [
        "# Detection catalog (generated; do not edit by hand)",
        "",
        "Status `candidate` = tested against synthetic fixtures only, never against live "
        "logs. `pending` = depends on an open design question.",
        "",
        "| Rule | Title | Severity | Classification | Response | ATT&CK | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in RULES:
        lines.append(
            f"| {r.rule_id} | {r.title} | {r.severity} | {r.classification} | "
            f"{r.response} | {r.mitre or '-'} | {r.status} |"
        )
    lines += [
        "",
        "## Windows event grounding",
        "",
        "`verified` = field list read on the cited Microsoft page on 2026-12-20. "
        "`inferred` = same subcategory schema; that event's own page was not read.",
        "",
        "| Event | Title | Provider | Required fields | Grounding | Source |",
        "|---|---|---|---|---|---|",
    ]
    for s in sorted(SPECS.values(), key=lambda x: x.event_id):
        lines.append(
            f"| {s.event_id} | {s.title} | {s.provider} | {', '.join(s.required)} | "
            f"{s.grounding} | {s.source_url} |"
        )
    lines += [
        "",
        "## Linux line grounding",
        "",
        "`verified` = format read in the cited manual. `representative` = upstream "
        "wording; confirm against the Linux host's own log.",
        "",
        "| Pattern | Action | Grounding | Source |",
        "|---|---|---|---|",
    ]
    for p in PATTERNS:
        lines.append(f"| {p.name} | {p.action.value} | {p.grounding} | {p.source} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    target = ROOT / "docs" / "detection-catalog.md"
    text = render()
    if "--check" in sys.argv:
        stale = not target.exists() or target.read_text(encoding="utf-8") != text
        print("STALE docs/detection-catalog.md" if stale else "catalog up to date")
        return 1 if stale else 0
    target.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
