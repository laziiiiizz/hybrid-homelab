import ipaddress
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SYNTH_DOMAIN = "S-1-5-21-1111111111-2222222222-3333333333"
DOC_NETS = [
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8")
]


def _texts() -> list[str]:
    return [p.read_text(encoding="utf-8") for p in sorted((ROOT / "fixtures").rglob("*.json"))]


def test_only_synthetic_or_well_known_sids() -> None:
    for text in _texts():
        for sid in re.findall(r"S-1-[0-9-]+", text):
            assert (
                sid.startswith(SYNTH_DOMAIN)
                or sid.startswith("S-1-5-32-")
                or sid in {"S-1-5-18", "S-1-0-0"}
            ), sid


def test_only_documentation_ip_ranges() -> None:
    for text in _texts():
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            assert any(ipaddress.ip_address(ip) in n for n in DOC_NETS), ip


def test_every_event_marked_synthetic() -> None:
    for p in (ROOT / "fixtures" / "scenarios").glob("*.json"):
        body = json.loads(p.read_text(encoding="utf-8"))
        assert all(e["synthetic"] is True for e in body["events"]), p.name
