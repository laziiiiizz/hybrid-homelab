"""Scrub step before evidence leaves the lab (removes the subscription ID and public IPs).

Redacts Azure subscription IDs in recognizable contexts and IPv4 addresses that are publicly
routable. Private, loopback, link-local, CGNAT and documentation ranges are kept, because the
lab and the synthetic fixtures use them.
"""

from __future__ import annotations

import ipaddress
import re

_GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_SUB_PATH = re.compile(r"(/subscriptions/)(" + _GUID + r")", re.IGNORECASE)
_SUB_KEY = re.compile(
    r"""(subscription[_ ]?id["']?\s*[:=]\s*["']?)(""" + _GUID + ")", re.IGNORECASE
)
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_KEEP = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "0.0.0.0/8",
        "255.255.255.255/32",
        "224.0.0.0/4",
    )
]
SUB_MARK = "[REDACTED-SUBSCRIPTION]"
IP_MARK = "[REDACTED-PUBLIC-IP]"


def _is_public(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False  # not an address, e.g. a version string such as 300.1.2.3
    return not any(ip in net for net in _KEEP)


def scrub(text: str) -> tuple[str, dict[str, int]]:
    counts = {"subscription_id": 0, "public_ipv4": 0}

    def sub_repl(m: re.Match[str]) -> str:
        counts["subscription_id"] += 1
        return m.group(1) + SUB_MARK

    text = _SUB_PATH.sub(sub_repl, text)
    text = _SUB_KEY.sub(sub_repl, text)

    def ip_repl(m: re.Match[str]) -> str:
        if _is_public(m.group(1)):
            counts["public_ipv4"] += 1
            return IP_MARK
        return m.group(1)

    text = _IPV4.sub(ip_repl, text)
    return text, counts
