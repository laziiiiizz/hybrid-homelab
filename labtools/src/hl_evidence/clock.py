"""Clock offset of a peer by SNTP (RFC 4330), for correcting detection latency.

Run on LNX01 against DC01, the domain time source. Offset > 0 means the peer is ahead.
"""

from __future__ import annotations

import socket
import statistics
import struct
import time
from dataclasses import dataclass

NTP_EPOCH = 2_208_988_800


@dataclass(frozen=True)
class Sample:
    offset_s: float
    delay_s: float


def _to_ntp(t: float) -> tuple[int, int]:
    secs = int(t) + NTP_EPOCH
    return secs, int((t % 1) * 2**32)


def _from_ntp(secs: int, frac: int) -> float:
    return secs - NTP_EPOCH + frac / 2**32


def query(host: str, port: int = 123, timeout: float = 2.0) -> Sample:
    packet = bytearray(48)
    packet[0] = (0 << 6) | (4 << 3) | 3  # LI=0, VN=4, mode=3 client
    t1 = time.time()
    struct.pack_into("!II", packet, 40, *_to_ntp(t1))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(bytes(packet), (host, port))
        data, _ = s.recvfrom(512)
        t4 = time.time()
    if len(data) < 48:
        raise ValueError("short SNTP reply")
    mode = data[0] & 0x7
    stratum = data[1]
    if mode != 4 or stratum == 0:
        raise ValueError(f"peer is not a usable time server (mode {mode}, stratum {stratum})")
    origin = struct.unpack_from("!II", data, 24)
    if origin != _to_ntp(t1):
        raise ValueError("SNTP reply does not answer this request")
    t2 = _from_ntp(*struct.unpack_from("!II", data, 32))
    t3 = _from_ntp(*struct.unpack_from("!II", data, 40))
    return Sample(offset_s=((t2 - t1) + (t3 - t4)) / 2, delay_s=(t4 - t1) - (t3 - t2))


def measure(host: str, port: int = 123, samples: int = 5) -> tuple[float, float, int]:
    """Median offset and median delay over successful samples."""
    got = []
    for _ in range(samples):
        try:
            got.append(query(host, port))
        except (OSError, ValueError):
            continue
    if not got:
        raise RuntimeError(f"no SNTP answer from {host}:{port}")
    return (
        statistics.median(s.offset_s for s in got),
        statistics.median(s.delay_s for s in got),
        len(got),
    )
