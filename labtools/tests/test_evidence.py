"""HL-08: evidence bundle integrity, scrub, SNTP offsets, Loki paging and collection."""

from __future__ import annotations

import json
import socket
import struct
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar
from urllib.parse import parse_qs, urlparse

import pytest

from hl_evidence import bundle, clock, collect, scrub

# --- bundle ----------------------------------------------------------------------------


def _bundle(tmp: Path) -> Path:
    root = tmp / "b"
    (root / "inputs").mkdir(parents=True)
    (root / "report.md").write_text("r\n", encoding="utf-8")
    (root / "scope.json").write_text("{}\n", encoding="utf-8")
    (root / "inputs" / "loki-export.jsonl").write_text('{"x":1}\n', encoding="utf-8")
    bundle.write_sums(root)
    return root


def test_intact_bundle_verifies(tmp_path: Path) -> None:
    assert bundle.verify(_bundle(tmp_path)) == []


@pytest.mark.parametrize(
    ("damage", "expect"),
    [
        (
            lambda r: (r / "inputs/loki-export.jsonl").write_text("changed\n", encoding="utf-8"),
            "hash mismatch",
        ),
        (
            lambda r: (r / "inputs/extra.txt").write_text("x", encoding="utf-8"),
            "present but not listed",
        ),
        (lambda r: (r / "inputs/loki-export.jsonl").unlink(), "listed but missing"),
        (lambda r: (r / "report.md").unlink(), "missing report.md"),
        (
            lambda r: (r / "SHA256SUMS").write_text(
                (r / "SHA256SUMS").read_text(encoding="utf-8") + "0" * 64 + "  ../escape\n",
                encoding="utf-8",
            ),
            "unsafe path",
        ),
        (
            lambda r: (r / "SHA256SUMS").write_text("nothex  report.md\n", encoding="utf-8"),
            "malformed",
        ),
    ],
)
def test_damaged_bundle_fails(tmp_path: Path, damage, expect: str) -> None:  # type: ignore[no-untyped-def]
    root = _bundle(tmp_path)
    damage(root)
    assert any(expect in p for p in bundle.verify(root))


def test_symlink_in_bundle_fails(tmp_path: Path, symlink: Callable[[Path, Path], None]) -> None:
    root = _bundle(tmp_path)
    symlink(root / "inputs" / "link", root / "report.md")
    assert any("symbolic link" in p for p in bundle.verify(root))


# --- scrub -----------------------------------------------------------------------------


def test_scrub_redacts_public_ip_and_subscription_only() -> None:
    sub = "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b"
    text = (
        f'/subscriptions/{sub}/resourceGroups/rg ; subscription_id = "{sub}" ; '
        "lnx 10.20.0.5 ; dns 8.8.8.8 ; doc 203.0.113.7 ; ver 300.1.2.3 ; "
        "activity 11111111-2222-3333-4444-555555555555"
    )
    out, counts = scrub.scrub(text)
    assert sub not in out
    assert counts == {"subscription_id": 2, "public_ipv4": 1}
    assert "8.8.8.8" not in out and scrub.IP_MARK in out
    for keep in ("10.20.0.5", "203.0.113.7", "300.1.2.3", "11111111-2222-3333-4444-555555555555"):
        assert keep in out


# --- SNTP ------------------------------------------------------------------------------


class _FakeSntp:
    def __init__(self, skew: float, mode: int = 4, stratum: int = 2) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.skew, self.mode, self.stratum = skew, mode, stratum
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _run(self) -> None:
        while True:
            try:
                data, addr = self.sock.recvfrom(512)
            except OSError:
                return
            now = time.time() + self.skew
            reply = bytearray(48)
            reply[0] = (4 << 3) | self.mode
            reply[1] = self.stratum
            reply[24:32] = data[40:48]
            struct.pack_into("!II", reply, 32, *clock._to_ntp(now))
            struct.pack_into("!II", reply, 40, *clock._to_ntp(now))
            self.sock.sendto(bytes(reply), addr)

    def close(self) -> None:
        self.sock.close()


def test_sntp_offset_is_measured() -> None:
    srv = _FakeSntp(skew=2.5)
    try:
        off, delay, n = clock.measure("127.0.0.1", srv.port, samples=3)
    finally:
        srv.close()
    assert n == 3
    assert abs(off - 2.5) < 0.05
    assert 0 <= delay < 0.5


def test_sntp_refuses_unsynchronized_peer() -> None:
    srv = _FakeSntp(skew=0, stratum=0)
    try:
        with pytest.raises(RuntimeError, match="no SNTP answer"):
            clock.measure("127.0.0.1", srv.port, samples=2)
    finally:
        srv.close()


# --- fake Loki / Alertmanager / webhook -------------------------------------------------

BASE = datetime(2026, 12, 20, 1, 0, tzinfo=UTC)


def _lines(n: int, same_ts: bool = False) -> list[tuple[int, str]]:
    out = []
    for i in range(n):
        ts = int((BASE + timedelta(seconds=0 if same_ts else i // 2)).timestamp() * 1e9)
        out.append(
            (ts, json.dumps({"eventRecordID": i, "ip": "8.8.4.4" if i == 0 else "10.0.0.1"}))
        )
    return out


class _Fake:
    lines: ClassVar[list[tuple[int, str]]] = []
    tenants: ClassVar[list[str | None]] = []

    @classmethod
    def handler(cls) -> type[BaseHTTPRequestHandler]:
        fake = cls

        class H(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _json(self, obj: object) -> None:
                data = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                u = urlparse(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                if u.path == "/loki/api/v1/query_range":
                    fake.tenants.append(self.headers.get("X-Scope-OrgID"))
                    start, end, limit = int(q["start"]), int(q["end"]), int(q["limit"])
                    sel = [(t, ln) for t, ln in fake.lines if start <= t <= end][:limit]
                    self._json(
                        {
                            "data": {
                                "result": [
                                    {
                                        "stream": {"source": "windowsevent"},
                                        "values": [[str(t), ln] for t, ln in sel],
                                    }
                                ]
                            }
                        }
                    )
                elif u.path == "/api/v2/alerts":
                    self._json([{"labels": {"alertname": "WindowsEventCollectionLost"}}])
                elif u.path == "/received":
                    self._json([{"route": "collection", "payload": {"alerts": []}}])
                else:
                    self.send_response(404)
                    self.end_headers()

        return H


@pytest.fixture
def fake() -> Iterator[str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Fake.handler())
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    _Fake.tenants = []
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_export_pages_without_loss_or_duplicates(
    fake: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(collect, "PAGE", 3)
    _Fake.lines = _lines(11)
    rows = collect.export_loki(
        collect.Sources(loki=fake, tenant="replay"), BASE, BASE + timedelta(hours=1)
    )
    ids = [json.loads(r["line"])["eventRecordID"] for r in rows]
    assert sorted(ids) == list(range(11))
    assert len(ids) == len(set(ids))
    assert set(_Fake.tenants) == {"replay"}


def test_export_refuses_page_of_one_timestamp(fake: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(collect, "PAGE", 3)
    _Fake.lines = _lines(5, same_ts=True)
    with pytest.raises(RuntimeError, match="share timestamp"):
        collect.export_loki(collect.Sources(loki=fake), BASE, BASE + timedelta(hours=1))


def test_collect_writes_a_verifiable_scrubbed_bundle(fake: str, tmp_path: Path) -> None:
    _Fake.lines = _lines(4)
    cfg = tmp_path / "alertmanager.yml"
    cfg.write_text("url: http://198.18.0.1:8080\nhost: 52.1.2.3\n", encoding="utf-8")
    src = collect.Sources(
        loki=fake,
        alertmanager=fake,
        webhook=fake,
        configs=[cfg],
        images=["grafana/loki:3.7.11@sha256:" + "a" * 64, "unpinned:1"],
    )
    out = tmp_path / "bundle"
    scope = collect.collect(src, BASE, BASE + timedelta(minutes=5), out, "test-drill")
    assert bundle.verify(out) == []
    assert scope["counts"] == {
        "loki_lines": 4,
        "alertmanager_alerts": 1,
        "webhook_deliveries": 1,
        "configs": 1,
    }
    export = (out / "inputs/loki-export.jsonl").read_text(encoding="utf-8")
    assert "8.8.4.4" not in export and "10.0.0.1" in export
    assert "52.1.2.3" not in (out / "inputs/configs/alertmanager.yml").read_text(encoding="utf-8")
    versions = (out / "inputs/config-versions.csv").read_text(encoding="utf-8")
    assert bundle.sha256_file(cfg) in versions and "UNPINNED" in versions
    assert f"config,alertmanager.yml,{bundle.sha256_file(cfg)},{cfg.stat().st_size},yes" in versions
    assert "not clock-corrected" in (out / "report.md").read_text(encoding="utf-8")
    with pytest.raises(FileExistsError):
        collect.collect(src, BASE, BASE + timedelta(minutes=5), out, "again")


def test_collect_refuses_backwards_window(fake: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        collect.collect(collect.Sources(loki=fake), BASE, BASE, tmp_path / "x", "d")
