"""Collect one drill's evidence into the bundle layout, scrub it, and write SHA256SUMS."""

from __future__ import annotations

import csv
import io
import json
import shutil
import socket
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hl_replay import http

from . import __version__, bundle, clock, dc_log, scrub

PAGE = 5000


@dataclass
class Sources:
    loki: str
    dc_log: Path | None = None
    alertmanager: str | None = None
    webhook: str | None = None
    tenant: str | None = None
    selector: str = '{source="windowsevent"}'
    configs: list[Path] = field(default_factory=list)
    images: list[str] = field(default_factory=list)
    clock_peers: list[str] = field(default_factory=list)


def _ns(t: datetime) -> int:
    return int(t.timestamp() * 1_000_000_000)


def export_loki(src: Sources, start: datetime, end: datetime) -> list[dict[str, Any]]:
    """All lines in [start, end], oldest first, paged so no line is lost at a page edge."""
    hdr = {"X-Scope-OrgID": src.tenant} if src.tenant else {}
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    cursor = _ns(start)
    stop = _ns(end)
    while True:
        out = http.request(
            "GET",
            f"{src.loki}/loki/api/v1/query_range",
            params={
                "query": src.selector,
                "start": str(cursor),
                "end": str(stop),
                "limit": str(PAGE),
                "direction": "forward",
            },
            headers=hdr,
            timeout=60,
        )
        page = [
            {"ts": ts, "labels": s["stream"], "line": line}
            for s in out["data"]["result"]
            for ts, line in s["values"]
        ]
        page.sort(key=lambda r: (int(r["ts"]), json.dumps(r["labels"], sort_keys=True), r["line"]))
        fresh = 0
        for r in page:
            key = (r["ts"], json.dumps(r["labels"], sort_keys=True), r["line"])
            if key not in seen:
                seen.add(key)
                rows.append(r)
                fresh += 1
        if len(page) < PAGE:
            break
        last = int(page[-1]["ts"])
        if fresh == 0:
            # A page full of one timestamp would loop forever; refuse instead of losing lines.
            raise RuntimeError(f"more than {PAGE} lines share timestamp {last}; narrow the window")
        cursor = last  # inclusive, duplicates are removed above
    return rows


def collect(
    src: Sources, start: datetime, end: datetime, out: Path, drill_id: str
) -> dict[str, Any]:
    if end <= start:
        raise ValueError("end must be after start")
    if out.exists():
        raise FileExistsError(f"{out} exists; evidence bundles are never overwritten")
    inputs = out / "inputs"
    (inputs / "configs").mkdir(parents=True)
    collected_at = datetime.now(UTC)
    scrub_counts: dict[str, dict[str, int]] = {}

    def write_text(rel: str, text: str) -> None:
        clean, counts = scrub.scrub(text)
        if any(counts.values()):
            scrub_counts[rel] = counts
        (out / rel).write_text(clean, encoding="utf-8")

    lines = export_loki(src, start, end)
    write_text(
        "inputs/loki-export.jsonl", "".join(json.dumps(r, sort_keys=True) + "\n" for r in lines)
    )

    dc_log_result = None
    if src.dc_log:
        xml = src.dc_log.read_text(encoding="utf-8-sig")
        dc_log_result = dc_log.compare(dc_log.read(xml), lines, start, end)
        write_text("inputs/dc-security-log.xml", xml)

    n_alerts = n_deliveries = None
    if src.alertmanager:
        alerts = http.request("GET", f"{src.alertmanager}/api/v2/alerts") or []
        n_alerts = len(alerts)
        write_text("inputs/alertmanager-alerts.json", json.dumps(alerts, indent=1, sort_keys=True))
    if src.webhook:
        received = http.request("GET", f"{src.webhook}/received") or []
        n_deliveries = len(received)
        write_text(
            "inputs/webhook-received.jsonl",
            "".join(json.dumps(r, sort_keys=True) + "\n" for r in received),
        )

    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["peer", "measured_at_utc", "offset_s", "delay_s", "samples", "error"])
    for peer in src.clock_peers:
        host, _, port = peer.partition(":")
        at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        try:
            off, delay, n = clock.measure(host, int(port or 123))
            w.writerow([peer, at, f"{off:.6f}", f"{delay:.6f}", n, ""])
        except RuntimeError as exc:
            w.writerow([peer, at, "", "", 0, str(exc)])
    write_text("inputs/clock-offsets.csv", buf.getvalue())

    vbuf = io.StringIO()
    vw = csv.writer(vbuf, lineterminator="\n")
    # The hash is of the deployed file; copy_scrubbed says whether the bundled copy differs.
    vw.writerow(["kind", "name", "sha256_or_digest", "bytes", "copy_scrubbed"])
    for cfg in src.configs:
        dest = inputs / "configs" / cfg.name
        if dest.exists():
            raise ValueError(f"two configs named {cfg.name}")
        rel = f"inputs/configs/{cfg.name}"
        write_text(rel, cfg.read_text(encoding="utf-8"))
        scrubbed = "yes" if rel in scrub_counts else "no"
        vw.writerow(["config", cfg.name, bundle.sha256_file(cfg), cfg.stat().st_size, scrubbed])
    for img in src.images:
        name, _, digest = img.partition("@")
        vw.writerow(["image", name, digest or "UNPINNED", "", ""])
    write_text("inputs/config-versions.csv", vbuf.getvalue())

    clock_rows = list(csv.DictReader(io.StringIO(buf.getvalue())))
    scope = {
        "drill_id": drill_id,
        "synthetic_only": True,
        "window_utc": {"start": _iso(start), "end": _iso(end)},
        "selector": src.selector,
        "tenant": src.tenant,
        "collected_at_utc": _iso(collected_at),
        "collector": f"hl_evidence {__version__}",
        "collector_host": socket.gethostname(),
        "counts": {
            "loki_lines": len(lines),
            "alertmanager_alerts": n_alerts,
            "webhook_deliveries": n_deliveries,
            "configs": len(src.configs),
        },
        "clock_peers": [r["peer"] for r in clock_rows],
        "scrubbed": scrub_counts,
    }
    if dc_log_result:
        scope["dc_log"] = dc_log_result
    write_text("scope.json", json.dumps(scope, indent=1, sort_keys=True) + "\n")
    write_text("report.md", _report(scope, clock_rows))
    scope["sha256sums_sha256"] = bundle.write_sums(out)
    problems = bundle.verify(out)
    if problems:
        shutil.rmtree(out)
        raise RuntimeError(f"bundle failed its own check: {problems}")
    return scope


def _iso(t: datetime) -> str:
    return t.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _report(scope: dict[str, Any], clock_rows: list[dict[str, str]]) -> str:
    c = scope["counts"]
    lines = [
        f"# Evidence bundle {scope['drill_id']}",
        "",
        f"Window (UTC): {scope['window_utc']['start']} to {scope['window_utc']['end']}",
        f"Collected: {scope['collected_at_utc']} by {scope['collector']}",
        "",
        "| Item | Count |",
        "|---|---|",
        f"| Loki lines (`{scope['selector']}`) | {c['loki_lines']} |",
        f"| Alertmanager alerts at collection time | {c['alertmanager_alerts']} |",
        f"| Webhook deliveries | {c['webhook_deliveries']} |",
        f"| Config files hashed | {c['configs']} |",
        "",
        "## Clock offsets",
    ]
    if clock_rows:
        for r in clock_rows:
            lines.append(
                f"- {r['peer']}: offset {r['offset_s'] or 'n/a'} s, "
                f"delay {r['delay_s'] or 'n/a'} s {r['error']}"
            )
    else:
        lines.append("- none measured; latency in this bundle is not clock-corrected")
    lines += ["", "## Domain controller log against Loki", ""]
    if d := scope.get("dc_log"):
        lines.append(
            f"- {d['expected']} events should be in Loki, {len(d['missing'])} are missing, "
            f"{len(d['stored_twice'])} are stored twice, "
            f"{len(d['not_in_dc_log'])} in Loki are not in the log"
        )
    else:
        lines.append("- not compared; this bundle cannot show whether events were lost on the way")
    lines += ["", "## Scrub", ""]
    if scope["scrubbed"]:
        for rel, cnt in sorted(scope["scrubbed"].items()):
            lines.append(f"- {rel}: {cnt}")
    else:
        lines.append("- nothing redacted")
    lines += [
        "",
        "Check integrity with `python -m hl_evidence verify <bundle>` "
        "or `sha256sum -c SHA256SUMS`.",
        "",
    ]
    return "\n".join(lines)
