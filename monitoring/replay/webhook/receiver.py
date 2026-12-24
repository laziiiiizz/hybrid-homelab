"""Lab webhook receiver for Alertmanager (HL-01 replay, and LNX01 later).

Appends each notification to a JSON Lines file and serves what it has received, so tests and
the evidence script can read deliveries back. Stdlib only. Binds 127.0.0.1 unless told otherwise.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_BODY = 1_000_000
DRAIN_LIMIT = 4_000_000
ROUTES = {"detections", "collection", "other"}


class Store:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)

    def append(self, record: dict[str, object]) -> None:
        line = json.dumps(record, sort_keys=True)
        with self.lock, self.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def read(self) -> list[dict[str, object]]:
        with self.lock:
            text = self.path.read_text(encoding="utf-8")
        return [json.loads(x) for x in text.splitlines() if x.strip()]


def make_handler(store: Store) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "hl-webhook/0.2"

        def log_message(self, format: str, *args: object) -> None:
            return

        def _send(self, code: int, body: object) -> None:
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send(200, {"status": "ok"})
            elif self.path == "/received":
                self._send(200, store.read())
            else:
                self._send(404, {"error": "not found"})

        def _reject(self, code: int, error: str, length: int) -> None:
            # Read a modest body first; an unread one makes Windows reset the socket
            remaining = length if 0 < length <= DRAIN_LIMIT else 0
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
            self.close_connection = True
            self._send(code, {"error": error})

        def do_POST(self) -> None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._reject(400, "bad length", 0)
                return
            parts = self.path.strip("/").split("/")
            if len(parts) != 2 or parts[0] != "alerts" or parts[1] not in ROUTES:
                self._reject(404, "unknown route", length)
                return
            if length <= 0 or length > MAX_BODY:
                self._reject(413, "body size not allowed", length)
                return
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                self._send(400, {"error": "not json"})
                return
            if not isinstance(payload, dict) or not isinstance(payload.get("alerts"), list):
                self._send(400, {"error": "not an Alertmanager webhook payload"})
                return
            store.append(
                {
                    "received_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                    "route": parts[1],
                    "payload": payload,
                }
            )
            self._send(200, {"status": "stored"})

    return Handler


def serve(host: str, port: int, path: Path) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(Store(path)))


def main() -> None:
    host = os.environ.get("HL_WEBHOOK_HOST", "127.0.0.1")
    port = int(os.environ.get("HL_WEBHOOK_PORT", "8080"))
    path = Path(os.environ.get("HL_WEBHOOK_LOG", "received.jsonl"))
    serve(host, port, path).serve_forever()


if __name__ == "__main__":
    main()
