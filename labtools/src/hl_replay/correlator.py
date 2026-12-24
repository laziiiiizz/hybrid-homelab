"""Runs the identity lab's own correlator against the replay stack.

It lives in another repository, so it is started as a program from a checkout of that repository,
with the same flags the lab host would use.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any


class CorrelatorError(RuntimeError):
    """The correlator did not finish a run, so its silence says nothing."""


def detect(
    root: Path,
    urls: tuple[str, str],
    audit: dict[str, Any],
    service_account: str,
    work: Path,
) -> dict[str, Any]:
    """One run against (Loki, Alertmanager), with its state kept in `work`; returns its counts."""
    audit_file = work / "audit.json"
    audit_file.write_text(json.dumps(audit), encoding="utf-8")
    cmd = [sys.executable, "-B", "-m", "evidence_pack.detect"]
    cmd += ["--loki", urls[0], "--alertmanager", urls[1], "--tenant", "replay"]
    cmd += ["--audit", str(audit_file), "--state", str(work / "state.json")]
    cmd += ["--service-account", service_account, "--clock-offset", "0"]
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    done = subprocess.run(  # noqa: S603
        cmd, cwd=root, env=env, capture_output=True, text=True, timeout=60, check=False
    )
    if done.returncode != 0:
        raise CorrelatorError(done.stderr.strip()[-300:])
    counts: dict[str, Any] = json.loads(done.stdout)
    return counts
