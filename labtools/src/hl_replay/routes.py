"""HL-09 routing tests: `amtool check-config` plus one `amtool config routes test` per case."""

from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path

import yaml

AMTOOL_IMAGE = (
    "prom/alertmanager:v0.35.1@sha256:"
    "4e3d029e69c7f61dd53a2b31a3dc427a2b81736cffca185c0854075e07969e36"
)


@dataclass
class RouteResult:
    name: str
    ok: bool
    detail: str


def _amtool(args: list[str], config: Path, amtool: str | None) -> subprocess.CompletedProcess[str]:
    if amtool:
        cmd = [*shlex.split(amtool), *[a.replace("{config}", str(config)) for a in args]]
    else:
        cmd = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{config.parent}:/c:ro",
            "--entrypoint",
            "amtool",
            AMTOOL_IMAGE,
            *[a.replace("{config}", f"/c/{config.name}") for a in args],
        ]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)  # noqa: S603


def run_file(test_file: Path, amtool: str | None = None) -> list[RouteResult]:
    doc = yaml.safe_load(test_file.read_text(encoding="utf-8"))
    config = (test_file.parent / doc["config"]).resolve()
    results = []
    chk = _amtool(["check-config", "{config}"], config, amtool)
    results.append(RouteResult("amtool check-config", chk.returncode == 0, chk.stdout + chk.stderr))
    for case in doc["tests"]:
        labels = [f"{k}={v}" for k, v in sorted(case["labels"].items())]
        want = ",".join(case["receivers"])
        p = _amtool(
            [
                "config",
                "routes",
                "test",
                "--config.file={config}",
                f"--verify.receivers={want}",
                *labels,
            ],
            config,
            amtool,
        )
        results.append(RouteResult(case["name"], p.returncode == 0, (p.stdout + p.stderr).strip()))
    return results
