"""Windows default encoding (cp1252) must not change results: every text read and write in
src, tests and tools names its encoding. Regression for the v0.6.0 failure where a test wrote a
UTF-8 BOM with the platform default encoding."""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEXT_ATTRS = {"read_text", "write_text"}


def _missing_encoding(path: Path) -> list[int]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or any(k.arg == "encoding" for k in node.keywords):
            continue
        f = node.func
        if isinstance(f, ast.Attribute) and f.attr in TEXT_ATTRS:
            if (f.attr == "read_text" and not node.args) or (
                f.attr == "write_text" and len(node.args) < 2
            ):
                bad.append(node.lineno)
        elif isinstance(f, ast.Name) and f.id == "open":
            mode = node.args[1] if len(node.args) > 1 else None
            for kw in node.keywords:
                if kw.arg == "mode":
                    mode = kw.value
            text = mode is None or (
                isinstance(mode, ast.Constant) and isinstance(mode.value, str)
                and "b" not in mode.value
            )  # fmt: skip
            if text and len(node.args) < 4:
                bad.append(node.lineno)
    return bad


def test_every_text_io_call_names_an_encoding() -> None:
    offenders = {
        str(p.relative_to(ROOT)): lines
        for sub in ("src", "tests", "tools")
        for p in sorted((ROOT / sub).rglob("*.py"))
        if (lines := _missing_encoding(p))
    }
    assert offenders == {}


def test_bom_case_passes_with_a_cp1252_default() -> None:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(ROOT / "tests")}
    res = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-o", "addopts=",
         "-p", "cp1252_default",
         "tests/test_identity.py::test_spn_type_name_rejected_and_bom_accepted"],
        cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
        check=False,
    )  # fmt: skip
    assert res.returncode == 0, res.stdout[-2000:]
