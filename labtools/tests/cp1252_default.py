"""pytest plugin: make the default text encoding cp1252, as on Windows without UTF-8 mode.

Load with `python -m pytest -p cp1252_default` (tests/ on the path). Any open(), Path.open(),
read_text() or write_text() that omits encoding then behaves as it would there, so a
missing encoding fails here instead of only on Windows."""

from __future__ import annotations

import builtins
import io
from typing import Any

_real_open = io.open
_real_text_encoding = io.text_encoding


def _text_encoding(encoding: str | None, stacklevel: int = 2) -> str:
    # pathlib resolves a missing encoding here first; in UTF-8 mode it would say "utf-8"
    return "cp1252" if encoding is None else _real_text_encoding(encoding, stacklevel + 1)


def _open(file: Any, mode: str = "r", buffering: int = -1, encoding: str | None = None,
          *args: Any, **kwargs: Any) -> Any:  # fmt: skip
    if "b" not in mode and encoding in (None, "locale"):  # pathlib passes "locale"
        encoding = "cp1252"
    return _real_open(file, mode, buffering, encoding, *args, **kwargs)


def pytest_configure() -> None:
    io.open = _open  # type: ignore[assignment]
    io.text_encoding = _text_encoding  # type: ignore[assignment]
    builtins.open = _open  # type: ignore[assignment]
