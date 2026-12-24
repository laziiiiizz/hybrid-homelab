"""Evidence bundle layout (the same layout as the IGA lab's AD proof) and SHA256SUMS checks.

Layout: SHA256SUMS, report.md, scope.json, inputs/... SHA256SUMS lists every other file as
"<sha256>  <relative path>", the format `sha256sum -c` reads.
"""

from __future__ import annotations

import hashlib
from pathlib import Path, PurePosixPath

REQUIRED = ("SHA256SUMS", "report.md", "scope.json")
SUMS = "SHA256SUMS"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _files(root: Path) -> list[str]:
    return sorted(
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file() and not p.is_symlink()
    )


def write_sums(root: Path) -> str:
    lines = [f"{sha256_file(root / rel)}  {rel}" for rel in _files(root) if rel != SUMS]
    text = "\n".join(lines) + "\n"
    (root / SUMS).write_text(text, encoding="utf-8")
    return sha256_file(root / SUMS)


def verify(root: Path) -> list[str]:
    """Return problems; an empty list means the bundle is intact."""
    problems: list[str] = []
    if any(p.is_symlink() for p in root.rglob("*")):
        problems.append("bundle contains a symbolic link")
    for name in REQUIRED:
        if not (root / name).is_file():
            problems.append(f"missing {name}")
    if not (root / SUMS).is_file():
        return problems
    listed: dict[str, str] = {}
    for n, raw in enumerate((root / SUMS).read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        # "<hash>  <path>" (text mode) or "<hash> *<path>" (binary mode), as sha256sum writes
        digest, sep, rel = raw[:64], raw[64:66], raw[66:]
        pp = PurePosixPath(rel)
        if sep not in ("  ", " *") or any(c not in "0123456789abcdef" for c in digest):
            problems.append(f"SHA256SUMS line {n} is malformed")
            continue
        if pp.is_absolute() or ".." in pp.parts or "\\" in rel or rel == SUMS:
            problems.append(f"SHA256SUMS line {n} has an unsafe path {rel!r}")
            continue
        if rel in listed:
            problems.append(f"{rel} listed twice")
        listed[rel] = digest
    present = set(_files(root)) - {SUMS}
    for rel in sorted(set(listed) - present):
        problems.append(f"{rel} listed but missing")
    for rel in sorted(present - set(listed)):
        problems.append(f"{rel} present but not listed")
    for rel in sorted(set(listed) & present):
        if sha256_file(root / rel) != listed[rel]:
            problems.append(f"{rel} hash mismatch")
    return problems
