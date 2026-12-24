import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def root() -> Path:
    return ROOT


def _repo_dir() -> Path:
    env = os.environ.get("HL_REPO_DIR")
    if env:
        return Path(env)
    # labtools/ sits inside the Hybrid-Homelab repo
    if (ROOT.parent / "monitoring").is_dir():
        return ROOT.parent
    raise RuntimeError("Hybrid-Homelab repo not found: set HL_REPO_DIR")


@pytest.fixture(scope="session")
def repo() -> Path:
    return _repo_dir()
