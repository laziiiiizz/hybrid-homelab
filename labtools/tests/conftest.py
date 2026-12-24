import os
from collections.abc import Callable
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


_PRIVILEGE_NOT_HELD = 1314


@pytest.fixture
def symlink() -> Callable[[Path, Path], None]:
    # Windows refuses symlinks without Developer Mode; only that refusal skips
    def make(link: Path, target: Path) -> None:
        try:
            link.symlink_to(target)
        except OSError as exc:
            if getattr(exc, "winerror", None) == _PRIVILEGE_NOT_HELD:
                pytest.skip("Windows needs Developer Mode to create symlinks")
            raise

    return make
