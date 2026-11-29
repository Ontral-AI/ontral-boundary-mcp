"""Shared fixtures for BM-01: adversarial trees are generated per test under the pytest tmp dir.

Platform capabilities are probed, not assumed. A test that needs a real symlink (or a POSIX
file name that NTFS rejects) and runs where it cannot be created is skipped with a ``NOT_RUN``
reason, which the evidence plugin reports as NOT_RUN for its case, never as PASS.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

IS_WINDOWS = os.name == "nt"
BM01_DIR = Path(__file__).resolve().parent
if str(BM01_DIR) not in sys.path:  # for ``bm01_children`` under --import-mode=importlib (as BM-14 does)
    sys.path.insert(0, str(BM01_DIR))
EvidenceWriter = Callable[[str, Any], None]


def _probe_symlinks() -> str | None:
    """``None`` when this account can create symlinks, otherwise the reason it cannot."""
    probe = Path(tempfile.mkdtemp(prefix="bm01-symlink-probe-"))
    try:
        os.symlink(probe, probe / "link", target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        code = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
        return f"symlinks cannot be created on this machine ({type(exc).__name__} {code})"
    finally:
        shutil.rmtree(probe, ignore_errors=True)
    return None


SYMLINK_UNAVAILABLE = _probe_symlinks()


class FsCaps:
    """What this machine's filesystem allows; ``require_*`` skip as NOT_RUN when it does not."""

    symlink_unavailable = SYMLINK_UNAVAILABLE
    is_windows = IS_WINDOWS

    def require_symlinks(self) -> None:
        """Skip as NOT_RUN where symlinks cannot be created (e.g. Windows without the privilege)."""
        if SYMLINK_UNAVAILABLE is not None:
            pytest.skip(f"NOT_RUN: {SYMLINK_UNAVAILABLE}; this part runs on Linux and macOS CI")

    def require_windows(self, what: str) -> None:
        if not IS_WINDOWS:
            pytest.skip(f"NOT_RUN: {what} exists only on Windows; this part runs on the Windows CI job")

    def require_posix(self, what: str) -> None:
        if IS_WINDOWS:
            pytest.skip(f"NOT_RUN: {what} needs POSIX; this part runs on Linux and macOS CI")

    def make_junction(self, target: Path, link: Path) -> None:
        """Create an NTFS directory junction ``link`` pointing at ``target`` (Windows only)."""
        self.require_windows("an NTFS directory junction")
        if sys.platform == "win32":  # lets mypy check this on every platform
            import _winapi

            _winapi.CreateJunction(str(target), str(link))


@pytest.fixture(scope="session")
def fs_caps() -> FsCaps:
    return FsCaps()


@pytest.fixture
def write_evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write a JSON (or text) artifact under ``--evidence-dir``; a no-op when it is not set."""

    def _write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        target = evidence_dir / "BM-01" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True)
        target.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")

    return _write


class EventLog:
    """Workspace events captured from the ``ontral_boundary.workspace`` logger."""

    def __init__(self, caplog: pytest.LogCaptureFixture) -> None:
        self._caplog = caplog

    @property
    def records(self) -> list[logging.LogRecord]:
        return [r for r in self._caplog.records if r.name == "ontral_boundary.workspace"]

    def named(self, event: str) -> list[dict[str, Any]]:
        return [
            dict(getattr(r, "boundary_fields", {})) for r in self.records if getattr(r, "boundary_event", "") == event
        ]

    @property
    def lines(self) -> list[str]:
        return [r.getMessage() for r in self.records]


@pytest.fixture
def events(caplog: pytest.LogCaptureFixture) -> EventLog:
    caplog.set_level(logging.INFO, logger="ontral_boundary.workspace")
    return EventLog(caplog)
