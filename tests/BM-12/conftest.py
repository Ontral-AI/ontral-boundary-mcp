"""Shared fixtures for BM-12: committed Harbor-shaped fixtures, real stores, and evidence files.

Containment:

- every test gets three *sibling* directories below its ``tmp_path`` (under ``_ops/tmp``):
  ``keyhome`` (the injected ``FileKeyProvider``'s key), ``root`` (the only approved root) and
  ``state`` (the store), so the MAC key is never inside an approved root or the state dir;
- the production key homes (platformdirs user config dir, roaming and local, and
  ``~/.config/ontral-boundary``) must be absent before and after the session (session guard);
- fixture trees are untrusted data: ``collect_ignore`` keeps pytest from collecting or
  importing anything below ``fixtures/``; tests copy a fixture into ``root`` before use.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import platformdirs
import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from bm12_lab import Lab  # noqa: E402

from ontral_boundary.store.mac import APP_DIR_NAME  # noqa: E402

# Fixture trees are untrusted data: pytest must never collect (import or run) anything inside them.
collect_ignore = ["fixtures"]
collect_ignore_glob = ["fixtures/*", "fixtures/**/*"]

EvidenceWriter = Callable[[str, Any], None]


def production_key_homes() -> list[Path]:
    """Directories no BM-12 test may create: the production key homes."""
    return [
        Path(platformdirs.user_config_dir(APP_DIR_NAME, appauthor=False, roaming=False)),
        Path(platformdirs.user_config_dir(APP_DIR_NAME, appauthor=False, roaming=True)),
        Path.home() / ".config" / APP_DIR_NAME,
    ]


@pytest.fixture(scope="session", autouse=True)
def key_home_guard() -> Iterator[list[Path]]:
    """The production key homes are absent before the session and still absent after it."""
    homes = production_key_homes()
    present = [str(p) for p in homes if os.path.lexists(p)]
    assert present == [], f"a production key home exists before the BM-12 tests: {present}"
    yield homes
    present = [str(p) for p in homes if os.path.lexists(p)]
    assert present == [], f"a production key home was created during the BM-12 tests: {present}"


@pytest.fixture
def lab(tmp_path: Path) -> Iterator[Lab]:
    """A fresh kit (sibling keyhome, root and state directories) whose store is closed afterwards."""
    kit = Lab(tmp_path)
    try:
        yield kit
    finally:
        kit.close()


@pytest.fixture
def evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write a JSON (or text) artifact to ``<--evidence-dir>/BM-12/<name>``; a no-op without it."""

    def _write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        target = evidence_dir / "BM-12" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True)
        target.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")

    return _write
