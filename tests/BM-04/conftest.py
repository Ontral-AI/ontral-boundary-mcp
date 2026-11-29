"""Shared helpers for BM-04: committed Harbor fixtures, scopes, walks and evidence output.

Committed fixtures live in ``tests/BM-04/fixtures`` (provenance in ``fixtures/provenance.json``).
Tests that need a modified copy copy a fixture into ``tmp_path`` and build a scope there. No
fixture content is ever executed. Helpers are exposed through the ``hfx`` fixture, because
``--import-mode=importlib`` keeps sibling helper modules out of reach.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.adapters.harbor import HarborAdapter, HarborDescription
from ontral_boundary.contracts.ports import CollectedFile, CollectedFiles, FileEntry
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope
from ontral_boundary.workspace.walk import bounded_walk

FIXTURES = Path(__file__).parent / "fixtures"
GOLDEN = Path(__file__).parent / "golden"
EvidenceWriter = Callable[[str, Any], None]

# Fixture trees are untrusted data: pytest must never collect (import or run) anything inside them.
collect_ignore = ["fixtures"]


class HarborFixtures:
    """Access to the committed fixtures and to modified copies under ``tmp_path``."""

    fixtures = FIXTURES
    golden = GOLDEN

    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path

    def root(self, rel: str) -> SafePath:
        """A ``SafePath`` for a committed fixture, in a scope that approves the fixtures dir."""
        return SafePath.resolve(RootScope.from_settings([FIXTURES]), rel)

    def tmp_root(self, path: Path) -> SafePath:
        """A ``SafePath`` for ``path`` in a scope that approves ``tmp_path``."""
        return SafePath.resolve(RootScope.from_settings([self.tmp_path]), str(path))

    @staticmethod
    def walk(root: SafePath) -> list[FileEntry]:
        """BM-01's walk of ``root`` as BM-00 port entries (what BM-06 passes to ``describe``)."""
        return [entry.as_port_entry() for entry in bounded_walk(root)]

    def describe(self, rel: str, adapter: HarborAdapter | None = None) -> HarborDescription:
        root = self.root(rel)
        return (adapter or HarborAdapter()).describe(root, self.walk(root))

    def describe_path(self, path: Path, adapter: HarborAdapter | None = None) -> HarborDescription:
        root = self.tmp_root(path)
        return (adapter or HarborAdapter()).describe(root, self.walk(root))

    def copy(self, rel: str, name: str | None = None) -> Path:
        """Copy a committed fixture into ``tmp_path`` and return the copy's path."""
        dest = self.tmp_path / (name or Path(rel).name)
        shutil.copytree(FIXTURES / rel, dest)
        return dest

    @staticmethod
    def reward_files(variant: str) -> CollectedFiles:
        """``fixtures/rewards/<variant>`` as files copied out of ``/logs/verifier``."""
        files = []
        for path in sorted((FIXTURES / "rewards" / variant).iterdir()):
            data = path.read_bytes()
            files.append(collected(f"/logs/verifier/{path.name}", data))
        return CollectedFiles(files=tuple(files))

    @staticmethod
    def golden_json(name: str) -> Any:
        return json.loads((GOLDEN / name).read_text(encoding="utf-8"))


def collected(path: str, data: bytes) -> CollectedFile:
    return CollectedFile(path=path, sha256="sha256:" + hashlib.sha256(data).hexdigest(), size=len(data), data=data)


@pytest.fixture
def hfx(tmp_path: Path) -> HarborFixtures:
    return HarborFixtures(tmp_path)


@pytest.fixture
def evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write ``data`` as JSON to ``<evidence-dir>/BM-04/<name>.json`` when an evidence dir is set."""

    def write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        out = evidence_dir / "BM-04" / f"{name}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(data, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8", newline="\n")

    return write
