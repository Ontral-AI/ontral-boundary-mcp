"""Shared fixtures for BM-02: real SQLite stores and real files under the pytest tmp dir.

Containment (Prompt 02 section 7): every test gets three *sibling* directories below its
``tmp_path`` (``keyhome``, ``root`` and ``state``), so the MAC key is never inside an approved
root or the state directory. No fixture ever resolves-and-creates the production key location
(``<user config dir>/ontral-boundary``); a session guard fails the run if that directory or
``~/.config/ontral-boundary`` is created or modified while the tests run.

Filesystem access to environment trees goes through BM-01's public API (``RootScope``,
``SafePath``, ``bounded_walk``, ``digest_file``), the same way BM-06 will feed BM-02.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import platformdirs
import pytest

from ontral_boundary.contracts.canonical import integrity_digest
from ontral_boundary.contracts.fakes import canned_audit_completed, canned_audit_running
from ontral_boundary.contracts.ids import derive_content_id, mint_handle
from ontral_boundary.contracts.ports import FileEntry
from ontral_boundary.contracts.records import (
    Artifact,
    BoundaryDiff,
    EnvironmentManifest,
    EvidencePacket,
    Finding,
    Witness,
)
from ontral_boundary.store.identity import FileStat
from ontral_boundary.store.mac import APP_DIR_NAME, FileKeyProvider
from ontral_boundary.store.store import Store
from ontral_boundary.workspace.readers import digest_file
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope
from ontral_boundary.workspace.walk import bounded_walk

IS_WINDOWS = sys.platform == "win32"
HELPERS = Path(__file__).resolve().parent / "helpers"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
EvidenceWriter = Callable[[str, Any], None]
MAX_FILE_BYTES = 16 * 1024 * 1024

HARBOR_FILES: dict[str, bytes] = {
    "task.toml": b'version = "1.0"\n[metadata]\nauthor_name = "fixture"\n',
    "instruction.md": b"Fix the reservation service so retries are idempotent.\n",
    "environment/Dockerfile": b"FROM python:3.12-slim\nWORKDIR /app\n",
    "environment/app/service.py": b"def reserve(key):\n    return key\n",
    "tests/test.sh": b"#!/bin/sh\npytest -q /tests/test_outputs.py\n",
    "tests/test_outputs.py": b"def test_idempotent():\n    assert True\n",
    "solution/solve.sh": b"#!/bin/sh\necho solved\n",
}


class WorkspaceSource:
    """``identity.TreeSource`` implemented on BM-01's public safe-filesystem API."""

    def __init__(self, scope: RootScope) -> None:
        self._scope = scope
        self._root = scope.roots[0]

    @property
    def namespace(self) -> str:
        return str(self._root)

    def _safe(self, rel_path: str) -> SafePath:
        return SafePath.resolve(self._scope, rel_path)

    def stat(self, rel_path: str) -> FileStat:
        info = os.lstat(self._safe(rel_path).path)
        return FileStat(info.st_size, info.st_mtime_ns, f"{info.st_dev}:{info.st_ino}")

    def digest(self, rel_path: str) -> tuple[str, int]:
        return digest_file(self._safe(rel_path), MAX_FILE_BYTES)

    def link_target(self, rel_path: str) -> str:
        return os.readlink(self._root.joinpath(*rel_path.split("/")))

    def entries(self) -> list[FileEntry]:
        return [e.as_port_entry() for e in bounded_walk(SafePath.resolve(self._scope, "."))]


def python_child_args() -> list[str]:
    """``[python, -I, ...]`` for an isolated child that keeps its bytecode where the parent keeps it.

    ``-I`` makes the child ignore every ``PYTHON*`` variable, including ``PYTHONPYCACHEPREFIX``, so
    without this a child would write stdlib ``.pyc`` files next to the shared interpreter (Phase D
    S6, P4 section 7). The prefix comes from the parent's ``sys.pycache_prefix``, never a hard-coded
    path, and ``-B`` is passed on when the parent does not write bytecode at all.
    """
    args = [sys.executable, "-I"]
    if sys.pycache_prefix:
        args += ["-X", f"pycache_prefix={sys.pycache_prefix}"]
    if sys.dont_write_bytecode:
        args.append("-B")
    return args


def _content_addressed(model: Any, data: dict[str, Any], prefix: Any, id_field: str) -> Any:
    record = model.model_validate(data)
    record = model.model_validate(
        {**record.model_dump(mode="json"), id_field: derive_content_id(prefix, record, id_field)}
    )
    dumped = record.model_dump(mode="json")
    dumped["integrity"] = {**dumped["integrity"], "content_digest": integrity_digest(record)}
    return model.model_validate(dumped)


@dataclass
class Dirs:
    """The per-test sibling directories (never nested in one another)."""

    base: Path
    keyhome: Path
    root: Path
    state: Path


class Kit:
    """Test helpers bound to one test's directories."""

    helpers = HELPERS

    def __init__(self, dirs: Dirs) -> None:
        self.dirs = dirs
        self._stores: list[Store] = []

    def provider(self, keyhome: Path | None = None) -> FileKeyProvider:
        return FileKeyProvider(keyhome or self.dirs.keyhome)

    def open(self, state: Path | None = None, keyhome: Path | None = None, **kwargs: Any) -> Store:
        store = Store.open(state or self.dirs.state, self.provider(keyhome), approved_roots=[self.dirs.root], **kwargs)
        self._stores.append(store)
        return store

    def close_all(self) -> None:
        for store in self._stores:
            store.close()
        self._stores.clear()

    def harbor_tree(self, root: Path, files: dict[str, bytes] | None = None) -> Path:
        for rel, data in (files or HARBOR_FILES).items():
            path = root.joinpath(*rel.split("/"))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return root

    def source(self, root: Path, state_dir: Path | None = None) -> WorkspaceSource:
        scope = RootScope.from_settings([root], state_dir=state_dir or self.dirs.base / "scope-state")
        return WorkspaceSource(scope)

    # -- records ---------------------------------------------------------------------------
    @staticmethod
    def completed_audit(store: Store) -> str:
        """A COMPLETED audit (REWARD_SOUNDNESS FAIL, CONFIRMED) created through the lifecycle."""
        audit_id = mint_handle("aud")
        store.audits.create(canned_audit_running(audit_id))
        store.audits.update(canned_audit_completed(audit_id))
        return audit_id

    @staticmethod
    def _fixture(name: str) -> dict[str, Any]:
        data: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
        return data

    @classmethod
    def packet(cls, audit_id: str, artifacts: list[Artifact] | None = None) -> EvidencePacket:
        """The fixture packet bound to ``audit_id`` and ``artifacts``, with derived ID and integrity."""
        data = cls._fixture("evidence_packet.json")
        data["audit"]["audit_id"] = audit_id
        data["artifacts"] = [a.model_dump(mode="json") for a in (artifacts or [])]
        data["file_manifest"] = None
        packet: EvidencePacket = _content_addressed(EvidencePacket, data, "evp", "packet_id")
        return packet

    @classmethod
    def witness(cls, note: str = "") -> Witness:
        data = cls._fixture("boundary_witness.json")
        if note:
            data["limitations"] = [*data["limitations"], note]
        witness: Witness = _content_addressed(Witness, data, "wit", "witness_id")
        return witness

    @classmethod
    def diff(cls) -> BoundaryDiff:
        model = BoundaryDiff.model_validate(cls._fixture("boundary_diff.json"))
        return model.model_copy(update={"diff_id": derive_content_id("dif", model, "diff_id")})

    @classmethod
    def manifest(cls) -> EnvironmentManifest:
        return EnvironmentManifest.model_validate(cls._fixture("environment_manifest.json"))

    @classmethod
    def finding(cls, finding_id: str | None = None) -> Finding:
        model = Finding.model_validate(cls._fixture("finding.json"))
        return model.model_copy(update={"finding_id": finding_id or mint_handle("fnd")})

    @staticmethod
    def key_bytes(keyhome: Path) -> bytes:
        """The raw key file (read by the test only, to grep logs and outputs for leaks)."""
        return (keyhome / "store.key").read_bytes()

    @staticmethod
    def python_args() -> list[str]:
        """The isolated-child prefix with the parent's bytecode settings (:func:`python_child_args`)."""
        return python_child_args()

    def run_helper(self, script: str, *args: str, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
        """Run a ``tests/BM-02/helpers`` script with ``python -I`` (bounded time and output).

        The child gets the parent's bytecode settings (:func:`python_child_args`).
        """
        return subprocess.run(
            [*python_child_args(), str(HELPERS / script), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            cwd=self.dirs.base,
        )


@pytest.fixture
def dirs(tmp_path: Path) -> Dirs:
    base = tmp_path
    made = Dirs(base, base / "keyhome", base / "root", base / "state")
    made.root.mkdir()
    return made


@pytest.fixture
def kit(dirs: Dirs) -> Iterator[Kit]:
    helper = Kit(dirs)
    yield helper
    helper.close_all()


@pytest.fixture
def store(kit: Kit) -> Store:
    return kit.open()


@pytest.fixture
def write_evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write a JSON (or text) artifact under ``--evidence-dir``/BM-02; a no-op without it."""

    def _write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        target = evidence_dir / "BM-02" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True)
        target.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")

    return _write


class StoreEvents:
    """Events captured from the ``ontral_boundary.store`` logger."""

    def __init__(self, caplog: pytest.LogCaptureFixture) -> None:
        self._caplog = caplog

    def named(self, event: str) -> list[dict[str, Any]]:
        return [
            dict(getattr(r, "boundary_fields", {}))
            for r in self._caplog.records
            if r.name == "ontral_boundary.store" and getattr(r, "boundary_event", "") == event
        ]

    @property
    def lines(self) -> list[str]:
        return [r.getMessage() for r in self._caplog.records]


@pytest.fixture
def events(caplog: pytest.LogCaptureFixture) -> StoreEvents:
    caplog.set_level(logging.DEBUG)
    return StoreEvents(caplog)


def guarded_key_locations() -> list[Path]:
    """Directories no BM-02 test may create or modify (the production key homes)."""
    return [
        Path(platformdirs.user_config_dir(APP_DIR_NAME, appauthor=False, roaming=False)),
        Path(platformdirs.user_config_dir(APP_DIR_NAME, appauthor=False, roaming=True)),
        Path.home() / ".config" / APP_DIR_NAME,
    ]


def location_snapshot() -> dict[str, Any]:
    """Existence and mtime of each guarded location (and of its parent directory entry)."""
    snapshot: dict[str, Any] = {}
    for path in guarded_key_locations():
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            snapshot[str(path)] = None
        else:
            snapshot[str(path)] = {"mtime_ns": info.st_mtime_ns, "entries": sorted(os.listdir(path))}
    return snapshot


class KeyHomeGuard:
    """Existence and mtime of the production key homes when the session started."""

    def __init__(self) -> None:
        self.before = location_snapshot()

    @staticmethod
    def current() -> dict[str, Any]:
        return location_snapshot()


@pytest.fixture(scope="session", autouse=True)
def key_home_guard() -> Iterator[KeyHomeGuard]:
    """Fail the session if the real user-config key directory is created or modified."""
    guard = KeyHomeGuard()
    yield guard
    after = guard.current()
    assert after == guard.before, f"a production key location changed during the BM-02 tests: {guard.before} -> {after}"
