"""Shared BM-08 fixtures: a real BM-02 store per test, an engine factory and an evidence writer.

* Each test gets sibling directories under ``tmp_path``: ``keyhome`` (MAC key), ``root`` (the
  approved root) and ``state`` (the store); the key is never inside the root or the state dir.
* DOCKER-marked BM-08 tests are skipped at collection *and* setup unless BM-05's authorization
  guard (``tests/BM-05/bm05_guard.py``: ``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` plus a resolved,
  non-shell docker executable) allows them, so they are collected and reported NOT_RUN here.
"""

from __future__ import annotations

import json
import shutil
import sys
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:  # bm08_* helpers under --import-mode=importlib
    sys.path.insert(0, str(HERE))
BM05 = HERE.parent / "BM-05"
if str(BM05) not in sys.path:  # the BM-05 DOCKER authorization guard (read, never edited)
    sys.path.append(str(BM05))

import importlib  # noqa: E402

docker_authorisation: Callable[[], str | None] = importlib.import_module("bm05_guard").docker_authorisation
from bm08_fakes import LAB_FIXTURE, FakeBackend, FakeClock, FakeVerifier, lab_manifest, lab_strategies  # noqa: E402

from ontral_boundary.audit import AuditEngine, InspectionVerifier  # noqa: E402
from ontral_boundary.audit.clock import Clock  # noqa: E402
from ontral_boundary.contracts.engine import AuthorityConfig, CallContext, HumanApproval, Principal  # noqa: E402
from ontral_boundary.contracts.enums import ApprovalChannel  # noqa: E402
from ontral_boundary.contracts.records import EnvironmentManifest  # noqa: E402
from ontral_boundary.inspection.service import InspectionService  # noqa: E402
from ontral_boundary.spec.service import SpecService  # noqa: E402
from ontral_boundary.store.mac import FileKeyProvider  # noqa: E402
from ontral_boundary.store.store import Store  # noqa: E402
from ontral_boundary.workspace.readers import digest_file, read_bytes  # noqa: E402
from ontral_boundary.workspace.safepath import SafePath  # noqa: E402
from ontral_boundary.workspace.scope import RootScope  # noqa: E402

EvidenceWriter = Callable[[str, Any], None]
PRINCIPAL = Principal(kind="local", subject="bm08-test")


def _is_bm08_docker_item(item: pytest.Item) -> bool:
    return item.get_closest_marker("docker") is not None and Path(str(item.path)).resolve().is_relative_to(HERE)


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip every docker-marked BM-08 test first among its marks unless BM-05's guard authorizes it."""
    docker_items = [item for item in items if _is_bm08_docker_item(item)]
    reason = docker_authorisation() if docker_items else None
    if reason is None:
        return
    for item in docker_items:
        item.add_marker(pytest.mark.skip(reason=reason), append=False)


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    if _is_bm08_docker_item(item):
        reason = docker_authorisation()
        if reason is not None:
            pytest.skip(reason)


class SafeFiles:
    """BM-03 ``SpecFiles`` over BM-01's public safe-filesystem API (as BM-15 composes it)."""

    def __init__(self, scope: RootScope) -> None:
        self.scope = scope

    def read(self, rel_path: str, max_bytes: int) -> bytes:
        return read_bytes(SafePath.resolve(self.scope, rel_path), max_bytes)

    def digest(self, rel_path: str) -> str:
        return digest_file(SafePath.resolve(self.scope, rel_path), 4 * 1024 * 1024)[0]

    def exists(self, rel_path: str) -> bool:
        return SafePath.resolve(self.scope, rel_path, must_exist=False).path.exists()


class SpecLab:
    """A copy of the Reservation-Lab fixture inspected by BM-06 and specified by BM-03 (real services)."""

    def __init__(self, harness: Harness) -> None:
        self.harness = harness
        self.path = harness.root / "lab"
        shutil.copytree(LAB_FIXTURE, self.path)
        self.inspection = InspectionService(harness.store)
        self.specs = SpecService(harness.store, SafeFiles(RootScope.from_settings([self.path])))
        self.manifest = self.inspect()
        self.spec_id = self.specs.load().spec_id

    def inspect(self) -> EnvironmentManifest:
        report = self.inspection.inspect_report(str(self.path), ctx=self.harness.ctx())
        manifest: EnvironmentManifest = report.manifest
        return manifest

    def write(self, rel: str, text: str) -> None:
        target = self.path.joinpath(*rel.split("/"))
        target.write_text(text, encoding="utf-8", newline="\n")

    def approve(self, ids: tuple[str, ...] | None = None) -> Any:
        request = self.specs.approval_request(self.spec_id, ids, manifest=self.manifest)
        approval = HumanApproval(
            spec_id=request.spec_id,
            binding_digest=request.binding_digest,
            decision="approve",
            approved_requirement_ids=request.requirement_ids if ids is None else ids,
            channel=ApprovalChannel.CLI_TTY,
            principal=PRINCIPAL,
            decided_at=datetime.now(UTC),
        )
        return self.specs.record_approval(approval, manifest=self.manifest)

    def verifier(self) -> InspectionVerifier:
        full = InspectionService(self.harness.store, use_stat_cache=False)
        return InspectionVerifier(full, lambda _env: str(self.path))


class Harness:
    """One test's directories, store and engine factory."""

    def __init__(self, base: Path) -> None:
        self.base = base
        self.keyhome = base / "keyhome"
        self.root = base / "root"
        self.state = base / "state"
        self.root.mkdir()
        self.store = Store.open(self.state, FileKeyProvider(self.keyhome), approved_roots=[self.root])
        self.manifest = lab_manifest()
        self.verifier = FakeVerifier(self.manifest)
        self.backend = FakeBackend()
        self.engines: list[AuditEngine] = []

    def ctx(self, **authority: Any) -> CallContext:
        return CallContext(
            principal=PRINCIPAL,
            roots=RootScope.from_settings([self.root]),
            authority=AuthorityConfig(**authority),
        )

    def engine(self, *, strategies: Any = None, clock: Clock | None = None, **kwargs: Any) -> AuditEngine:
        kwargs.setdefault("verifier", self.verifier)
        kwargs.setdefault("backend", self.backend)
        engine = AuditEngine(
            store_factory=self.open_store,
            store=self.store,
            strategies=lab_strategies() if strategies is None else strategies,
            clock=clock,
            **kwargs,
        )
        self.engines.append(engine)
        return engine

    def open_store(self) -> Store:
        return Store.open(self.state, FileKeyProvider(self.keyhome), approved_roots=[self.root])

    def add_manifest(self, manifest: EnvironmentManifest) -> None:
        self.verifier.manifests[manifest.environment_id] = manifest

    def runs(self, audit_id: str | None = None) -> list[Any]:
        rows = self.store.runs.query(audit_id=audit_id) if audit_id else self.store.runs.query()
        return list(rows)

    def close(self) -> None:
        self.store.close()


@pytest.fixture
def harness(tmp_path: Path) -> Iterator[Harness]:
    h = Harness(tmp_path)
    yield h
    for engine in h.engines:
        engine.close(30)
    h.close()


@pytest.fixture
def spec_lab(harness: Harness) -> SpecLab:
    return SpecLab(harness)


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def write_evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write a JSON artifact under ``--evidence-dir``/BM-08; a no-op without it."""

    def _write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        target = evidence_dir / "BM-08" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, default=str)
        target.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")

    return _write
