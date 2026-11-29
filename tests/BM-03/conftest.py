"""Shared fixtures for BM-03: a copied Reservation-Lab-shaped tree, a real BM-02 store, BM-01 file access.

* Each test gets sibling directories under its ``tmp_path``: ``keyhome`` (the MAC key), ``root``
  (the approved root holding a copy of the lab) and ``state`` (the store). The key is never inside
  an approved root or the state directory.
* Environment files are read only through BM-01's public API (``RootScope``, ``SafePath``,
  ``read_bytes``, ``digest_file``), the same way the composition root feeds BM-03.
* Manifests are built directly from BM-00 models (BM-03 must not depend on BM-06): component
  digests come from BM-00's ``derive_component_digests`` over the tree's files.
* ``tests/BM-03/fixtures`` is data and is never collected (``collect_ignore``).
* A session guard asserts the production key homes (platformdirs, ``~/.config``) are absent and
  untouched before and after the session.
"""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import platformdirs
import pytest

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.engine import ApprovalRequest, HumanApproval, Principal
from ontral_boundary.contracts.enums import ApprovalChannel, ComponentClass
from ontral_boundary.contracts.ids import IdentityFile, derive_component_digests, derive_environment_id
from ontral_boundary.contracts.records import (
    ComponentDigest,
    ComposeNetwork,
    ComposeSummary,
    EnvironmentManifest,
    NetworkIntent,
    PathsInfo,
    ReferenceSolution,
    RewardSource,
    RuntimeInfo,
    TaskInfo,
)
from ontral_boundary.spec.service import SpecService
from ontral_boundary.store.mac import APP_DIR_NAME, FileKeyProvider
from ontral_boundary.store.store import Store
from ontral_boundary.workspace.readers import digest_file, read_bytes
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope

collect_ignore = ["fixtures"]

FIXTURES = Path(__file__).resolve().parent / "fixtures"
LAB = FIXTURES / "reservation-lab"
GOLDEN = Path(__file__).resolve().parent / "golden"
MAX_FILE_BYTES = 4 * 1024 * 1024
EvidenceWriter = Callable[[str, Any], None]
ALICE = Principal(kind="local", subject="S-1-5-21-1000")


class SafeFiles:
    """``spec.files.SpecFiles`` on BM-01's public safe-filesystem API (as BM-15 will compose it)."""

    def __init__(self, scope: RootScope) -> None:
        self.scope = scope

    def read(self, rel_path: str, max_bytes: int) -> bytes:
        return read_bytes(SafePath.resolve(self.scope, rel_path), max_bytes)

    def digest(self, rel_path: str) -> str:
        return digest_file(SafePath.resolve(self.scope, rel_path), MAX_FILE_BYTES)[0]

    def exists(self, rel_path: str) -> bool:
        return SafePath.resolve(self.scope, rel_path, must_exist=False).path.exists()


def _classify(rel: str) -> ComponentClass:
    if rel == "task.toml":
        return ComponentClass.TASK_DEFINITION
    if rel == "instruction.md":
        return ComponentClass.INSTRUCTION
    if rel == "tests/test.sh":
        return ComponentClass.GRADER
    if rel.startswith("tests/"):
        return ComponentClass.TESTS
    if rel.startswith("solution/"):
        return ComponentClass.REFERENCE_SOLUTION
    if rel.startswith("boundary/oracles/"):
        return ComponentClass.ORACLE
    if rel == "boundary.spec.toml" or rel.startswith("boundary/"):
        return ComponentClass.SPEC
    if rel.endswith(("Dockerfile", ".yaml")):
        return ComponentClass.RUNTIME_TOPOLOGY if rel.endswith(".yaml") else ComponentClass.RUNTIME_IMAGE
    if rel.startswith("environment/"):
        return ComponentClass.DATA
    return ComponentClass.OTHER


def build_manifest(root: Path, *, services: tuple[str, ...] = ("main",)) -> EnvironmentManifest:
    """A BM-00 ``EnvironmentManifest`` for the tree at ``root`` (component digests from its bytes)."""
    files = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        data = path.read_bytes()
        files.append(IdentityFile(rel, _classify(rel), digest_bytes(data), len(data)))
    components = derive_component_digests(files)
    counts: dict[ComponentClass, int] = {}
    for item in files:
        counts[item.component_class] = counts.get(item.component_class, 0) + 1
    instruction = components.get(ComponentClass.INSTRUCTION)
    return EnvironmentManifest(
        schema_version="boundary.manifest.v1",
        environment_id=derive_environment_id(files, "harbor", "1.0"),
        adapter="harbor",
        adapter_version="0.1.0",
        task_ids=("reservation-lab",),
        components={cls: ComponentDigest(digest=d, files=counts[cls]) for cls, d in components.items()},
        task=TaskInfo(instruction_digest=instruction) if instruction else None,
        reward_source=RewardSource(kind="reward_txt", path="/logs/verifier/reward.txt"),
        reference_solution=ReferenceSolution(present=True, entry="solution/solve.sh"),
        runtime=RuntimeInfo(
            dockerfile="environment/Dockerfile",
            compose=ComposeSummary(services=services, networks=(ComposeNetwork(name="lab", internal=True),)),
        ),
        paths=PathsInfo(hidden_candidates=("environment/fixtures/expected_inventory.json",)),
        network=NetworkIntent(services=services),
        observations=(),
        known_unknowns=(),
        capabilities={},
    )


class Clock:
    """A controllable UTC clock for request windows and expiry."""

    def __init__(self) -> None:
        self.now = datetime(2026, 11, 13, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now += timedelta(**kwargs)


@dataclass
class Lab:
    """One test's lab copy, store and service."""

    base: Path
    root: Path
    keyhome: Path
    state: Path
    store: Store
    service: SpecService
    clock: Clock

    def manifest(self, **kwargs: Any) -> EnvironmentManifest:
        return build_manifest(self.root, **kwargs)

    def write(self, rel: str, text: str) -> None:
        path = self.root.joinpath(*rel.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")

    def spec_text(self) -> str:
        return (self.root / "boundary.spec.toml").read_text(encoding="utf-8")

    def decide(
        self,
        request: ApprovalRequest,
        approved: tuple[str, ...] | None = None,
        *,
        channel: str = "cli_tty",
        decision: str = "approve",
        decided_at: datetime | None = None,
    ) -> HumanApproval:
        """What a human-facing channel produces after a human answered ``request``."""
        ids = request.requirement_ids if approved is None else approved
        return HumanApproval(
            spec_id=request.spec_id,
            binding_digest=request.binding_digest,
            decision="approve" if decision == "approve" else "decline",
            approved_requirement_ids=ids if decision == "approve" else (),
            channel=ApprovalChannel(channel),
            principal=ALICE,
            decided_at=decided_at or self.clock.now,
        )

    def approvals_rows(self) -> int:
        return self.store.table("approvals").count()


@pytest.fixture
def lab(tmp_path: Path) -> Iterator[Lab]:
    root = tmp_path / "root"
    shutil.copytree(LAB, root)
    keyhome, state = tmp_path / "keyhome", tmp_path / "state"
    store = Store.open(state, FileKeyProvider(keyhome), approved_roots=[root])
    clock = Clock()
    scope = RootScope.from_settings([root], state_dir=state)
    service = SpecService(store, SafeFiles(scope), clock=clock)
    try:
        yield Lab(tmp_path, root, keyhome, state, store, service, clock)
    finally:
        store.close()


@pytest.fixture
def write_evidence(evidence_dir: Path | None) -> EvidenceWriter:
    """Write a JSON (or text) artifact under ``--evidence-dir``/BM-03; a no-op without it."""

    def _write(name: str, data: Any) -> None:
        if evidence_dir is None:
            return
        target = evidence_dir / "BM-03" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True)
        target.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")

    return _write


def _guarded() -> dict[str, Any]:
    paths = [
        Path(platformdirs.user_config_dir(APP_DIR_NAME, appauthor=False, roaming=False)),
        Path(platformdirs.user_config_dir(APP_DIR_NAME, appauthor=False, roaming=True)),
        Path.home() / ".config" / APP_DIR_NAME,
    ]
    snapshot: dict[str, Any] = {}
    for path in paths:
        try:
            snapshot[str(path)] = os.lstat(path).st_mtime_ns
        except FileNotFoundError:
            snapshot[str(path)] = None
    return snapshot


@pytest.fixture(scope="session", autouse=True)
def production_key_homes_absent() -> Iterator[None]:
    """The platformdirs / ~/.config key homes must be absent before and after the session."""
    before = _guarded()
    assert all(value is None for value in before.values()), f"a production key home exists: {before}"
    yield
    after = _guarded()
    assert after == before, f"a production key home appeared during the BM-03 tests: {after}"
