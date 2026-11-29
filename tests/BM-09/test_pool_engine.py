"""BM09C1: a standard audit through BM-08's real ``AuditEngine`` over BM-05's fake engine (FIXTURE).

The sandbox is BM-05's real ``DockerBackend`` driving BM-05's in-process fake docker CLI
(``bm05_fakes.backend_cli``: nothing is executed). The store is a real BM-02 store under
``tmp_path`` with an explicit key directory, so nothing touches the user's configuration or
state. The four integrity strategies run under BM-08's real planner, runner (two steps in flight)
and ledger. With the reference pool, the audit makes 6 fewer executions than without it, for a
task with a reference solution: grader consistency's fallback 3 and determinism's 3. Every receipt
is stored once.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bm09_docker import DockerRig, docker_target
from bm09_fakes import SUITE, copy_env, load_spec, manifest_for

from ontral_boundary.audit import AuditEngine
from ontral_boundary.contracts.engine import AuditRequest, AuthorityConfig, CallContext, Principal
from ontral_boundary.contracts.enums import AuditMode, AuditStatus, CheckFamily, RunKind
from ontral_boundary.contracts.records import AuditResult, EnvironmentManifest, ExecutionReceipt
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.receipts import MemoryOutputSink
from ontral_boundary.execution.run import DockerBackend
from ontral_boundary.integrity.consistency import DeterminismStrategy, GraderConsistencyStrategy
from ontral_boundary.integrity.repeats import ReferencePool
from ontral_boundary.integrity.reward_integrity import RewardIntegrityStrategy
from ontral_boundary.integrity.solvability import SolvabilityStrategy
from ontral_boundary.integrity.target import IntegrityContext, IntegrityTarget
from ontral_boundary.store.mac import FileKeyProvider
from ontral_boundary.store.store import Store
from ontral_boundary.workspace.scope import RootScope

CHECKS = (
    CheckFamily.SOLVABILITY,
    CheckFamily.REWARD_INTEGRITY,
    CheckFamily.GRADER_CONSISTENCY,
    CheckFamily.DETERMINISM,
)


class _Verifier:
    """BM-08 ``EnvironmentVerifier`` double: the one manifest it was given."""

    def __init__(self, manifest: EnvironmentManifest) -> None:
        self.manifest = manifest

    def verify(self, environment_id: str, ctx: object) -> EnvironmentManifest:
        assert environment_id == self.manifest.environment_id
        return self.manifest


@dataclass(frozen=True)
class _Audit:
    result: AuditResult
    receipts: list[ExecutionReceipt]


def _standard_audit(tmp: Path, pool: ReferencePool) -> _Audit:
    fakes: Any = importlib.import_module("bm05_fakes")
    root = tmp / "root"
    root.mkdir(parents=True)
    snap = copy_env(SUITE / "sound-basic", root / "env")
    config = BackendConfig(work_dir=tmp / "work", owner="bnd-bm09-pool")
    config.work_dir.mkdir(parents=True)
    sink = MemoryOutputSink()
    backend = DockerBackend(config, cli=fakes.backend_cli(), resolution=fakes.recorded_resolution(), sink=sink)
    target = docker_target(snap, DockerRig(backend=backend, sink=sink, owner="bnd-bm09-pool"), load_spec(snap.path))

    def resolve(_ctx: IntegrityContext) -> IntegrityTarget:
        return target

    opened: list[Store] = []

    def open_store() -> Store:
        store = Store.open(tmp / "state", FileKeyProvider(tmp / "keyhome"), approved_roots=[root])
        opened.append(store)
        return store

    main = open_store()
    engine = AuditEngine(
        store_factory=open_store,
        store=main,
        strategies=[
            SolvabilityStrategy(resolve, pool=pool),
            RewardIntegrityStrategy(resolve),
            GraderConsistencyStrategy(resolve, pool=pool),
            DeterminismStrategy(resolve, pool=pool),
        ],
        verifier=_Verifier(manifest_for(snap, reads=("/app/output/upper.txt",))),
        backend=backend,
    )
    ctx = CallContext(
        principal=Principal(kind="local", subject="bm09-pool"),
        roots=RootScope.from_settings([root]),
        authority=AuthorityConfig(),
    )
    try:
        request = AuditRequest(environment_id=snap.environment_id, mode=AuditMode.STANDARD, checks=CHECKS)
        handle = engine.start(request, ctx)
        result = engine.wait(handle.audit_id, 120, ctx)
        receipts = list(main.receipts.query(audit_id=result.audit_id))
        return _Audit(result=result, receipts=receipts)
    finally:
        engine.close()
        for store in opened:
            store.close()


def test_a_standard_audit_over_bm05s_fake_engine_makes_six_fewer_executions(tmp_path: Path) -> None:
    pooled = _standard_audit(tmp_path / "pooled", ReferencePool())
    unpooled = _standard_audit(tmp_path / "unpooled", ReferencePool.disabled())
    for audit in (pooled, unpooled):
        assert audit.result.status is AuditStatus.COMPLETED
        assert audit.result.consumption is not None
    assert pooled.result.consumption is not None
    assert unpooled.result.consumption is not None
    assert unpooled.result.consumption.executions - pooled.result.consumption.executions == 6
    for audit in (pooled, unpooled):  # every execution has exactly one stored receipt
        assert audit.result.consumption is not None
        ids = [r.run_id for r in audit.receipts]
        assert len(ids) == len(set(ids)) == audit.result.consumption.executions
    reference = [len([r for r in a.receipts if r.kind is RunKind.REFERENCE]) for a in (pooled, unpooled)]
    assert reference[1] - reference[0] == 6
    verdicts = [{p.property: p.verdict for p in a.result.properties} for a in (pooled, unpooled)]
    assert verdicts[0] == verdicts[1]  # the same questions get the same answers
