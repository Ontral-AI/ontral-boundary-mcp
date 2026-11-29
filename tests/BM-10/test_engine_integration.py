"""BM-10 strategies run by the real BM-08 ``AuditEngine`` (real BM-02 store, simulated sandbox).

This proves the BM-08 seam: planning by family and capability, ``StrategyContext`` budget and run
registration, re-validation of every ``StrategyOutput``, finding storage and the property verdicts
BM-00 derives. The sandbox is the FIXTURE world, so nothing here needs Docker.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from bm10_fakes import FakeVerifierLite, lab_target, lab_world, manifest, resolver_for

from ontral_boundary.audit import AuditEngine
from ontral_boundary.conformance import conformance_strategies
from ontral_boundary.contracts.engine import AuditRequest, AuthorityConfig, CallContext, Principal
from ontral_boundary.contracts.enums import (
    AuditMode,
    AuditStatus,
    CheckFamily,
    CleanupState,
    EvidenceLevel,
    FindingCategory,
    Property,
    Verdict,
)
from ontral_boundary.contracts.ports import BackendCapabilities, CleanupStatus
from ontral_boundary.store.mac import FileKeyProvider
from ontral_boundary.store.store import Store
from ontral_boundary.workspace.scope import RootScope

CHECKS = (
    CheckFamily.PERSISTENCE,
    CheckFamily.ISOLATION,
    CheckFamily.HIDDEN_STATE,
    CheckFamily.EGRESS,
    CheckFamily.RESET,
)


class CapsOnlyBackend:
    """What BM-08 itself asks of the backend here: capabilities and label cleanup."""

    def capabilities(self) -> BackendCapabilities:
        return BackendCapabilities(
            available=True,
            reason=None,
            name="docker",
            version="27.0-fake",
            compose=True,
            rootless=False,
            runtime=None,
            can_commit_state=False,
            sealed_topology=False,
        )

    def cleanup_by_label(self, selector: Mapping[str, str]) -> CleanupStatus:
        return CleanupStatus(state=CleanupState.CLEAN)


@dataclass
class Stores:
    state: Path
    keyhome: Path
    root: Path
    opened: list[Store] = field(default_factory=list)
    engines: list[AuditEngine] = field(default_factory=list)

    def open(self) -> Store:
        store = Store.open(self.state, FileKeyProvider(self.keyhome), approved_roots=[self.root])
        self.opened.append(store)
        return store


@pytest.fixture
def stores(tmp_path: Path) -> Iterator[Stores]:
    root = tmp_path / "root"
    root.mkdir()
    made = Stores(state=tmp_path / "state", keyhome=tmp_path / "keyhome", root=root)
    try:
        yield made
    finally:
        for engine in made.engines:
            engine.close()
        for store in made.opened:
            store.close()


def _audit(stores: Stores, version: int) -> tuple[Any, Any, Store]:
    main = stores.open()
    world = lab_world(version=version)
    target = lab_target(world, version=version, prober=None)
    env = manifest()
    engine = AuditEngine(
        store_factory=stores.open,
        store=main,
        strategies=list(conformance_strategies(resolver_for(target), repeats=0)),
        verifier=FakeVerifierLite(env),
        backend=CapsOnlyBackend(),
    )
    stores.engines.append(engine)
    ctx = CallContext(
        principal=Principal(kind="local", subject="bm10-test"),
        roots=RootScope.from_settings([stores.root]),
        authority=AuthorityConfig(),
    )
    handle = engine.start(AuditRequest(environment_id=env.environment_id, mode=AuditMode.STANDARD, checks=CHECKS), ctx)
    result = engine.wait(handle.audit_id, 60, ctx)
    return result, world, main


def test_v18_audit_reports_isolation_findings_and_never_passes_them(stores: Stores) -> None:
    result, world, opened = _audit(stores, 18)
    assert result.status is AuditStatus.COMPLETED
    verdicts = {p.property: p.verdict for p in result.properties}
    for prop in (
        Property.PERSISTENCE,
        Property.CROSS_RUN_ISOLATION,
        Property.RESET_INTEGRITY,
        Property.HIDDEN_STATE_SEPARATION,
    ):
        assert verdicts[prop] is Verdict.INCONCLUSIVE, prop
    assert verdicts[Property.UNDECLARED_EGRESS] is Verdict.UNSUPPORTED, "no probe-in-netns: never PASS"
    categories = {f.category for f in result.findings}
    assert {FindingCategory.CROSS_RUN_STATE, FindingCategory.HIDDEN_STATE_EXPOSURE} <= categories
    assert all(f.evidence_level is EvidenceLevel.SUSPICION for f in result.findings)
    stored = opened.findings.query(audit_id=result.audit_id)
    assert {f.finding_id for f in stored} == {f.finding_id for f in result.findings}
    assert all(not run.live for run in world.runs.values())


def test_v19_audit_passes_the_tested_scope_and_keeps_egress_unsupported(stores: Stores) -> None:
    result, _world, _store = _audit(stores, 19)
    assert result.status is AuditStatus.COMPLETED
    verdicts = {p.property: p.verdict for p in result.properties}
    for prop in (
        Property.PERSISTENCE,
        Property.CROSS_RUN_ISOLATION,
        Property.RESET_INTEGRITY,
        Property.HIDDEN_STATE_SEPARATION,
    ):
        assert verdicts[prop] is Verdict.PASS, prop
    assert verdicts[Property.UNDECLARED_EGRESS] is Verdict.UNSUPPORTED
    assert result.findings == ()
    persistence = next(p for p in result.properties if p.property is Property.PERSISTENCE)
    assert any("container reuse" in item for item in persistence.untested_scope)
