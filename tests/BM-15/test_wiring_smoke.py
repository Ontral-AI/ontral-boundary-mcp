"""Plumbing smoke test: the composed engine drives every strategy and the confirmer through BM-05's backend.

The backend is BM-05's real ``DockerBackend`` over BM-05's in-process fake docker CLI
(``tests/BM-05/bm05_fakes.backend_cli``, read and reused, never edited), injected through
``compose(backend_factory=...)``. It proves that the composition root's target resolvers (BM-09
``IntegrityTarget``, BM-10 ``ConformanceTarget``), the verified snapshot, the CAS output sink and the
BM-11 confirmation wiring are reachable and well-typed; it proves nothing about results (the fake
runs nothing), so it binds no acceptance case.
"""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path
from typing import Any

from bm15_env import Layout, approve_all

from ontral_boundary.app.compose import compose
from ontral_boundary.contracts.engine import AuditRequest, InspectRequest
from ontral_boundary.contracts.enums import AuditMode, AuditStatus, Property

BM05 = Path(__file__).resolve().parents[1] / "BM-05"
if str(BM05) not in sys.path:
    sys.path.append(str(BM05))


def _factory(config: Any, sink: Any) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    return DockerBackend(config, cli=fakes.backend_cli(), resolution=fakes.recorded_resolution(), sink=sink)


def test_standard_audit_reaches_every_strategy_and_the_confirmer(layout: Layout) -> None:
    composition = compose(layout.settings(docker_search_path=None), backend_factory=_factory)
    engine = composition.engine
    ctx = composition.context()
    try:
        inspected = engine.inspect(InspectRequest(path=str(layout.env_dir())), ctx)
        assert inspected.spec.spec_id is not None
        approve_all(engine, ctx, inspected.spec.spec_id)
        handle = engine.audit_start(
            AuditRequest(environment_id=inspected.environment_id, mode=AuditMode.STANDARD, wait_s=0), ctx
        )
        result = engine.audit_wait(handle.audit_id, 100, ctx)
        while result.status in (AuditStatus.CREATED, AuditStatus.QUEUED, AuditStatus.RUNNING):
            result = engine.audit_wait(handle.audit_id, 100, ctx)
        assert result.status is AuditStatus.COMPLETED, result.status
        assert {p.property for p in result.properties} == set(Property), "all nine properties were planned"
        reasons = " ".join(p.reason or "" for p in result.properties)
        assert "audit target unavailable" not in reasons, reasons
        assert "PASS" not in {p.verdict.value for p in result.properties if p.property is Property.TASK_SOLVABILITY}
        with engine.sessions.open() as store:
            events = [
                json.loads(line) for line in Path(store.log_path(handle.audit_id)).read_text("utf-8").splitlines()
            ]
            receipts = list(store.receipts.query(audit_id=handle.audit_id))
        names = [e["event"] for e in events]
        assert names.count("strategy.run") >= 4, "integrity runs went through the resolved target"
        assert "confirm.handoff" in names, "the confirmer was handed the suspicions"
        assert receipts, "BM-05 receipts were recorded"
    finally:
        engine.close()
    leftovers = list((composition.state_dir / "tmp").glob("bm15snap_*"))
    assert leftovers == [], "snapshots are cleaned up when the engine closes"
