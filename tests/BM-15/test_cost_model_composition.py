"""Cost model through the composition root (COST_MODEL_DESIGN, BM-15 ``integration_test``). FIXTURE, no Docker.

``compose()`` with BM-05's real ``DockerBackend`` over BM-05's in-process fake docker CLI
(``tests/BM-05/bm05_fakes.backend_cli``, read and reused, never edited), as in
``test_wiring_smoke.py``. A DEMO-001-shaped standard audit of Reservation Lab v18 must show the
three owners' cost controls working together:

* BM-09's ``ReferencePool``: the three integrity strategies (solvability, grader consistency's
  no-commit fallback, determinism) share one set of three reference runs: one producer, two
  consumers of the same run IDs, and no ``grader.reference.*`` or ``determinism.reference.*`` run.
  The strategy phase's reference receipts are the three pooled runs plus the operator baseline.
* BM-11's batch controls: the confirmation phase runs at most one reference control per distinct
  requirement among the handed-off findings.
* BM-08's representative selection: no two members of one ``related_findings`` group are both
  handed off once the first is CONFIRMED and covers the other.
* The audit fits the standard budget (40 executions), with no budget refusal.

This is the design's outcome-independent variant (its assertion 8, plus the budget, pool and
receipt shape of assertions 1 and 4). The fake answers every run alike, so nothing is CONFIRMED
here: this test proves nothing about DEMO-001's confirmed findings or verdicts. A D1-scripted
variant will not be built (orchestrator decision, BM15C6). DEMO-001's DOCKER test
(``tests/system/test_demo.py``, run on real Docker by the orchestrator) is the authority for them.
"""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path
from typing import Any

from bm15_env import Layout, approve_all, write_evidence

from ontral_boundary.app.compose import compose
from ontral_boundary.contracts.engine import AuditRequest, InspectRequest
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, AuditMode, AuditStatus

BM05 = Path(__file__).resolve().parents[1] / "BM-05"
if str(BM05) not in sys.path:
    sys.path.append(str(BM05))
STANDARD_EXECUTIONS = 40
POOLED_STRATEGIES = {"grader_consistency.grader_repeats", "determinism.reference_repeats"}


def _factory(config: Any, sink: Any) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    return DockerBackend(config, cli=fakes.backend_cli(), resolution=fakes.recorded_resolution(), sink=sink)


def _fields(event: dict[str, Any]) -> dict[str, Any]:
    fields = event.get("fields")
    return fields if isinstance(fields, dict) else {}


def _named(events: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    return [_fields(e) for e in events if e.get("event") == name]


def _audited(layout: Layout) -> tuple[Any, list[dict[str, Any]], list[dict[str, Any]], dict[str, Any], list[str]]:
    """One standard audit: its result, timeline, receipts, findings and strategy run-record labels."""
    composition = compose(layout.settings(docker_search_path=None), backend_factory=_factory)
    engine, ctx = composition.engine, composition.context()
    try:
        inspected = engine.inspect(InspectRequest(path=str(layout.env_dir())), ctx)
        assert inspected.spec.spec_id is not None
        approve_all(engine, ctx, inspected.spec.spec_id)
        handle = engine.audit_start(
            AuditRequest(environment_id=inspected.environment_id, mode=AuditMode.STANDARD, wait_s=0), ctx
        )
        result = engine.audit_wait(handle.audit_id, 100, ctx)
        while result.status not in TERMINAL_AUDIT_STATUSES:
            result = engine.audit_wait(handle.audit_id, 100, ctx)
        with engine.sessions.open() as store:
            events = [
                json.loads(line) for line in Path(store.log_path(handle.audit_id)).read_text("utf-8").splitlines()
            ]
            receipts = [r.model_dump(mode="json") for r in store.receipts.query(audit_id=handle.audit_id)]
            findings = {f.finding_id: f.model_dump(mode="json") for f in store.findings.query(audit_id=handle.audit_id)}
            labels = [
                str(json.loads(store.cas.read(digest)).get("label"))
                for digest in (_fields(e).get("record") for e in events if e.get("event") == "strategy.run")
                if isinstance(digest, str) and store.cas.exists(digest)
            ]
    finally:
        engine.close()
    return result, events, receipts, findings, labels


def test_a_standard_audit_shares_reference_runs_batches_controls_and_fits_the_budget(
    layout: Layout, evidence_dir: Path | None, record_property: Any
) -> None:
    result, events, receipts, findings, labels = _audited(layout)
    # BM15C8 section 5: the actual count is recorded (a design estimate is not evidence).
    executions = result.consumption.executions if result.consumption is not None else None
    record_property("demo001_standard_executions", executions)
    write_evidence(
        evidence_dir,
        "demo001_execution_budget.json",
        {
            "note": "FIXTURE: BM-05's fake docker CLI answers every run alike; nothing is CONFIRMED here",
            "max_executions": STANDARD_EXECUTIONS,
            "executions": executions,
            "receipts": len(receipts),
            "handoffs": len(_named(events, "confirm.handoff")),
            "status": result.status.value,
        },
    )

    # The standard budget (BM-08's ledger): at most 40 executions, each with its receipt, no refusal.
    assert result.status is AuditStatus.COMPLETED, result.status
    (plan,) = _named(events, "audit.plan")
    assert plan["max_executions"] == STANDARD_EXECUTIONS
    consumption = result.consumption
    assert consumption is not None, "a completed audit reports its consumption"
    assert consumption.executions <= STANDARD_EXECUTIONS, consumption
    assert consumption.executions == len(receipts), "every execution left its receipt"
    refusals = {"budget.refused", "confirm.budget_exhausted"} & {str(e.get("event")) for e in events}
    assert not refusals, refusals

    # BM-09's reference pool: one producer's three runs, consumed by grader consistency and determinism.
    pool = _named(events, "strategy.reference_pool")
    produced = [p for p in pool if p.get("role") == "producer" and p.get("state") == "done"]
    assert len(produced) == 1, pool
    pooled = set(str(produced[0]["run_ids"]).split(","))
    assert len(pooled) == 3, pooled
    consumers = {p["step_id"]: set(str(p["run_ids"]).split(",")) for p in pool if p.get("role") == "consumer"}
    assert set(consumers) == POOLED_STRATEGIES, consumers
    assert all(runs == pooled for runs in consumers.values()), "the consumers judged the producer's runs"
    assert len([label for label in labels if label.startswith("reference.")]) == 3, labels
    assert not [label for label in labels if label.startswith(("grader.reference.", "determinism.reference."))]
    strategy_references = {
        r["run_id"] for r in receipts if r["kind"] == "reference" and ".confirm." not in str(r["run_id"])
    }
    assert pooled <= strategy_references, "the pooled runs are the strategy phase's reference runs"
    assert len(strategy_references) == len(pooled) + 1, "plus the operator baseline only"

    # BM-11's batch controls: one reference control per distinct requirement handed off, at most.
    handed = [str(h["finding_id"]) for h in _named(events, "confirm.handoff")]
    assert handed, "the confirmer was handed suspicions"
    assert len(handed) == len(set(handed)), "no finding is handed off twice"
    requirements = {findings[f].get("requirement_id") for f in handed}
    control_references = [r for r in receipts if r["kind"] == "reference" and ".confirm." in str(r["run_id"])]
    assert 1 <= len(control_references) <= len(requirements), (control_references, requirements)

    # BM-08's representative selection: a CONFIRMED representative covers its related findings.
    outcome = {str(r["finding_id"]): str(r.get("outcome")) for r in _named(events, "confirm.result")}
    for first in handed:
        if outcome.get(first) != "CONFIRMED":
            continue
        covered = set(findings[first].get("related_findings") or ())
        assert not [other for other in handed if other in covered and handed.index(other) > handed.index(first)]
