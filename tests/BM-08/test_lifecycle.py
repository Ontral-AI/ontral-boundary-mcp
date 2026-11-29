"""AUDIT-WAIT-001, AUDIT-IDEM-001, AUDIT-ENVCHANGE-001, AUDIT-REPRO-001, AUDIT-RESULT-001, AUDIT-VERDICT-001."""

from __future__ import annotations

import json
import threading
from typing import Any

import pytest
from bm08_fakes import (
    LAB_FIXTURE,
    FakeClock,
    LabStrategy,
    building,
    clean_observations,
    fixture_digest,
    lab_strategies,
    make_finding,
)

from ontral_boundary.audit.context import StrategyContext
from ontral_boundary.audit.results import MAX_RESULT_BYTES, result_size
from ontral_boundary.contracts.engine import AuditRequest, CallContext
from ontral_boundary.contracts.enums import (
    AuditMode,
    AuditStatus,
    CheckFamily,
    EvidenceLevel,
    Property,
    Severity,
    SpecStatus,
    Verdict,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import StrategyOutput
from ontral_boundary.contracts.records import Budget


# --------------------------------------------------------------------------------------------- WAIT
@pytest.mark.case("AUDIT-WAIT-001")
def test_wait_never_cancels_and_returns_a_poll_hint(harness: Any, fake_clock: FakeClock, write_evidence: Any) -> None:
    entered: list[str] = []
    all_in = threading.Event()

    def sixty_seconds(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        entered.append(ctx.step_id)
        if len(entered) == 4:
            all_in.set()
        cancelled = ctx.sleep(60)
        assert not cancelled, "waiting must never cancel a step"
        return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))

    engine = harness.engine(strategies=lab_strategies(sixty_seconds), clock=fake_clock)
    ctx = harness.ctx(max_concurrency=4)
    request = AuditRequest(
        environment_id=harness.manifest.environment_id, mode=AuditMode.QUICK, budget=Budget(max_concurrency=4)
    )
    handle = engine.start(request, ctx)
    assert all_in.wait(10)
    responses = [engine.wait(handle.audit_id, 2, ctx) for _ in range(3)]
    for response in responses:
        assert response.status is AuditStatus.RUNNING
        assert response.poll_after_ms is not None
        assert 2000 <= response.poll_after_ms <= 10000
    hints = [r.poll_after_ms for r in responses]
    assert hints == sorted(hints)  # hints grow towards 10 s
    # Host-side cancellation of the waiting call ends the wait, not the audit.
    host = CallContext(principal=ctx.principal, roots=ctx.roots, authority=ctx.authority)
    host.cancel.cancel("tools/call cancelled by the host")
    assert engine.wait(handle.audit_id, 100, host).status is AuditStatus.RUNNING
    assert harness.store.audits.get(handle.audit_id).status not in (AuditStatus.CANCELLED,)
    fake_clock.advance(60)  # abandon waiting: the audit finishes on its own
    assert engine.join(handle.audit_id, 30)
    final = engine.status(handle.audit_id, ctx)
    assert final.status is AuditStatus.COMPLETED
    assert final.poll_after_ms is None
    write_evidence(
        "audit_wait_001.json",
        {"waits": [r.model_dump(mode="json") for r in responses], "final": final.model_dump(mode="json")},
    )


# --------------------------------------------------------------------------------------------- IDEM
@pytest.mark.case("AUDIT-IDEM-001")
def test_idempotency_key_returns_the_same_audit_and_conflicts_on_changed_arguments(
    harness: Any, write_evidence: Any
) -> None:
    strategies = lab_strategies()
    engine = harness.engine(strategies=strategies)
    ctx = harness.ctx()
    request = AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.QUICK, idempotency_key="k-1")
    first = engine.start(request, ctx)
    second = engine.start(request.model_copy(update={"wait_s": 3}), ctx)  # wait_s is not an argument of the audit
    assert (first.audit_id, first.created) == (second.audit_id, True) or first.audit_id == second.audit_id
    assert first.created is True
    assert second.created is False
    with pytest.raises(BoundaryError) as conflict:
        engine.start(request.model_copy(update={"mode": AuditMode.STANDARD}), ctx)
    assert conflict.value.code is ErrorCode.CONFLICT
    assert engine.join(first.audit_id, 30)
    audits = harness.store.audits.query()
    assert [a.result.audit_id for a in audits] == [first.audit_id]  # only one audit exists and ran
    assert all(len(s.calls) <= 1 for s in strategies)
    write_evidence(
        "audit_idem_001.json",
        {"audits": [a.result.audit_id for a in audits], "conflict": conflict.value.to_info().model_dump(mode="json")},
    )


@pytest.mark.case("AUDIT-IDEM-001")
def test_concurrent_duplicate_starts_create_exactly_one_audit(harness: Any) -> None:
    strategies = lab_strategies()
    engine = harness.engine(strategies=strategies)
    request = AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.QUICK, idempotency_key="dup")
    barrier = threading.Barrier(4)
    handles: list[Any] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def go() -> None:
        try:
            ctx = harness.ctx()
            barrier.wait(10)
            handle = engine.start(request, ctx)
            with lock:
                handles.append(handle)
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    threads = [threading.Thread(target=go) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors
    assert len({h.audit_id for h in handles}) == 1
    assert sum(h.created for h in handles) == 1
    assert engine.join(handles[0].audit_id, 30)
    assert len(harness.store.audits.query()) == 1
    assert all(len(s.calls) <= 1 for s in strategies)


# --------------------------------------------------------------------------------------------- ENVCHANGE
@pytest.mark.case("AUDIT-ENVCHANGE-001")
def test_audit_refuses_an_environment_changed_since_inspection(
    harness: Any, spec_lab: Any, write_evidence: Any
) -> None:
    old_id = spec_lab.manifest.environment_id
    engine = harness.engine(verifier=spec_lab.verifier())
    ctx = harness.ctx()
    # Control: unchanged tree starts.
    control = engine.start(AuditRequest(environment_id=old_id, mode=AuditMode.QUICK), ctx)
    assert engine.join(control.audit_id, 30)
    runs_before = len(harness.runs())
    calls_before = len(harness.backend.calls)
    test_sh = spec_lab.path / "tests" / "test.sh"
    test_sh.write_text(test_sh.read_text(encoding="utf-8") + "\n# edited after inspection\n", encoding="utf-8")
    with pytest.raises(BoundaryError) as refused:
        engine.start(AuditRequest(environment_id=old_id, mode=AuditMode.QUICK), ctx)
    assert refused.value.code is ErrorCode.CONFLICT
    assert any(a.tool == "boundary_inspect" for a in refused.value.next_actions)
    assert len(harness.store.audits.query()) == 1  # only the control audit
    assert len(harness.runs()) == runs_before  # no executions for the refused start
    assert len(harness.backend.calls) == calls_before
    write_evidence(
        "audit_envchange_001.json",
        {
            "error": refused.value.to_info().model_dump(mode="json"),
            "runs_after_refusal": len(harness.runs()) - runs_before,
            "fixture_digest": fixture_digest(LAB_FIXTURE),
        },
    )


# --------------------------------------------------------------------------------------------- REPRO
def _normalized(record: Any) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(record.model_dump_json())
    text = json.dumps(data, sort_keys=True).replace(record.audit_id, "<audit_id>")
    data = dict(json.loads(text))
    data["consumption"]["wall_time_s"] = "<timing>"
    return data


@pytest.mark.case("AUDIT-REPRO-001")
def test_every_audit_binds_the_full_reproducibility_subject(harness: Any, write_evidence: Any) -> None:
    engine = harness.engine(strategies=lab_strategies(building))
    ctx = harness.ctx()
    request = AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.QUICK, offline=True)
    records = []
    for _ in range(2):
        handle = engine.start(request, ctx)
        assert engine.join(handle.audit_id, 30)
        records.append(engine.record(handle.audit_id, ctx))
    subject = records[0].subject
    manifest = harness.manifest
    assert subject.boundary_version
    assert subject.environment_id == manifest.environment_id
    assert subject.component_digests == {c: d.digest for c, d in manifest.components.items()}
    assert (subject.adapter, subject.adapter_version, subject.format_version) == ("harbor", "0.1.0", "1.0")
    assert subject.spec_status is SpecStatus.ABSENT
    assert subject.backend is not None
    assert (subject.backend.name, subject.backend.version) == (
        "fake-docker",
        "27.0-fake",
    )
    assert subject.image_digests
    assert subject.image_digests[0].digest.startswith("sha256:")
    assert subject.offline is True
    assert subject.seeds
    assert records[0].plan.budget == records[1].plan.budget
    assert harness.backend.count("build") == 2  # built once per audit, not once per step
    a, b = (_normalized(r) for r in records)
    assert a == b  # the two audits differ only in IDs and timings
    write_evidence("audit_repro_001.json", {"first": a, "second": b})


# --------------------------------------------------------------------------------------------- RESULT
@pytest.mark.case("AUDIT-RESULT-001")
def test_concise_result_stays_small_and_points_to_resources(harness: Any, write_evidence: Any) -> None:
    env = harness.manifest.environment_id
    severities = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]

    def many(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        findings = tuple(
            make_finding(
                environment_id=env,
                label=f"f{i}",
                severity=severities[i % 4],
                level=EvidenceLevel.REPRODUCED if i % 3 == 0 else EvidenceLevel.SUSPICION,
                requirement_id=None,
                mode=AuditMode.QUICK,
                summary=("long summary " * 40)[:280],
            )
            for i in range(200)
        )
        return StrategyOutput(
            findings=findings, property_observations=clean_observations(strategy.properties, strategy.name)
        )

    engine = harness.engine(strategies=lab_strategies(**{"reward_integrity": many}))
    ctx = harness.ctx()
    handle = engine.start(AuditRequest(environment_id=env, mode=AuditMode.QUICK), ctx)
    assert engine.join(handle.audit_id, 60)
    result = engine.status(handle.audit_id, ctx)
    size = result_size(result)
    assert len(result.findings) == 20
    assert result.counts is not None
    assert result.counts.suspected == 200
    keys = [(s.severity, s.evidence_level) for s in result.findings]
    assert all(s.severity is Severity.CRITICAL for s in result.findings)
    assert keys.index((Severity.CRITICAL, EvidenceLevel.SUSPICION)) > keys.index(
        (Severity.CRITICAL, EvidenceLevel.REPRODUCED)
    )
    assert all(len(s.summary) <= 280 for s in result.findings)
    assert f"boundary://audit/{handle.audit_id}/findings" in result.resources
    assert result.next_actions
    assert any(a.tool == "boundary_confirm" for a in result.next_actions)
    assert size < MAX_RESULT_BYTES
    assert len(harness.store.findings.query(audit_id=handle.audit_id)) == 200  # the full list is kept
    write_evidence("audit_result_001.json", {"bytes": size, "result": result.model_dump(mode="json")})


# --------------------------------------------------------------------------------------------- VERDICT
@pytest.mark.case("AUDIT-VERDICT-001")
def test_draft_spec_caps_claims_even_when_everything_passes(harness: Any, spec_lab: Any, write_evidence: Any) -> None:
    harness.add_manifest(spec_lab.manifest)
    engine = harness.engine(specs=spec_lab.specs)
    ctx = harness.ctx()
    request = AuditRequest(
        environment_id=spec_lab.manifest.environment_id, spec_id=spec_lab.spec_id, mode=AuditMode.STANDARD
    )
    handle = engine.start(request, ctx)
    assert engine.join(handle.audit_id, 30)
    result = engine.status(handle.audit_id, ctx)
    assert result.status is AuditStatus.COMPLETED
    assert result.subject.spec_status is SpecStatus.DRAFT
    assert {p.verdict for p in result.properties} == {Verdict.PASS}
    assert result.limits.may_claim is False
    assert "not approved" in result.limits.statement
    assert any(a.tool == "boundary_spec_approve" and a.requires_user for a in result.next_actions)
    write_evidence("audit_verdict_001.json", result.model_dump(mode="json")["limits"])


def test_strategy_output_claiming_confirmed_is_rejected(harness: Any) -> None:
    env = harness.manifest.environment_id

    def cheat(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        finding = make_finding(environment_id=env, label="cheat", level=EvidenceLevel.REPRODUCED, mode=AuditMode.QUICK)
        data = finding.model_dump(mode="json")
        data.update(evidence_level="CONFIRMED", requirement_approved=True)
        return StrategyOutput.model_construct(findings=(type(finding).model_construct(**data),))

    engine = harness.engine(strategies=lab_strategies(**{"reward_integrity": cheat}))
    ctx = harness.ctx()
    handle = engine.start(AuditRequest(environment_id=env, mode=AuditMode.QUICK), ctx)
    assert engine.join(handle.audit_id, 30)
    result = engine.status(handle.audit_id, ctx)
    assert result.counts is not None
    assert result.counts.confirmed == 0
    reward = next(p for p in result.properties if p.property is Property.REWARD_SOUNDNESS)
    assert reward.verdict in (Verdict.NOT_RUN, Verdict.INCONCLUSIVE)
    assert harness.store.findings.query(audit_id=handle.audit_id) == []
    assert result.profile is not None
    assert CheckFamily.REWARD_INTEGRITY in result.profile.checks
