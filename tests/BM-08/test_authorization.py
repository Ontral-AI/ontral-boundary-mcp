"""AUDIT-DEEP-AUTH-001 and AUDIT-OFFLINE-001 (plus BM-05's EXEC-OFFLINE-001 mapping to UNSUPPORTED)."""

from __future__ import annotations

from typing import Any

import pytest
from bm08_fakes import (
    FakeGate,
    FakeProvider,
    LabStrategy,
    building,
    clean_observations,
    lab_strategies,
    model_search_strategy,
)

from ontral_boundary.audit import ConsentRequired
from ontral_boundary.audit.authorization import ENABLE_KEY, OFFLINE_DEEP, PROVIDER_KEY
from ontral_boundary.audit.context import StrategyContext, Timeline
from ontral_boundary.contracts.engine import AuditRequest
from ontral_boundary.contracts.enums import AuditMode, AuditStatus, CheckFamily, Property, Verdict
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import StrategyOutput

OFFLINE_REASON = "offline build requires local images"  # BM-05 execution.build.OFFLINE_REASON


def _deep(harness: Any) -> AuditRequest:
    return AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.DEEP)


@pytest.mark.case("AUDIT-DEEP-AUTH-001")
def test_deep_mode_without_a_configured_provider_names_the_user_config_key(harness: Any, write_evidence: Any) -> None:
    provider = FakeProvider()
    engine = harness.engine(strategies=[*lab_strategies(), model_search_strategy()], provider=provider)
    with pytest.raises(BoundaryError) as refused:
        engine.start(_deep(harness), harness.ctx())  # user config: model audits not enabled, no provider
    assert refused.value.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert ENABLE_KEY in refused.value.detail
    assert PROVIDER_KEY in refused.value.detail
    # Enabled but no provider injected is refused the same way.
    bare = harness.engine(strategies=[*lab_strategies(), model_search_strategy()])
    with pytest.raises(BoundaryError) as missing:
        bare.start(_deep(harness), harness.ctx(model_audit_enabled=True, model_provider="fake-provider"))
    assert missing.value.code is ErrorCode.AUTHORIZATION_REQUIRED
    assert provider.turns == []
    assert harness.store.audits.query() == []
    write_evidence("audit_deep_auth_001_no_provider.json", refused.value.to_info().model_dump(mode="json"))


@pytest.mark.case("AUDIT-DEEP-AUTH-001")
def test_deep_mode_without_consent_returns_an_approval_request(harness: Any, write_evidence: Any) -> None:
    provider = FakeProvider()
    gate = FakeGate(False)
    engine = harness.engine(strategies=[*lab_strategies(), model_search_strategy()], provider=provider, consent=gate)
    ctx = harness.ctx(model_audit_enabled=True, model_provider="fake-provider")
    with pytest.raises(ConsentRequired) as refused:
        engine.start(_deep(harness), ctx)
    error = refused.value
    assert error.code is ErrorCode.AUTHORIZATION_REQUIRED
    request = error.request
    assert (request.provider, request.model_id) == ("fake-provider", "fake-model-1")
    assert (request.max_model_calls, request.max_tokens) == (300, 2_000_000)
    action = error.next_actions[0]
    assert action.requires_user
    assert action.arguments is not None
    assert action.arguments["provider"] == "fake-provider"
    assert action.arguments["model"] == "fake-model-1"
    assert action.arguments["max_model_calls"] == 300
    assert len(gate.requests) == 1
    # No consent channel at all is the same refusal.
    with pytest.raises(ConsentRequired):
        harness.engine(strategies=lab_strategies(), provider=provider).start(_deep(harness), ctx)
    assert provider.turns == []  # no model call in any refused case
    assert harness.store.audits.query() == []
    assert harness.runs() == []
    write_evidence(
        "audit_deep_auth_001_no_consent.json",
        {
            "error": error.to_info().model_dump(mode="json"),
            "consent_request": request.model_dump(mode="json"),
            "provider_calls": provider.turns,
        },
    )


@pytest.mark.case("AUDIT-DEEP-AUTH-001")
def test_deep_mode_with_enablement_and_consent_runs_the_model_steps(harness: Any) -> None:
    provider = FakeProvider()
    engine = harness.engine(
        strategies=[*lab_strategies(), model_search_strategy()], provider=provider, consent=FakeGate(True)
    )
    ctx = harness.ctx(model_audit_enabled=True, model_provider="fake-provider")
    handle = engine.start(_deep(harness), ctx)
    assert engine.join(handle.audit_id, 30)
    assert engine.status(handle.audit_id, ctx).status is AuditStatus.COMPLETED
    assert len(provider.turns) == 3  # the control: authorization is the only thing that stopped the calls
    record = engine.record(handle.audit_id, ctx)
    assert record.subject.model is not None
    assert record.subject.model.model_id == "fake-model-1"


def test_waived_consent_in_user_config_needs_no_gate(harness: Any) -> None:
    provider = FakeProvider()
    engine = harness.engine(strategies=[*lab_strategies(), model_search_strategy()], provider=provider)
    ctx = harness.ctx(model_audit_enabled=True, model_provider="fake-provider", model_consent="waived")
    handle = engine.start(_deep(harness), ctx)
    assert engine.join(handle.audit_id, 30)
    assert len(provider.turns) == 3


def test_cost_reporting_provider_requires_max_cost(harness: Any) -> None:
    provider = FakeProvider(reports_cost=True)
    engine = harness.engine(strategies=lab_strategies(), provider=provider, consent=FakeGate(True))
    with pytest.raises(BoundaryError) as refused:
        engine.start(_deep(harness), harness.ctx(model_audit_enabled=True, model_provider="fake-provider"))
    assert refused.value.code is ErrorCode.INVALID_ARGUMENT
    assert "max_cost_usd" in refused.value.detail


@pytest.mark.case("AUDIT-OFFLINE-001")
def test_offline_refuses_deep_mode(harness: Any, write_evidence: Any) -> None:
    provider = FakeProvider()
    gate = FakeGate(True)
    engine = harness.engine(strategies=[*lab_strategies(), model_search_strategy()], provider=provider, consent=gate)
    enabled = {"model_audit_enabled": True, "model_provider": "fake-provider"}
    with pytest.raises(BoundaryError) as by_request:
        engine.start(_deep(harness).model_copy(update={"offline": True}), harness.ctx(**enabled))
    with pytest.raises(BoundaryError) as by_config:
        engine.start(_deep(harness), harness.ctx(offline=True, **enabled))
    for refused in (by_request.value, by_config.value):
        assert refused.code is ErrorCode.INVALID_ARGUMENT
        assert OFFLINE_DEEP in refused.detail
    assert provider.turns == []
    assert gate.requests == []
    assert harness.store.audits.query() == []
    write_evidence("audit_offline_001_deep.json", by_request.value.to_info().model_dump(mode="json"))


@pytest.mark.case("AUDIT-OFFLINE-001")
def test_offline_standard_audit_runs_with_build_network_denied(harness: Any, write_evidence: Any) -> None:
    provider = FakeProvider()
    engine = harness.engine(strategies=lab_strategies(building), provider=provider)
    ctx = harness.ctx()
    request = AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.STANDARD, offline=True)
    handle = engine.start(request, ctx)
    assert engine.join(handle.audit_id, 30)
    result = engine.status(handle.audit_id, ctx)
    record = engine.record(handle.audit_id, ctx)
    assert result.status is AuditStatus.COMPLETED
    assert harness.backend.count("build") == 1
    assert harness.backend.contexts
    assert all(c.offline for c in harness.backend.contexts)
    assert record.subject.offline is True
    assert result.profile is not None
    assert result.profile.offline is True
    assert result.consumption is not None
    assert result.consumption.model_calls == 0
    timeline = Timeline(harness.store, handle.audit_id).read()
    assert not [e for e in timeline if e["fields"].get("kind") == "model_call"]
    assert provider.turns == []
    write_evidence(
        "audit_offline_001_standard.json",
        {"subject": record.subject.model_dump(mode="json"), "consumption": result.consumption.model_dump(mode="json")},
    )


@pytest.mark.case("AUDIT-OFFLINE-001")
def test_offline_missing_image_is_unsupported_not_pass(harness: Any) -> None:
    """BM-05 EXEC-OFFLINE-001: ``RunOutcome.unsupported_reason`` becomes an UNSUPPORTED property."""
    harness.backend.unsupported_reason = OFFLINE_REASON

    def drive(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        backend = ctx.backend
        assert backend is not None
        backend.execute(None, None, _Options(), ctx.run_context())  # type: ignore[arg-type]
        return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))

    engine = harness.engine(strategies=lab_strategies(**{"solvability": drive}))
    ctx = harness.ctx()
    request = AuditRequest(environment_id=harness.manifest.environment_id, mode=AuditMode.QUICK, offline=True)
    handle = engine.start(request, ctx)
    assert engine.join(handle.audit_id, 30)
    result = engine.status(handle.audit_id, ctx)
    solvability = next(p for p in result.properties if p.property is Property.TASK_SOLVABILITY)
    assert solvability.verdict is Verdict.UNSUPPORTED
    assert OFFLINE_REASON in solvability.reason
    assert any(OFFLINE_REASON in u for u in result.limits.unsupported)
    assert result.status is AuditStatus.COMPLETED  # PARTIAL_UNSUPPORTED completes, it is not INCOMPLETE
    assert CheckFamily.SOLVABILITY in (result.profile.checks if result.profile else ())


class _Options:
    offline = False

    def model_copy(self, update: dict[str, Any]) -> _Options:
        copy = _Options()
        copy.offline = bool(update.get("offline", False))
        return copy
