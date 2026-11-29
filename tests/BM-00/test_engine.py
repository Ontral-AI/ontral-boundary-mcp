"""EngineAPI request models, CallContext and CONTRACT-EXTRA-001 (unknown request fields)."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path, PurePath
from typing import Any, TypeVar

import pytest
from jsonschema import Draft202012Validator
from pydantic import BaseModel, ValidationError

from ontral_boundary.contracts.engine import (
    TOOL_MODELS,
    AuditRequest,
    AuthorityConfig,
    CallContext,
    CancelToken,
    ConfirmRequest,
    DiffRequest,
    EngineAPI,
    HumanApproval,
    Principal,
    RootScopeRef,
    VerifyRequest,
    VerifyResult,
    confirm_result_from,
    parse_tool_arguments,
    to_tool_payload,
)
from ontral_boundary.contracts.enums import AuditKind, AuditStatus, ConfirmationOutcome, Surface
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.fakes import FakeEngine, canned_audit_completed, canned_audit_running
from ontral_boundary.contracts.records import ConfirmationSummary, Reproductions

REPO = Path(__file__).resolve().parents[2]
ENV = "env_3f9c0a11b2c4d5e6"
AUTHORITY_WORDS = {
    "authority",
    "approved_roots",
    "roots",
    "root",
    "extra_roots",
    "allow_broad_root",
    "network",
    "build_network",
    "approval",
    "approved",
    "approval_state",
    "channels",
    "budget_ceiling",
    "ceiling",
    "model_audit_enabled",
    "model_audit",
    "consent",
    "principal",
    "scope",
    "confirmation_threshold",
    "evidence_level",
}


class _Roots:
    @property
    def roots(self) -> tuple[PurePath, ...]:
        return (PurePath("/work/envs"),)


def _ctx(surface: Surface = Surface.TEST) -> CallContext:
    return CallContext(
        principal=Principal(kind="local", subject="tester"),
        roots=_Roots(),
        authority=AuthorityConfig(),
        surface=surface,
    )


def _dispatch(engine: EngineAPI, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Minimal surface: validate first, then call the engine; errors become payloads."""
    try:
        request = parse_tool_arguments(tool, arguments)
        assert isinstance(request, AuditRequest)
        handle = engine.audit_start(request, _ctx())
        return to_tool_payload(engine.audit_wait(handle.audit_id, request.wait_s, _ctx()))
    except BoundaryError as err:
        return to_tool_payload(err)


@pytest.mark.case("CONTRACT-EXTRA-001")
def test_audit_request_with_authority_fields_is_rejected_before_the_engine(write_evidence: Any) -> None:
    engine = FakeEngine()
    payload = _dispatch(engine, "boundary_audit", {"environment_id": ENV, "approved_roots": ["/"], "network": "allow"})
    assert engine.calls == [], "an invalid request reached the engine"
    error = payload["error"]
    assert error["code"] == "INVALID_ARGUMENT"
    assert "approved_roots" in error["message"]
    assert "network" in error["message"]
    assert set(error["fields"]) == {"approved_roots", "network"}
    schema = json.loads((REPO / "schemas/tools/boundary_audit.output.schema.json").read_text(encoding="utf-8"))
    assert Draft202012Validator(schema).is_valid(payload)
    write_evidence("extra_001_error_payload.json", payload)


@pytest.mark.case("CONTRACT-EXTRA-001")
def test_valid_audit_request_does_reach_the_engine() -> None:
    engine = FakeEngine()
    payload = _dispatch(engine, "boundary_audit", {"environment_id": ENV})
    assert "error" not in payload
    assert [c.method for c in engine.calls] == ["audit_start", "audit_wait"]


@pytest.mark.case("CONTRACT-EXTRA-001")
@pytest.mark.parametrize("tool", sorted(TOOL_MODELS))
def test_every_tool_input_rejects_unknown_fields(tool: str) -> None:
    with pytest.raises(BoundaryError) as excinfo:
        parse_tool_arguments(tool, {"authority": "admin", "approved_roots": ["/"]})
    assert excinfo.value.code is ErrorCode.INVALID_ARGUMENT
    assert "approved_roots" in excinfo.value.fields
    assert "authority" in excinfo.value.fields


def _field_names(model: type[BaseModel], seen: set[type[BaseModel]] | None = None) -> set[str]:
    seen = seen if seen is not None else set()
    if model in seen:
        return set()
    seen.add(model)
    names: set[str] = set()
    for name, info in model.model_fields.items():
        names.add(info.alias or name)
        for sub in _models_in(info.annotation):
            names |= _field_names(sub, seen)
    return names


def _models_in(annotation: Any) -> list[type[BaseModel]]:
    found: list[type[BaseModel]] = []
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        found.append(annotation)
    for arg in getattr(annotation, "__args__", ()) or ():
        found.extend(_models_in(arg))
    return found


@pytest.mark.case("CONTRACT-EXTRA-001")
@pytest.mark.parametrize("tool", sorted(TOOL_MODELS))
def test_no_request_model_carries_an_authority_field(tool: str) -> None:
    request_model = TOOL_MODELS[tool][0]
    assert _field_names(request_model).isdisjoint(AUTHORITY_WORDS)
    assert "extra" in request_model.model_config
    assert request_model.model_config["extra"] == "forbid"


def test_authority_lives_only_in_the_call_context() -> None:
    ctx = _ctx()
    assert isinstance(ctx.roots, RootScopeRef)
    with pytest.raises(AttributeError):
        ctx.authority = AuthorityConfig(model_audit_enabled=True)  # type: ignore[misc]
    assert not AuthorityConfig().model_audit_enabled
    assert AuthorityConfig().offline is False
    with pytest.raises(ValidationError):
        AuthorityConfig.model_validate({"approval_channels": ["model"]})


def test_cross_field_rules_on_requests() -> None:
    with pytest.raises(ValidationError, match="exactly one"):
        ConfirmRequest.model_validate({})
    with pytest.raises(ValidationError, match="exactly one"):
        ConfirmRequest.model_validate({"finding_id": "fnd_01JABCDEFGHJKMNPQRSTVWXYZ1", "witness_path": "w.json"})
    ConfirmRequest.model_validate({"witness_path": "w.json"})
    with pytest.raises(ValidationError, match="exactly one"):
        VerifyRequest.model_validate({})
    with pytest.raises(ValidationError, match="exactly one"):
        DiffRequest.model_validate({"base": {}})
    with pytest.raises(ValidationError, match="at most one"):
        DiffRequest.model_validate({"base": {"environment_id": ENV}, "target_path": "x", "target_environment_id": ENV})
    with pytest.raises(ValidationError, match="repeat"):
        AuditRequest.model_validate({"environment_id": ENV, "checks": ["solvability", "solvability"]})
    with pytest.raises(ValidationError):
        AuditRequest.model_validate({"environment_id": ENV, "wait_s": 111})
    with pytest.raises(ValidationError):
        AuditRequest.model_validate({"environment_id": ENV, "idempotency_key": "x" * 129})
    with pytest.raises(BoundaryError) as excinfo:
        parse_tool_arguments("boundary_unknown", {})
    assert excinfo.value.code is ErrorCode.NOT_FOUND


def test_human_approval_comes_only_from_human_channels() -> None:
    base: dict[str, Any] = {
        "spec_id": "spec_8a1d22c3b4e5f607",
        "binding_digest": "sha256:" + "a" * 64,
        "decision": "approve",
        "approved_requirement_ids": ["R1"],
        "channel": "cli_tty",
        "principal": {"kind": "local", "subject": "alice"},
        "decided_at": "2026-10-07T10:00:00Z",
    }
    HumanApproval.model_validate(base)
    for channel in ("model", "agent", "repository"):
        with pytest.raises(ValidationError):
            HumanApproval.model_validate({**base, "channel": channel})
    with pytest.raises(ValidationError, match="names the requirements"):
        HumanApproval.model_validate({**base, "approved_requirement_ids": []})
    with pytest.raises(ValidationError, match="remote principals"):
        Principal.model_validate({"kind": "remote", "subject": "sub-1"})


def _state(token: CancelToken) -> tuple[bool, str | None]:
    return token.cancelled, token.reason


def test_cancel_token_is_idempotent_and_bounded() -> None:
    token = CancelToken()
    assert _state(token) == (False, None)
    assert token.wait(0.01) is False
    token.raise_if_cancelled()
    token.cancel("user")
    token.cancel("second reason ignored")
    assert _state(token) == (True, "user")
    with pytest.raises(BoundaryError) as excinfo:
        token.raise_if_cancelled()
    assert excinfo.value.code is ErrorCode.AUDIT_CANCELLED
    other = CancelToken()
    threading.Timer(0.05, other.cancel).start()
    assert other.wait(5.0) is True


def test_call_context_deadline() -> None:
    assert _ctx().remaining_s() is None
    ctx = CallContext(
        principal=Principal(kind="local", subject="t"),
        roots=_Roots(),
        authority=AuthorityConfig(),
        deadline=time.monotonic() - 1,
    )
    assert ctx.remaining_s() == 0.0


def test_verify_result_never_verifies_without_evidence() -> None:
    with pytest.raises(ValidationError, match="at least one passing check"):
        VerifyResult.model_validate(
            {
                "verified": True,
                "checks": [{"check": "x", "result": "NOT_CHECKED"}],
                "signature": "ABSENT",
                "next_actions": [],
            }
        )
    with pytest.raises(ValidationError, match="at least one passing check"):
        VerifyResult.model_validate(
            {
                "verified": True,
                "checks": [{"check": "a", "result": "PASS"}, {"check": "b", "result": "FAIL"}],
                "signature": "ABSENT",
                "next_actions": [],
            }
        )
    with pytest.raises(ValidationError, match="invalid signature"):
        VerifyResult.model_validate(
            {"verified": True, "checks": [{"check": "a", "result": "PASS"}], "signature": "INVALID", "next_actions": []}
        )


def test_confirm_result_mapping() -> None:
    running = canned_audit_running().model_copy(update={"kind": AuditKind.CONFIRMATION})
    mapped = confirm_result_from(_revalidate(running))
    assert mapped.status is AuditStatus.RUNNING
    assert mapped.poll_after_ms == 2000
    assert mapped.outcome is None
    done = canned_audit_completed().model_copy(
        update={
            "kind": AuditKind.CONFIRMATION,
            "confirmation": ConfirmationSummary(
                confirmation_id="cnf_01",
                outcome=ConfirmationOutcome.CONFIRMED,
                reproductions=Reproductions(attempted=3, reproduced=3),
            ),
        }
    )
    confirmed = confirm_result_from(_revalidate(done))
    assert confirmed.outcome is ConfirmationOutcome.CONFIRMED
    assert confirmed.status is AuditStatus.COMPLETED
    with pytest.raises(BoundaryError):
        confirm_result_from(canned_audit_completed())


_R = TypeVar("_R", bound=BaseModel)


def _revalidate(result: _R) -> _R:
    """Re-validate a ``model_copy`` (which skips validation) as if it were fresh input."""
    return type(result).model_validate(result.model_dump(mode="json"))
