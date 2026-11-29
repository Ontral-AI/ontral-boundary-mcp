"""CONTRACT-FAKE-001: FakeEngine satisfies EngineAPI and returns schema-valid results."""

from __future__ import annotations

import inspect
import json
import subprocess
from pathlib import Path, PurePath
from typing import Any

import pytest
from bm00_children import child_python
from jsonschema import Draft202012Validator, FormatChecker

from ontral_boundary.contracts.engine import (
    ENGINE_METHODS,
    TOOL_MODELS,
    AuditRequest,
    AuthorityConfig,
    CallContext,
    CancelRequest,
    ConfirmRequest,
    DiffRequest,
    EngineAPI,
    EvidenceRequest,
    GetRequest,
    InspectRequest,
    Principal,
    SpecApproveRequest,
    SpecDraftRequest,
    SpecValidateRequest,
    StatusRequest,
    VerifyRequest,
    confirm_result_from,
    to_tool_payload,
)
from ontral_boundary.contracts.enums import AuditKind, AuditStatus, Surface
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, wrap_exception
from ontral_boundary.contracts.fakes import (
    FAKE_AUDIT_ID,
    FAKE_ENVIRONMENT_ID,
    FAKE_SPEC_ID,
    FakeEngine,
    canned_audit_completed,
    canned_audit_running,
    fake_approval,
)

REPO = Path(__file__).resolve().parents[2]
SCHEMAS = REPO / "schemas" / "tools"


class _Roots:
    @property
    def roots(self) -> tuple[PurePath, ...]:
        return (PurePath("/work"),)


def _ctx() -> CallContext:
    return CallContext(
        principal=Principal(kind="local", subject="tester"),
        roots=_Roots(),
        authority=AuthorityConfig(),
        surface=Surface.MCP,
    )


def _validator(tool: str) -> Draft202012Validator:
    schema = json.loads((SCHEMAS / f"{tool}.output.schema.json").read_text(encoding="utf-8"))
    return Draft202012Validator(schema, format_checker=FormatChecker())


def _assert_valid(tool: str, payload: dict[str, Any], log: list[dict[str, Any]]) -> None:
    errors = [e.message for e in _validator(tool).iter_errors(payload)]
    log.append({"tool": tool, "branch": "error" if "error" in payload else "success", "errors": errors})
    assert errors == [], f"{tool}: {errors}"


@pytest.mark.case("CONTRACT-FAKE-001")
def test_fake_engine_satisfies_the_protocol_structurally() -> None:
    engine: EngineAPI = FakeEngine()  # mypy checks structural conformance of this assignment
    assert isinstance(engine, EngineAPI)
    protocol_methods = {
        name for name, _ in inspect.getmembers(EngineAPI, inspect.isfunction) if not name.startswith("_")
    }
    assert protocol_methods == set(ENGINE_METHODS)
    for name in ENGINE_METHODS:
        fake_sig = inspect.signature(getattr(FakeEngine, name))
        proto_sig = inspect.signature(getattr(EngineAPI, name))
        assert list(fake_sig.parameters) == list(proto_sig.parameters), name
    assert FakeEngine.IS_TEST_DOUBLE is True


@pytest.mark.case("CONTRACT-FAKE-001")
def test_scripted_running_completed_and_error_results_are_schema_valid(write_evidence: Any) -> None:
    log: list[dict[str, Any]] = []
    engine = FakeEngine()
    engine.script(
        "audit_result",
        canned_audit_running(),
        canned_audit_completed(),
        BoundaryError(ErrorCode.HANDLE_EXPIRED, "retention lapsed"),
    )
    ctx = _ctx()
    handle = engine.audit_start(AuditRequest(environment_id=FAKE_ENVIRONMENT_ID), ctx)
    first = engine.audit_wait(handle.audit_id, 25, ctx)
    second = engine.audit_status(handle.audit_id, ctx)
    assert first.status is AuditStatus.RUNNING
    assert first.poll_after_ms is not None
    assert second.status is AuditStatus.COMPLETED
    _assert_valid("boundary_audit", to_tool_payload(first), log)
    _assert_valid("boundary_status", to_tool_payload(second), log)
    with pytest.raises(BoundaryError) as excinfo:
        engine.audit_status(handle.audit_id, ctx)
    _assert_valid("boundary_status", to_tool_payload(excinfo.value), log)
    # The last scripted response repeats.
    with pytest.raises(BoundaryError):
        engine.audit_wait(handle.audit_id, 1, ctx)
    assert [c.method for c in engine.calls] == [
        "audit_start",
        "audit_wait",
        "audit_status",
        "audit_status",
        "audit_wait",
    ]
    assert {c.surface for c in engine.calls} == {"mcp"}
    write_evidence("fake_001_running_completed_error.json", log)


@pytest.mark.case("CONTRACT-FAKE-001")
def test_every_default_result_and_every_error_code_validates_against_its_tool_schema(write_evidence: Any) -> None:
    log: list[dict[str, Any]] = []
    engine = FakeEngine()
    ctx = _ctx()
    outcomes = {
        "boundary_inspect": engine.inspect(InspectRequest(path="."), ctx),
        "boundary_spec_draft": engine.spec_draft(SpecDraftRequest(environment_id=FAKE_ENVIRONMENT_ID), ctx),
        "boundary_spec_validate": engine.spec_validate(SpecValidateRequest(environment_id=FAKE_ENVIRONMENT_ID), ctx),
        "boundary_spec_approve": engine.spec_approve(fake_approval(), ctx),
        "boundary_audit": engine.audit_wait(FAKE_AUDIT_ID, 0, ctx),
        "boundary_status": engine.audit_status(FAKE_AUDIT_ID, ctx),
        "boundary_cancel": engine.cancel(FAKE_AUDIT_ID, "stop", ctx),
        "boundary_diff": engine.diff(
            DiffRequest.model_validate({"base": {"environment_id": FAKE_ENVIRONMENT_ID}}), ctx
        ),
        "boundary_evidence": engine.evidence_build(EvidenceRequest(audit_id=FAKE_AUDIT_ID), ctx),
        "boundary_verify": engine.verify(VerifyRequest(packet_id="evp_1a2b3c4d5e6f7a8b"), ctx),
        "boundary_get": engine.get(GetRequest(id=FAKE_AUDIT_ID), ctx),
    }
    confirm_handle = engine.confirm_start(ConfirmRequest(finding_id="fnd_01JABCDEFGHJKMNPQRSTVWXYZ1"), ctx)
    assert confirm_handle.kind is AuditKind.CONFIRMATION
    confirmation = canned_audit_running().model_copy(update={"kind": AuditKind.CONFIRMATION})
    outcomes["boundary_confirm"] = confirm_result_from(confirmation)
    assert set(outcomes) == set(TOOL_MODELS)
    for tool, result in outcomes.items():
        assert isinstance(result, TOOL_MODELS[tool][1]), tool
        _assert_valid(tool, to_tool_payload(result), log)
        for code in ErrorCode:
            _assert_valid(tool, to_tool_payload(BoundaryError(code, "scripted failure")), log)
        _assert_valid(tool, to_tool_payload(wrap_exception(RuntimeError("unexpected"))), log)
    approval_request = engine.spec_approval_request(FAKE_SPEC_ID, None, ctx)
    assert approval_request.binding_digest.startswith("sha256:")
    assert engine.read_resource(f"boundary://audit/{FAKE_AUDIT_ID}", ctx).mime_type == "application/json"
    write_evidence("fake_001_all_tools.json", log)


@pytest.mark.case("CONTRACT-FAKE-001")
def test_scripted_unexpected_exception_is_raised_as_is_for_surfaces_to_wrap() -> None:
    engine = FakeEngine(script={"inspect": [ValueError("boom")]})
    with pytest.raises(ValueError, match="boom"):
        engine.inspect(InspectRequest(path="."), _ctx())
    wrapped = wrap_exception(ValueError("boom"))
    assert "boom" not in json.dumps(to_tool_payload(wrapped))


def test_fake_engine_type_checks_requests_and_scripts() -> None:
    engine = FakeEngine()
    with pytest.raises(TypeError):
        engine.inspect(SpecDraftRequest(environment_id=FAKE_ENVIRONMENT_ID), _ctx())  # type: ignore[arg-type]
    engine.script("cancel", canned_audit_completed())
    with pytest.raises(TypeError, match="must be CancelResult"):
        engine.cancel(FAKE_AUDIT_ID, None, _ctx())
    with pytest.raises(KeyError):
        engine.script("explode", canned_audit_completed())
    with pytest.raises(ValueError, match="at least one"):
        engine.script("inspect")
    for unused in (StatusRequest, CancelRequest, SpecApproveRequest):
        assert unused.model_config["extra"] == "forbid"


@pytest.mark.case("CONTRACT-FAKE-001")
def test_fake_engine_refuses_to_exist_outside_pytest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    with pytest.raises(RuntimeError, match="test double"):
        FakeEngine()


@pytest.mark.case("CONTRACT-FAKE-001")
def test_contracts_package_never_imports_the_fake() -> None:
    code = (
        "import sys, ontral_boundary.contracts as c\n"
        "import ontral_boundary.contracts.engine, ontral_boundary.contracts.ports\n"
        "import ontral_boundary.contracts.verdicts, ontral_boundary.contracts.redaction\n"
        "import ontral_boundary.contracts.schemagen\n"
        "print('ontral_boundary.contracts.fakes' in sys.modules)"
    )
    out = subprocess.run([*child_python(), "-c", code], capture_output=True, text=True, timeout=120, check=True)
    assert out.stdout.strip() == "False"
