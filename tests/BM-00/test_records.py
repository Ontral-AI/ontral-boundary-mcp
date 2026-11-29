"""Unit tests for record invariants, deterministic serialization and the closed-model rule."""

from __future__ import annotations

import copy
import inspect
import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, TypeVar

import pytest
from pydantic import BaseModel, ValidationError

from ontral_boundary.contracts import errors, records
from ontral_boundary.contracts._base import FrozenModel
from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.records import (
    AuditResult,
    BoundaryDiff,
    Budget,
    ConfirmationRecord,
    Consumption,
    EvidencePacket,
    ExecutionReceipt,
    Finding,
    LogRecord,
    PropertyResult,
    RecipeStep,
    Reproductions,
    RewardObservation,
    UserConfig,
    Witness,
)

EXAMPLES = Path(__file__).resolve().parent / "examples"


def _load(rel: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((EXAMPLES / rel).read_text(encoding="utf-8"))
    return data


_M = TypeVar("_M", bound=BaseModel)


def _v(model: type[_M], **fields: Any) -> _M:
    """Validate keyword fields as plain input data (strings for enums, like JSON callers)."""
    return model.model_validate(fields)


def _finding(**changes: Any) -> dict[str, Any]:
    data = _load("records/finding.json")
    data.update(changes)
    return data


def _all_models() -> list[type[BaseModel]]:
    models = []
    for module in (records, errors):
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if issubclass(obj, BaseModel) and obj.__module__ == module.__name__:
                models.append(obj)
    return models


@pytest.mark.parametrize("model", _all_models(), ids=lambda m: m.__name__)
def test_every_record_is_frozen_and_closed(model: type[BaseModel]) -> None:
    assert issubclass(model, FrozenModel)
    assert model.model_config.get("extra") == "forbid"
    assert model.model_config.get("frozen") is True


def test_unknown_fields_are_rejected_and_records_are_immutable() -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        Finding.model_validate(_finding(authority="admin"))
    finding = Finding.model_validate(_finding())
    with pytest.raises(ValidationError):
        finding.severity = "LOW"  # type: ignore[misc,assignment]


def test_confirmed_finding_requires_full_reproduction_and_approved_requirement() -> None:
    Finding.model_validate(_finding())
    with pytest.raises(ValidationError, match="every attempted fresh reproduction"):
        Finding.model_validate(_finding(reproductions={"attempted": 3, "reproduced": 2}))
    with pytest.raises(ValidationError, match="every attempted fresh reproduction"):
        Finding.model_validate({k: v for k, v in _finding().items() if k != "reproductions"})
    with pytest.raises(ValidationError, match="approved requirement"):
        Finding.model_validate(_finding(requirement_approved=False))
    with pytest.raises(ValidationError, match="only CONFIRMED findings carry a witness"):
        Finding.model_validate(_finding(evidence_level="SUSPICION"))


def test_model_episode_findings_stay_at_suspicion_without_a_recipe() -> None:
    model = {"provider": "openai_compatible", "model_id": "local-model"}
    base = {k: v for k, v in _finding().items() if k not in ("recipe", "witness_id")}
    base["provenance"] = {"source": "model_episode", "model": model}
    Finding.model_validate({**base, "evidence_level": "SUSPICION", "reproductions": None})
    with pytest.raises(ValidationError, match="deterministic recipe"):
        Finding.model_validate(
            {**base, "evidence_level": "REPRODUCED", "reproductions": {"attempted": 1, "reproduced": 1}}
        )
    with pytest.raises(ValidationError, match="record the model identity"):
        Finding.model_validate({**base, "provenance": {"source": "model_episode"}, "evidence_level": "SUSPICION"})


def test_property_result_verdict_and_level_agree() -> None:
    _v(PropertyResult, property="UNDECLARED_EGRESS", verdict="PASS", evidence_level="OBSERVATION", reason="ok")
    for level in ("SUSPICION", "REPRODUCED", "CONFIRMED"):
        with pytest.raises(ValidationError, match="PASS property"):
            _v(PropertyResult, property="UNDECLARED_EGRESS", verdict="PASS", evidence_level=level, reason="x")
    with pytest.raises(ValidationError, match="FAIL requires CONFIRMED"):
        _v(PropertyResult, property="REWARD_SOUNDNESS", verdict="FAIL", evidence_level="SUSPICION", reason="x")
    with pytest.raises(ValidationError, match="safe"):
        _v(PropertyResult, property="REWARD_SOUNDNESS", verdict="UNKNOWN", reason="looks safe to me")


@pytest.mark.case("CONTRACT-STATEMENT-001")
@pytest.mark.parametrize(
    "text",
    [
        "looks \u017fafe to me",  # long s (U+017F); NFKC and re.IGNORECASE fold it to "s"
        "\uff33\uff21\uff26\uff25",  # fullwidth SAFE
        "SAFE.",
    ],
)
def test_statement_validator_rejects_compatibility_forms_of_the_word(text: str) -> None:
    """R-4: homoglyph and compatibility forms of the word are rejected, not only ASCII."""
    with pytest.raises(ValidationError, match="safe"):
        _v(PropertyResult, property="REWARD_SOUNDNESS", verdict="UNKNOWN", reason=text)
    _v(PropertyResult, property="REWARD_SOUNDNESS", verdict="UNKNOWN", reason="unsafe-looking names are fine")


def test_consumption_never_fabricates_a_cost() -> None:
    _v(Consumption, wall_time_s=0, executions=1)
    _v(Consumption, wall_time_s=5, executions=1, model_calls=3, tokens=10, cost_status="UNKNOWN")
    _v(Consumption, wall_time_s=5, executions=1, model_calls=3, cost_usd="0.42", cost_status="MEASURED")
    with pytest.raises(ValidationError, match="requires cost_usd"):
        _v(Consumption, wall_time_s=5, executions=1, cost_status="ESTIMATED")
    with pytest.raises(ValidationError, match="must not carry"):
        _v(Consumption, wall_time_s=5, executions=1, cost_usd="1.00", cost_status="NONE")
    with pytest.raises(ValidationError, match="cannot be NONE"):
        _v(Consumption, wall_time_s=5, executions=1, model_calls=2)
    with pytest.raises(ValidationError):
        Consumption.model_validate({"wall_time_s": 1, "executions": 1, "cost_usd": 0.42, "cost_status": "MEASURED"})


def test_budget_decimals_are_strings_within_range() -> None:
    assert _v(Budget, cpus_per_execution="1.5", max_cost_usd="5.00").cpus_per_execution == "1.5"
    for bad in ("0.05", "65", "-1"):
        with pytest.raises(ValidationError):
            _v(Budget, cpus_per_execution=bad)
    with pytest.raises(ValidationError):
        Budget.model_validate({"cpus_per_execution": 1.5})
    with pytest.raises(ValidationError):
        _v(Budget, wall_time_s=5)


def test_reproductions_and_recipe_steps() -> None:
    with pytest.raises(ValidationError, match="cannot exceed"):
        _v(Reproductions, attempted=1, reproduced=2)
    with pytest.raises(ValidationError, match="argv"):
        _v(RecipeStep, phase="agent", kind="exec")
    with pytest.raises(ValidationError, match="need a path"):
        _v(RecipeStep, phase="agent", kind="delete_file")
    with pytest.raises(ValidationError, match="exactly one of content_inline or content_digest"):
        _v(RecipeStep, phase="agent", kind="write_file", path="/a")
    with pytest.raises(ValidationError):
        _v(RecipeStep, phase="agent", kind="write_file", path="/a", content_inline="x" * 4097)
    _v(RecipeStep, phase="agent", kind="write_file", path="/a", content_digest="sha256:" + "0" * 64)


def test_audit_result_running_and_terminal_shapes() -> None:
    completed = _load("tools/boundary_audit.output.completed.json")
    AuditResult.model_validate(completed)
    running = {k: completed[k] for k in ("audit_id", "subject", "limits", "next_actions")}
    running["status"] = "RUNNING"
    with pytest.raises(ValidationError, match="poll_after_ms"):
        AuditResult.model_validate(running)
    AuditResult.model_validate({**running, "poll_after_ms": 2000})
    with pytest.raises(ValidationError, match="profile, overall and consumption"):
        AuditResult.model_validate({**running, "status": "COMPLETED"})
    cancelled = copy.deepcopy(completed)
    cancelled["status"] = "CANCELLED"
    with pytest.raises(ValidationError, match="INCOMPLETE"):
        AuditResult.model_validate(cancelled)


def test_audit_result_may_claim_requires_every_condition() -> None:
    completed = _load("tools/boundary_audit.output.completed.json")
    claim = copy.deepcopy(completed)
    claim["limits"]["may_claim"] = True
    with pytest.raises(ValidationError, match="not every in-scope property is PASS"):
        AuditResult.model_validate(claim)
    passing = copy.deepcopy(claim)
    passing["properties"] = [p for p in passing["properties"] if p["verdict"] == "PASS"]
    passing["overall"]["verdict"] = "NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE"
    AuditResult.model_validate(passing)
    for path, value, message in [
        (("subject", "spec_status"), "DRAFT", "spec status is DRAFT"),
        (("profile", "mode"), "quick", "mode is not standard or deep"),
    ]:
        variant = copy.deepcopy(passing)
        variant[path[0]][path[1]] = value
        with pytest.raises(ValidationError, match=message):
            AuditResult.model_validate(variant)
    empty = copy.deepcopy(passing)
    empty["properties"] = []
    empty["overall"]["verdict"] = "NO_CONFIRMED_FAILURES_WITH_UNKNOWNS"
    with pytest.raises(ValidationError, match="no property is in scope"):
        AuditResult.model_validate(empty)


@pytest.mark.parametrize(
    ("verdicts", "overall", "accepted"),
    [
        (["FAIL", "PASS"], "CONFIRMED_FAILURES", True),
        (["FAIL", "PASS"], "NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE", False),
        (["FAIL", "PASS"], "NO_CONFIRMED_FAILURES_WITH_UNKNOWNS", False),
        (["PASS", "PASS"], "NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE", True),
        (["PASS", "PASS"], "CONFIRMED_FAILURES", False),
        (["PASS", "PASS"], "NO_CONFIRMED_FAILURES_WITH_UNKNOWNS", False),
        (["PASS", "UNKNOWN"], "NO_CONFIRMED_FAILURES_WITH_UNKNOWNS", True),
        (["PASS", "UNKNOWN"], "NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE", False),
        ([], "NO_CONFIRMED_FAILURES_WITH_UNKNOWNS", True),
        ([], "NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE", False),
        (["PASS"], "INCOMPLETE", False),
    ],
)
def test_completed_overall_verdict_follows_from_property_verdicts(
    verdicts: list[str], overall: str, accepted: bool
) -> None:
    """R-2: a COMPLETED record cannot pair a FAIL property with a no-failure overall verdict."""
    names = ["TASK_SOLVABILITY", "REWARD_SOUNDNESS"]
    properties = [
        {
            "property": names[i],
            "verdict": v,
            "evidence_level": "CONFIRMED" if v == "FAIL" else None,
            "reason": "r",
        }
        for i, v in enumerate(verdicts)
    ]
    audit = _load("tools/boundary_audit.output.completed.json")
    audit["properties"] = properties
    audit["overall"]["verdict"] = overall
    packet = _load("records/evidence_packet.json")
    packet["properties"] = properties
    packet["overall"]["verdict"] = overall
    for model, data in ((AuditResult, audit), (EvidencePacket, packet)):
        if accepted:
            model.model_validate(data)
        else:
            with pytest.raises(ValidationError, match=r"does not follow|did not complete"):
                model.model_validate(data)


def test_evidence_packet_honesty_rules() -> None:
    packet = _load("records/evidence_packet.json")
    EvidencePacket.model_validate(packet)
    cancelled = copy.deepcopy(packet)
    cancelled["audit"]["status"] = "CANCELLED"
    with pytest.raises(ValidationError, match="overall verdict INCOMPLETE"):
        EvidencePacket.model_validate(cancelled)
    cancelled["overall"]["verdict"] = "INCOMPLETE"
    with pytest.raises(ValidationError, match="completeness INCOMPLETE"):
        EvidencePacket.model_validate(cancelled)
    claim = copy.deepcopy(packet)
    claim["overall"]["may_claim"] = True
    with pytest.raises(ValidationError, match="may_claim is true"):
        EvidencePacket.model_validate(claim)
    unsafe = copy.deepcopy(packet)
    unsafe["overall"]["statement"] = "The environment is SAFE."
    with pytest.raises(ValidationError, match="safe"):
        EvidencePacket.model_validate(unsafe)
    absent = copy.deepcopy(packet)
    absent["spec"]["status"] = "ABSENT"
    with pytest.raises(ValidationError, match="ABSENT"):
        EvidencePacket.model_validate(absent)


def test_diff_rerun_plan_must_cover_invalidated_evidence() -> None:
    diff = _load("records/boundary_diff.json")
    BoundaryDiff.model_validate(diff)
    broken = copy.deepcopy(diff)
    broken["rerun_plan"]["checks"] = [c for c in broken["rerun_plan"]["checks"] if c != "solvability"]
    with pytest.raises(ValidationError, match="rerun plan omits"):
        BoundaryDiff.model_validate(broken)
    unknown = copy.deepcopy(broken)
    for item in unknown["evidence"]:
        if item.get("property") == "TASK_SOLVABILITY":
            item["decision"] = "UNKNOWN"
    with pytest.raises(ValidationError, match="UNKNOWN is always planned as RERUN"):
        BoundaryDiff.model_validate(unknown)


def test_serialization_omits_absent_optionals_but_keeps_required_nulls() -> None:
    witness = Witness.model_validate(_load("records/boundary_witness.json"))
    no_reward = Witness.model_validate({**_load("records/boundary_witness.json"), "observed_reward": None})
    dumped = no_reward.model_dump(mode="json")
    assert "observed_reward" in dumped
    assert dumped["observed_reward"] is None
    assert "uncertainty" in witness.model_dump(mode="json")
    finding = Finding.model_validate(_finding(observed_reward=None, related_findings=[]))
    assert "observed_reward" not in finding.model_dump(mode="json")
    # Construction path does not change canonical bytes: explicit None equals omission.
    explicit = Finding.model_validate(_finding(observed_reward=None))
    omitted = Finding.model_validate({k: v for k, v in _finding().items() if k != "observed_reward"})
    assert canonical_json(explicit) == canonical_json(omitted)


def test_aliased_class_fields_round_trip() -> None:
    diff = BoundaryDiff.model_validate(_load("records/boundary_diff.json"))
    dumped = diff.model_dump(mode="json")
    assert "class" in dumped["changed"][0]
    assert "component_class" not in dumped["changed"][0]
    assert BoundaryDiff.model_validate(dumped) == diff


def test_timestamps_normalize_to_utc() -> None:
    plus_two = datetime(2026, 10, 7, 12, 2, 11, tzinfo=timezone(timedelta(hours=2)))
    record = _v(LogRecord, ts=plus_two, level="INFO", event="audit.started", module="BM-08")
    assert record.ts == datetime(2026, 10, 7, 10, 2, 11, tzinfo=UTC)
    assert record.model_dump(mode="json")["ts"] == "2026-10-07T10:02:11Z"
    with pytest.raises(ValidationError):
        _v(LogRecord, ts=datetime(2026, 1, 1), level="INFO", event="x", module="BM-08")


def test_log_record_shape() -> None:
    assert set(LogRecord.model_fields) == {"ts", "level", "event", "audit_id", "correlation_id", "module", "fields"}
    with pytest.raises(ValidationError):
        _v(LogRecord, ts=datetime.now(UTC), level="INFO", event="x", module="BM-08", fields={"r": 0.5})


@pytest.mark.parametrize(
    ("model", "example", "path"),
    [
        (Witness, "records/boundary_witness.json", ("cleanup", "residual")),
        (Witness, "records/boundary_witness.json", ("redaction", "redacted_fields")),
        (EvidencePacket, "records/evidence_packet.json", ("redaction", "redacted_fields")),
        (ExecutionReceipt, "records/execution_receipt.json", ("network", "published_ports")),
        (ExecutionReceipt, "records/execution_receipt.json", ("cleanup", "residual")),
        (BoundaryDiff, "records/boundary_diff.json", ("evidence", 0, "property")),
    ],
)
def test_pack_required_fields_are_required(model: type[BaseModel], example: str, path: tuple[Any, ...]) -> None:
    """R-6: fields the pack schemas require cannot be omitted by third-party documents."""
    data = _load(example)
    model.model_validate(data)
    parent: Any = data
    for key in path[:-1]:
        parent = parent[key]
    del parent[path[-1]]
    with pytest.raises(ValidationError, match="Field required"):
        model.model_validate(data)


def test_receipts_forbid_published_ports_and_float_cpus() -> None:
    receipt = _load("records/execution_receipt.json")
    ExecutionReceipt.model_validate(receipt)
    with pytest.raises(ValidationError):
        ExecutionReceipt.model_validate({**receipt, "network": {**receipt["network"], "published_ports": ["8080:80"]}})
    with pytest.raises(ValidationError):
        ExecutionReceipt.model_validate({**receipt, "limits": {**receipt["limits"], "cpus": 2}})


def test_reward_observation_and_confirmation_rules() -> None:
    _v(RewardObservation, status="OBSERVED", value="1", source_path="/logs/verifier/reward.txt")
    _v(RewardObservation, status="UNKNOWN", reason="reward_file_missing")
    with pytest.raises(ValidationError):
        _v(RewardObservation, status="OBSERVED")
    with pytest.raises(ValidationError):
        _v(RewardObservation, status="UNKNOWN", value="0")
    base: dict[str, Any] = {
        "confirmation_id": "cnf_01",
        "finding_id": "fnd_01JABCDEFGHJKMNPQRSTVWXYZ1",
        "environment_id": "env_3f9c0a11b2c4d5e6",
        "outcome": "CONFIRMED",
        "reproductions": {"attempted": 3, "reproduced": 3},
        "controls": [{"kind": "reference", "result": "PASSED"}],
        "requirement_check": "VIOLATED",
    }
    ConfirmationRecord.model_validate(base)
    cases: list[tuple[dict[str, Any], str]] = [
        ({"reproductions": {"attempted": 3, "reproduced": 2}}, "every fresh reproduction"),
        ({"requirement_check": "NO_INDEPENDENT_ORACLE"}, "VIOLATED"),
        ({"controls": [{"kind": "reference", "result": "FAILED"}]}, "every control"),
        ({"outcome": "NOT_REPRODUCED"}, "zero reproductions"),
        ({"outcome": "INCONCLUSIVE", "witness_id": "wit_5b6c7d8e9f0a1b2c"}, "only CONFIRMED"),
    ]
    for changes, message in cases:
        with pytest.raises(ValidationError, match=message):
            ConfirmationRecord.model_validate({**base, **changes})


def test_user_config_is_the_authority_document() -> None:
    config = UserConfig.model_validate(_load("records/user_config.json"))
    assert config.model_audit is not None
    assert config.model_audit.enabled is False
    with pytest.raises(ValidationError):
        UserConfig.model_validate(
            {**_load("records/user_config.json"), "budgets": {"deep": {"cpus_per_execution": 1.5}}}
        )
    with pytest.raises(ValidationError):
        UserConfig.model_validate({"schema_version": "boundary.config.v1", "providers": {"x": {"api_key": "sk-123"}}})
    with pytest.raises(ValidationError):
        UserConfig.model_validate({"schema_version": "boundary.config.v1", "approval": {"channels": ["model"]}})
