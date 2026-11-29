"""The run state machine, receipt assembly, the run outcome and the output sink."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from bm05_fakes import FAKE_ENGINE_VERSION, healthy_cli, recorded_resolution, result

from ontral_boundary.contracts.enums import CleanupState, ReceiptStatus, RunKind
from ontral_boundary.contracts.ports import CollectedFile, CollectedFiles
from ontral_boundary.contracts.records import ResourceLimits
from ontral_boundary.execution.capabilities import detect
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.docker_cli import Resolution, prepare_docker_config
from ontral_boundary.execution.lifecycle import InvalidTransitionError, RunLifecycle, RunState, phase_state
from ontral_boundary.execution.receipts import (
    MAX_COLLECTED,
    MAX_PHASES,
    MemoryOutputSink,
    ReceiptBuilder,
    RunOutcome,
    backend_identity,
    describe,
    observed_fields,
    phase_record,
    unexecuted_phase,
)

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "schemas" / "execution_receipt.schema.json").read_text(encoding="utf-8"))
AUDIT = "aud_01JCDE3FGHJKMNPQRSTVWXYZ01"
LIMITS = ResourceLimits(memory_mb=256, pids=64, timeout_s=30)


def _builder() -> ReceiptBuilder:
    return ReceiptBuilder(run_id="run_unit_1", audit_id=AUDIT, kind=RunKind.REFERENCE, limits=LIMITS)


# --------------------------------------------------------------------------------------------
# The state machine
# --------------------------------------------------------------------------------------------
def test_the_lifecycle_moves_forward_and_ends_only_after_teardown() -> None:
    life = RunLifecycle()
    for state in (RunState.BUILDING, RunState.STARTING, RunState.AGENT_PHASE, RunState.VERIFY_PHASE):
        life.move(state)
    with pytest.raises(InvalidTransitionError, match="only after teardown"):
        life.move(RunState.DONE)
    with pytest.raises(InvalidTransitionError, match="cannot move back"):
        life.move(RunState.AGENT_PHASE)
    life.advance(RunState.AGENT_PHASE)  # behind: a no-op
    life.advance(RunState.COLLECTING)
    life.move(RunState.TEARING_DOWN)
    with pytest.raises(InvalidTransitionError, match="receipt status exists only"):
        life.receipt_status()
    life.move(RunState.CANCELLED)
    assert life.terminal
    assert life.receipt_status() is ReceiptStatus.CANCELLED
    assert describe(life.history).endswith("TEARING_DOWN -> CANCELLED")
    with pytest.raises(InvalidTransitionError, match="terminal"):
        life.move(RunState.DONE)
    with pytest.raises(InvalidTransitionError, match="terminal"):
        life.advance(RunState.COLLECTING)
    with pytest.raises(InvalidTransitionError, match="never ends a run"):
        RunLifecycle().advance(RunState.DONE)


def test_steps_may_be_skipped_forward() -> None:
    life = RunLifecycle()
    life.move(RunState.STARTING)
    life.move(RunState.TEARING_DOWN)
    life.move(RunState.FAILED)
    assert life.history == (RunState.PLANNED, RunState.STARTING, RunState.TEARING_DOWN, RunState.FAILED)


@pytest.mark.parametrize(
    ("name", "state"),
    [
        ("agent", RunState.AGENT_PHASE),
        ("agent.prepare", RunState.AGENT_PHASE),
        ("verify", RunState.VERIFY_PHASE),
        ("verify.prepare", RunState.VERIFY_PHASE),
        ("verifier", RunState.AGENT_PHASE),
    ],
)
def test_phase_names_map_to_lifecycle_states(name: str, state: RunState) -> None:
    assert phase_state(name) is state


# --------------------------------------------------------------------------------------------
# Receipts and outcomes
# --------------------------------------------------------------------------------------------
def test_a_receipt_records_observations_and_leaves_unknowns_unknown() -> None:
    from jsonschema import Draft202012Validator

    builder = _builder()
    builder.add_phase(phase_record("agent", result("out", argv=("exec", "c", "true"))))
    builder.add_phase(phase_record("killed", result(timed_out=True)))
    builder.add_phase(unexecuted_phase("verify"))
    receipt = builder.build(ReceiptStatus.TIMED_OUT, collection_partial=False)
    errors = list(Draft202012Validator(SCHEMA).iter_errors(receipt.model_dump(mode="json")))
    assert errors == []
    agent, killed, verify = receipt.phases
    assert agent.exit_code == 0
    assert agent.stdout_digest
    assert agent.stdout_digest.startswith("sha256:")
    assert (killed.exit_code, killed.timed_out) == (None, True)
    assert (verify.exit_code, verify.ended_at, verify.stdout_digest) == (None, None, None)
    backend = receipt.backend
    assert backend.name == "docker"
    assert (backend.version, backend.compose_version, backend.runtime, backend.rootless) == (None, None, None, None)
    assert receipt.cleanup.status is CleanupState.PENDING
    assert observed_fields(receipt) == ("phases", "cleanup")


def test_receipt_lists_are_bounded_with_a_note() -> None:
    builder = _builder()
    for index in range(MAX_PHASES + 3):
        builder.add_phase(unexecuted_phase(f"p{index}"))
    digest = "sha256:" + "0" * 64
    files = tuple(CollectedFile(path=f"/o/{i}", sha256=digest, size=0, data=b"") for i in range(MAX_COLLECTED + 2))
    builder.add_collected(CollectedFiles(files=files))
    builder.note("same")
    builder.note("same")
    receipt = builder.build(ReceiptStatus.DONE, collection_partial=False)
    assert len(receipt.phases) == MAX_PHASES
    assert len(receipt.collected) == MAX_COLLECTED
    assert receipt.collection_partial is True, "a capped list is an incomplete record, whatever the caller says"
    assert builder.notes.count("same") == 1
    assert any("phase records" in n for n in builder.notes)
    assert any("collected files" in n for n in builder.notes)


def test_backend_identity_carries_only_parsed_values(tmp_path: Path) -> None:
    config = BackendConfig(work_dir=tmp_path / "work", owner="bnd-test")
    assert prepare_docker_config(config.docker_config_dir) is None
    missing = detect(Resolution(None, "not configured", "not configured"), None, config)
    healthy = detect(recorded_resolution(), healthy_cli(), config)
    assert backend_identity(None).model_dump(exclude_none=True) == {"name": "docker"}
    assert backend_identity(missing).model_dump(exclude_none=True) == {"name": "docker"}
    identity = backend_identity(healthy)
    assert (identity.version, identity.compose_version) == (FAKE_ENGINE_VERSION, healthy.compose_version)
    assert (identity.runtime, identity.rootless) == ("runc", False)


@pytest.mark.parametrize("partial", [True, False])
def test_a_receipt_states_and_persists_the_collection_outcome(partial: bool) -> None:
    from jsonschema import Draft202012Validator

    from ontral_boundary.contracts.canonical import canonical_json
    from ontral_boundary.contracts.records import ExecutionReceipt

    receipt = _builder().build(ReceiptStatus.DONE, collection_partial=partial)
    assert receipt.schema_version == "boundary.receipt.v1"
    assert receipt.collection_partial is partial
    body = canonical_json(receipt)
    assert json.loads(body)["collection_partial"] is partial
    assert ExecutionReceipt.model_validate_json(body).collection_partial is partial
    assert list(Draft202012Validator(SCHEMA).iter_errors(json.loads(body))) == []


def test_a_run_outcome_and_its_receipt_agree_on_collection_partial() -> None:
    history = (RunState.PLANNED, RunState.DONE)
    partial_receipt = _builder().build(ReceiptStatus.DONE, collection_partial=True)
    complete_receipt = _builder().build(ReceiptStatus.DONE, collection_partial=False)
    with pytest.raises(ValueError, match="agree on collection_partial"):
        RunOutcome(receipt=partial_receipt, state=RunState.DONE, history=history, collection_partial=False)
    with pytest.raises(ValueError, match="agree on collection_partial"):
        RunOutcome(receipt=complete_receipt, state=RunState.DONE, history=history, collection_partial=True)
    agreed = RunOutcome(receipt=partial_receipt, state=RunState.DONE, history=history, collection_partial=True)
    assert agreed.collection_partial is True


def test_a_run_outcome_never_contradicts_its_receipt() -> None:
    receipt = _builder().build(ReceiptStatus.FAILED, collection_partial=False)
    outcome = RunOutcome(receipt=receipt, state=RunState.FAILED, history=(RunState.PLANNED, RunState.FAILED))
    assert outcome.requested
    assert outcome.collected == CollectedFiles()
    with pytest.raises(ValueError, match="match its receipt status"):
        RunOutcome(receipt=receipt, state=RunState.DONE, history=())
    with pytest.raises(ValueError, match="match its receipt status"):
        RunOutcome(receipt=receipt, state=RunState.COLLECTING, history=())
    with pytest.raises(ValueError, match="marked partial"):
        RunOutcome(receipt=receipt, state=RunState.FAILED, history=(), collected=CollectedFiles(truncated=True))


def test_the_memory_sink_is_bounded_and_deduplicated() -> None:
    sink = MemoryOutputSink(max_bytes=10)
    first = sink.put(b"12345", kind="a")
    assert sink.put(b"12345", kind="b") == first
    sink.put(b"678901", kind="c")
    assert sink.dropped == 1
    assert len(sink.objects) == 1
    assert first.startswith("sha256:")
