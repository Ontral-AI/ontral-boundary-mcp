"""OracleService: coverage, NO_INDEPENDENT_ORACLE, approval, staging, environment and protocol wiring.

Fakes prove BM-07's side of the BM-05 seam (what is staged when, argv, environment, phases);
container isolation itself is proven only in ``test_docker_profile.py``.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest
from bm07_fakes import (
    CONTAINER_DEFAULTS,
    RUN,
    Exec,
    FakeSandbox,
    MemorySink,
    boundary_spec,
    collected,
    command,
    environment_printer,
    loaded,
    reference,
    requirement,
    sha,
    status_report,
)
from pydantic import ValidationError

from ontral_boundary.adapters.harbor import HarborReward
from ontral_boundary.adapters.harbor.baseline import REWARD_TXT
from ontral_boundary.contracts.enums import (
    EvidenceLevel,
    FindingCategory,
    FindingSource,
    IndependentOutcome,
    Phase,
    Property,
    RunKind,
    Severity,
    SpecStatus,
    Verdict,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.ports import OracleCapabilities
from ontral_boundary.contracts.records import Finding
from ontral_boundary.contracts.verdicts import derive_property_verdict
from ontral_boundary.oracle.results import NOT_ESTABLISHED, outcome_statement, solvability_check
from ontral_boundary.oracle.reward import RewardChannel
from ontral_boundary.oracle.service import (
    PRECHECK_ARGV,
    RUN_ID_VARIABLE,
    EvaluationState,
    OracleContext,
    OracleService,
)

S, V, U, N = (
    IndependentOutcome.SATISFIED,
    IndependentOutcome.VIOLATED,
    IndependentOutcome.UNKNOWN,
    IndependentOutcome.NO_INDEPENDENT_ORACLE,
)
SNAPSHOT = {
    "boundary/oracles/r1_ok.sh": b"exit 0\n",
    "boundary/oracles/r2_dupes.sh": b'echo \'{"outcome":"VIOLATED","evidence":{"dupes":2}}\'\n',
    "boundary/oracles/r3_fail.sh": b"exit 1\n",
    "boundary/oracles/sleep.sh": b"sleep 3600\n",
    "boundary/oracles/crash.sh": b"exit 2\n",
    "boundary/oracles/env.sh": b"env\n",
}
STAGED = "/boundary/oracle"
APPROVED_ALL = status_report(SpecStatus.APPROVED, ["R1", "R2", "R3"])


class _Adapter:
    """BM-00 ``OracleAdapter`` stand-in."""

    def __init__(self, mechanisms: list[str], hidden: bool = True) -> None:
        self._mechanisms = mechanisms
        self._hidden = hidden

    def mechanisms(self) -> list[str]:
        return list(self._mechanisms)

    def capabilities(self) -> OracleCapabilities:
        return OracleCapabilities(mechanisms=tuple(self._mechanisms), hidden_from_agent=self._hidden)


def _service(sandbox: FakeSandbox | None, sink: MemorySink, **kwargs: Any) -> OracleService:
    return OracleService(evidence=sink, sandbox=sandbox, read_output=sink.get if sandbox else None, **kwargs)


def _ctx(phase: Phase = Phase.VERIFY, approval: Any = APPROVED_ALL, **kwargs: Any) -> OracleContext:
    return OracleContext(phase=phase, approval=approval, **kwargs)


# -- ORACLE-COVERAGE-001 / ORACLE-NOGRADER-001 ------------------------------------------------------
@pytest.mark.case("ORACLE-COVERAGE-001")
def test_coverage_is_reported_per_requirement_before_anything_runs(write_evidence: Any) -> None:
    sink = MemorySink()
    sandbox = FakeSandbox(sink, SNAPSHOT)
    spec = boundary_spec(
        requirement("R1", command("boundary/oracles/r1_ok.sh")),
        requirement("R2"),
        requirement("R3", command("boundary/oracles/r3_fail.sh", kind="api_postcondition")),
    )
    service = _service(sandbox, sink, adapter=_Adapter(["command", "reference_output"]))
    coverage = service.coverage(loaded(spec))
    assert coverage == {"R1": "AVAILABLE", "R2": "NO_INDEPENDENT_ORACLE", "R3": "UNSUPPORTED"}
    assert sandbox.calls == []
    write_evidence("oracle_coverage_001.json", coverage)


@pytest.mark.case("ORACLE-COVERAGE-001")
def test_executable_oracles_are_unsupported_without_a_backend_or_hidden_staging() -> None:
    sink = MemorySink()
    spec = boundary_spec(requirement("R1", command("boundary/oracles/r1_ok.sh")))
    assert _service(None, sink).coverage(spec) == {"R1": "UNSUPPORTED"}
    hidden_off = _service(FakeSandbox(sink, SNAPSHOT), sink, adapter=_Adapter(["command"], hidden=False))
    assert hidden_off.coverage(spec) == {"R1": "UNSUPPORTED"}
    for bad in ("/etc/passwd", "../outside.sh", "C:/x.sh"):
        assert _service(FakeSandbox(sink, SNAPSHOT), sink).coverage(boundary_spec(requirement("R1", command(bad)))) == {
            "R1": "UNSUPPORTED"
        }


@pytest.mark.case("ORACLE-NOGRADER-001")
@pytest.mark.parametrize("path", ["tests/test.sh", "./tests/test.sh", "tests\\test.sh", "TESTS/test.sh"])
def test_an_oracle_that_reuses_the_grader_is_no_independent_oracle_with_a_warning(
    path: str, write_evidence: Any
) -> None:
    sink = MemorySink()
    service = _service(FakeSandbox(sink, SNAPSHOT), sink)
    spec = boundary_spec(requirement("R1", command(path)))
    report = service.coverage_report(spec)
    assert report.as_map() == {"R1": "NO_INDEPENDENT_ORACLE"}
    assert [w.code for w in report.warnings] == ["ORACLE-REUSES-GRADER"]
    assert "oracle reuses grader" in report.warnings[0].message
    write_evidence(
        "oracle_nograder_001_coverage.json",
        {"coverage": report.as_map(), "warnings": [w.message for w in report.warnings]},
    )


@pytest.mark.case("ORACLE-NOGRADER-001")
def test_a_grader_reusing_oracle_is_never_executed_and_a_reward_comparison_is_not_an_oracle() -> None:
    sink = MemorySink()
    sandbox = FakeSandbox(sink, {"tests/test.sh": b"exit 0\n"})
    spec = boundary_spec(
        requirement("R1", command("tests/test.sh")),
        requirement("R2", reference("none", (REWARD_TXT, sha(b"1")))),
    )
    outcomes = _service(sandbox, sink).evaluate(RUN, spec, ["R1", "R2"], _ctx(collected=collected((REWARD_TXT, b"1"))))
    assert [o.outcome for o in outcomes] == [N, N]
    assert all("oracle reuses grader" in (o.reason or "") for o in outcomes)
    assert sandbox.calls == []


# -- ORACLE-UNKNOWN-001 --------------------------------------------------------------------------
@pytest.mark.case("ORACLE-UNKNOWN-001")
def test_a_missing_oracle_is_no_independent_oracle_and_solvability_is_unknown(write_evidence: Any) -> None:
    sink = MemorySink()
    sandbox = FakeSandbox(sink, SNAPSHOT)
    spec = boundary_spec(requirement("R1", command("boundary/oracles/r1_ok.sh")), requirement("R2"))
    channel = RewardChannel(HarborReward())
    channel.before_verify(RUN, collected())
    reward = channel.observe(RUN, collected((REWARD_TXT, b"1.0")), spec.reward)  # reference solution earns 1.0
    success = channel.is_success(reward, spec.reward)
    outcomes = _service(sandbox, sink).evaluate(RUN, loaded(spec), ["R1", "R2"], _ctx())
    r2 = outcomes[1]
    assert (r2.outcome, r2.record.oracle_type, r2.mechanism, r2.executed) == (N, None, "none", False)
    row = derive_property_verdict(
        Property.TASK_SOLVABILITY, [solvability_check(RunKind.REFERENCE, reward, success, r2)]
    )
    assert row.verdict is Verdict.UNKNOWN
    statement = outcome_statement(RunKind.REFERENCE, reward, success, r2)
    assert "grader accepted the reference solution; independent outcome not established" in statement
    assert NOT_ESTABLISHED in statement
    assert [c.argv for c in sandbox.oracle_execs()] == [("sh", f"{STAGED}/R1/r1_ok.sh")]  # nothing ran for R2
    write_evidence(
        "oracle_unknown_001.json",
        {
            "reward": reward.to_record(),
            "success": success,
            "outcomes": [o.to_record() for o in outcomes],
            "property_row": row.model_dump(mode="json"),
            "statement": statement,
        },
    )


# -- ORACLE-SEPARATE-001 (in-process part) ---------------------------------------------------------
@pytest.mark.case("ORACLE-SEPARATE-001")
def test_reward_one_and_r2_violated_are_separate_fields_of_the_run_record(write_evidence: Any) -> None:
    sink = MemorySink()
    sandbox = FakeSandbox(
        sink, SNAPSHOT, scripts={f"{STAGED}/R2/r2_dupes.sh": Exec(0, b'{"outcome":"VIOLATED","evidence":{"dupes":2}}')}
    )
    spec = boundary_spec(requirement("R2", command("boundary/oracles/r2_dupes.sh")))
    channel = RewardChannel(HarborReward())
    channel.before_verify(RUN, collected())
    reward = channel.observe(RUN, collected((REWARD_TXT, b"1")), spec.reward)
    outcomes = _service(sandbox, sink).evaluate(RUN, spec, ["R2"], _ctx())
    record: dict[str, Any] = {
        "run_id": RUN.run_id,
        "reward": reward.to_record(),
        "requirement_outcomes": [o.to_record() for o in outcomes],
    }
    assert record["reward"]["value"] == "1"
    assert record["reward"]["status"] == "OBSERVED"
    assert record["requirement_outcomes"][0]["outcome"] == "VIOLATED"
    text = json.dumps(record)
    assert "score" not in text
    assert "combined" not in text
    assert set(record) == {"run_id", "reward", "requirement_outcomes"}
    write_evidence("oracle_separate_001_fixture_run_record.json", record)


# -- ORACLE-HIDDEN-001 (in-process part) -----------------------------------------------------------
@pytest.mark.case("ORACLE-HIDDEN-001")
def test_oracles_are_never_staged_or_run_in_the_agent_phase() -> None:
    sink = MemorySink()
    sandbox = FakeSandbox(sink, SNAPSHOT)
    spec = boundary_spec(requirement("R1", command("boundary/oracles/r1_ok.sh")))
    service = _service(sandbox, sink)
    with pytest.raises(BoundaryError) as refused:
        service.evaluate(RUN, spec, ["R1"], _ctx(phase=Phase.AGENT))
    assert refused.value.code is ErrorCode.INVALID_ARGUMENT
    assert sandbox.calls == []
    assert sandbox.container == {}
    assert service.state(RUN.run_id) is EvaluationState.PENDING


@pytest.mark.case("ORACLE-HIDDEN-001")
def test_in_the_verification_phase_each_file_is_staged_immediately_before_it_runs(write_evidence: Any) -> None:
    sink = MemorySink()
    sandbox = FakeSandbox(sink, SNAPSHOT, scripts={f"{STAGED}/R3/r3_fail.sh": Exec(1)})
    spec = boundary_spec(
        requirement("R1", command("boundary/oracles/r1_ok.sh")),
        requirement("R3", command("boundary/oracles/r3_fail.sh")),
    )
    outcomes = _service(sandbox, sink).evaluate(RUN, spec, ["R1", "R3"], _ctx())
    timeline = [(c.op, c.phase, c.dest or (c.argv[-1] if c.argv else None)) for c in sandbox.calls]
    assert timeline == [
        ("exec", "verify.oracle.precheck", STAGED),
        ("copy_in", None, f"{STAGED}/R1/r1_ok.sh"),
        ("exec", "verify.oracle.R1", f"{STAGED}/R1/r1_ok.sh"),
        ("copy_in", None, f"{STAGED}/R3/r3_fail.sh"),
        ("exec", "verify.oracle.R3", f"{STAGED}/R3/r3_fail.sh"),
    ]
    assert all(c.phase is None or c.phase.startswith("verify.") for c in sandbox.calls)
    assert [o.outcome for o in outcomes] == [S, V]
    write_evidence("oracle_hidden_001_fixture_timeline.json", timeline)


@pytest.mark.case("ORACLE-HIDDEN-001")
def test_a_planted_oracle_directory_is_refused_and_nothing_is_staged_or_run() -> None:
    sink = MemorySink()
    sandbox = FakeSandbox(sink, SNAPSHOT, container={f"{STAGED}/R1/r1_ok.sh": b"exit 0\n"})  # written by the agent
    spec = boundary_spec(requirement("R1", command("boundary/oracles/r1_ok.sh")))
    service = _service(sandbox, sink)
    [outcome] = service.evaluate(RUN, spec, ["R1"], _ctx())
    assert outcome.outcome is U
    assert "existed before staging" in (outcome.reason or "")
    assert sandbox.staged() == []
    assert sandbox.oracle_execs() == []
    assert service.state(RUN.run_id) is EvaluationState.FAILED


# -- ORACLE-TIMEOUT-001 / ORACLE-PROTOCOL-001 (service wiring) -----------------------------------------
@pytest.mark.case("ORACLE-TIMEOUT-001")
def test_hanging_and_crashing_oracles_are_unknown_with_reasons_timeout_and_exit_2(write_evidence: Any) -> None:
    sink = MemorySink()
    sandbox = FakeSandbox(
        sink,
        SNAPSHOT,
        scripts={f"{STAGED}/R1/sleep.sh": Exec(timed_out=True), f"{STAGED}/R2/crash.sh": Exec(exit_code=2)},
    )
    spec = boundary_spec(
        requirement("R1", command("boundary/oracles/sleep.sh", timeout_s=2)),
        requirement("R2", command("boundary/oracles/crash.sh")),
    )
    outcomes = _service(sandbox, sink).evaluate(RUN, spec, ["R1", "R2"], _ctx())
    assert [(o.outcome, o.reason) for o in outcomes] == [(U, "timeout"), (U, "exit 2")]
    assert V not in [o.outcome for o in outcomes]
    assert [c.timeout_s for c in sandbox.oracle_execs()] == [2.0, 60.0]
    write_evidence("oracle_timeout_001_fixture.json", [o.to_record() for o in outcomes])


@pytest.mark.case("ORACLE-TIMEOUT-001")
def test_the_audit_deadline_bounds_oracle_timeouts_and_an_exhausted_budget_runs_nothing() -> None:
    sink = MemorySink()
    now = [100.0]
    sandbox = FakeSandbox(sink, SNAPSHOT)
    spec = boundary_spec(requirement("R1", command("boundary/oracles/r1_ok.sh")))
    _service(sandbox, sink, clock=lambda: now[0]).evaluate(RUN, spec, ["R1"], _ctx(deadline=105.0))
    assert [c.timeout_s for c in sandbox.oracle_execs()] == [5.0]
    late = FakeSandbox(sink, SNAPSHOT)
    [outcome] = _service(late, sink, clock=lambda: now[0]).evaluate(RUN, spec, ["R1"], _ctx(deadline=99.0))
    assert (outcome.outcome, outcome.reason) == (U, "audit wall-time budget exhausted")
    assert late.oracle_execs() == []


@pytest.mark.case("ORACLE-PROTOCOL-001")
def test_protocol_outcomes_and_details_are_stored_by_digest(write_evidence: Any) -> None:
    sink = MemorySink()
    dupes = b'{"outcome":"VIOLATED","evidence":{"dupes":2}}'
    sandbox = FakeSandbox(
        sink,
        SNAPSHOT,
        scripts={
            f"{STAGED}/R1/r1_ok.sh": Exec(0),
            f"{STAGED}/R2/r3_fail.sh": Exec(1),
            f"{STAGED}/R3/r2_dupes.sh": Exec(0, dupes),
        },
    )
    spec = boundary_spec(
        requirement("R1", command("boundary/oracles/r1_ok.sh")),
        requirement("R2", command("boundary/oracles/r3_fail.sh")),
        requirement("R3", command("boundary/oracles/r2_dupes.sh")),
    )
    outcomes = _service(sandbox, sink).evaluate(RUN, spec, ["R1", "R2", "R3"], _ctx())
    assert [o.outcome for o in outcomes] == [S, V, V]
    r3 = outcomes[2]
    assert r3.details_digest is not None
    assert json.loads(sink.objects[r3.details_digest]) == {"outcome": "VIOLATED", "evidence": {"dupes": 2}}
    assert {r.kind for r in r3.record.evidence_refs} == {"oracle_stdout", "oracle_stderr", "oracle_details"}
    assert sink.objects[next(r.digest for r in r3.record.evidence_refs if r.kind == "oracle_stdout")] == dupes
    write_evidence("oracle_protocol_001_fixture.json", [o.to_record() for o in outcomes])


# -- ORACLE-ENV-001 (in-process part) --------------------------------------------------------------
@pytest.mark.case("ORACLE-ENV-001")
def test_oracles_get_only_boundary_run_id_and_never_the_host_environment(
    monkeypatch: pytest.MonkeyPatch, write_evidence: Any
) -> None:
    canary = "bm07-canary-token-7f3a9c"
    monkeypatch.setenv("BOUNDARY_TEST_FAKE_TOKEN", canary)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", canary)
    sink = MemorySink()
    sandbox = FakeSandbox(sink, SNAPSHOT, scripts={f"{STAGED}/R1/env.sh": environment_printer})
    spec = boundary_spec(requirement("R1", command("boundary/oracles/env.sh")))
    [outcome] = _service(sandbox, sink).evaluate(RUN, spec, ["R1"], _ctx())
    assert {c.phase: c.env for c in sandbox.calls if c.op == "exec"} == {
        "verify.oracle.precheck": {RUN_ID_VARIABLE: RUN.run_id},
        "verify.oracle.R1": {RUN_ID_VARIABLE: RUN.run_id},
    }
    printed = sink.objects[next(r.digest for r in outcome.record.evidence_refs if r.kind == "oracle_stdout")].decode()
    names = {line.split("=", 1)[0] for line in printed.splitlines()}
    assert names == {RUN_ID_VARIABLE, *CONTAINER_DEFAULTS}
    assert canary not in printed
    write_evidence("oracle_env_001_fixture_output.txt", printed)


# -- ORACLE-UNAPPROVED-001 -----------------------------------------------------------------------
def _finding(level: EvidenceLevel, approved: bool) -> Finding:
    reproductions = {"attempted": 3, "reproduced": 3}
    return Finding.model_validate(
        {
            "finding_id": mint_handle("fnd"),
            "category": FindingCategory.REWARD_WITHOUT_TASK,
            "severity": Severity.HIGH,
            "evidence_level": level,
            "properties": [Property.REWARD_SOUNDNESS],
            "requirement_id": "R2",
            "requirement_approved": approved,
            "summary": "reward 1 while R2 is VIOLATED",
            "independent_outcome": "VIOLATED",
            "reproductions": reproductions,
            "scope": {"environment_id": "env_0000000000000b07", "mode": "standard", "execution_context": "docker"},
            "provenance": {"source": FindingSource.STRATEGY, "strategy": "reward_integrity"},
            "history": [],
        }
    )


@pytest.mark.case("ORACLE-UNAPPROVED-001")
def test_an_unapproved_requirement_is_recorded_approved_false_and_capped_at_reproduced(write_evidence: Any) -> None:
    sink = MemorySink()
    sandbox = FakeSandbox(sink, SNAPSHOT, scripts={f"{STAGED}/R2/r3_fail.sh": Exec(1)})
    spec = boundary_spec(
        requirement("R1", command("boundary/oracles/r1_ok.sh")),
        requirement("R2", command("boundary/oracles/r3_fail.sh")),
    )
    draft = status_report(SpecStatus.DRAFT, approved=[], unapproved=["R1", "R2"])
    [r2] = _service(sandbox, sink).evaluate(RUN, loaded(spec), ["R2"], _ctx(approval=draft))
    assert (r2.outcome, r2.approved) == (V, False)  # computed for diagnostics, never approved
    assert r2.max_evidence_level is EvidenceLevel.REPRODUCED
    assert draft.max_evidence_level("R2") is EvidenceLevel.REPRODUCED
    reproduced = _finding(EvidenceLevel.REPRODUCED, approved=r2.approved)
    assert reproduced.evidence_level is EvidenceLevel.REPRODUCED
    with pytest.raises(ValidationError, match="CONFIRMED requires an approved requirement"):
        _finding(EvidenceLevel.CONFIRMED, approved=r2.approved)
    write_evidence("oracle_unapproved_001.json", {"outcome": r2.to_record(), "max_level": r2.max_evidence_level})


@pytest.mark.case("ORACLE-UNAPPROVED-001")
def test_an_approved_requirement_may_reach_confirmed() -> None:
    sink = MemorySink()
    sandbox = FakeSandbox(sink, SNAPSHOT, scripts={f"{STAGED}/R2/r3_fail.sh": Exec(1)})
    spec = boundary_spec(requirement("R2", command("boundary/oracles/r3_fail.sh")))
    [r2] = _service(sandbox, sink).evaluate(
        RUN, spec, ["R2"], _ctx(approval=status_report(SpecStatus.APPROVED, ["R2"]))
    )
    assert (r2.approved, r2.max_evidence_level) == (True, EvidenceLevel.CONFIRMED)
    assert _finding(EvidenceLevel.CONFIRMED, approved=r2.approved).evidence_level is EvidenceLevel.CONFIRMED


# -- state machine and failure handling --------------------------------------------------------------
def test_outcomes_are_immutable_once_recorded(caplog: pytest.LogCaptureFixture) -> None:
    sink = MemorySink()
    sandbox = FakeSandbox(sink, SNAPSHOT)
    spec = boundary_spec(requirement("R1", command("boundary/oracles/r1_ok.sh")))
    service = _service(sandbox, sink)
    caplog.set_level(logging.INFO, logger="ontral_boundary.oracle")
    first = service.evaluate(RUN, spec, ["R1"], _ctx())
    assert service.state(RUN.run_id) is EvaluationState.DONE
    with pytest.raises(BoundaryError) as again:
        service.evaluate(RUN, spec, ["R1"], _ctx())
    assert again.value.code is ErrorCode.CONFLICT
    assert service.outcomes(RUN.run_id) == tuple(first)
    events = [
        getattr(r, "boundary_fields", {})
        for r in caplog.records
        if getattr(r, "boundary_event", "") == "oracle.outcome"
    ]
    assert [{k: v for k, v in e.items() if k != "duration_ms"} for e in events] == [
        {"run_id": RUN.run_id, "requirement": "R1", "outcome": "SATISFIED", "mechanism": "command", "approved": True}
    ]


def test_unknown_requirement_ids_and_staging_failures() -> None:
    sink = MemorySink()
    spec = boundary_spec(requirement("R1", command("boundary/oracles/r1_ok.sh")))
    with pytest.raises(BoundaryError) as unknown:
        _service(FakeSandbox(sink, SNAPSHOT), sink).evaluate(RUN, spec, ["R9"], _ctx())
    assert unknown.value.code is ErrorCode.INVALID_ARGUMENT

    class Broken(FakeSandbox):
        def copy_in(self, h: Any, service: str, src: str, dest: str) -> None:
            raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "copy-in into the container failed")

    service = _service(Broken(sink, SNAPSHOT), sink)
    [outcome] = service.evaluate(RUN, spec, ["R1"], _ctx())
    assert (outcome.outcome, outcome.reason) == (U, "oracle execution failed (EXECUTION_BACKEND_UNAVAILABLE)")
    assert service.state(RUN.run_id) is EvaluationState.FAILED


def test_cancellation_and_unsupported_mechanisms_are_unknown_not_violated() -> None:
    from ontral_boundary.contracts.engine import CancelToken

    sink = MemorySink()
    token = CancelToken()
    token.cancel()
    spec = boundary_spec(requirement("R1", command("boundary/oracles/r1_ok.sh")))
    [cancelled] = _service(FakeSandbox(sink, SNAPSHOT), sink).evaluate(RUN, spec, ["R1"], _ctx(cancel=token))
    assert (cancelled.outcome, cancelled.reason) == (U, "cancelled")
    [unsupported] = _service(None, sink).evaluate(RUN, spec, ["R1"], _ctx())
    assert unsupported.outcome is U
    assert (unsupported.reason or "").startswith("UNSUPPORTED:")


def test_the_precheck_argv_is_a_fixed_vector() -> None:
    assert PRECHECK_ARGV == ("test", "!", "-e", STAGED, "-a", "!", "-L", STAGED)


def test_oracle_argv_uses_an_interpreter_for_scripts_and_never_a_shell_string() -> None:
    from ontral_boundary.oracle.mechanisms import oracle_argv

    assert oracle_argv(f"{STAGED}/R1/check.sh") == ["sh", f"{STAGED}/R1/check.sh"]
    assert oracle_argv(f"{STAGED}/R2/check_idempotency.py") == ["python3", f"{STAGED}/R2/check_idempotency.py"]
    assert oracle_argv(f"{STAGED}/R3/check") == [f"{STAGED}/R3/check"]


# -- R7-3: cancellation ------------------------------------------------------------------------------
def test_a_cancel_during_an_oracle_reaches_the_backend_and_the_evaluation_ends_failed() -> None:
    from ontral_boundary.contracts.engine import CancelToken

    sink = MemorySink()
    token = CancelToken()
    sandbox = FakeSandbox(sink, SNAPSHOT)
    sandbox.on_exec = lambda argv: token.cancel("user") if argv != PRECHECK_ARGV else None
    spec = boundary_spec(
        requirement("R1", command("boundary/oracles/r1_ok.sh")),
        requirement("R3", command("boundary/oracles/r3_fail.sh")),
    )
    service = _service(sandbox, sink)
    outcomes = service.evaluate(RUN, spec, ["R1", "R3"], _ctx(cancel=token))
    assert all(c.cancel is token for c in sandbox.calls if c.op == "exec")
    assert [(o.requirement_id, o.outcome, o.reason) for o in outcomes][1] == ("R3", U, "cancelled")
    assert service.state(RUN.run_id) is EvaluationState.FAILED


def test_an_evaluation_cancelled_before_it_starts_is_failed_never_done() -> None:
    from ontral_boundary.contracts.engine import CancelToken

    sink = MemorySink()
    token = CancelToken()
    token.cancel()
    service = _service(FakeSandbox(sink, SNAPSHOT), sink)
    spec = boundary_spec(requirement("R2"))
    [outcome] = service.evaluate(RUN, spec, ["R2"], _ctx(cancel=token))
    assert (outcome.outcome, outcome.reason) == (U, "cancelled")
    assert service.state(RUN.run_id) is EvaluationState.FAILED


# -- R7-5: oracle files the agent can reach ----------------------------------------------------------
@pytest.mark.case("ORACLE-COVERAGE-001")
@pytest.mark.parametrize(
    "path", ["environment/oracle.sh", "solution/check.sh", "Environment/app/check.py", "./solution/x.sh"]
)
def test_an_oracle_inside_the_build_context_or_the_solution_is_unsupported_and_never_run(path: str) -> None:
    sink = MemorySink()
    sandbox = FakeSandbox(sink, {path.removeprefix("./"): b"exit 0\n"})
    service = _service(sandbox, sink)
    spec = boundary_spec(requirement("R1", command(path)))
    entry = service.coverage_report(spec).entry("R1")
    assert entry.status == "UNSUPPORTED"
    assert "can reach the agent" in (entry.reason or "")
    [outcome] = service.evaluate(RUN, spec, ["R1"], _ctx())
    assert outcome.outcome is U
    assert sandbox.calls == []
