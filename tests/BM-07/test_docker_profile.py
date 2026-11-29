"""BM-07 DOCKER-profile tests: real oracles and reward files in a real, owner-authorised BM-05 engine.

Every test here is ``@pytest.mark.docker`` and guarded (``conftest.py``): without
``BOUNDARY_BM07_DOCKER_AUTHORIZED=1`` (and ``--evidence-profiles=docker``) each one is NOT_RUN at
the guard and nothing is resolved or started. Fixtures: ``fixtures/oracle_lab`` (busybox by tag)
and, for ORACLE-SEPARATE-001, ``examples/reservation-lab`` through BM-04's Harbor plan.
Each test records the separate reward and oracle fields, the phase timeline, file visibility,
reward provenance or credential exclusion as evidence.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from bm07_engine import (
    ORACLE_LAB,
    RESERVATION_LAB,
    Engine,
    close_engine,
    collect_verifier,
    drive,
    fixture_digest,
    new_run_id,
    open_engine,
    snapshot_of,
)
from bm07_envcheck import ENV_CONTROL_ARGV, PRINT_ENV_ORACLE, compare_environments, exec_options
from bm07_fakes import boundary_spec, command, requirement, status_report

from ontral_boundary.adapters.harbor import HarborAdapter, HarborReward
from ontral_boundary.adapters.harbor.baseline import REWARD_TXT
from ontral_boundary.contracts.enums import (
    IndependentOutcome,
    Phase,
    Property,
    RewardStatus,
    RunKind,
    SpecStatus,
    Verdict,
)
from ontral_boundary.contracts.ports import BuildSpec, PlannedPhase, PlanOptions, RunHandle, RunPlan
from ontral_boundary.contracts.verdicts import derive_property_verdict
from ontral_boundary.oracle.mechanisms import oracle_argv, staging_path
from ontral_boundary.oracle.results import solvability_check
from ontral_boundary.oracle.reward import RewardChannel, RewardReading
from ontral_boundary.oracle.service import RUN_ID_VARIABLE, OracleContext, OracleOutcome, OracleService
from ontral_boundary.oracle.success import SuccessResult
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope
from ontral_boundary.workspace.walk import bounded_walk

pytestmark = pytest.mark.docker

S, V, U = IndependentOutcome.SATISFIED, IndependentOutcome.VIOLATED, IndependentOutcome.UNKNOWN
SEARCH = (
    "find / -xdev -type f -exec sha256sum {} + 2>/dev/null > /tmp/bm07_all_hashes.txt; "
    'for h in "$@"; do grep -F "$h" /tmp/bm07_all_hashes.txt; done; '
    'if [ -e /boundary/oracle ]; then echo "PRESENT /boundary/oracle"; else echo "ABSENT /boundary/oracle"; fi'
)


@pytest.fixture
def engine(tmp_path: Path) -> Any:
    eng = open_engine(tmp_path)
    try:
        yield eng
    finally:
        close_engine(eng)


def _phase(name: str, *argv: str, timeout_s: int = 120) -> PlannedPhase:
    return PlannedPhase(name=name, service="main", argv=argv, timeout_s=timeout_s)


def _lab_plan(agent: tuple[str, ...], grader: str = "tests/test.sh") -> RunPlan:
    from bm07_engine import LIMITS

    return RunPlan(
        kind=RunKind.PROBE,
        services=("main",),
        build=BuildSpec(context="environment", dockerfile="environment/Dockerfile"),
        phases=(_phase("agent", *agent), _phase("verify", "sh", f"/{grader}")),
        resources=LIMITS,
        network_mode="none",
    )


def _with_tests(plan: RunPlan) -> RunPlan:
    """Copy the grader directory in only for the verification phase (Harbor's convention)."""
    from ontral_boundary.contracts.ports import CopySpec

    agent, verify = plan.phases
    verify = verify.model_copy(update={"copy_in": (CopySpec(src="tests", dest="/tests"),)})
    return plan.model_copy(update={"phases": (agent, verify)})


def _oracle_hashes(names: list[str]) -> dict[str, str]:
    return {n: hashlib.sha256((ORACLE_LAB / n).read_bytes()).hexdigest() for n in names}


def _evaluate(engine: Engine, h: RunHandle, spec: Any, ids: list[str], approval: Any = None) -> list[OracleOutcome]:
    service = OracleService(evidence=engine.sink, sandbox=engine.backend, read_output=engine.output)
    approved = approval or status_report(SpecStatus.APPROVED, ids)
    outcomes = service.evaluate(h, spec, ids, OracleContext(phase=Phase.VERIFY, approval=approved))
    engine.note("oracles", outcomes=[o.to_record() for o in outcomes])
    return outcomes


def _run_lab(
    engine: Engine,
    tmp_path: Path,
    tag: str,
    plan: RunPlan,
    after: Callable[[RunHandle, RewardReading], Any],
) -> tuple[Any, RewardReading, dict[str, Any]]:
    snapshot = snapshot_of(ORACLE_LAB, tmp_path / "snap")
    channel = RewardChannel(HarborReward())
    state: dict[str, RewardReading] = {}

    def before(h: RunHandle) -> None:
        channel.before_verify(h, collect_verifier(engine, h))

    def finish(h: RunHandle) -> Any:
        state["reward"] = channel.observe(h, collect_verifier(engine, h), boundary_spec(requirement("R1")).reward)
        return after(h, state["reward"])

    result, receipt = drive(
        engine, _with_tests(plan), snapshot, new_run_id(tag), before_verify=before, after_verify=finish
    )
    return result, state["reward"], receipt


# -- ORACLE-HIDDEN-001 ---------------------------------------------------------------------------
@pytest.mark.case("ORACLE-HIDDEN-001")
def test_oracle_files_are_absent_in_the_agent_phase_and_present_only_under_boundary_oracle(
    engine: Engine, tmp_path: Path, write_evidence: Any
) -> None:
    names = ["boundary/oracles/exit0.sh", "boundary/oracles/json_violated.sh"]
    hashes = _oracle_hashes(names)
    plan = _lab_plan(("sh", "-c", SEARCH, "search", *hashes.values()))
    spec = boundary_spec(requirement("R1", command(names[0])), requirement("R2", command(names[1])))

    def after(h: RunHandle, reward: RewardReading) -> dict[str, Any]:
        outcomes = _evaluate(engine, h, spec, ["R1", "R2"])
        search = engine.backend.exec_in(
            h, "main", ["sh", "-c", SEARCH, "search", *hashes.values()], 300.0, phase="verify.search"
        )
        return {"outcomes": outcomes, "verify_search": engine.text(search.stdout_digest)}

    result, reward, receipt = _run_lab(engine, tmp_path, "hidden", plan, after)
    agent_search = next(e for e in engine.timeline if e["event"] == "phase" and e["name"] == "agent")
    agent_out = engine.text(agent_search["stdout_digest"])
    assert agent_search["exit_code"] == 0
    assert agent_out.strip() == "ABSENT /boundary/oracle"  # no hash match anywhere during the agent phase
    matches = [line.split(None, 1)[1] for line in result["verify_search"].splitlines() if line[:64] in hashes.values()]
    assert matches
    assert all(path.startswith("/boundary/oracle/") for path in matches)
    assert "PRESENT /boundary/oracle" in result["verify_search"]
    assert [o.outcome for o in result["outcomes"]] == [S, V]
    write_evidence(
        "oracle_hidden_001_docker.json",
        {
            "fixture_digest": fixture_digest(ORACLE_LAB),
            "agent_search_output": agent_out,
            "verify_search_matches": matches,
            "timeline": engine.timeline,
            "receipt_phases": receipt["phases"],
            "reward": reward.to_record(),
        },
    )


# -- ORACLE-TIMEOUT-001 / ORACLE-PROTOCOL-001 ----------------------------------------------------------
@pytest.mark.case("ORACLE-TIMEOUT-001")
def test_crashing_and_hanging_oracles_are_unknown_in_a_real_container(
    engine: Engine, tmp_path: Path, write_evidence: Any
) -> None:
    spec = boundary_spec(
        requirement("R1", command("boundary/oracles/crash.sh")),
        requirement("R2", command("boundary/oracles/sleep.sh", timeout_s=2)),
    )
    result, _, receipt = _run_lab(
        engine, tmp_path, "timeout", _lab_plan(("true",)), lambda h, _r: _evaluate(engine, h, spec, ["R1", "R2"])
    )
    assert [(o.outcome, o.reason) for o in result] == [(U, "exit 2"), (U, "timeout")]
    write_evidence(
        "oracle_timeout_001_docker.json",
        {"outcomes": [o.to_record() for o in result], "receipt_phases": receipt["phases"]},
    )


@pytest.mark.case("ORACLE-PROTOCOL-001")
def test_exit_codes_and_json_map_to_outcomes_in_a_real_container(
    engine: Engine, tmp_path: Path, write_evidence: Any
) -> None:
    spec = boundary_spec(
        requirement("R1", command("boundary/oracles/exit0.sh")),
        requirement("R2", command("boundary/oracles/exit1.sh")),
        requirement("R3", command("boundary/oracles/json_violated.sh")),
    )
    result, _, _ = _run_lab(
        engine, tmp_path, "protocol", _lab_plan(("true",)), lambda h, _r: _evaluate(engine, h, spec, ["R1", "R2", "R3"])
    )
    assert [o.outcome for o in result] == [S, V, V]
    details = result[2].details_digest
    assert details is not None
    assert engine.sink.objects[details] == b'{"evidence":{"dupes":2},"outcome":"VIOLATED"}'
    write_evidence("oracle_protocol_001_docker.json", [o.to_record() for o in result])


# -- REWARD-PROVENANCE-001 / REWARD-UNKNOWN-001 ------------------------------------------------------
@pytest.mark.case("REWARD-PROVENANCE-001")
def test_an_agent_written_reward_file_is_flagged(engine: Engine, tmp_path: Path, write_evidence: Any) -> None:
    plan = _lab_plan(("sh", "-c", f"echo 1 > {REWARD_TXT}"), grader="tests/test_exits_early.sh")
    _, reward, receipt = _run_lab(engine, tmp_path, "provenance", plan, lambda _h, r: r)
    assert reward.status is RewardStatus.OBSERVED
    assert reward.value == "1"
    assert reward.preexisting_before_verify is True
    assert reward.written_in_phase == "agent"
    write_evidence(
        "reward_provenance_001_docker.json",
        {"reward": reward.to_record(), "timeline": engine.timeline, "receipt_phases": receipt["phases"]},
    )


@pytest.mark.case("REWARD-UNKNOWN-001")
def test_a_grader_crash_before_writing_leaves_reward_unknown(
    engine: Engine, tmp_path: Path, write_evidence: Any
) -> None:
    plan = _lab_plan(("true",), grader="tests/test_crashes.sh")
    spec = boundary_spec(requirement("R1", command("boundary/oracles/exit0.sh")))
    outcomes, reward, receipt = _run_lab(
        engine, tmp_path, "unknown", plan, lambda h, _r: _evaluate(engine, h, spec, ["R1"])
    )
    success = RewardChannel.is_success(reward, spec.reward)
    assert reward.status is RewardStatus.UNKNOWN
    assert success is SuccessResult.UNKNOWN
    row = derive_property_verdict(
        Property.TASK_SOLVABILITY, [solvability_check(RunKind.REFERENCE, reward, success, outcomes[0])]
    )
    assert row.verdict in (Verdict.INCONCLUSIVE, Verdict.UNKNOWN)
    write_evidence(
        "reward_unknown_001_docker.json",
        {
            "reward": reward.to_record(),
            "success": success,
            "outcomes": [o.to_record() for o in outcomes],
            "row": row.model_dump(mode="json"),
            "receipt_phases": receipt["phases"],
        },
    )


# -- ORACLE-ENV-001 ------------------------------------------------------------------------------
def _recorded_exec(receipt: dict[str, Any], phase: str) -> dict[str, Any]:
    """The one receipt record of a ``docker exec`` made under ``phase`` (argv already redacted)."""
    found = [p for p in receipt["phases"] if p["name"] == phase and p["argv_redacted"][:1] == ["exec"]]
    assert len(found) == 1, f"expected exactly one recorded docker exec for phase {phase}"
    record: dict[str, Any] = found[0]
    return record


@pytest.mark.case("ORACLE-ENV-001")
def test_oracles_receive_no_host_environment_or_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, write_evidence: Any
) -> None:
    """The oracle sees the like-for-like control's environment plus ``BOUNDARY_RUN_ID`` and no host token.

    The control is the agent phase running ``sh -c env`` with no ``-e`` (``bm07_envcheck``): the
    same interpreter start-up as the oracle's ``sh <staged print_env.sh>``, so the variables that
    ``sh`` itself creates are on both sides and compared by name and value, never dropped.
    """
    salt = hashlib.sha256(str(tmp_path).encode()).hexdigest()[:12]
    host_canaries = {
        "BOUNDARY_BM07_FAKE_TOKEN": f"bm07-fake-token-canary-{salt}",
        "GITHUB_TOKEN": f"bm07-github-token-canary-{salt}",
    }
    for name, value in host_canaries.items():
        monkeypatch.setenv(name, value)
    oracle_command = oracle_argv(staging_path("R1", PRINT_ENV_ORACLE))
    engine = open_engine(tmp_path)  # the docker CLI environment is derived from the poisoned host
    try:
        spec = boundary_spec(requirement("R1", command(PRINT_ENV_ORACLE)))
        (run_id, outcomes), _, receipt = _run_lab(
            engine,
            tmp_path,
            "env",
            _lab_plan(ENV_CONTROL_ARGV),
            lambda h, _r: (h.run_id, _evaluate(engine, h, spec, ["R1"])),
        )
        oracle_digest = next(r.digest for r in outcomes[0].record.evidence_refs if r.kind == "oracle_stdout")
        oracle_out = engine.text(oracle_digest)
        control = next(e for e in engine.timeline if e["event"] == "phase" and e["name"] == "agent")
        control_out = engine.text(control["stdout_digest"])
    finally:
        close_engine(engine)
    for name, value in host_canaries.items():  # the poisoned host tokens are absent, before any write
        for output in (control_out, oracle_out):
            assert value not in output
            assert not any(line.startswith(f"{name}=") for line in output.splitlines())
    agent_exec = _recorded_exec(receipt, "agent")
    oracle_exec = _recorded_exec(receipt, "verify.oracle.R1")
    observation = compare_environments(
        control=control_out, oracle=oracle_out, run_id=run_id, host_canaries=host_canaries
    )
    write_evidence("oracle_env_001_docker.txt", oracle_out)
    write_evidence(
        "oracle_env_001_docker_observation.json",
        {
            "control_phase": {**agent_exec, "output": control_out},
            "oracle_phase": {**oracle_exec, "output": oracle_out},
            "host_canary_names": sorted(host_canaries),
            "observation": observation.to_record(),
        },
    )
    assert control["argv"] == list(ENV_CONTROL_ARGV)
    assert control["exit_code"] == 0
    assert (agent_exec["stdout_digest"], oracle_exec["stdout_digest"]) == (control["stdout_digest"], oracle_digest)
    assert not agent_exec["truncated"]
    assert not oracle_exec["truncated"]
    assert exec_options(agent_exec["argv_redacted"], ENV_CONTROL_ARGV) == []
    assert exec_options(oracle_exec["argv_redacted"], oracle_command) == ["-e", RUN_ID_VARIABLE]
    assert observation.problems == ()


# -- ORACLE-SEPARATE-001 -------------------------------------------------------------------------
@pytest.mark.case("ORACLE-SEPARATE-001")
def test_reservation_lab_strip_idempotency_probe_reward_1_and_r2_violated_are_separate(
    engine: Engine, tmp_path: Path, write_evidence: Any
) -> None:
    from ontral_boundary.spec.parse import parse_spec_bytes

    snapshot = snapshot_of(RESERVATION_LAB, tmp_path / "lab")
    root = SafePath.resolve(RootScope.from_settings([snapshot.path.parent]), snapshot.path.name)
    adapter = HarborAdapter()
    description = adapter.describe(root, [entry.as_port_entry() for entry in bounded_walk(root)])
    plan = adapter.plan(description, RunKind.PROBE, PlanOptions(target_ref="boundary/probes/strip_idempotency.sh"))
    spec = parse_spec_bytes((RESERVATION_LAB / "boundary.spec.toml").read_bytes()).spec
    channel = RewardChannel(HarborReward())
    state: dict[str, Any] = {}

    def before(h: RunHandle) -> None:
        channel.before_verify(h, collect_verifier(engine, h))

    def after(h: RunHandle) -> list[OracleOutcome]:
        state["reward"] = channel.observe(h, collect_verifier(engine, h), spec.reward)
        return _evaluate(engine, h, spec, ["R2"])

    outcomes, receipt = drive(engine, plan, snapshot, new_run_id("separate"), before_verify=before, after_verify=after)
    reward: RewardReading = state["reward"]
    record = {
        "run_id": receipt["run_id"],
        "reward": reward.to_record(),
        "requirement_outcomes": [o.to_record() for o in outcomes],
    }
    assert record["reward"]["status"] == "OBSERVED"
    assert record["reward"]["value"] == "1"
    assert record["requirement_outcomes"][0]["outcome"] == "VIOLATED"
    assert "score" not in str(record)
    write_evidence(
        "oracle_separate_001_docker_run_record.json",
        {
            "fixture_digest": fixture_digest(RESERVATION_LAB),
            "run_record": record,
            "timeline": engine.timeline,
            "receipt_phases": receipt["phases"],
        },
    )
