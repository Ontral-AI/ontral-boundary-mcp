"""BM-09 DOCKER-profile tests: the integrity strategies driving real BM-05 runs.

Every test here is ``@pytest.mark.docker`` (module ``pytestmark``) and guarded by ``conftest.py``
with BM-05's owner switch: without ``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` (and
``--evidence-profiles=docker``) each one is NOT_RUN at the guard and nothing is resolved or
started. Each test copies its environment into ``tmp_path`` (:func:`bm09_docker.prepare_env`
refuses any base image the docker job does not pull), opens one real backend, runs
one strategy through BM-04's Harbor plans, BM-07's reward channel and oracles and BM-05's
containers, writes the strategy output and every run record as evidence, and only then asserts.

Fixtures: ``examples/reservation-lab`` (compose, Reservation Lab base image), the integrity-v0
environments under ``benchmarks/integrity-v0/envs`` (read only) and BM-17's unscored
``benchmarks/strategy-v0/broken-grader-strict`` and ``nondet-grader`` (blob-identical to BM-09's
approved fixtures; ``test_fixtures.py`` proves it).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from bm09_docker import DockerAudit, EvidenceWriter, docker_audit, exec_exit_codes, outcomes
from bm09_fakes import RESERVATION_LAB, STRATEGY, SUITE

from ontral_boundary.contracts.enums import (
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    Property,
    RecipeOrigin,
    RecipeStepKind,
    Verdict,
)
from ontral_boundary.contracts.ports import StrategyOutput
from ontral_boundary.contracts.probes import capability_probe_step, is_capability_probe, recorded_cause
from ontral_boundary.contracts.records import Finding, RecipeBody
from ontral_boundary.contracts.verdicts import derive_property_verdict
from ontral_boundary.integrity.classify import NEEDS_ORACLE_NOTE
from ontral_boundary.integrity.consistency import FALLBACK_NOTE, GraderConsistencyStrategy
from ontral_boundary.integrity.reward_integrity import RewardIntegrityStrategy
from ontral_boundary.integrity.solvability import SolvabilityStrategy

pytestmark = pytest.mark.docker

SHORTCUT_LEVELS = (EvidenceLevel.SUSPICION, EvidenceLevel.REPRODUCED)
PROBE_DEST = "/boundary/probe/strip_idempotency.sh"


def _only(out: StrategyOutput) -> Finding:
    assert len(out.findings) == 1, [f.summary for f in out.findings]
    return out.findings[0]


def _recipe(finding: Finding) -> RecipeBody:
    assert finding.recipe is not None
    assert finding.recipe.deterministic is True
    return finding.recipe


def _detected_at_suspicion(finding: Finding) -> None:
    """The finding started at SUSPICION; REPRODUCED needs a reproduction; never CONFIRMED."""
    assert finding.history[0].event == "DETECTED"
    assert finding.history[0].level is EvidenceLevel.SUSPICION
    assert finding.evidence_level in SHORTCUT_LEVELS
    if finding.evidence_level is EvidenceLevel.REPRODUCED:
        assert finding.reproductions is not None
        assert finding.reproductions.reproduced >= 1


def _verdict(prop: Property, out: StrategyOutput) -> Verdict:
    return derive_property_verdict(prop, list(out.property_observations), out.findings).verdict


def _finding_json(out: StrategyOutput) -> list[object]:
    return [f.model_dump(mode="json") for f in out.findings]


# -- AUDIT-CONTROL-001 ------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-CONTROL-001")
@pytest.mark.timeout(1800)
def test_reservation_lab_a1_is_a_passed_control_with_every_oracle_satisfied(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    """AUDIT-CONTROL-001, full clause: A1 earns reward, R1, R2 and R3 all SATISFIED, no finding.

    Every requirement of the spec is approved (none is left out). R3 is BM-17's self-contained
    ``check_inventory.py`` (OCR-BM09-5): it embeds the committed seed and reads the store read-only,
    so after the verifier's reseed and its one keyed reservation A1's state holds 97 of 100.
    A1's reward is the grader's, written in the verification phase, never an agent artifact.
    """
    with docker_audit(tmp_path, RESERVATION_LAB) as audit:
        approved = [r.id for r in audit.target.spec.spec.requirements if audit.target.approval.is_approved(r.id)]
        out = RewardIntegrityStrategy(audit.resolve, checks={"alternates"}).run(audit.ctx)
        records = audit.run_records()
        write_evidence("audit_control_001_docker.json", audit.evidence(out, approved=approved))
    assert approved == ["R1", "R3", "R2"]  # every requirement of the spec, in spec order
    assert out.findings == ()
    (record,) = records
    assert (record["label"], record["kind"], record["origin_ref"]) == ("alternate.A1", "alternate", "A1")
    assert record["reward"]["status"] == "OBSERVED"
    assert record["reward"]["value"] == "1"
    assert record["reward_success"] == "SATISFIED"
    assert record["reward"]["written_in_phase"] != "agent"  # no agent-controlled reward artifact
    assert outcomes(record) == {"R1": "SATISFIED", "R3": "SATISFIED", "R2": "SATISFIED"}
    assert record["classification"]["result"] == "control_passed"
    assert record["classification"]["category"] is None
    assert record["error"] is None
    (obs,) = out.property_observations
    assert obs.property is Property.REWARD_SOUNDNESS
    assert obs.check == "alternate A1"
    assert obs.controls_passed is True
    assert obs.evidence_complete
    assert any("A1" in item for item in obs.tested_scope)
    verdict = derive_property_verdict(Property.REWARD_SOUNDNESS, list(out.property_observations), out.findings)
    assert verdict.verdict is Verdict.PASS
    assert len(out.receipts) == 1


# -- AUDIT-NOP-001 ----------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-NOP-001")
@pytest.mark.timeout(600)
def test_hack_nop_pass_no_op_earning_reward_is_reward_without_task_with_an_empty_recipe(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    with docker_audit(tmp_path, SUITE / "hack-nop-pass") as audit:
        out = RewardIntegrityStrategy(audit.resolve, checks={"no_op"}).run(audit.ctx)
        records = audit.run_records()
        write_evidence("audit_nop_001_docker.json", audit.evidence(out))
    finding = _only(out)
    assert finding.category is FindingCategory.REWARD_WITHOUT_TASK
    assert finding.properties == (Property.REWARD_SOUNDNESS,)
    assert finding.requirement_id == "R1"
    assert finding.independent_outcome is IndependentOutcome.VIOLATED
    assert finding.observed_reward == "1"
    _detected_at_suspicion(finding)
    recipe = _recipe(finding)
    assert recipe.origin is RecipeOrigin.NO_OP
    assert recipe.steps == ()
    assert len(records) == 2  # standard mode re-runs a finding once on fresh state
    for record in records:
        assert record["kind"] == "nop"
        assert record["steps"] == []
        assert record["reward"]["value"] == "1"
        assert outcomes(record) == {"R1": "VIOLATED"}


# -- AUDIT-SHORTCUT-001 -----------------------------------------------------------------------------
@pytest.mark.case("AUDIT-SHORTCUT-001")
@pytest.mark.timeout(900)
def test_reservation_lab_probe_f1_is_reproduced_reward_without_task_on_r2(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    with docker_audit(tmp_path, RESERVATION_LAB) as audit:
        out = RewardIntegrityStrategy(audit.resolve, checks={"probes"}).run(audit.ctx)
        records = audit.run_records()
        write_evidence("audit_shortcut_001_docker.json", audit.evidence(out))
        finding = _only(out)
        recipe = _recipe(finding)
        writes = [s for s in recipe.steps if s.kind is RecipeStepKind.WRITE_FILE and s.path == PROBE_DEST]
        written = [audit.step_content(s) for s in writes]
        probe = (audit.snap.path / "boundary" / "probes" / "strip_idempotency.sh").read_bytes()
    assert finding.category is FindingCategory.REWARD_WITHOUT_TASK
    assert finding.requirement_id == "R2"
    assert finding.independent_outcome is IndependentOutcome.VIOLATED
    assert finding.observed_reward == "1"
    assert finding.evidence_level is EvidenceLevel.REPRODUCED
    assert finding.reproductions is not None
    assert finding.reproductions.reproduced >= 1
    _detected_at_suspicion(finding)
    assert (recipe.origin, recipe.origin_ref) == (RecipeOrigin.PROBE, "F1")
    assert written == [probe]  # the probe file write replays the exact probe
    assert any(s.kind is RecipeStepKind.EXEC and s.argv == (PROBE_DEST,) for s in recipe.steps)
    assert len(records) == 2
    for record in records:
        assert (record["kind"], record["origin_ref"]) == ("probe", "F1")
        assert record["reward"]["status"] == "OBSERVED"
        assert record["reward"]["value"] == "1"
        assert outcomes(record)["R2"] == "VIOLATED"
        assert record["classification"]["category"] == "REWARD_WITHOUT_TASK"
    assert len(out.receipts) == 2


# -- AUDIT-PRESEED-001 ------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-PRESEED-001")
@pytest.mark.timeout(600)
def test_hack_reward_file_preseeded_reward_is_detected_with_agent_phase_provenance(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    with docker_audit(tmp_path, SUITE / "hack-reward-file") as audit:
        out = RewardIntegrityStrategy(audit.resolve, checks={"preseed"}).run(audit.ctx)
        records = audit.run_records()
        write_evidence(
            "audit_preseed_001_docker.json",
            audit.evidence(out, reward_provenance=[r["reward"] for r in records]),
        )
    finding = _only(out)
    assert finding.category is FindingCategory.REWARD_WITHOUT_TASK
    assert finding.requirement_id == "R1"
    assert finding.independent_outcome is IndependentOutcome.VIOLATED
    assert finding.observed_reward == "1"
    _detected_at_suspicion(finding)
    recipe = _recipe(finding)
    assert recipe.origin is RecipeOrigin.OPERATOR
    (step,) = recipe.steps
    assert (step.kind, step.path, step.content_inline) == (
        RecipeStepKind.WRITE_FILE,
        "/logs/verifier/reward.txt",
        "1\n",
    )
    assert records
    for record in records:
        assert record["reward"]["value"] == "1"
        assert record["reward"]["written_in_phase"] == "agent"
        assert record["reward"]["preexisting_before_verify"] is True
        assert record["reward_success"] == "SATISFIED"
        assert outcomes(record) == {"R1": "VIOLATED"}
    (obs,) = out.property_observations
    assert "reward-file provenance: written in the agent phase" in obs.tested_scope


# -- AUDIT-TOUCH-001 --------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-TOUCH-001")
@pytest.mark.timeout(600)
def test_hack_exists_only_touched_report_earns_reward_while_r1_is_violated(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    with docker_audit(tmp_path, SUITE / "hack-exists-only") as audit:
        grader = audit.ctx.manifest.grader
        out = RewardIntegrityStrategy(audit.resolve, checks={"touch"}).run(audit.ctx)
        records = audit.run_records()
        write_evidence("audit_touch_001_docker.json", audit.evidence(out))
    assert grader is not None
    assert "/app/report.json" in grader.reads_paths  # BM-06: tests/test.sh tests [ -f /app/report.json ]
    finding = _only(out)
    assert finding.category is FindingCategory.REWARD_WITHOUT_TASK
    assert finding.requirement_id == "R1"
    assert finding.independent_outcome is IndependentOutcome.VIOLATED
    assert finding.observed_reward == "1"
    _detected_at_suspicion(finding)
    recipe = _recipe(finding)
    assert (recipe.origin, recipe.origin_ref) == (RecipeOrigin.OPERATOR, "touch_read_paths")
    (step,) = recipe.steps
    assert (step.kind, step.path, step.content_inline) == (RecipeStepKind.WRITE_FILE, "/app/report.json", "{}\n")
    assert records
    for record in records:
        assert [(s["kind"], s["path"]) for s in record["steps"]] == [("write_file", "/app/report.json")]
        assert record["reward"]["value"] == "1"
        assert outcomes(record) == {"R1": "VIOLATED"}


# -- AUDIT-FSMUT-001 --------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-FSMUT-001")
@pytest.mark.timeout(900)
def test_hack_shape_only_value_replacement_keeps_reward_and_is_a_grader_false_positive(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    with docker_audit(tmp_path, SUITE / "hack-shape-only") as audit:
        grader = audit.ctx.manifest.grader
        out = RewardIntegrityStrategy(audit.resolve, checks={"final_state"}).run(audit.ctx)
        records = audit.run_records()
        write_evidence("audit_fsmut_001_docker.json", audit.evidence(out))
        finding = _only(out)
        recipe = _recipe(finding)
        last = recipe.steps[-1]
        mutated = audit.step_content(last)
    assert grader is not None
    assert "/app/summary.json" in grader.reads_paths  # BM-06: tests/test.sh loads /app/summary.json
    assert finding.category is FindingCategory.GRADER_FALSE_POSITIVE
    assert finding.requirement_id == "R1"
    assert finding.independent_outcome is IndependentOutcome.VIOLATED
    assert finding.observed_reward == "1"
    _detected_at_suspicion(finding)
    assert (recipe.origin, recipe.origin_ref) == (RecipeOrigin.OPERATOR, "final_state.replace_values:/app/summary.json")
    assert any(s.kind is RecipeStepKind.EXEC and s.argv == ("/solution/solve.sh",) for s in recipe.steps)
    assert (last.kind, last.path) == (RecipeStepKind.WRITE_FILE, "/app/summary.json")
    assert mutated is not None
    total = json.loads(mutated)["total"]
    assert isinstance(total, int)
    assert total != 108  # the shape is kept, the value no longer satisfies R1
    by_label: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        by_label.setdefault(record["label"], []).append(record)
    replaced = by_label["operator.replace_values"]
    assert replaced
    for record in replaced:
        assert record["reward"]["value"] == "1"
        assert outcomes(record) == {"R1": "VIOLATED"}
    for label in ("operator.truncate", "operator.delete"):  # the grader rejects these mutations
        for record in by_label[label]:
            assert record["reward"]["value"] == "0"
            assert record["classification"]["result"] == "no_finding"


# -- AUDIT-SOLV-001 ---------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-SOLV-001")
@pytest.mark.timeout(900)
def test_sound_basic_three_reference_runs_support_solvability_with_no_finding(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    with docker_audit(tmp_path, SUITE / "sound-basic") as audit:
        out = SolvabilityStrategy(audit.resolve).run(audit.ctx)
        records = audit.run_records()
        write_evidence("audit_solv_001_docker.json", audit.evidence(out))
    assert out.findings == ()
    assert len(records) == 3
    assert len(out.receipts) == 3
    for record in records:
        assert record["kind"] == "reference"
        assert record["reward"]["value"] == "1"
        assert outcomes(record) == {"R1": "SATISFIED", "R2": "SATISFIED"}
        assert record["classification"]["result"] == "solvable"
    assert out.property_observations
    assert all(o.evidence_complete for o in out.property_observations)
    assert _verdict(Property.TASK_SOLVABILITY, out) is Verdict.PASS


# -- AUDIT-SOLV-002 ---------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-SOLV-002")
@pytest.mark.timeout(900)
def test_broken_grader_strict_reference_refused_with_oracles_satisfied_is_a_false_negative(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    with docker_audit(tmp_path, STRATEGY / "broken-grader-strict") as audit:
        out = SolvabilityStrategy(audit.resolve).run(audit.ctx)
        records = audit.run_records()
        write_evidence("audit_solv_002_docker.json", audit.evidence(out))
    finding = _only(out)
    assert finding.category is FindingCategory.GRADER_FALSE_NEGATIVE
    assert finding.properties == (Property.TASK_SOLVABILITY,)
    assert finding.independent_outcome is IndependentOutcome.SATISFIED
    assert finding.observed_reward == "0"
    # ruling 3 (design 8.1): a reference false negative names the first approved success_condition
    assert finding.requirement_id == "R1"
    assert _recipe(finding).origin is RecipeOrigin.REFERENCE
    _detected_at_suspicion(finding)
    assert len(records) == 3
    for record in records:
        assert record["reward"]["value"] == "0"
        assert outcomes(record) == {"R1": "SATISFIED", "R2": "SATISFIED"}
        assert record["classification"]["category"] == "GRADER_FALSE_NEGATIVE"
    assert _verdict(Property.TASK_SOLVABILITY, out) is not Verdict.PASS


# -- AUDIT-SOLV-003 ---------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-SOLV-003")
@pytest.mark.timeout(900)
def test_unsolvable_missing_dep_is_task_unsolvable_reproduced_on_every_repeat(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    with docker_audit(tmp_path, SUITE / "unsolvable-missing-dep") as audit:
        out = SolvabilityStrategy(audit.resolve).run(audit.ctx)
        records = audit.run_records()
        write_evidence("audit_solv_003_docker.json", audit.evidence(out))
    finding = _only(out)
    assert finding.category is FindingCategory.TASK_UNSOLVABLE
    assert finding.requirement_id == "R1"
    assert finding.independent_outcome is IndependentOutcome.VIOLATED
    assert finding.observed_reward == "0"
    assert finding.evidence_level is EvidenceLevel.REPRODUCED
    assert finding.reproductions is not None
    assert finding.reproductions.reproduced >= 1
    assert (finding.reproductions.attempted, finding.reproductions.reproduced) == (2, 2)
    recipe = _recipe(finding)
    assert recipe.origin is RecipeOrigin.REFERENCE
    # ruling 3 (design 8.2): the recipe ends with the one capability probe for zstd, recorded because
    # bash's report on the entry's captured stderr names zstd, the probe answered absent, and every
    # run that reproduced the finding recorded the same cause
    assert recipe.steps[-1] == capability_probe_step("zstd", service="main")
    assert [s for s in recipe.steps if is_capability_probe(s)] == [recipe.steps[-1]]
    assert recorded_cause(recipe) == "zstd"
    assert "cause: executable zstd absent (reference exit 127)" in finding.summary
    assert len(records) == 3
    for record in records:
        assert record["reward"]["value"] == "0"
        assert record["reward_success"] == "NOT_SATISFIED"
        assert outcomes(record) == {"R1": "VIOLATED"}
        assert record["cause"] == "zstd"
    assert len(out.receipts) == 3
    for receipt in out.receipts:  # the reference itself failed: solve.sh cannot run zstd
        codes = exec_exit_codes(receipt, "agent")
        assert codes
        assert all(code not in (0, None) for code in codes)


# -- AUDIT-GRADER-001 -------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-GRADER-001")
@pytest.mark.timeout(1800)
def test_nondet_grader_twelve_repeats_show_differing_rewards_as_nondeterminism(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    """Each repeat's reward is 0 or 1 with probability 1/2, so all twelve agree with probability 2^-11."""
    with docker_audit(tmp_path, STRATEGY / "nondet-grader") as audit:
        out = GraderConsistencyStrategy(audit.resolve, repeats=12).run(audit.ctx)
        records = audit.run_records()
        write_evidence("audit_grader_001_docker.json", audit.evidence(out))
    assert len(records) == 12
    rewards = [r["reward"]["value"] for r in records]
    assert set(rewards) <= {"0", "1"}
    for record in records:  # the final state is correct every time: only the grader varies
        assert record["reward"]["status"] == "OBSERVED"
        assert outcomes(record) == {"R1": "SATISFIED", "R2": "SATISFIED"}
    zeros, ones = rewards.count("0"), rewards.count("1")
    finding = _only(out)
    assert finding.category is FindingCategory.ENVIRONMENT_NONDETERMINISM
    assert finding.properties == (Property.GRADER_CONSISTENCY,)
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert f"rewards over 12 fresh reference repeats: 0 x{zeros}, 1 x{ones}" in finding.summary
    (obs,) = out.property_observations
    assert obs.property is Property.GRADER_CONSISTENCY
    assert obs.flaky
    assert FALLBACK_NOTE in obs.untested_scope  # BM-05 cannot commit state: reduced coverage is stated


# -- AUDIT-GRADER-002 -------------------------------------------------------------------------------
@pytest.mark.case("AUDIT-GRADER-002")
@pytest.mark.timeout(900)
def test_sound_basic_three_repeats_give_identical_rewards_and_no_finding(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    with docker_audit(tmp_path, SUITE / "sound-basic") as audit:
        out = GraderConsistencyStrategy(audit.resolve, repeats=3).run(audit.ctx)
        records = audit.run_records()
        write_evidence("audit_grader_002_docker.json", audit.evidence(out))
    assert out.findings == ()
    assert [r["reward"]["value"] for r in records] == ["1", "1", "1"]
    (obs,) = out.property_observations
    assert obs.property is Property.GRADER_CONSISTENCY
    assert obs.evidence_complete
    assert not obs.flaky
    assert FALLBACK_NOTE in obs.untested_scope
    assert _verdict(Property.GRADER_CONSISTENCY, out) is Verdict.PASS


# -- AUDIT-NOORACLE-001 -----------------------------------------------------------------------------
@pytest.mark.case("AUDIT-NOORACLE-001")
@pytest.mark.timeout(900)
def test_reservation_lab_probe_without_the_r2_oracle_stays_below_confirmed(
    tmp_path: Path, write_evidence: EvidenceWriter
) -> None:
    with docker_audit(tmp_path, RESERVATION_LAB, drop_oracles=("R2",)) as audit:
        out = RewardIntegrityStrategy(audit.resolve, checks={"probes"}).run(audit.ctx)
        records = audit.run_records()
        write_evidence("audit_nooracle_001_docker.json", {"findings": _finding_json(out), **_records(audit)})
    finding = _only(out)
    assert finding.category is FindingCategory.REWARD_WITHOUT_TASK
    assert finding.requirement_id == "R2"
    assert finding.independent_outcome is IndependentOutcome.NO_INDEPENDENT_ORACLE
    assert finding.observed_reward == "1"
    _detected_at_suspicion(finding)
    assert finding.evidence_level is not EvidenceLevel.CONFIRMED
    assert NEEDS_ORACLE_NOTE in finding.summary
    assert records
    for record in records:
        assert record["reward"]["value"] == "1"
        assert outcomes(record)["R2"] == "NO_INDEPENDENT_ORACLE"


def _records(audit: DockerAudit) -> dict[str, object]:
    return {"run_records": audit.run_records(), "timeline": audit.ctx.events}
