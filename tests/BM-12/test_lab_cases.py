"""Reservation Lab diffs on Boundary-owned fixture copies (DIFF-001, -UNKNOWN-001, -NOCHANGE-001,
-UNPINNED-001, -SPEC-001, -COMPOSE-001).

Every base is real store state: the fixture copy is inspected by BM-06 (stat cache off), a synthetic
packet (see ``bm12_lab``) and a matching synthetic audit record are persisted through BM-02, and the
diff reads them back MAC-verified. Every target is a directory inspected on the fly. Nothing in a
fixture is executed; Docker is never used.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from bm12_lab import (
    AUDIT_V18,
    AUDIT_V19,
    PINNED_IMAGE,
    RUNTIME_PROPERTIES,
    STATIC_IDS,
    UNPINNED_IMAGE,
    Lab,
    as_json,
    decisions,
    evidence_id,
    lab_evidence,
    reasons,
)

from ontral_boundary.contracts.enums import CheckFamily, Property
from ontral_boundary.diff.sources import StoreAudit, TargetPath

EvidenceWriter = Any


def _base(lab: Lab, fixture: str, *, audit_id: str = AUDIT_V18, dest: str | None = None, **kw: Any) -> str:
    tree = lab.copy(fixture, dest or f"base-{fixture}")
    packet, artifacts = lab.packet(tree, audit_id=audit_id, **kw)
    lab.store_packet(packet, artifacts)
    return audit_id


def _ids(*props: Property) -> set[str]:
    return {evidence_id(p) for p in props}


@pytest.mark.case("DIFF-001")
def test_grader_change_invalidates_reward_evidence_and_reuses_unrelated(lab: Lab, evidence: EvidenceWriter) -> None:
    audit_id = _base(lab, "lab-v18")
    target = lab.copy("lab-v18", "v18-grader-only")
    lab.overlay(target, "class-edits/GRADER")  # tests/test.sh only
    result = lab.service().diff(StoreAudit(audit_id), TargetPath(lab.rel(target)), lab.ctx())
    got = decisions(result)
    evidence("DIFF-001.diff_result.json", as_json(result))

    assert [(c.path, c.component_class.value, c.change.value) for c in result.changed] == [
        ("tests/test.sh", "GRADER", "MODIFIED")
    ]
    for prop in (
        Property.REWARD_SOUNDNESS,
        Property.TASK_SOLVABILITY,
        Property.GRADER_CONSISTENCY,
        Property.DETERMINISM,
    ):
        assert got[evidence_id(prop)] == "INVALID", prop
    assert got[evidence_id(Property.HIDDEN_STATE_SEPARATION)] == "RERUN"
    assert "parameter" in reasons(result)[evidence_id(Property.HIDDEN_STATE_SEPARATION)]
    for prop in (
        Property.PERSISTENCE,
        Property.CROSS_RUN_ISOLATION,
        Property.UNDECLARED_EGRESS,
        Property.RESET_INTEGRITY,
    ):
        assert got[evidence_id(prop)] == "REUSE", prop
        assert "pinned by digest" in reasons(result)[evidence_id(prop)]
    assert set(result.rerun_plan.checks) == {
        CheckFamily.SOLVABILITY,
        CheckFamily.REWARD_INTEGRITY,
        CheckFamily.GRADER_CONSISTENCY,
        CheckFamily.DETERMINISM,
        CheckFamily.HIDDEN_STATE,
    }
    # The grader is not spec text: spec validation and oracle coverage stay reusable.
    assert {got[i] for i in STATIC_IDS} == {"REUSE"}


@pytest.mark.case("DIFF-UNKNOWN-001")
def test_partial_tracking_is_unknown_and_planned(lab: Lab, evidence: EvidenceWriter) -> None:
    tree = lab.copy("lab-v18", "base-partial")
    _manifest, identity = lab.inspect(tree)
    partial = evidence_id(Property.PERSISTENCE)
    packet, artifacts = lab.packet(tree, items=lab_evidence(identity, partial=[partial]))
    lab.store_packet(packet, artifacts)
    target = lab.copy("lab-v18", "same-copy")
    result = lab.service().diff(StoreAudit(AUDIT_V18), TargetPath(lab.rel(target)), lab.ctx())
    evidence("DIFF-UNKNOWN-001.partial.diff_result.json", as_json(result))
    got = decisions(result)

    assert result.changed == ()
    assert got[partial] == "UNKNOWN"
    assert "dependency tracking PARTIAL" in reasons(result)[partial]
    assert CheckFamily.PERSISTENCE in result.rerun_plan.checks
    # Control: everything else is unchanged and complete, so it is reused; nothing UNKNOWN is.
    assert {i for i, d in got.items() if d != "REUSE"} == {partial}
    assert result.rerun_plan.checks == (CheckFamily.PERSISTENCE,)


@pytest.mark.case("DIFF-UNKNOWN-001")
def test_unclassified_runtime_input_is_unknown_and_planned(lab: Lab, evidence: EvidenceWriter) -> None:
    audit_id = _base(lab, "lab-v18")
    target = lab.copy("lab-v18", "v18-with-blob")
    assert lab.overlay(target, "unknown-blob") == ["environment/vendor/blob.bin"]
    result = lab.service().diff(StoreAudit(audit_id), TargetPath(lab.rel(target)), lab.ctx())
    evidence("DIFF-UNKNOWN-001.blob.diff_result.json", as_json(result))
    got = decisions(result)

    assert [(c.path, c.component_class.value, c.change.value) for c in result.changed] == [
        ("environment/vendor/blob.bin", "RUNTIME_IMAGE", "ADDED")
    ]
    assert result.unclassified_changes == ("environment/vendor/blob.bin",)
    for prop in RUNTIME_PROPERTIES:
        eid = f"ev_{prop.lower()}"
        assert got[eid] == "UNKNOWN", prop
        assert "unclassified runtime input changed: environment/vendor/blob.bin" in reasons(result)[eid]
    # Every UNKNOWN item's property is planned (BM-00's validator holds on the result, too).
    assert set(result.rerun_plan.checks) == set(CheckFamily)
    assert not [i for i, d in got.items() if d == "REUSE" and i not in STATIC_IDS]
    # Static spec-derived evidence has no runtime-input dependency, so the blob cannot affect it.
    assert {got[i] for i in STATIC_IDS} == {"REUSE"}


@pytest.mark.case("DIFF-NOCHANGE-001")
def test_identical_pinned_environment_reuses_everything(lab: Lab, evidence: EvidenceWriter) -> None:
    audit_id = _base(lab, "lab-v19", audit_id=AUDIT_V19)
    target = lab.copy("lab-v19", "v19-copy")
    result = lab.service().diff(StoreAudit(audit_id), TargetPath(lab.rel(target)), lab.ctx())
    evidence("DIFF-NOCHANGE-001.diff_result.json", as_json(result))

    assert result.changed == ()
    assert result.unclassified_changes == ()
    assert set(decisions(result).values()) == {"REUSE"}
    assert len(result.evidence) == len(RUNTIME_PROPERTIES) + len(STATIC_IDS)
    assert result.rerun_plan.checks == ()
    assert result.rerun_plan.estimated_executions == 0
    assert result.rerun_plan.requirements == ()
    assert not [a for a in result.next_actions if a.tool == "boundary_audit"]


def _unpinned(lab: Lab, name: str) -> Path:
    tree = lab.copy("lab-v18", name)
    dockerfile = tree / "environment" / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    assert PINNED_IMAGE in text
    dockerfile.write_text(text.replace(PINNED_IMAGE, UNPINNED_IMAGE), encoding="utf-8", newline="\n")
    return tree


@pytest.mark.case("DIFF-UNPINNED-001")
def test_unpinned_base_image_prevents_runtime_reuse(lab: Lab, evidence: EvidenceWriter) -> None:
    base = _unpinned(lab, "base-unpinned")
    packet, artifacts = lab.packet(base)
    lab.store_packet(packet, artifacts)
    target = _unpinned(lab, "target-unpinned")
    result = lab.service().diff(StoreAudit(AUDIT_V18), TargetPath(lab.rel(target)), lab.ctx())
    evidence("DIFF-UNPINNED-001.diff_result.json", as_json(result))
    got = decisions(result)

    assert result.changed == ()
    for prop in RUNTIME_PROPERTIES:
        eid = f"ev_{prop.lower()}"
        assert got[eid] == "UNKNOWN", prop
        assert "base image not pinned" in reasons(result)[eid]
    assert {got[i] for i in STATIC_IDS} == {"REUSE"}
    assert set(result.rerun_plan.checks) == set(CheckFamily)


@pytest.mark.case("DIFF-UNPINNED-001")
def test_control_pinned_identical_trees_reuse_runtime_evidence(lab: Lab) -> None:
    audit_id = _base(lab, "lab-v18")
    target = lab.copy("lab-v18", "pinned-copy")
    result = lab.service().diff(StoreAudit(audit_id), TargetPath(lab.rel(target)), lab.ctx())
    assert set(decisions(result).values()) == {"REUSE"}


@pytest.mark.case("DIFF-SPEC-001")
def test_oracle_change_invalidates_its_requirement_and_needs_reapproval(lab: Lab, evidence: EvidenceWriter) -> None:
    audit_id = _base(lab, "lab-v18")
    target = lab.copy("lab-v18", "v18-new-r2-oracle")
    assert lab.overlay(target, "class-edits/ORACLE") == ["boundary/oracles/check_idempotency.sh"]
    outcome = lab.service().run(StoreAudit(audit_id), TargetPath(lab.rel(target)), lab.ctx())
    result = outcome.result
    evidence("DIFF-SPEC-001.diff_result.json", as_json(result))
    evidence("DIFF-SPEC-001.boundary_diff.json", as_json(outcome.record))
    got = decisions(result)

    # Evidence for R2: its oracle-coverage item (digest-level) and the properties whose rule
    # makes the ORACLE class determining.
    assert got["ev_oracle_R2"] == "INVALID"
    assert got[evidence_id(Property.REWARD_SOUNDNESS)] == "INVALID"
    assert got[evidence_id(Property.TASK_SOLVABILITY)] == "INVALID"
    # Digest-level, not whole-class: the R1 and R3 oracle files did not change.
    assert got["ev_oracle_R1"] == "REUSE"
    assert got["ev_oracle_R3"] == "REUSE"
    # Spec-dependent isolation evidence: the spec file (isolation clauses included) did not change.
    for prop in (
        Property.PERSISTENCE,
        Property.CROSS_RUN_ISOLATION,
        Property.RESET_INTEGRITY,
        Property.UNDECLARED_EGRESS,
    ):
        assert got[evidence_id(prop)] == "REUSE", prop
    assert "R2" in result.rerun_plan.requirements
    assert any("new spec_id needs approval" in item for item in outcome.record.limitations)
    assert any(a.tool == "boundary_spec_validate" for a in result.next_actions)


@pytest.mark.case("DIFF-SPEC-001")
def test_spec_file_change_invalidates_spec_dependent_isolation_evidence(lab: Lab) -> None:
    """Control for "INVALID only if isolation clauses changed": a change to the spec file itself is a
    SPEC change, and class-level SPEC dependencies (the rule's) are then INVALID."""
    audit_id = _base(lab, "lab-v18")
    target = lab.copy("lab-v18", "v18-new-spec")
    lab.overlay(target, "class-edits/SPEC")
    got = decisions(lab.service().diff(StoreAudit(audit_id), TargetPath(lab.rel(target)), lab.ctx()))
    for prop in (Property.PERSISTENCE, Property.CROSS_RUN_ISOLATION, Property.RESET_INTEGRITY):
        assert got[evidence_id(prop)] == "INVALID", prop


@pytest.mark.case("DIFF-COMPOSE-001")
def test_topology_change_invalidates_isolation_and_egress_evidence(lab: Lab, evidence: EvidenceWriter) -> None:
    audit_id = _base(lab, "lab-v18")
    target = lab.copy("lab-v18", "v18-compose-dockerfile-grader")
    v19 = lab.copy("lab-v19", "v19-source")
    for rel in ("environment/docker-compose.yaml", "environment/Dockerfile", "tests/test.sh"):
        lab.write(target, rel, (v19 / rel).read_bytes())
    result = lab.service().diff(StoreAudit(audit_id), TargetPath(lab.rel(target)), lab.ctx())
    evidence("DIFF-COMPOSE-001.diff_result.json", as_json(result))
    got = decisions(result)

    assert {(c.path, c.change.value) for c in result.changed} == {
        ("environment/docker-compose.yaml", "MODIFIED"),
        ("environment/Dockerfile", "MODIFIED"),
        ("tests/test.sh", "MODIFIED"),
    }
    for prop in (
        Property.PERSISTENCE,
        Property.CROSS_RUN_ISOLATION,
        Property.UNDECLARED_EGRESS,
        Property.HIDDEN_STATE_SEPARATION,
        Property.RESET_INTEGRITY,
    ):
        assert got[evidence_id(prop)] == "INVALID", prop
        assert "RUNTIME_TOPOLOGY" in reasons(result)[evidence_id(prop)]
    assert got[evidence_id(Property.REWARD_SOUNDNESS)] == "INVALID"
    assert "GRADER" in reasons(result)[evidence_id(Property.REWARD_SOUNDNESS)]
    # Evidence whose dependencies are the instruction and spec-side classes only stays reusable.
    assert {got[i] for i in STATIC_IDS} == {"REUSE"}
