"""No reuse from stat metadata (Phase D condition 3, amendment A4(A)).

A stat-cache hit (same size, mtime and file ID) is never sufficient for REUSE. Each test edits one
file of one component class **in place, keeping its size**, and restores its timestamps with
``os.utime``, after BM-06 filled BM-02's stat cache for that tree. BM-06 re-hashes only grader,
tests, task-definition and instruction files on a cached inspection, so for every other class a
cached inspection reports the old digest (asserted below as the premise: the attack is real).

* The default ``DiffService`` inspects targets with the stat cache **off** (every file re-read), so
  the edit is detected and nothing that depends on the class is reused.
* With an injected *caching* inspection, a target whose digests were not all re-read gives UNKNOWN
  for every item ("not verified by a content read"), never REUSE.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from bm12_lab import AUDIT_V18, ORACLES, Lab, as_json, decisions

from ontral_boundary.contracts.enums import CheckFamily, ComponentClass
from ontral_boundary.diff.decide import STORED_TARGET_UNVERIFIED
from ontral_boundary.diff.dependencies import RULES
from ontral_boundary.diff.service import DiffService
from ontral_boundary.diff.sources import StoreAudit, StoreEnvironment, TargetPath
from ontral_boundary.inspection.service import REVERIFIED_CLASSES, InspectionService

EvidenceWriter = Callable[[str, Any], None]
C = ComponentClass
DATA_FILE = "steps/setup/workdir/inventory.csv"
EDITS: dict[str, tuple[ComponentClass, str]] = {
    "TASK_DEFINITION": (C.TASK_DEFINITION, "task.toml"),
    "INSTRUCTION": (C.INSTRUCTION, "instruction.md"),
    "GRADER": (C.GRADER, "tests/test.sh"),
    "TESTS": (C.TESTS, "tests/check_reservations.sh"),
    "REFERENCE_SOLUTION": (C.REFERENCE_SOLUTION, "solution/solve.sh"),
    "RUNTIME_IMAGE-Dockerfile": (C.RUNTIME_IMAGE, "environment/Dockerfile"),
    "RUNTIME_IMAGE-app": (C.RUNTIME_IMAGE, "environment/app/service.sh"),
    "RUNTIME_TOPOLOGY": (C.RUNTIME_TOPOLOGY, "environment/docker-compose.yaml"),
    "ORACLE": (C.ORACLE, "boundary/oracles/check_idempotency.sh"),
    "SPEC": (C.SPEC, "boundary.spec.toml"),
    "DATA": (C.DATA, DATA_FILE),
    "OTHER": (C.OTHER, "README.md"),
}


def edit_in_place_keeping_stat(path: Path) -> None:
    """Change one byte (same size) and restore atime and mtime; the file ID stays the same."""
    before = os.stat(path)
    data = bytearray(path.read_bytes())
    index = next(i for i, b in enumerate(data) if chr(b).isalpha())
    data[index] = ord(chr(data[index]).swapcase())
    with open(path, "r+b") as handle:  # the same file: an in-place write keeps its file ID
        handle.write(bytes(data))
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = os.stat(path)
    assert (after.st_size, after.st_mtime_ns, after.st_ino) == (before.st_size, before.st_mtime_ns, before.st_ino)


def _prepare(lab: Lab, name: str) -> tuple[Path, str]:
    """A v18 tree (with step data) whose evidence is stored and whose stat cache is filled."""
    tree = lab.copy("lab-v18", name)
    lab.overlay(tree, "class-edits/DATA")
    packet, artifacts = lab.packet(tree)
    lab.store_packet(packet, artifacts)
    cached = InspectionService(lab.store, use_stat_cache=True)
    cached.inspect_report(lab.rel(tree), ctx=lab.ctx())  # fills the stat cache for this tree
    cached.inspect_report(lab.rel(tree), ctx=lab.ctx())
    return tree, packet.subject.environment_id


def _dependents(cls: ComponentClass, rel: str) -> set[str]:
    """Items whose dependencies include the edited file: property items by class (their rule), spec
    validation by class, and oracle-coverage items by class except ORACLE, where each depends on its
    own requirement's oracle file only (digest-level)."""
    out = {f"ev_{label.lower()}" for label, rule in RULES.items() if cls in rule and label.isupper()}
    if cls in RULES["spec validation"]:
        out.add("ev_spec_validation")
        oracle_items = {f"ev_oracle_{req}" for req, path in ORACLES.items() if cls is not C.ORACLE or path == rel}
        out |= oracle_items
    return out


@pytest.mark.parametrize("edit", sorted(EDITS))
def test_a_same_size_same_mtime_edit_is_detected_and_never_reused(
    lab: Lab, edit: str, evidence: EvidenceWriter
) -> None:
    cls, rel = EDITS[edit]
    tree, base_env = _prepare(lab, "tree")
    edit_in_place_keeping_stat(tree / rel)
    result = DiffService(lab.store).diff(StoreAudit(AUDIT_V18), TargetPath(lab.rel(tree)), lab.ctx())
    got = decisions(result)
    evidence(f"stat_cache.{edit}.verifying.json", as_json(result))

    assert [(c.path, c.change.value) for c in result.changed] == [(rel, "MODIFIED")]
    for eid in _dependents(cls, rel):
        assert got[eid] != "REUSE", (edit, eid, got[eid])
    if cls in (C.DATA, C.OTHER):  # no rule column: DATA is a runtime input, OTHER is unused by Harbor
        runtime = {eid for eid in got if not eid.startswith(("ev_oracle", "ev_spec"))}
        assert {got[e] for e in runtime} == ({"UNKNOWN"} if cls is C.DATA else {"REUSE"})
    # Premise: the stat cache really would have hidden this edit from a cached inspection.
    cached = InspectionService(lab.store, use_stat_cache=True).inspect_report(lab.rel(tree), ctx=lab.ctx())
    hidden = cached.manifest.environment_id == base_env
    assert hidden is (cls not in REVERIFIED_CLASSES), (edit, cached.stats)


@pytest.mark.parametrize("edit", sorted(EDITS))
def test_an_injected_caching_inspection_never_yields_reuse(lab: Lab, edit: str, evidence: EvidenceWriter) -> None:
    cls, rel = EDITS[edit]
    tree, _ = _prepare(lab, "tree")
    edit_in_place_keeping_stat(tree / rel)
    caching = DiffService(lab.store, inspection=InspectionService(lab.store, use_stat_cache=True))
    result = caching.diff(StoreAudit(AUDIT_V18), TargetPath(lab.rel(tree)), lab.ctx())
    got = decisions(result)
    evidence(f"stat_cache.{edit}.caching.json", as_json(result))
    for eid in _dependents(cls, rel):
        assert got[eid] != "REUSE", (edit, eid)
    if cls not in REVERIFIED_CLASSES:
        # The cache served the stale digest: no change is visible, and still nothing is reused.
        assert result.changed == ()
        assert set(got.values()) == {"UNKNOWN"}
        assert all("content read" in d.reason for d in result.evidence)


def test_control_an_untouched_tree_with_a_caching_inspection_is_still_not_reused(lab: Lab) -> None:
    """Even with no edit at all, digests served from the stat cache are not evidence for reuse."""
    tree, _ = _prepare(lab, "tree")
    caching = DiffService(lab.store, inspection=InspectionService(lab.store, use_stat_cache=True))
    got = decisions(caching.diff(StoreAudit(AUDIT_V18), TargetPath(lab.rel(tree)), lab.ctx()))
    assert set(got.values()) == {"UNKNOWN"}
    verifying = decisions(DiffService(lab.store).diff(StoreAudit(AUDIT_V18), TargetPath(lab.rel(tree)), lab.ctx()))
    assert set(verifying.values()) == {"REUSE"}


def test_a_stale_stored_environment_id_target_is_never_reused(lab: Lab, evidence: EvidenceWriter) -> None:
    """Regression for R12-1 (A8(5)): ``boundary_inspect`` with BM-06's default stat cache records a
    stale identity for an edited Dockerfile; a diff by that environment ID must reuse nothing."""
    tree, base_env = _prepare(lab, "tree")
    edit_in_place_keeping_stat(tree / "environment" / "Dockerfile")
    stale = InspectionService(lab.store, use_stat_cache=True).inspect_report(lab.rel(tree), ctx=lab.ctx())
    fresh = InspectionService(lab.store, use_stat_cache=False).inspect_report(lab.rel(tree), ctx=lab.ctx())
    assert stale.manifest.environment_id == base_env  # premise: the stored identity is stale
    assert fresh.manifest.environment_id != base_env

    result = lab.service().diff(StoreAudit(AUDIT_V18), StoreEnvironment(stale.manifest.environment_id), lab.ctx())
    evidence("stat_cache.stale_env_id_target.json", as_json(result))
    assert result.changed == ()  # the stale record hides the edit ...
    assert "REUSE" not in decisions(result).values()  # ... and still nothing is reused
    assert {d.reason for d in result.evidence} == {STORED_TARGET_UNVERIFIED}
    assert set(result.rerun_plan.checks) == set(CheckFamily)
    assert any(a.tool == "boundary_diff" for a in result.next_actions)

    # Control: the directory itself is content-verified and shows the edit.
    direct = lab.service().diff(StoreAudit(AUDIT_V18), TargetPath(lab.rel(tree)), lab.ctx())
    assert [c.path for c in direct.changed] == ["environment/Dockerfile"]
    assert decisions(direct)["ev_persistence"] == "INVALID"


def test_a_fresh_stored_environment_id_target_is_not_reused_either(lab: Lab) -> None:
    """A8(2): even an identity stored by a verifying inspection carries no proof of it."""
    tree, base_env = _prepare(lab, "tree")
    result = lab.service().diff(StoreAudit(AUDIT_V18), StoreEnvironment(base_env), lab.ctx())
    assert set(decisions(result).values()) == {"UNKNOWN"}
    del tree
