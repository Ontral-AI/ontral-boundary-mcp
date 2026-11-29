"""SPEC-DRAFT-001: drafts are deterministic, conservative, never written into the repository, never approved."""

from __future__ import annotations

import difflib
import tomllib
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.engine import HumanApproval, Principal
from ontral_boundary.contracts.enums import ApprovalChannel, SpecStatus
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

GOLDEN = Path(__file__).resolve().parent / "golden" / "draft_reservation_lab.toml"


def _tree(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


@pytest.mark.case("SPEC-DRAFT-001")
def test_drafts_are_byte_identical_and_conservative(lab: Any, write_evidence: Any) -> None:
    (lab.root / "boundary.spec.toml").unlink()  # draft for the environment "without a spec"
    manifest = lab.manifest()
    tree_before = _tree(lab.root)
    first = lab.service.draft(manifest)
    second = lab.service.draft(manifest)
    assert first.toml.encode() == second.toml.encode()
    assert first.result == second.result
    assert first.toml == GOLDEN.read_text(encoding="utf-8"), "drafts are stable across runs and releases"
    draft = tomllib.loads(first.toml)
    assert all(r["needs_human_decision"] is True for r in draft["requirements"])
    assert all(r.needs_human_decision for r in first.result.requirements)
    assert draft["isolation"]["persistence"] == "forbidden"
    assert draft["isolation"]["fresh_reset"] is True
    assert draft["network"] == {"egress": "deny", "allowed_destinations": []}
    assert {"tests/", "solution/"} <= set(draft["isolation"]["hidden_paths"])
    assert "oracle" not in first.toml, "no oracle is invented"
    oracle_questions = [q for q in first.result.open_questions if "no independent oracle" in q]
    assert [q.split()[0] for q in oracle_questions] == [r["id"] for r in draft["requirements"]]
    assert first.result.status is SpecStatus.DRAFT
    assert _tree(lab.root) == tree_before, "a draft is never written into the repository"
    assert lab.store.cas.read(first.stored_digest) == first.toml.encode()
    diff = list(difflib.unified_diff(first.toml.splitlines(), second.toml.splitlines(), lineterm=""))
    assert diff == []
    write_evidence("spec_draft_001.toml", first.toml)
    write_evidence(
        "spec_draft_001.json",
        {"result": first.result.model_dump(mode="json"), "diff_of_two_runs": diff, "repository_unchanged": True},
    )


@pytest.mark.case("SPEC-DRAFT-001")
def test_a_draft_can_never_be_loaded_or_approved_unchanged(lab: Any) -> None:
    manifest = lab.manifest()
    draft = lab.service.draft(manifest)
    lab.write("boundary.spec.toml", draft.toml)
    with pytest.raises(BoundaryError) as caught:
        lab.service.load()
    assert caught.value.code is ErrorCode.INVALID_SPEC
    assert "needs_human_decision" in caught.value.message
    assert lab.service.presence().status is SpecStatus.INVALID
    assert lab.approvals_rows() == 0
    reviewed = draft.toml.replace("needs_human_decision = true\n", "")
    lab.write("boundary.spec.toml", reviewed)
    loaded = lab.service.load()
    assert lab.service.validate(loaded, manifest).status is SpecStatus.DRAFT, "a reviewed draft is still DRAFT"


def test_draft_focus_and_its_validation(lab: Any) -> None:
    manifest = lab.manifest()
    isolation_only = tomllib.loads(lab.service.draft(manifest, ("isolation",)).toml)
    assert "isolation" in isolation_only
    assert "network" not in isolation_only
    assert isolation_only["requirements"], "requirements are always drafted"
    with pytest.raises(BoundaryError) as caught:
        lab.service.draft(manifest, ("everything",))
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT


@pytest.mark.case("SPEC-DRAFT-001")
def test_an_unedited_draft_can_never_reach_approved_by_any_path(lab: Any) -> None:
    manifest = lab.manifest()
    draft = lab.service.draft(manifest)
    draft_id = draft.result.draft_spec_id
    assert any("delete that requirement's 'needs_human_decision = true' line" in q for q in draft.result.open_questions)
    lab.write("boundary.spec.toml", draft.toml)
    attempts: dict[str, ErrorCode | SpecStatus] = {}
    for name, call in {
        "load": lab.service.load,
        "approval_request": lambda: lab.service.approval_request(draft_id, manifest=manifest),
        "record_approval": lambda: lab.service.record_approval(
            HumanApproval(
                spec_id=draft_id,
                binding_digest=draft.stored_digest,
                decision="approve",
                approved_requirement_ids=("R1",),
                channel=ApprovalChannel.CLI_TTY,
                principal=Principal(kind="local", subject="S-1-5-21-1000"),
                decided_at=lab.clock.now,
            ),
            manifest=manifest,
        ),
    }.items():
        with pytest.raises(BoundaryError) as caught:
            call()
        attempts[name] = caught.value.code
    attempts["status"] = lab.service.status(draft_id, manifest)
    attempts["presence"] = lab.service.presence().status
    assert attempts == {
        "load": ErrorCode.INVALID_SPEC,
        "approval_request": ErrorCode.INVALID_SPEC,
        "record_approval": ErrorCode.INVALID_SPEC,
        "status": SpecStatus.INVALID,
        "presence": SpecStatus.INVALID,
    }
    assert lab.store.table("specs").count() == 0
    assert lab.approvals_rows() == 0
