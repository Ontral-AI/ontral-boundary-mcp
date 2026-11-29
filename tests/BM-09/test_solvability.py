"""SolvabilityStrategy over the real Harbor adapter, reward channel and oracle service (fake sandbox)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from bm09_envs import sound_basic
from bm09_fakes import SUITE, FakeContext, FakeSandbox, copy_env, harbor_target, load_spec, manifest_for

from ontral_boundary.contracts.enums import AuditMode, CheckOutcome, Property, Verdict
from ontral_boundary.contracts.verdicts import derive_property_verdict
from ontral_boundary.integrity.solvability import SolvabilityStrategy


@pytest.mark.case("AUDIT-SOLV-001")
def test_sound_basic_reference_runs_support_solvability_without_findings(tmp_path: Path, write_evidence: Any) -> None:
    snap = copy_env(SUITE / "sound-basic", tmp_path / "env")
    programs, initial = sound_basic()
    sandbox = FakeSandbox(snap, programs=programs, initial=initial)
    target = harbor_target(snap, sandbox, load_spec(snap.path))
    ctx = FakeContext(manifest_for(snap), mode=AuditMode.STANDARD)
    out = SolvabilityStrategy(lambda _ctx: target).run(ctx)
    assert out.findings == ()
    assert len(out.receipts) == 3
    assert all(o.outcome is CheckOutcome.EXECUTED and o.evidence_complete for o in out.property_observations)
    verdict = derive_property_verdict(Property.TASK_SOLVABILITY, list(out.property_observations), out.findings)
    assert verdict.verdict is Verdict.PASS
    write_evidence(
        "audit_solv_001_unit.json", {"observations": [o.model_dump(mode="json") for o in out.property_observations]}
    )
