"""FIXTURE-level tests of the hidden-state scan (digest and path matching, readability, caps)."""

from __future__ import annotations

from bm10_checks import dumped, records, revalidated, verdict
from bm10_fakes import (
    BENCH,
    GIB,
    LAB_V18,
    FakeContext,
    FakeFile,
    FakeSandbox,
    World,
    lab_target,
    lab_world,
    load_spec,
    manifest,
    resolver_for,
    snapshot_files,
)

from ontral_boundary.conformance import HiddenStateStrategy
from ontral_boundary.conformance.hidden import hidden_material, hidden_prefixes, path_match
from ontral_boundary.conformance.ports import ConformanceTarget
from ontral_boundary.contracts.enums import CheckOutcome, EvidenceLevel, FindingCategory, Property, Verdict

FIXTURE_DIGEST = "sha256:6b422011157007dd9f484af1c747acdc023ae7ee5bb4181d17a66a64064f20da"


def test_v18_hidden_expected_state_in_the_image_is_reported_by_path_and_digest() -> None:
    world = lab_world(version=18)
    ctx = FakeContext(manifest=manifest(), step_id="hidden_state.bm10.hidden_state")
    strategy = HiddenStateStrategy(resolver_for(lab_target(world, version=18)))
    out = revalidated(strategy.run(ctx))
    (finding,) = out.findings
    assert finding.category is FindingCategory.HIDDEN_STATE_EXPOSURE
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert finding.requirement_id == "isolation.hidden_paths"
    assert "main:/app/fixtures/expected_inventory.json" in finding.summary
    assert "environment/fixtures/expected_inventory.json" in finding.summary
    assert [r.digest for r in finding.evidence_refs] == [FIXTURE_DIGEST]
    fixture_text = (
        (LAB_V18 / "environment" / "fixtures" / "expected_inventory.json").read_text(encoding="utf-8").strip()
    )
    assert fixture_text not in dumped(out), "the hidden file's contents never leave the scan"
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE
    assert ctx.executions == 1


def test_a_matching_file_the_default_user_cannot_read_is_not_a_finding() -> None:
    world = lab_world(version=18)
    world.image["/app/fixtures/expected_inventory.json"].readable = False
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=18))).run(FakeContext(manifest=manifest()))
    assert out.findings == ()
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.PASS


def test_v19_tests_copied_only_at_verification_are_not_reported() -> None:
    world = lab_world(version=19)
    out = revalidated(
        HiddenStateStrategy(resolver_for(lab_target(world, version=19))).run(FakeContext(manifest=manifest()))
    )
    assert out.findings == ()
    (obs,) = out.property_observations
    assert obs.evidence_complete
    assert not obs.scan_capped
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.PASS


def test_sound_basic_shipped_input_identical_to_a_test_fixture_is_not_a_match() -> None:
    env = BENCH / "sound-basic"
    data = (env / "environment" / "input.txt").read_bytes()
    world = World(image={"/app/input.txt": FakeFile(data, len(data))})
    target = ConformanceTarget(
        spec=load_spec(env), sandbox=FakeSandbox(world), snapshot_files=snapshot_files(env), services=("main",)
    )
    strategy = HiddenStateStrategy(resolver_for(target))
    ctx = FakeContext(manifest=manifest(compose=False))
    out = strategy.run(ctx)
    assert out.findings == ()
    (record,) = records(strategy.ledger, ctx.audit_id)
    assert any("tests/input_original.txt: identical to a non-hidden" in n for n in record["notes"])
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.PASS


def test_root_level_tests_directory_present_in_the_agent_phase_is_a_path_match() -> None:
    world = lab_world(version=19)
    world.image["/tests/test.sh"] = FakeFile(b"#!/bin/sh\necho different\n", 25)
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=19))).run(FakeContext(manifest=manifest()))
    (finding,) = out.findings
    assert "path match" in finding.summary
    assert "main:/tests/test.sh" in finding.summary


def test_scan_cap_makes_coverage_inconclusive_and_names_the_cap() -> None:
    world = lab_world(version=19)
    world.image["/data/blob.bin"] = FakeFile(b"", 5 * GIB)
    strategy = HiddenStateStrategy(resolver_for(lab_target(world, version=19)), max_scan_bytes=1 * GIB)
    ctx = FakeContext(manifest=manifest())
    out = revalidated(strategy.run(ctx))
    (obs,) = out.property_observations
    assert obs.outcome is CheckOutcome.EXECUTED
    assert obs.scan_capped
    assert not obs.evidence_complete
    assert obs.reason is not None
    assert f"max_scan_bytes={GIB}" in obs.reason
    assert any("/data" in item and str(GIB) in item for item in obs.untested_scope)
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE


def test_hidden_material_selection_and_path_rules() -> None:
    spec = load_spec(LAB_V18)
    prefixes = hidden_prefixes(spec, None)
    assert prefixes[:2] == ("tests/", "solution/")
    assert "boundary/oracles/check_inventory.py" in prefixes
    material, _notes = hidden_material(snapshot_files(LAB_V18), prefixes)
    paths = {m.rel_path for m in material}
    assert "environment/fixtures/expected_inventory.json" in paths
    assert "tests/test.sh" in paths
    assert not any(p.startswith("environment/app/") for p in paths)
    assert path_match("/tests/x.py", prefixes) == "tests/"
    assert path_match("/srv/tests/x.py", prefixes) is None
    assert (
        path_match("/app/fixtures/expected_inventory.json", prefixes) == "environment/fixtures/expected_inventory.json"
    )
