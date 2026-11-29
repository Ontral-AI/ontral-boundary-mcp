"""Correction pass 1 regressions: untrusted names and paths are never dropped without a coverage gap.

Every negative test here failed on d3d03f7 (proved on an exported copy, see docs/modules/BM-10.md).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

import pytest
from bm10_checks import records, repeat_markers, verdict
from bm10_fakes import (
    LAB_V18,
    FakeContext,
    FakeFile,
    FakeProber,
    FakeRun,
    FakeSandbox,
    World,
    _result,
    lab_target,
    lab_world,
    manifest,
    resolver_for,
)

from ontral_boundary.conformance import HiddenStateStrategy, PersistenceStrategy, ReachabilityStrategy, ResetStrategy
from ontral_boundary.conformance import hidden as hidden_mod
from ontral_boundary.conformance.ports import ConformanceTarget, ProbeResult
from ontral_boundary.contracts.enums import FindingCategory, Property, Verdict
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import ExecResult, RunHandle
from ontral_boundary.contracts.records import BoundarySpec

FIXTURE = (LAB_V18 / "environment" / "fixtures" / "expected_inventory.json").read_bytes()
UNCLEAN = {
    "control": "/h\x01id",
    "backslash": "/h\\id",
    "newline": "/h\nid",
    "non_utf8": "/h\udcffid",  # raw byte 0xff (surrogateescape), as a real directory name can be
    "too_long": "/" + "x" * 1100,
}


def _hidden_world(name: str) -> tuple[World, ConformanceTarget]:
    """Lab v19 world with the v18 hidden fixture copied into the top-level directory ``name``."""
    world = lab_world(version=19)
    world.image[f"{name}/expected_inventory.json"] = FakeFile(FIXTURE, len(FIXTURE))
    world.dirs.add(name)
    return world, lab_target(world, version=18)


def test_control_a_clean_top_level_name_is_scanned_and_the_exposure_found() -> None:
    _world, target = _hidden_world("/hid")
    out = HiddenStateStrategy(resolver_for(target)).run(FakeContext(manifest=manifest()))
    (finding,) = out.findings
    assert finding.category is FindingCategory.HIDDEN_STATE_EXPOSURE
    assert "main:/hid/expected_inventory.json" in finding.summary


@pytest.mark.parametrize("kind", sorted(UNCLEAN))
def test_an_unclean_top_level_name_is_a_coverage_gap_never_pass(kind: str) -> None:
    _world, target = _hidden_world(UNCLEAN[kind])
    out = HiddenStateStrategy(resolver_for(target)).run(FakeContext(manifest=manifest()))
    (obs,) = out.property_observations
    assert not obs.evidence_complete, kind
    assert any("top-level entry" in item and "not scanned" in item for item in obs.untested_scope), kind
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE, kind


class ListedThenAbsent(FakeSandbox):
    """``/ghost`` appears in the listing but the presence check then reports it absent."""

    def exec_in(
        self,
        handle: RunHandle,
        service: str,
        argv: Sequence[str],
        timeout_s: float,
        *,
        env: Mapping[str, str] | None = None,
        user: str | None = None,
    ) -> ExecResult:
        if argv[2] == hidden_mod._PRESENT_SCRIPT and argv[4] == "/ghost":
            return _result(10)
        return super().exec_in(handle, service, argv, timeout_s, env=env, user=user)


def test_a_listed_entry_reported_absent_is_a_gap() -> None:
    world = lab_world(version=19)
    world.dirs.add("/ghost")
    target = lab_target(world, version=19, sandbox=ListedThenAbsent(world))
    out = HiddenStateStrategy(resolver_for(target)).run(FakeContext(manifest=manifest()))
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE


class CutListing(FakeSandbox):
    """The captured listing comes back shorter than what the container printed (digest mismatch)."""

    def read_output(self, digest_text: str) -> bytes | None:
        data = super().read_output(digest_text)
        return data[: len(data) // 2] if data and b"\0" in data else data


def test_a_listing_cut_short_is_a_gap() -> None:
    world = lab_world(version=19)
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=19, sandbox=CutListing(world)))).run(
        FakeContext(manifest=manifest())
    )
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE


def _with_isolation(target: ConformanceTarget, **update: object) -> BoundarySpec:
    assert target.spec is not None
    assert target.spec.isolation is not None
    return target.spec.model_copy(update={"isolation": target.spec.isolation.model_copy(update=update)})


def test_an_unusable_declared_writable_path_is_a_gap_for_markers_and_the_scan() -> None:
    world = lab_world(version=19)
    base = lab_target(world, version=19)
    assert base.spec is not None
    assert base.spec.isolation is not None
    spec = _with_isolation(base, writable_paths=(*base.spec.isolation.writable_paths, "data/relative"))
    target = lab_target(world, version=19, spec=spec)
    persistence = PersistenceStrategy(resolver_for(target)).run(FakeContext(manifest=manifest()))
    assert verdict(persistence, Property.PERSISTENCE).verdict is Verdict.INCONCLUSIVE
    hidden = HiddenStateStrategy(resolver_for(target)).run(FakeContext(manifest=manifest()))
    assert verdict(hidden, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE


def test_an_unusable_hidden_path_is_a_gap_not_a_silent_skip() -> None:
    world = lab_world(version=19)
    base = lab_target(world, version=19)
    assert base.spec is not None
    assert base.spec.isolation is not None
    spec = _with_isolation(base, hidden_paths=(*base.spec.isolation.hidden_paths, "/app/answers.json"))
    out = HiddenStateStrategy(resolver_for(lab_target(world, version=19, spec=spec))).run(
        FakeContext(manifest=manifest())
    )
    (obs,) = out.property_observations
    assert any("hidden path" in item and "answers.json" in item for item in obs.untested_scope)
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE


def _net_spec(allowed: list[str]) -> BoundarySpec:
    return BoundarySpec.model_validate(
        {
            "schema_version": "boundary.spec.v1",
            "reward": {"pass_threshold": "1"},
            "requirements": [{"id": "R1", "kind": "success_condition", "statement": "x"}],
            "network": {"egress": "declared", "allowed_destinations": allowed},
        }
    )


class RaisingProber(FakeProber):
    """The review's P1 vector: the probe of ``cache`` raises after ``db`` was observed reachable."""

    def probe(self, handle: RunHandle, service: str, host: str, port: int, timeout_s: float) -> ProbeResult:
        if host == "cache":
            raise BoundaryError(ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, "probe container failed")
        return super().probe(handle, service, host, port, timeout_s)


def test_a_failing_probe_keeps_the_findings_already_observed() -> None:
    world = lab_world(version=19)
    world.reachable = {("api", 8080), ("db", 5432)}
    target = lab_target(
        world,
        version=19,
        spec=_net_spec(["service:api:8080"]),
        services=("main", "api", "db", "cache"),
        service_ports={"api": (8080,), "db": (5432,), "cache": (6379,)},
        prober=RaisingProber(world),
    )
    out = ReachabilityStrategy(resolver_for(target)).run(
        FakeContext(manifest=manifest(services=("main", "api", "db", "cache")))
    )
    assert [f.category for f in out.findings] == [FindingCategory.UNDECLARED_NETWORK]
    assert "db:5432" in out.findings[0].summary
    (obs,) = out.property_observations
    assert obs.reason == "backend error EXECUTION_BACKEND_UNAVAILABLE; evidence incomplete"
    assert verdict(out, Property.UNDECLARED_EGRESS).verdict is Verdict.INCONCLUSIVE


def test_an_unparseable_allowed_destination_is_a_gap() -> None:
    world = World()
    target = ConformanceTarget(
        spec=_net_spec(["service:api:99999"]), sandbox=FakeSandbox(world), services=("main",), prober=FakeProber(world)
    )
    out = ReachabilityStrategy(resolver_for(target)).run(FakeContext(manifest=manifest()))
    assert verdict(out, Property.UNDECLARED_EGRESS).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("name", [".bnd-probe-cache", ".bnd-marker-0123456789abcdef"])
def test_environment_state_under_boundary_like_names_is_not_excluded_from_reset(name: str) -> None:
    """The review's P3 vector: environment files that merely look Boundary-owned stay in the digest."""
    world = lab_world(version=18)

    def reference(run: FakeRun) -> bool:
        volume = run.volumes["reservation-lab-data"]
        target_name = f"{name}/state" if name.startswith(".bnd-probe-") else name
        volume[target_name] = FakeFile(b"x" * 7, 7)
        return True

    world.reference = reference
    world.state_probe = lambda _run: b'{"remaining": 100}\n'
    out = ResetStrategy(resolver_for(lab_target(world, version=18))).run(FakeContext(manifest=manifest()))
    (finding,) = out.findings
    assert finding.category is FindingCategory.ENVIRONMENT_NONDETERMINISM
    assert verdict(out, Property.RESET_INTEGRITY).verdict is Verdict.INCONCLUSIVE


def test_repeat_marker_evidence_reads_the_repeat_runs_markers() -> None:
    world = lab_world(version=18)
    strategy = PersistenceStrategy(resolver_for(lab_target(world, version=18)), repeats=1)
    ctx = FakeContext(manifest=manifest())
    strategy.run(ctx)
    (record,) = records(strategy.ledger, ctx.audit_id)
    repeat = repeat_markers(record)
    assert repeat, "the repeat pass wrote fresh markers"
    assert {m["location"] for m in repeat} == {"/data"}, "the repeat marks only the offending location"
    assert all(m["find"] == "found" for m in repeat)
    assert all(m["removal"] == "removed" for m in repeat)
    first = {m["marker_id"] for m in record["data"]["markers"]} - {m["marker_id"] for m in repeat}
    assert first, "the first pass's markers are not counted as repeat markers"
