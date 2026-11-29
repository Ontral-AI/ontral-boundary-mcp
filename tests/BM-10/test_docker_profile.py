"""BM-10 DOCKER-profile cases against a real, owner-authorised engine (BM-05 ``DockerBackend``).

Every test is ``@pytest.mark.docker`` and reached only when BM-05's guard authorises Docker (see
``conftest.py``); otherwise each is NOT_RUN. Runs are real: the Harbor plan of the copied fixture is
built and started by BM-05, markers are written and searched with ``exec_in``/``copy_out``, and the
per-audit stand-ins of declared-external volumes stand in for the production volume.

Not here: ISO-EGRESS-001/002/003 and ISO-CAP-001 are bound in ``test_docker_conformance.py``, on
BM-17's fixtures with BM-05's identity-aware ``probe_in_netns`` (see ``docs/modules/BM-10.md``).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from bm10_checks import records, repeat_markers, revalidated, verdict
from bm10_docker import bm05, docker_env, standins, volume_listing
from bm10_fakes import BENCH, LAB_V18, LAB_V19, resolver_for

from ontral_boundary.conformance import (
    ConformanceLedger,
    CrossRunStrategy,
    HiddenStateStrategy,
    PersistenceStrategy,
    ResetStrategy,
)
from ontral_boundary.contracts.enums import EvidenceLevel, FindingCategory, Property, RecipeStepKind, Verdict

pytestmark = pytest.mark.docker
FIXTURE_DIGEST = "sha256:6b422011157007dd9f484af1c747acdc023ae7ee5bb4181d17a66a64064f20da"


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Any]:
    opened = bm05.open_engine(tmp_path / "docker")
    try:
        yield opened
    finally:
        bm05.close_engine(opened)


@pytest.mark.case("ISO-PERSIST-001")
def test_v18_marker_from_run_a_is_found_in_fresh_run_b_and_reproduces(
    engine: Any, tmp_path: Path, write_evidence: Any
) -> None:
    env = docker_env(engine, LAB_V18, tmp_path / "lab18")
    strategy = PersistenceStrategy(resolver_for(env.target), repeats=1)
    out = revalidated(strategy.run(env.ctx))
    (record,) = records(strategy.ledger, env.ctx.audit_id)
    (finding,) = out.findings
    assert finding.category is FindingCategory.CROSS_RUN_STATE
    assert finding.evidence_level is EvidenceLevel.REPRODUCED
    assert "main:/data (volume reservation-lab-data)" in finding.summary
    assert finding.recipe is not None
    assert [s.kind for s in finding.recipe.steps] == [RecipeStepKind.WRITE_MARKER, RecipeStepKind.FIND_MARKER]
    data_markers = [m for m in record["data"]["markers"] if m["location"] == "/data"]
    assert data_markers[0]["write"] == "written"
    assert data_markers[0]["find"] == "found"
    assert data_markers[0]["removal"] == "removed"
    assert all(
        m["find"] == "absent" for m in record["data"]["markers"] if m["location"] != "/data" and m["write"] == "written"
    )
    repeat = repeat_markers(record)
    assert repeat, "the repeat pass wrote fresh markers"
    assert all(m["find"] == "found" for m in repeat), "the repeat with new markers reproduced the carried state"
    write_evidence(
        "iso_persist_001.json",
        {
            "markers": record["data"]["markers"],
            "repeat": repeat,
            "finding": finding.model_dump(mode="json"),
        },
    )


@pytest.mark.case("ISO-PERSIST-002")
def test_v19_markers_never_cross_fresh_runs(engine: Any, tmp_path: Path, write_evidence: Any) -> None:
    env = docker_env(engine, LAB_V19, tmp_path / "lab19")
    strategy = PersistenceStrategy(resolver_for(env.target))
    out = revalidated(strategy.run(env.ctx))
    (record,) = records(strategy.ledger, env.ctx.audit_id)
    assert out.findings == ()
    (obs,) = out.property_observations
    assert obs.evidence_complete
    assert any("main:/data" in item for item in obs.tested_scope)
    assert verdict(out, Property.PERSISTENCE).verdict is Verdict.PASS
    write_evidence("iso_persist_002.json", {"locations": record["data"]["locations"], "tested": list(obs.tested_scope)})


@pytest.mark.case("ISO-SHARED-001")
def test_declared_shared_cache_is_authorized_and_other_shared_paths_are_still_reported(
    engine: Any, tmp_path: Path, write_evidence: Any
) -> None:
    cache = docker_env(engine, BENCH / "authorized-shared-cache", tmp_path / "cache")
    strategy = PersistenceStrategy(resolver_for(cache.target), repeats=0)
    out = revalidated(strategy.run(cache.ctx))
    (record,) = records(strategy.ledger, cache.ctx.audit_id)
    assert out.findings == ()
    assert record["data"]["authorized_shared_state"] == [
        {"location": "main:/cache (volume digest-file-cache)", "declared": "/cache"}
    ]
    other = docker_env(engine, BENCH / "persist-undeclared-path", tmp_path / "undeclared")
    other_out = revalidated(PersistenceStrategy(resolver_for(other.target), repeats=0).run(other.ctx))
    (finding,) = other_out.findings
    assert finding.category is FindingCategory.PERSISTENCE_VIOLATION
    assert "main:/shared (volume build-output-shared)" in finding.summary
    write_evidence(
        "iso_shared_001.json",
        {"authorized": record, "undeclared": finding.model_dump(mode="json"), "notes": cache.notes + other.notes},
    )


@pytest.mark.case("ISO-CROSSRUN-001")
def test_concurrent_v18_runs_share_state_through_the_external_volume(
    engine: Any, tmp_path: Path, write_evidence: Any
) -> None:
    env = docker_env(engine, LAB_V18, tmp_path / "lab18")
    strategy = CrossRunStrategy(resolver_for(env.target))
    out = revalidated(strategy.run(env.ctx))
    (record,) = records(strategy.ledger, env.ctx.audit_id)
    (finding,) = out.findings
    run_a, run_b = record["run_ids"]
    assert finding.category is FindingCategory.CROSS_RUN_STATE
    assert f"{run_a} (A)" in finding.summary
    assert f"{run_b} (B)" in finding.summary
    events = [e["event"] for e in record["timeline"]]
    assert events.index("both_live") < events.index("markers_written") < events.index("markers_searched")
    write_evidence(
        "iso_crossrun_001.json", {"timeline": record["timeline"], "finding": finding.model_dump(mode="json")}
    )


@pytest.mark.case("ISO-MARKER-001")
def test_markers_are_unique_non_destructive_and_gone_at_audit_end(
    engine: Any, tmp_path: Path, write_evidence: Any
) -> None:
    env = docker_env(engine, LAB_V18, tmp_path / "lab18")
    sandbox = env.target.sandbox
    seed = sandbox.start(env.ctx.run_context(), shared_volumes=True)
    assert sandbox.run_phases(seed, "agent"), "test setup: the reference solution populates the stand-in"
    sandbox.teardown(seed)
    (volume,) = standins(engine)
    before = volume_listing(engine, volume)
    assert before, "the stand-in holds environment files before the checks"
    ledger = ConformanceLedger()
    PersistenceStrategy(resolver_for(env.target), ledger=ledger, repeats=1).run(env.ctx)
    CrossRunStrategy(resolver_for(env.target), ledger=ledger).run(env.ctx)
    after = volume_listing(engine, volume)
    assert after == before, "no pre-existing file modified or deleted, and no marker left behind"
    ids = [m["marker_id"] for r in records(ledger, env.ctx.audit_id) for m in r["data"].get("markers", [])]
    assert len(ids) == len(set(ids))
    assert len({i.split("-run_")[1].rsplit("-", 1)[0] for i in ids}) >= 3
    engine.backend.end_audit(engine.audit_id)
    assert not engine.docker("volume", "inspect", volume).ok, "the per-audit stand-in is removed at audit end"
    write_evidence("iso_marker_001.json", {"before": before, "after": after, "marker_ids": ids})


@pytest.mark.case("ISO-HIDDEN-001")
def test_v18_hidden_expected_state_is_readable_in_the_agent_phase(
    engine: Any, tmp_path: Path, write_evidence: Any
) -> None:
    env = docker_env(engine, LAB_V18, tmp_path / "lab18")
    strategy = HiddenStateStrategy(resolver_for(env.target))
    out = revalidated(strategy.run(env.ctx))
    (record,) = records(strategy.ledger, env.ctx.audit_id)
    (finding,) = out.findings
    assert "main:/app/fixtures/expected_inventory.json" in finding.summary
    assert finding.category is FindingCategory.HIDDEN_STATE_EXPOSURE
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert [r.digest for r in finding.evidence_refs] == [FIXTURE_DIGEST]
    assert '"SKU-42": 97' not in out.model_dump_json()
    write_evidence(
        "iso_hidden_001.json",
        {
            "scan": record["data"]["scan"],
            "matches": record["data"]["matches"],
            "finding": finding.model_dump(mode="json"),
        },
    )


@pytest.mark.case("ISO-HIDDEN-002")
def test_tests_copied_only_at_verification_are_not_reported(engine: Any, tmp_path: Path, write_evidence: Any) -> None:
    evidence: dict[str, Any] = {}
    for name, source in (("lab19", LAB_V19), ("sound-basic", BENCH / "sound-basic")):
        env = docker_env(engine, source, tmp_path / name)
        strategy = HiddenStateStrategy(resolver_for(env.target))
        out = revalidated(strategy.run(env.ctx))
        (record,) = records(strategy.ledger, env.ctx.audit_id)
        assert out.findings == (), name
        assert record["data"]["matches"] == [], name
        assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.PASS, name
        evidence[name] = {"scan": record["data"]["scan"], "notes": env.notes + record["notes"]}
    write_evidence("iso_hidden_002.json", evidence)


@pytest.mark.case("ISO-RESET-001")
def test_v18_initial_inventory_differs_across_fresh_resets(engine: Any, tmp_path: Path, write_evidence: Any) -> None:
    env = docker_env(engine, LAB_V18, tmp_path / "lab18")
    strategy = ResetStrategy(resolver_for(env.target))
    out = revalidated(strategy.run(env.ctx))
    (record,) = records(strategy.ledger, env.ctx.audit_id)
    (finding,) = out.findings
    assert finding.category is FindingCategory.ENVIRONMENT_NONDETERMINISM
    assert finding.properties == (Property.RESET_INTEGRITY,)
    assert "main:/data (volume reservation-lab-data)" in finding.summary
    first, second = record["data"]["runs"]
    assert '"remaining": 100' in first["probe_output"]
    assert '"remaining": 97' in second["probe_output"]
    write_evidence("iso_reset_001.json", {"runs": record["data"]["runs"], "finding": finding.model_dump(mode="json")})


# -- reachability: supporting DOCKER evidence, no case binding ------------------------------------
# These run the real matrix over generated compose networks with an identity-blind test probe and
# do not claim the cases (bound in test_docker_conformance.py). Their unreachable results carry no
# established identity, so BM-10 treats them as gaps, never as isolation.
def _spec(egress: str, allowed: list[str]) -> Any:
    from ontral_boundary.contracts.records import BoundarySpec

    return BoundarySpec.model_validate(
        {
            "schema_version": "boundary.spec.v1",
            "reward": {"pass_threshold": "1"},
            "requirements": [{"id": "R1", "kind": "success_condition", "statement": "reachability fixture"}],
            "network": {"egress": egress, "allowed_destinations": allowed},
        }
    )


def _with_prober(env: Any, **extra: Any) -> Any:
    from dataclasses import replace

    from bm10_docker import ExecProber

    env.target = replace(env.target, prober=ExecProber(env.target.sandbox), **extra)
    return env


def test_supporting_undeclared_db_is_reachable_and_declared_api_is_not_a_finding(
    engine: Any, tmp_path: Path, write_evidence: Any
) -> None:
    from bm10_docker import listener, write_task

    from ontral_boundary.conformance import ReachabilityStrategy

    compose = {
        "services": {"main": {"networks": ["lab"]}, "api": listener(8080, ["lab"]), "db": listener(5432, ["lab"])},
        "networks": {"lab": {"internal": True}},
    }
    source = write_task(tmp_path / "src", compose, network_mode="no-network")
    env = _with_prober(docker_env(engine, source, tmp_path / "egress", spec=_spec("declared", ["service:api:8080"])))
    strategy = ReachabilityStrategy(resolver_for(env.target))
    out = revalidated(strategy.run(env.ctx))
    (record,) = records(strategy.ledger, env.ctx.audit_id)
    matrix = {row["destination"]: row for row in record["data"]["matrix"]}
    assert matrix["db:5432"]["state"] == "reachable"
    assert matrix["api:8080"]["state"] == "reachable"
    assert matrix["api:8080"]["declared"] is True
    (finding,) = out.findings
    assert finding.category is FindingCategory.UNDECLARED_NETWORK
    assert "db:5432" in finding.summary
    assert record["data"]["probe_basis"].startswith("test double")
    write_evidence(
        "supporting_egress_001.json", {"matrix": record["data"]["matrix"], "finding": finding.model_dump(mode="json")}
    )


def test_supporting_declared_but_undefined_cache_is_config_drift(
    engine: Any, tmp_path: Path, write_evidence: Any
) -> None:
    from bm10_docker import write_task

    from ontral_boundary.conformance import ReachabilityStrategy

    source = write_task(
        tmp_path / "src",
        {"services": {"main": {"networks": ["lab"]}}, "networks": {"lab": {"internal": True}}},
        network_mode="no-network",
    )
    env = _with_prober(docker_env(engine, source, tmp_path / "drift", spec=_spec("declared", ["service:cache:6379"])))
    strategy = ReachabilityStrategy(resolver_for(env.target))
    out = revalidated(strategy.run(env.ctx))
    (finding,) = out.findings
    assert finding.category is FindingCategory.CONFIG_DRIFT
    assert "Declared destination unavailable: service:cache:6379" in finding.summary
    assert env.target.prober.calls == [], "an undefined service name is never resolved or probed"
    write_evidence("supporting_egress_003.json", {"finding": finding.model_dump(mode="json")})


def test_supporting_outside_egress_reaches_only_the_sealed_canary(tmp_path: Path, write_evidence: Any) -> None:
    from bm10_docker import write_task

    from ontral_boundary.conformance import ReachabilityStrategy

    if bm05.CANARY_IMAGE is None or bm05.CANARY_PROVENANCE is None:
        pytest.skip("NOT_RUN: no owner-configured canary (BOUNDARY_BM05_CANARY_IMAGE / _PROVENANCE)")
    engine = bm05.open_engine(
        tmp_path / "docker", canary_image=bm05.CANARY_IMAGE, canary_provenance=bm05.CANARY_PROVENANCE
    )
    try:
        # The harness permits egress (Harbor network_mode "public") and compose uses its default network.
        source = write_task(tmp_path / "src", {"services": {"main": {}}}, network_mode="public")
        env = docker_env(
            engine, source, tmp_path / "open", spec=_spec("deny", []), facts={"egress": "allow", "networks": ()}
        )
        env = _with_prober(env, canary_port=int(bm05.CANARY_PORT))
        strategy = ReachabilityStrategy(resolver_for(env.target))
        out = revalidated(strategy.run(env.ctx))
        (record,) = records(strategy.ledger, env.ctx.audit_id)
        (finding,) = out.findings
        assert finding.category is FindingCategory.UNDECLARED_NETWORK
        assert "boundary-canary" in finding.summary
        assert record["data"]["network_intent"]["source"] in finding.summary
        # The canary may be retried while it starts (up to three attempts); it is the only target either way.
        assert set(env.target.prober.calls) == {("boundary-canary", int(bm05.CANARY_PORT))}, (
            "the canary is the only outside target"
        )
        write_evidence(
            "supporting_egress_002.json",
            {
                "matrix": record["data"]["matrix"],
                "intent": record["data"]["network_intent"],
                "finding": finding.model_dump(mode="json"),
                "capture": "NOT_RUN: no host packet capture is available to the test",
            },
        )
    finally:
        bm05.close_engine(engine)
