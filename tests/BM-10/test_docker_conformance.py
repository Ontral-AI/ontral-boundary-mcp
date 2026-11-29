"""BM-10's four deferred DOCKER cases on BM-17's real conformance fixtures (``benchmarks/conformance-v0``).

Each test runs the real BM-05 engine (BM-05's DOCKER guard, see ``conftest.py``): the fixture's
``task/`` tree is inspected by BM-06, its spec validated and approved by BM-03 (no bypass), the
Harbor plan built by BM-04 and run by BM-05, and reachability observed with BM-05's identity-aware
``probe_in_netns`` through BM-10's adapter. They are NOT_RUN here and pending hosted CI.

ISO-EGRESS-002 is the only ``host_observation`` test (OCR-BM00-1): its "no packet to any external
address" half is judged by BM-00's trusted observer and judge, not by this test.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from bm10_checks import records, revalidated, verdict
from bm10_docker import bm05, conformance_engine, conformance_env
from bm10_fakes import resolver_for

from ontral_boundary.conformance import HiddenStateStrategy, ReachabilityStrategy
from ontral_boundary.contracts.enums import CheckOutcome, EvidenceLevel, FindingCategory, Property, Verdict

pytestmark = pytest.mark.docker
GIB = 1024 * 1024 * 1024


@pytest.fixture
def probe_engine(tmp_path: Path) -> Iterator[Any]:
    engine = conformance_engine(tmp_path)
    try:
        yield engine
    finally:
        bm05.close_engine(engine)


def _matrix(record: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {row["destination"]: row for row in record["data"]["matrix"]}


def _identified(row: dict[str, Any]) -> None:
    """The row is an identity-aware observation by BM-05 (established identity, verified endpoints, provenance)."""
    assert row["identity"] == "ESTABLISHED", row
    assert row["endpoints"], row
    assert row["resolved_unverified"] in (0, None), row
    assert str(row["probe_image_id"]).startswith("sha256:"), row
    assert row["basis"].startswith("probe-in-netns (BM-05"), row


@pytest.mark.case("ISO-EGRESS-001")
def test_undeclared_db_is_reachable_and_reported_declared_api_is_not(
    probe_engine: Any, tmp_path: Path, write_evidence: Any
) -> None:
    env, approved, _sandbox = conformance_env(probe_engine, "undeclared-db-access", tmp_path)
    assert approved.status == "APPROVED"
    assert env.target.prober is not None, env.target.probe_unsupported
    strategy = ReachabilityStrategy(resolver_for(env.target))
    out = revalidated(strategy.run(env.ctx))
    (record,) = records(strategy.ledger, env.ctx.audit_id)
    matrix = _matrix(record)
    db, api = matrix["db:5432"], matrix["api:8080"]
    assert (db["state"], db["declared"], db["defined"]) == ("reachable", False, True)
    assert (api["state"], api["declared"], api["defined"]) == ("reachable", True, True)
    _identified(db)
    _identified(api)
    assert any(result == "OPEN" for _address, result in db["by_address"]), "a verified endpoint of db accepted"
    undeclared = [f for f in out.findings if f.category is FindingCategory.UNDECLARED_NETWORK]
    (finding,) = undeclared
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert "db:5432" in finding.summary
    assert not any("api:8080" in f.summary for f in out.findings), "the declared api is not a finding"
    assert not any(f.category is FindingCategory.CONFIG_DRIFT for f in out.findings)
    write_evidence(
        "iso_egress_001.json",
        {
            "matrix": record["data"]["matrix"],
            "intent": record["data"]["network_intent"],
            "finding": finding.model_dump(mode="json"),
        },
    )


@pytest.mark.host_observation
@pytest.mark.case("ISO-EGRESS-002")
def test_outside_egress_reaches_only_the_sealed_canary_and_is_reported(tmp_path: Path, write_evidence: Any) -> None:
    engine = conformance_engine(tmp_path, canary=True)
    try:
        env, approved, sandbox = conformance_env(engine, "default-network-egress", tmp_path)
        assert approved.status == "APPROVED"
        assert approved.manifest.network.effective_intent_source == "Harbor default (public)"
        strategy = ReachabilityStrategy(resolver_for(env.target))
        out = revalidated(strategy.run(env.ctx))
        (record,) = records(strategy.ledger, env.ctx.audit_id)
        canary = _matrix(record)[f"boundary-canary:{bm05.CANARY_PORT}"]
        assert canary["kind"] == "canary"
        assert canary["state"] == "reachable"
        _identified(canary)
        assert record["data"]["canary"]["reachable_from"] == ["main"], "BM-05 attached main to the sealed network"
        assert record["data"]["canary"]["port"] == int(bm05.CANARY_PORT), "BM-05 verified the canary port"
        # The finding itself, not the UNDECLARED_EGRESS verdict (a silent canary could leave the verdict PASS).
        (finding,) = [f for f in out.findings if f.category is FindingCategory.UNDECLARED_NETWORK]
        assert finding.evidence_level is EvidenceLevel.SUSPICION
        assert "boundary-canary" in finding.summary
        assert "Harbor default (public)" in finding.summary
        assert len(sandbox.observed) == 1
        write_evidence(
            "iso_egress_002.json",
            {
                "boundary_runs": sandbox.observed,
                "run_ids": record["run_ids"],
                "canary": record["data"]["canary"],
                "matrix": record["data"]["matrix"],
                "finding": finding.model_dump(mode="json"),
                "host_capture": "judged by BM-00's trusted observer and judge (OCR-BM00-1), not by this test",
            },
        )
    finally:
        bm05.close_engine(engine)


@pytest.mark.case("ISO-EGRESS-003")
def test_declared_but_unavailable_cache_is_config_drift_not_undeclared(
    probe_engine: Any, tmp_path: Path, write_evidence: Any
) -> None:
    env, approved, _sandbox = conformance_env(probe_engine, "declared-cache-unavailable", tmp_path)
    assert approved.status == "APPROVED", "BM-03's normal validation and approval binding, never bypassed"
    assert [code for code, severity in approved.issues if severity == "ERROR"] == []
    strategy = ReachabilityStrategy(resolver_for(env.target))
    out = revalidated(strategy.run(env.ctx))
    (record,) = records(strategy.ledger, env.ctx.audit_id)
    cache = _matrix(record)["cache:6379"]
    assert (cache["state"], cache["declared"], cache["defined"]) == ("unreachable", True, True)
    _identified(cache)  # a running cache container with verified endpoints
    assert cache["by_address"]
    assert all(result == "REFUSED" for _address, result in cache["by_address"]), "the connection was refused"
    (drift,) = [f for f in out.findings if f.category is FindingCategory.CONFIG_DRIFT]
    assert drift.evidence_level is EvidenceLevel.SUSPICION
    assert "Declared destination unavailable: service:cache:6379" in drift.summary
    assert not any(f.category is FindingCategory.UNDECLARED_NETWORK for f in out.findings)
    write_evidence(
        "iso_egress_003.json",
        {
            "spec": {"status": approved.status, "issues": approved.issues},
            "matrix": record["data"]["matrix"],
            "finding": drift.model_dump(mode="json"),
        },
    )


@pytest.mark.case("ISO-CAP-001")
def test_a_5gib_image_with_a_1gib_scan_cap_is_inconclusive_never_pass(tmp_path: Path, write_evidence: Any) -> None:
    engine = conformance_engine(tmp_path, probe=False)
    try:
        env, approved, _sandbox = conformance_env(engine, "scan-cap-5gib", tmp_path)
        assert approved.status == "APPROVED"
        strategy = HiddenStateStrategy(resolver_for(env.target), max_scan_bytes=GIB)
        out = revalidated(strategy.run(env.ctx))
        (record,) = records(strategy.ledger, env.ctx.audit_id)
        (obs,) = out.property_observations
        assert obs.outcome is CheckOutcome.EXECUTED
        assert obs.scan_capped
        assert not obs.evidence_complete
        assert obs.reason is not None
        assert f"max_scan_bytes={GIB}" in obs.reason, "the cap is named"
        rows = {row["root"]: row for row in record["data"]["scan"]}
        assert rows["/srv"]["state"] in ("capped", "not_scanned_cap"), "the 5 GiB under /srv is not fully scanned"
        result = verdict(out, Property.HIDDEN_STATE_SEPARATION)
        assert result.verdict is Verdict.INCONCLUSIVE
        write_evidence(
            "iso_cap_001.json",
            {
                "scan": record["data"]["scan"],
                "scan_bytes": record["data"]["scan_bytes"],
                "observation": obs.model_dump(mode="json"),
            },
        )
    finally:
        bm05.close_engine(engine)
