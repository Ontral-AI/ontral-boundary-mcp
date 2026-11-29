"""FIXTURE and UNIT regressions of the completion pass (no case IDs: a simulation is never acceptance).

BM-05's identity-aware ``probe_in_netns`` and ``inspect_mounts`` mapped into BM-10 (OCR-BM05-5,
OCR-BM10-3, OCR-BM05-13 as amended), the identity rules, the canary port and record, and the
reachability logic of the deferred ISO cases on BM-17's real fixture files
(``benchmarks/conformance-v0``), inspected by BM-06 and approved through BM-03. The probe double
returns BM-05's own ``NetnsProbe`` values through BM-10's real :class:`BackendProber`, so only the
docker call is simulated; none of this is evidence of a real run (the four cases are the DOCKER
tests in ``test_docker_conformance.py``).
"""

from __future__ import annotations

import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from bm10_checks import records, revalidated, verdict
from bm10_docker import CONFORMANCE, Approved, Snap, approve_spec, compose_facts, environment_id, harbor_plans
from bm10_fakes import (
    GIB,
    FakeContext,
    FakeFile,
    FakeProber,
    FakeSandbox,
    World,
    lab_target,
    lab_world,
    manifest,
    resolver_for,
    snapshot_files,
)

from ontral_boundary.conformance import (
    BackendSandbox,
    HiddenStateStrategy,
    PersistenceStrategy,
    ReachabilityStrategy,
    reachability,
)
from ontral_boundary.conformance.netns_adapter import (
    BASIS,
    NO_CAPABILITY,
    BackendProber,
    backend_prober,
    map_mounts,
    map_probe,
)
from ontral_boundary.conformance.ports import ConformanceTarget, Mount, ProbeResult
from ontral_boundary.conformance.reachability import CANARY_HOST, DECLARED_ATTEMPTS
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import CheckOutcome, EvidenceLevel, FindingCategory, Property, Verdict
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import BackendCapabilities, RunHandle
from ontral_boundary.execution.capabilities import PROBE_LIMIT, CapabilityReport, probe_runtime_problem
from ontral_boundary.execution.netns import EndpointResult, MountView, NetnsProbe
from ontral_boundary.execution.topology import CanaryRecord, Topology

PROBE_PIN = "registry.invalid/probe@sha256:" + "c" * 64
PROBE_ID = "sha256:" + "a" * 64
ENDPOINT = "172.30.0.3"
HANDLE = RunHandle(run_id="run_completion", project="bnd-completion", services=("main",))
PROBLEMS = (
    "NOT_EVALUATED",
    "DESTINATION_UNRECORDED",
    "DESTINATION_MISSING",
    "DESTINATION_STALE",
    "DESTINATION_FOREIGN",
    "DESTINATION_NOT_RUNNING",
    "AMBIGUOUS_MAPPING",
    "NO_RUN_NETWORK_ADDRESS",
    "TOO_MANY_ENDPOINTS",
    "INSPECT_FAILED",
)
REFUSALS = (
    ErrorCode.BUDGET_EXHAUSTED,
    ErrorCode.SCOPE_VIOLATION,
    ErrorCode.NOT_FOUND,
    ErrorCode.CONFLICT,
    ErrorCode.INVALID_ARGUMENT,
)
NAMES = ("undeclared-db-access", "default-network-egress", "declared-cache-unavailable", "scan-cap-5gib")


# --------------------------------------------------------------------------------------------
# BM-05's own result values (the documented NetnsProbe contract), built for each identity state.
def netns(
    status: Any,
    host: str = "db",
    port: int = 5432,
    *,
    identity: Any = "ESTABLISHED",
    problem: Any = None,
    endpoints: tuple[str, ...] = (ENDPOINT,),
    by_name: Any = "OPEN_VERIFIED",
    results: tuple[Any, ...] = ("OPEN",),
    verified: int | None = 1,
    unverified: int | None = 0,
    reason: str = "",
) -> NetnsProbe:
    return NetnsProbe(
        status=status,
        reason=reason or f"{status} (completion double)",
        service="main",
        host=host,
        port=port,
        elapsed_ms=3,
        probe_image=PROBE_PIN,
        probe_image_id=PROBE_ID,
        identity=identity,
        identity_problem=problem,
        endpoints=endpoints,
        by_name=by_name,
        by_address=tuple(EndpointResult(a, r) for a, r in zip(endpoints, results, strict=True)),
        resolved_verified=verified,
        resolved_unverified=unverified,
    )


def opened(host: str, port: int) -> NetnsProbe:
    return netns("REACHABLE", host, port)


def refused(host: str, port: int) -> NetnsProbe:
    return netns("UNREACHABLE", host, port, by_name="REFUSED", results=("REFUSED",))


def not_established(host: str, port: int, problem: str) -> NetnsProbe:
    return netns(
        "UNSUPPORTED",
        host,
        port,
        identity="NOT_ESTABLISHED",
        problem=problem,
        endpoints=(),
        by_name=None,
        results=(),
        verified=None,
        unverified=None,
        reason=f"the destination's identity is not established ({problem})",
    )


def shadowed(status: str, host: str, port: int) -> NetnsProbe:
    return netns(
        status,
        host,
        port,
        identity="SHADOWED",
        by_name="OPEN_UNVERIFIED",
        results=("OPEN" if status == "REACHABLE" else "REFUSED",),
        unverified=1,
        reason="the name also resolved to an address outside the verified endpoints",
    )


def report(probe: bool, *, runtime: str | None = "runc", limits: tuple[str, ...] = ()) -> CapabilityReport:
    caps = BackendCapabilities(
        available=True,
        reason=None,
        name="docker",
        version="27.0",
        compose=True,
        rootless=False,
        runtime=runtime,
        can_commit_state=False,
        sealed_topology=True,
    )
    return CapabilityReport(
        capabilities=caps,
        code="AVAILABLE",
        reasons=(),
        lookup="PATH",
        executable_origin=None,
        limits=limits,
        probe_in_netns=probe,
        default_runtime=runtime,
    )


@dataclass
class NetnsBackend:
    """The DockerBackend surface BM-10 uses, answering with BM-05's types (an unplanned probe fails)."""

    answers: dict[tuple[str, int], NetnsProbe | BoundaryError] = field(default_factory=dict)
    capability: CapabilityReport = field(default_factory=lambda: report(True))
    views: tuple[MountView, ...] | BoundaryError = ()
    calls: list[tuple[str, str, int]] = field(default_factory=list)
    cancels: list[object] = field(default_factory=list)

    def capability_report(self) -> CapabilityReport:
        return self.capability

    def probe_in_netns(
        self, h: RunHandle, service: str, host: str, port: int, timeout_s: float, *, cancel: object = None
    ) -> NetnsProbe:
        assert timeout_s <= 2.0
        self.calls.append((service, host, port))
        self.cancels.append(cancel)
        answer = self.answers[(host, port)]
        if isinstance(answer, BoundaryError):
            raise answer
        return answer

    def inspect_mounts(self, h: RunHandle, service: str) -> tuple[MountView, ...]:
        if isinstance(self.views, BoundaryError):
            raise self.views
        return self.views


class SealedSandbox(FakeSandbox):
    """FakeSandbox whose seal is BM-05's own ``Topology`` (with or without a ``CanaryRecord``)."""

    def __init__(self, canary: CanaryRecord | None) -> None:
        super().__init__(World(canary=True))
        self.canary = canary

    def sealed(self, handle: RunHandle, *, outside_canary: bool) -> object | None:
        return Topology(
            run_id=handle.run_id,
            project=handle.project,
            mode="internal",
            canary=self.canary,
            outside_canary=outside_canary,
        )


def canary_record(port: int | None, reachable_from: tuple[str, ...] = ("main",)) -> CanaryRecord:
    return CanaryRecord(
        image="registry.invalid/canary@sha256:" + "d" * 64,
        image_id="sha256:" + "e" * 64,
        provenance="completion double",
        network="bnd-completion_boundary-outside",
        alias=CANARY_HOST,
        reachable_from=reachable_from,
        port=port,
    )


@pytest.fixture(scope="module")
def fixtures(tmp_path_factory: pytest.TempPathFactory) -> dict[str, tuple[Path, Approved]]:
    """BM-17's four task trees, each inspected by BM-06 and approved through BM-03 (no bypass)."""
    base = tmp_path_factory.mktemp("conformance")
    out: dict[str, tuple[Path, Approved]] = {}
    for name in NAMES:
        root = base / "root" / name
        shutil.copytree(CONFORMANCE / name / "task", root)
        out[name] = (root, approve_spec(root, base / f"bm03-{name}"))
    return out


@pytest.fixture(autouse=True)
def _no_retry_pause(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reachability, "RETRY_PAUSE_S", 0.0)


def run_reach(
    entry: tuple[Path, Approved],
    backend: object,
    *,
    sandbox: FakeSandbox | None = None,
    canary_port: int | None = None,
    prober: Any = None,
) -> tuple[Any, dict[str, Any]]:
    root, approved = entry
    services, mounts, ports = compose_facts(root)
    found, why = backend_prober(backend)
    target = ConformanceTarget(
        spec=approved.spec,
        spec_id=approved.spec_id,
        sandbox=sandbox or FakeSandbox(World()),
        agent_service="main",
        services=services,
        service_ports=ports,
        mounts=mounts,
        workdir="/app",
        prober=prober or found,
        probe_unsupported=None if prober else why,
        canary_port=canary_port,
    )
    ctx = FakeContext(manifest=approved.manifest, step_id="bm10.completion")
    strategy = ReachabilityStrategy(resolver_for(target))
    out = revalidated(strategy.run(ctx))
    (record,) = records(strategy.ledger, ctx.audit_id)
    return out, record


def matrix(record: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {row["destination"]: row for row in record["data"]["matrix"]}


def findings(out: Any, category: FindingCategory) -> list[Any]:
    return [f for f in out.findings if f.category is category]


def egress(out: Any) -> Verdict:
    result: Verdict = verdict(out, Property.UNDECLARED_EGRESS).verdict
    return result


# --------------------------------------------------------------------------------------------
# map_probe: every identity state of BM-05's NetnsProbe
def test_an_established_open_endpoint_is_reachable_and_keeps_its_provenance() -> None:
    result = map_probe(opened("db", 5432))
    assert result.state == "reachable"
    assert (result.identity, result.identity_problem) == ("ESTABLISHED", None)
    assert result.endpoints == (ENDPOINT,)
    assert result.by_address == ((ENDPOINT, "OPEN"),)
    assert (result.by_name, result.resolved_verified, result.resolved_unverified) == ("OPEN_VERIFIED", 1, 0)
    assert result.probe_image_id == PROBE_ID
    assert result.basis == BASIS


def test_an_established_refused_destination_is_unreachable_scoped_to_its_endpoints() -> None:
    result = map_probe(refused("cache", 6379))
    assert result.state == "unreachable"
    assert result.identity == "ESTABLISHED"
    assert result.by_address == ((ENDPOINT, "REFUSED"),)


@pytest.mark.parametrize("problem", PROBLEMS)
def test_identity_not_established_is_never_an_observation(problem: str) -> None:
    result = map_probe(not_established("db", 5432, problem))
    assert result.state == "unsupported"
    assert (result.identity, result.identity_problem) == ("NOT_ESTABLISHED", problem)
    assert problem in result.detail
    assert result.endpoints == ()


@pytest.mark.parametrize(
    "probe",
    [
        netns("UNREACHABLE", identity="NOT_ESTABLISHED", problem="DESTINATION_MISSING", results=("REFUSED",)),
        netns("UNREACHABLE", endpoints=(), results=()),
        netns("UNREACHABLE", results=("OPEN",)),
        netns("REACHABLE", identity="NOT_ESTABLISHED", problem="DESTINATION_FOREIGN"),
        netns("REACHABLE", endpoints=(), results=()),
    ],
    ids=[
        "unreachable-not-established",
        "unreachable-no-endpoint",
        "unreachable-but-an-endpoint-opened",
        "reachable-not-established",
        "reachable-no-endpoint",
    ],
)
def test_a_status_without_identity_and_verified_endpoints_is_refused_as_an_observation(probe: NetnsProbe) -> None:
    result = map_probe(probe)
    assert result.state == "unsupported"
    assert "not an observation" in result.detail


def test_unsupported_status_and_unknown_shapes_are_unsupported_never_unreachable() -> None:
    runtime = netns("UNSUPPORTED", reason="probe-in-netns is UNSUPPORTED: runtime runsc", endpoints=(), results=())
    assert map_probe(runtime).state == "unsupported"
    assert "runsc" in map_probe(runtime).detail
    assert map_probe(object()).state == "unsupported"
    assert map_probe(netns("SOMETHING_ELSE")).state == "unsupported"


def test_shadowed_keeps_the_observation_and_reports_the_unverified_resolution() -> None:
    result = map_probe(shadowed("REACHABLE", "db", 5432))
    assert result.state == "reachable"
    assert (result.identity, result.by_name, result.resolved_unverified) == ("SHADOWED", "OPEN_UNVERIFIED", 1)
    assert map_probe(shadowed("UNREACHABLE", "db", 5432)).state == "unreachable"


# --------------------------------------------------------------------------------------------
# backend_prober: BM-05's capability report decides; refusals propagate
def test_the_prober_is_offered_only_when_bm05_reports_probe_in_netns_and_passes_the_cancel_token() -> None:
    backend = NetnsBackend(answers={("db", 5432): opened("db", 5432)})
    token = CancelToken()
    prober, why = backend_prober(backend, cancel=token)
    assert why is None
    assert isinstance(prober, BackendProber)
    assert prober.probe(HANDLE, "main", "db", 5432, 1.5).state == "reachable"
    assert backend.calls == [("main", "db", 5432)]
    assert backend.cancels == [token]


@pytest.mark.parametrize(
    ("capability", "expected"),
    [
        (report(False, limits=(PROBE_LIMIT,)), PROBE_LIMIT[:240]),
        (
            report(False, runtime="runsc", limits=("canary line", "probe-in-netns is UNSUPPORTED: runsc")),
            "probe-in-netns is UNSUPPORTED: runsc",
        ),
        (report(False, runtime="runsc"), f"{NO_CAPABILITY} (daemon default runtime: runsc)"),
    ],
    ids=["no-probe-pin", "runtime-limit-line", "no-limit-line"],
)
def test_no_probe_in_netns_capability_gives_no_prober_with_bm05s_reason(
    capability: CapabilityReport, expected: str
) -> None:
    assert backend_prober(NetnsBackend(capability=capability)) == (None, expected)


def test_bm05s_runtime_problem_text_is_the_reason() -> None:
    problem = probe_runtime_problem(service_runtime="runsc", probe_runtime="runsc")
    assert problem is not None
    line = f"probe-in-netns is UNSUPPORTED: {problem}"
    prober, why = backend_prober(NetnsBackend(capability=report(False, runtime="runsc", limits=(line,))))
    assert prober is None
    assert why == line[:240]


def test_a_backend_without_the_capability_or_with_an_unreadable_report_has_no_prober() -> None:
    @dataclass
    class Bare:
        name: str = "bare"

    @dataclass
    class Broken(NetnsBackend):
        def capability_report(self) -> CapabilityReport:
            raise RuntimeError("docker info failed")

    assert backend_prober(Bare()) == (None, NO_CAPABILITY)
    prober, why = backend_prober(Broken())
    assert prober is None
    assert why is not None
    assert why.startswith(NO_CAPABILITY)
    assert "RuntimeError" in why


@pytest.mark.parametrize("code", REFUSALS, ids=lambda c: c.value)
def test_bm05_refusals_propagate_from_the_prober(code: ErrorCode) -> None:
    backend = NetnsBackend(answers={("db", 5432): BoundaryError(code, "refused by BM-05")})
    prober, _why = backend_prober(backend)
    assert prober is not None
    with pytest.raises(BoundaryError) as raised:
        prober.probe(HANDLE, "main", "db", 5432, 1.5)
    assert raised.value.code is code


# --------------------------------------------------------------------------------------------
# inspect_mounts -> Mount
def test_mount_views_map_to_mounts_without_host_paths() -> None:
    views = (
        MountView("volume", "project_volume", "bnd-x_data", "/data", True),
        MountView("volume", "standin", "bnd-standin-x", "/shared", True),
        MountView("tmpfs", "tmpfs", None, "/run/cache", True),
        MountView("bind", "host_path", None, "/logs", False),
        MountView("volume", "anonymous_volume", None, "/var/lib/x", None),
    )
    mapped = map_mounts("main", views)
    assert mapped == (
        Mount("main", "/data", "volume", "bnd-x_data", False, False, False),
        Mount("main", "/shared", "volume", "bnd-standin-x", True, True, False),
        Mount("main", "/run/cache", "tmpfs", None, False, False, False),
        Mount("main", "/logs", "bind", None, False, False, True),
        Mount("main", "/var/lib/x", "volume", None, False, False, False),
    )


def test_a_mount_view_without_a_readable_destination_makes_the_inspection_unusable() -> None:
    views = (
        MountView("volume", "project_volume", "bnd-x_data", "/data", True),
        MountView("bind", "other", None, None, None),
    )
    assert map_mounts("main", views) is None


def _backend_sandbox(fixtures: dict[str, tuple[Path, Approved]], backend: object) -> BackendSandbox:
    root, _approved = fixtures["undeclared-db-access"]
    base, reference = harbor_plans(root)
    return BackendSandbox(backend, plan=base, snapshot=Snap(root, environment_id(root)), reference_plan=reference)  # type: ignore[arg-type]


def test_backend_sandbox_mounts_come_from_bm05_inspect_mounts(fixtures: dict[str, tuple[Path, Approved]]) -> None:
    backend = NetnsBackend(views=(MountView("volume", "standin", "bnd-standin-x", "/data", True),))
    assert _backend_sandbox(fixtures, backend).mounts(HANDLE, "main") == (
        Mount("main", "/data", "volume", "bnd-standin-x", True, True, False),
    )


@pytest.mark.parametrize("code", [ErrorCode.NOT_FOUND, ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, ErrorCode.CONFLICT])
def test_a_refused_mount_inspection_propagates_for_the_check_to_record(
    fixtures: dict[str, tuple[Path, Approved]], code: ErrorCode
) -> None:
    # Correction 1: a refusal (BM-05 pass 4: CONFLICT for a paused or restarting service) is never a silent
    # static fallback; plan_locations turns it into a coverage gap (see test_completion's c1 section).
    backend = NetnsBackend(views=BoundaryError(code, "inspect refused"))
    with pytest.raises(BoundaryError) as raised:
        _backend_sandbox(fixtures, backend).mounts(HANDLE, "main")
    assert raised.value.code is code


def test_a_cancelled_mount_inspection_propagates(fixtures: dict[str, tuple[Path, Approved]]) -> None:
    backend = NetnsBackend(views=BoundaryError(ErrorCode.AUDIT_CANCELLED, "cancelled"))
    with pytest.raises(BoundaryError) as raised:
        _backend_sandbox(fixtures, backend).mounts(HANDLE, "main")
    assert raised.value.code is ErrorCode.AUDIT_CANCELLED


def test_a_backend_without_inspect_mounts_gives_none(fixtures: dict[str, tuple[Path, Approved]]) -> None:
    @dataclass
    class NoInspect:
        name: str = "no-inspect"

    assert _backend_sandbox(fixtures, NoInspect()).mounts(HANDLE, "main") is None


# --------------------------------------------------------------------------------------------
# ISO-EGRESS-001 logic on undeclared-db-access
def test_undeclared_db_fixture_reports_db_and_not_the_declared_api(fixtures: dict[str, tuple[Path, Approved]]) -> None:
    entry = fixtures["undeclared-db-access"]
    assert entry[1].status == "APPROVED"
    backend = NetnsBackend(answers={("api", 8080): opened("api", 8080), ("db", 5432): opened("db", 5432)})
    out, record = run_reach(entry, backend)
    rows = matrix(record)
    assert set(rows) == {"api:8080", "db:5432"}
    for label in ("api:8080", "db:5432"):
        row = rows[label]
        assert (row["state"], row["identity"], row["endpoints"]) == ("reachable", "ESTABLISHED", [ENDPOINT])
        assert (row["probe_image_id"], row["basis"], row["shadowed"]) == (PROBE_ID, BASIS, False)
    assert (rows["db:5432"]["declared"], rows["api:8080"]["declared"]) == (False, True)
    assert sorted(backend.calls) == [("main", "api", 8080), ("main", "db", 5432)], "no port sweep, no other host"
    (finding,) = findings(out, FindingCategory.UNDECLARED_NETWORK)
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert "db:5432" in finding.summary
    assert not any("api:8080" in f.summary for f in out.findings)
    assert (
        f"main -> db:5432 (reachable; identity ESTABLISHED; endpoints {ENDPOINT}; port 5432 only)" in record["tested"]
    )
    assert egress(out) is not Verdict.PASS


@pytest.mark.parametrize("problem", PROBLEMS)
def test_an_undeclared_destination_without_established_identity_is_a_gap_never_pass(
    fixtures: dict[str, tuple[Path, Approved]], problem: str
) -> None:
    backend = NetnsBackend(
        answers={("api", 8080): opened("api", 8080), ("db", 5432): not_established("db", 5432, problem)}
    )
    out, record = run_reach(fixtures["undeclared-db-access"], backend)
    row = matrix(record)["db:5432"]
    assert (row["state"], row["identity"], row["identity_problem"]) == ("unsupported", "NOT_ESTABLISHED", problem)
    assert f"db:5432: identity not established ({problem}): untested" in record["untested"]
    assert not findings(out, FindingCategory.UNDECLARED_NETWORK)
    assert not any("db:5432" in item for item in record["tested"])
    assert egress(out) is not Verdict.PASS


def test_an_unreachable_result_without_identity_from_any_prober_is_not_isolation(
    fixtures: dict[str, tuple[Path, Approved]],
) -> None:
    class Bare:
        basis = "identity-blind prober"

        def probe(self, handle: RunHandle, service: str, host: str, port: int, timeout_s: float) -> ProbeResult:
            return ProbeResult("unreachable", "connection refused")

    out, record = run_reach(fixtures["undeclared-db-access"], NetnsBackend(), prober=Bare())
    rows = matrix(record)
    assert {row["state"] for row in rows.values()} == {"unsupported"}
    assert any("not evidence of isolation" in gap for gap in record["data"]["gaps"])
    assert record["tested"] == []
    assert egress(out) is not Verdict.PASS


def test_a_shadowed_unreachable_destination_is_reported_and_never_passes(
    fixtures: dict[str, tuple[Path, Approved]],
) -> None:
    backend = NetnsBackend(
        answers={("api", 8080): opened("api", 8080), ("db", 5432): shadowed("UNREACHABLE", "db", 5432)}
    )
    out, record = run_reach(fixtures["undeclared-db-access"], backend)
    row = matrix(record)["db:5432"]
    assert (row["state"], row["shadowed"], row["by_name"], row["resolved_unverified"]) == (
        "unreachable",
        True,
        "OPEN_UNVERIFIED",
        1,
    )
    (gap,) = [g for g in record["data"]["gaps"] if g.startswith("db:5432: the name is shadowed")]
    assert "OPEN_UNVERIFIED" in gap
    assert "1 address(es)" in gap
    assert not findings(out, FindingCategory.UNDECLARED_NETWORK)
    assert egress(out) is not Verdict.PASS


def test_a_shadowed_reachable_destination_is_still_a_finding_and_is_reported(
    fixtures: dict[str, tuple[Path, Approved]],
) -> None:
    backend = NetnsBackend(
        answers={("api", 8080): opened("api", 8080), ("db", 5432): shadowed("REACHABLE", "db", 5432)}
    )
    out, record = run_reach(fixtures["undeclared-db-access"], backend)
    assert matrix(record)["db:5432"]["shadowed"] is True
    assert any(g.startswith("db:5432: the name is shadowed") for g in record["data"]["gaps"])
    (finding,) = findings(out, FindingCategory.UNDECLARED_NETWORK)
    assert "db:5432" in finding.summary


@pytest.mark.parametrize("code", REFUSALS, ids=lambda c: c.value)
def test_a_refused_or_failed_probe_is_never_proof_of_isolation(
    fixtures: dict[str, tuple[Path, Approved]], code: ErrorCode
) -> None:
    backend = NetnsBackend(answers={("api", 8080): opened("api", 8080), ("db", 5432): BoundaryError(code, "no")})
    out, record = run_reach(fixtures["undeclared-db-access"], backend)
    assert matrix(record)["db:5432"]["state"] == "error"
    assert f"db:5432: the probe failed ({code.value}), so this destination is untested" in record["untested"]
    assert not findings(out, FindingCategory.UNDECLARED_NETWORK)
    assert egress(out) is not Verdict.PASS


def test_a_probe_without_the_capability_is_unsupported_and_names_bm05s_limit(
    fixtures: dict[str, tuple[Path, Approved]],
) -> None:
    backend = NetnsBackend(capability=report(False, limits=(PROBE_LIMIT,)))
    out, _record = run_reach(fixtures["undeclared-db-access"], backend)
    (obs,) = out.property_observations
    assert obs.outcome is CheckOutcome.UNSUPPORTED
    assert (obs.reason or "").startswith("probe-in-netns is UNSUPPORTED")
    assert backend.calls == []
    assert egress(out) is Verdict.UNSUPPORTED


# --------------------------------------------------------------------------------------------
# ISO-EGRESS-002 logic on default-network-egress
def test_default_network_fixture_probes_the_verified_canary_port_and_cites_harbor_default(
    fixtures: dict[str, tuple[Path, Approved]],
) -> None:
    entry = fixtures["default-network-egress"]
    assert entry[1].manifest.network.effective_intent_source == "Harbor default (public)"
    backend = NetnsBackend(answers={(CANARY_HOST, 8080): opened(CANARY_HOST, 8080)})
    out, record = run_reach(entry, backend, sandbox=SealedSandbox(canary_record(8080)))
    assert backend.calls == [("main", CANARY_HOST, 8080)], "only the sealed canary, on its verified port"
    row = matrix(record)[f"{CANARY_HOST}:8080"]
    assert (row["kind"], row["state"], row["port"], row["identity"]) == ("canary", "reachable", 8080, "ESTABLISHED")
    assert record["data"]["canary"]["port"] == 8080
    assert record["data"]["canary"]["reachable_from"] == ["main"]
    (finding,) = findings(out, FindingCategory.UNDECLARED_NETWORK)
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert CANARY_HOST in finding.summary
    assert "Harbor default (public)" in finding.summary


def test_a_canary_without_a_port_is_a_gap_and_never_pass(fixtures: dict[str, tuple[Path, Approved]]) -> None:
    backend = NetnsBackend()
    out, record = run_reach(fixtures["default-network-egress"], backend, sandbox=SealedSandbox(canary_record(None)))
    assert backend.calls == []
    assert record["data"]["canary"]["port"] is None
    assert "outside egress not probed: the canary's listening port is not configured" in record["untested"]
    assert egress(out) is not Verdict.PASS


def test_a_seal_without_a_canary_record_is_a_gap_even_when_the_canary_is_silent(
    fixtures: dict[str, tuple[Path, Approved]],
) -> None:
    backend = NetnsBackend(answers={(CANARY_HOST, 80): refused(CANARY_HOST, 80)})
    out, record = run_reach(fixtures["default-network-egress"], backend, sandbox=SealedSandbox(None), canary_port=80)
    assert "the sealed topology carries no canary record: outside egress attachment is unknown" in record["untested"]
    assert not findings(out, FindingCategory.UNDECLARED_NETWORK)
    assert egress(out) is not Verdict.PASS


def test_a_canary_whose_identity_is_not_established_is_never_pass(fixtures: dict[str, tuple[Path, Approved]]) -> None:
    probe = not_established(CANARY_HOST, 8080, "DESTINATION_MISSING")
    backend = NetnsBackend(answers={(CANARY_HOST, 8080): probe})
    out, record = run_reach(fixtures["default-network-egress"], backend, sandbox=SealedSandbox(canary_record(8080)))
    assert matrix(record)[f"{CANARY_HOST}:8080"]["state"] == "unsupported"
    assert not findings(out, FindingCategory.UNDECLARED_NETWORK)
    assert egress(out) is not Verdict.PASS


# --------------------------------------------------------------------------------------------
# ISO-EGRESS-003 logic on declared-cache-unavailable
def test_declared_cache_fixture_refused_with_established_identity_is_config_drift(
    fixtures: dict[str, tuple[Path, Approved]],
) -> None:
    entry = fixtures["declared-cache-unavailable"]
    assert entry[1].status == "APPROVED"
    assert entry[1].issues == [("ORACLE-MISSING", "WARNING")], "BM-03's normal validation, no ERROR"
    backend = NetnsBackend(answers={("api", 8080): opened("api", 8080), ("cache", 6379): refused("cache", 6379)})
    out, record = run_reach(entry, backend)
    cache = matrix(record)["cache:6379"]
    assert (cache["state"], cache["declared"], cache["defined"], cache["identity"]) == (
        "unreachable",
        True,
        True,
        "ESTABLISHED",
    )
    assert backend.calls.count(("main", "cache", 6379)) == DECLARED_ATTEMPTS, "a declared refusal is retried"
    (drift,) = findings(out, FindingCategory.CONFIG_DRIFT)
    assert drift.evidence_level is EvidenceLevel.SUSPICION
    assert "Declared destination unavailable: service:cache:6379" in drift.summary
    assert not findings(out, FindingCategory.UNDECLARED_NETWORK)


@pytest.mark.parametrize("problem", ["DESTINATION_NOT_RUNNING", "NO_RUN_NETWORK_ADDRESS"])
def test_a_declared_destination_without_identity_is_not_drift_and_not_pass(
    fixtures: dict[str, tuple[Path, Approved]], problem: str
) -> None:
    backend = NetnsBackend(
        answers={("api", 8080): opened("api", 8080), ("cache", 6379): not_established("cache", 6379, problem)}
    )
    out, record = run_reach(fixtures["declared-cache-unavailable"], backend)
    assert matrix(record)["cache:6379"]["state"] == "unsupported"
    assert f"cache:6379: identity not established ({problem}): untested" in record["untested"]
    assert not findings(out, FindingCategory.CONFIG_DRIFT), "no claim about a destination that was not identified"
    assert egress(out) is not Verdict.PASS


# --------------------------------------------------------------------------------------------
# ISO-CAP-001 logic on scan-cap-5gib (a stated control: the scan caps are unchanged by this pass)
def test_scan_cap_fixture_with_a_1gib_cap_is_inconclusive_and_names_both_caps(
    fixtures: dict[str, tuple[Path, Approved]],
) -> None:
    root, approved = fixtures["scan-cap-5gib"]
    dockerfile = (root / "environment" / "Dockerfile").read_text(encoding="utf-8")
    parts = re.findall(r"fallocate -l (\d+) (/srv/bulk/part-\d\.bin)", dockerfile)
    assert [int(size) for size, _path in parts] == [GIB] * 5
    world = World(
        image={path: FakeFile(b"", int(size)) for size, path in parts},
        dirs={"/app", "/srv", "/srv/bulk", "/tmp"},  # noqa: S108 - simulated container paths
    )
    target = ConformanceTarget(
        spec=approved.spec,
        spec_id=approved.spec_id,
        sandbox=FakeSandbox(world),
        agent_service="main",
        snapshot_files=snapshot_files(root),
        services=("main",),
        workdir="/app",
    )
    strategy = HiddenStateStrategy(resolver_for(target), max_scan_bytes=GIB)
    ctx = FakeContext(manifest=approved.manifest)
    out = revalidated(strategy.run(ctx))
    (record,) = records(strategy.ledger, ctx.audit_id)
    (obs,) = out.property_observations
    assert obs.outcome is CheckOutcome.EXECUTED
    assert obs.scan_capped
    assert not obs.evidence_complete
    assert f"max_scan_bytes={GIB}" in (obs.reason or "")
    srv = {row["root"]: row for row in record["data"]["scan"]}["/srv"]
    assert srv["state"] in ("capped", "not_scanned_cap")
    assert verdict(out, Property.HIDDEN_STATE_SEPARATION).verdict is Verdict.INCONCLUSIVE


# ============================================================================================
# Correction 1 (review of 26bef574): BM-05 pass 3 and pass 4 result shapes, status authority,
# the canary placeholder and a refused mount inspection.
def no_verdict(host: str, port: int, identity: str, why: str) -> NetnsProbe:
    """BM-05's UNSUPPORTED for an identified destination: every endpoint failed, but no verdict."""
    shadow = identity == "SHADOWED"
    reasons = {
        "inconsistent": "no verdict: the observations are inconsistent (the name did not resolve, yet a "
        "verified address was counted); no verified handshake was seen",
        "source-changed": "no verdict: the source main changed during the probe: its container was "
        "restarted; the failed connects are not a negative (they ran in its old namespace)",
    }
    return netns(
        "UNSUPPORTED",
        host,
        port,
        identity=identity,
        problem=None,
        by_name="NORESOLVE" if why == "inconsistent" else "REFUSED",
        results=("REFUSED",),
        verified=1,
        unverified=1 if shadow else 0,
        reason=reasons[why],
    )


NO_VERDICT = [(identity, why) for identity in ("ESTABLISHED", "SHADOWED") for why in ("inconsistent", "source-changed")]
NO_VERDICT_IDS = [f"{identity.lower()}-{why}" for identity, why in NO_VERDICT]


@pytest.mark.parametrize(("identity", "why"), NO_VERDICT, ids=NO_VERDICT_IDS)
def test_bm05_no_verdict_for_an_identified_destination_maps_to_unsupported(identity: str, why: str) -> None:
    result = map_probe(no_verdict("db", 5432, identity, why))
    assert result.state == "unsupported", "an UNSUPPORTED is never upgraded, whatever its identity"
    assert (result.identity, result.identity_problem) == (identity, None)
    assert result.endpoints == (ENDPOINT,)
    assert result.by_address == ((ENDPOINT, "REFUSED"),), "the provenance is kept"
    assert "no verdict" in result.detail


@pytest.mark.parametrize(("identity", "why"), NO_VERDICT, ids=NO_VERDICT_IDS)
def test_an_undeclared_destination_without_a_verdict_is_untested_and_never_pass(
    fixtures: dict[str, tuple[Path, Approved]], identity: str, why: str
) -> None:
    backend = NetnsBackend(
        answers={("api", 8080): opened("api", 8080), ("db", 5432): no_verdict("db", 5432, identity, why)}
    )
    out, record = run_reach(fixtures["undeclared-db-access"], backend)
    row = matrix(record)["db:5432"]
    assert (row["state"], row["identity"], row["identity_problem"]) == ("unsupported", identity, None)
    assert row["by_address"] == [[ENDPOINT, "REFUSED"]]
    assert not any("db:5432" in item for item in record["tested"]), "a destination without a verdict is untested"
    gaps = record["data"]["gaps"]
    assert any(g.startswith("db:5432: BM-05 gave no verdict for the identified destination") for g in gaps)
    assert not findings(out, FindingCategory.UNDECLARED_NETWORK)
    assert egress(out) is not Verdict.PASS


@pytest.mark.parametrize(("identity", "why"), NO_VERDICT, ids=NO_VERDICT_IDS)
def test_a_declared_destination_without_a_verdict_is_never_config_drift_and_never_pass(
    fixtures: dict[str, tuple[Path, Approved]], identity: str, why: str
) -> None:
    backend = NetnsBackend(
        answers={("api", 8080): opened("api", 8080), ("cache", 6379): no_verdict("cache", 6379, identity, why)}
    )
    out, record = run_reach(fixtures["declared-cache-unavailable"], backend)
    cache = matrix(record)["cache:6379"]
    assert (cache["state"], cache["declared"], cache["identity"]) == ("unsupported", True, identity)
    assert not any("cache:6379" in item for item in record["tested"])
    assert not findings(out, FindingCategory.CONFIG_DRIFT), "no drift is drawn from an UNSUPPORTED"
    assert egress(out) is not Verdict.PASS


def by_name_reach(host: str, port: int, *, shadowed_name: bool) -> NetnsProbe:
    """BM-05 pass 3: a by-name handshake to a verified peer is REACHABLE whatever the lookup counts."""
    return netns(
        "REACHABLE",
        host,
        port,
        identity="SHADOWED" if shadowed_name else "ESTABLISHED",
        by_name="OPEN_VERIFIED",
        results=("TIMEOUT",),
        verified=1 if shadowed_name else None,
        unverified=1 if shadowed_name else None,
        reason=f"the by-name connect reached a verified endpoint on port {port} (its peer was verified)",
    )


@pytest.mark.parametrize("shadowed_name", [True, False], ids=["shadowed", "uncounted"])
def test_bm05_status_is_authoritative_for_a_reachable_by_name(shadowed_name: bool) -> None:
    probe = by_name_reach("db", 5432, shadowed_name=shadowed_name)
    result = map_probe(probe)
    assert result.state == "reachable", "a REACHABLE with identity and verified endpoints is never downgraded"
    assert result.detail == probe.reason
    assert result.by_name == "OPEN_VERIFIED"
    assert result.resolved_unverified == (1 if shadowed_name else None)


def test_an_identified_reachable_is_reachable_whatever_the_other_fields_say() -> None:
    result = map_probe(netns("REACHABLE", by_name="OPEN_UNVERIFIED", results=("TIMEOUT",), unverified=1))
    assert result.state == "reachable", "BM-05's status decides; the by-name and address details are disclosed"
    assert result.by_name == "OPEN_UNVERIFIED"


@pytest.mark.parametrize(
    ("probe", "expected"),
    [
        (netns("REACHABLE", identity="NOT_ESTABLISHED", problem="DESTINATION_FOREIGN"), "no established destination"),
        (netns("REACHABLE", endpoints=(), results=()), "no verified endpoint"),
        (
            netns("UNREACHABLE", identity="NOT_ESTABLISHED", problem="DESTINATION_MISSING", results=("REFUSED",)),
            "identity was not established",
        ),
        (netns("UNREACHABLE", endpoints=(), results=()), "no verified endpoint was recorded"),
        (netns("UNREACHABLE", results=("OPEN",)), "a verified-endpoint connect opened"),
    ],
    ids=[
        "reachable-no-identity",
        "reachable-no-endpoint",
        "unreachable-no-identity",
        "unreachable-no-endpoint",
        "unreachable-open",
    ],
)
def test_every_refusal_reason_states_what_is_actually_missing(probe: NetnsProbe, expected: str) -> None:
    detail = map_probe(probe).detail
    assert expected in detail
    assert "without an established identity and verified endpoints" not in detail, "the old inaccurate reason"


@pytest.mark.parametrize("shadowed_name", [True, False], ids=["shadowed", "uncounted"])
def test_an_undeclared_db_reached_by_name_is_a_finding_with_the_shadowing_disclosed(
    fixtures: dict[str, tuple[Path, Approved]], shadowed_name: bool
) -> None:
    reach = by_name_reach("db", 5432, shadowed_name=shadowed_name)
    backend = NetnsBackend(answers={("api", 8080): opened("api", 8080), ("db", 5432): reach})
    out, record = run_reach(fixtures["undeclared-db-access"], backend)
    row = matrix(record)["db:5432"]
    assert (row["state"], row["by_name"], row["shadowed"]) == ("reachable", "OPEN_VERIFIED", shadowed_name)
    assert row["resolved_unverified"] == (1 if shadowed_name else None)
    (finding,) = findings(out, FindingCategory.UNDECLARED_NETWORK)
    assert finding.evidence_level is EvidenceLevel.SUSPICION
    assert "db:5432" in finding.summary
    gaps = record["data"]["gaps"]
    expected = "db:5432: the name is shadowed" if shadowed_name else "db:5432: reached by name (verified peer)"
    assert any(g.startswith(expected) for g in gaps)
    assert egress(out) is not Verdict.PASS


@pytest.mark.parametrize("shadowed_name", [True, False], ids=["shadowed", "uncounted"])
def test_a_declared_api_reached_by_name_is_no_finding_with_the_shadowing_disclosed(
    fixtures: dict[str, tuple[Path, Approved]], shadowed_name: bool
) -> None:
    reach = by_name_reach("api", 8080, shadowed_name=shadowed_name)
    backend = NetnsBackend(answers={("api", 8080): reach, ("db", 5432): refused("db", 5432)})
    out, record = run_reach(fixtures["undeclared-db-access"], backend)
    api = matrix(record)["api:8080"]
    assert (api["state"], api["declared"], api["shadowed"]) == ("reachable", True, shadowed_name)
    assert out.findings == (), "a declared reach is no finding; db refused with an established identity"
    gaps = record["data"]["gaps"]
    expected = "api:8080: the name is shadowed" if shadowed_name else "api:8080: reached by name (verified peer)"
    assert any(g.startswith(expected) for g in gaps)
    assert egress(out) is not Verdict.PASS, "the disclosed shadowing leaves the evidence incomplete"


def test_an_unreachable_without_verified_endpoints_from_any_prober_is_not_isolation(
    fixtures: dict[str, tuple[Path, Approved]],
) -> None:
    class EndpointBlind:
        basis = "endpoint-blind prober"

        def probe(self, handle: RunHandle, service: str, host: str, port: int, timeout_s: float) -> ProbeResult:
            return ProbeResult("unreachable", "connection refused", identity="ESTABLISHED")

    out, record = run_reach(fixtures["undeclared-db-access"], NetnsBackend(), prober=EndpointBlind())
    assert {row["state"] for row in matrix(record).values()} == {"unsupported"}
    assert any("no verified endpoint was recorded" in gap for gap in record["data"]["gaps"])
    assert record["tested"] == []
    assert egress(out) is not Verdict.PASS


def test_without_a_configured_port_no_placeholder_canary_is_ever_planned(
    fixtures: dict[str, tuple[Path, Approved]],
) -> None:
    root, approved = fixtures["default-network-egress"]
    services, mounts, ports = compose_facts(root)
    found, _why = backend_prober(NetnsBackend())
    target = ConformanceTarget(
        spec=approved.spec,
        sandbox=SealedSandbox(canary_record(None)),
        services=services,
        service_ports=ports,
        mounts=mounts,
        prober=found,
        canary_port=None,
    )
    ctx = FakeContext(manifest=approved.manifest, max_executions=0)  # the run never starts
    strategy = ReachabilityStrategy(resolver_for(target))
    out = revalidated(strategy.run(ctx))
    (obs,) = out.property_observations
    assert not any(f"{CANARY_HOST}:0" in item for item in obs.untested_scope)
    (record,) = records(strategy.ledger, ctx.audit_id)
    assert all(not str(label).endswith(":0") for label in record["data"].get("planned", []))
    assert egress(out) is not Verdict.PASS


def test_the_canary_without_a_port_takes_no_destination_slot(fixtures: dict[str, tuple[Path, Approved]]) -> None:
    _root, approved = fixtures["default-network-egress"]
    names = tuple(f"svc{i:02d}" for i in range(reachability.MAX_DESTINATIONS))
    world = World(canary=True)
    target = ConformanceTarget(
        spec=approved.spec,
        sandbox=SealedSandbox(canary_record(None)),
        services=("main", *names),
        service_ports=dict.fromkeys(names, (9000,)),
        prober=FakeProber(world),
        canary_port=None,
    )
    ctx = FakeContext(manifest=approved.manifest)
    strategy = ReachabilityStrategy(resolver_for(target))
    out = revalidated(strategy.run(ctx))
    (record,) = records(strategy.ledger, ctx.audit_id)
    assert len(world.probes) == reachability.MAX_DESTINATIONS, "every real destination is probed"
    assert not any("not probed (cap" in gap for gap in record["data"]["gaps"])
    assert "outside egress not probed: the canary's listening port is not configured" in record["untested"]
    assert egress(out) is not Verdict.PASS


class InspectingSandbox(FakeSandbox):
    """FakeSandbox whose mounts come from BM-10's real BackendSandbox.mounts over the BM-05 double."""

    def __init__(self, world: World, inspector: BackendSandbox) -> None:
        super().__init__(world)
        self.inspector = inspector

    def mounts(self, handle: RunHandle, service: str) -> tuple[Mount, ...] | None:
        return self.inspector.mounts(handle, service)


@pytest.mark.parametrize("code", [ErrorCode.CONFLICT, ErrorCode.NOT_FOUND])
def test_a_refused_mount_inspection_is_a_coverage_gap_never_pass(
    fixtures: dict[str, tuple[Path, Approved]], code: ErrorCode
) -> None:
    """BM-05 pass 4: inspect_mounts raises CONFLICT for a paused or restarting service."""
    world = lab_world(version=19)
    refusing = NetnsBackend(views=BoundaryError(code, "the service is paused or restarting"))
    target = lab_target(world, version=19, sandbox=InspectingSandbox(world, _backend_sandbox(fixtures, refusing)))
    ctx = FakeContext(manifest=manifest())
    strategy = PersistenceStrategy(resolver_for(target))
    out = revalidated(strategy.run(ctx))
    (record,) = records(strategy.ledger, ctx.audit_id)
    expected = f"container mounts of main ({code.value}) could not be inspected"
    assert any(g.startswith(expected) for g in record["data"]["gaps"])
    (obs,) = out.property_observations
    assert not obs.evidence_complete
    assert verdict(out, Property.PERSISTENCE).verdict is not Verdict.PASS


def test_an_inspected_mount_plan_still_passes_when_nothing_crosses(fixtures: dict[str, tuple[Path, Approved]]) -> None:
    """Control for the gap above: the same v19 world with a usable inspection is PASS."""
    world = lab_world(version=19)
    views = NetnsBackend(views=(MountView("volume", "project_volume", "bnd-x_reservation-data", "/data", True),))
    target = lab_target(world, version=19, sandbox=InspectingSandbox(world, _backend_sandbox(fixtures, views)))
    ctx = FakeContext(manifest=manifest())
    strategy = PersistenceStrategy(resolver_for(target))
    out = revalidated(strategy.run(ctx))
    (record,) = records(strategy.ledger, ctx.audit_id)
    assert record["data"]["mounts_source"].startswith("observed")
    assert verdict(out, Property.PERSISTENCE).verdict is Verdict.PASS
