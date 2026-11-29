"""Compose topology and restrictions: ADAPTER-COMPOSE-001, ADAPTER-RESTRICT-001, ADAPTER-YAMLBOMB-001."""

from __future__ import annotations

import ctypes
import hashlib
import os
import sys
import tracemalloc
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from ontral_boundary.adapters.harbor import HarborAdapter, compose
from ontral_boundary.contracts.enums import ComponentClass, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import IdentityFile, derive_component_digests
from ontral_boundary.contracts.ports import PlanOptions

EvidenceWriter = Callable[[str, Any], None]
ALL_KINDS = (
    RunKind.BUILD,
    RunKind.NOP,
    RunKind.REFERENCE,
    RunKind.PROBE,
    RunKind.ALTERNATE,
    RunKind.REPLAY,
    RunKind.VERIFY_ONLY,
)
PROBE = PlanOptions(target_ref="tests/expected.txt")


def _with_compose(hfx: Any, name: str, text: str) -> Path:
    copy = hfx.copy("tasks/hello", name)
    (copy / "environment" / "docker-compose.yaml").write_text(text, encoding="utf-8", newline="\n")
    return copy  # type: ignore[no-any-return]


# ---------------------------------------------------------------- ADAPTER-COMPOSE-001
@pytest.mark.case("ADAPTER-COMPOSE-001")
def test_compose_topology_lists_main_sidecars_networks_volumes_and_ports(hfx: Any, evidence: EvidenceWriter) -> None:
    adapter = HarborAdapter()
    desc = hfx.describe("tasks/compose", adapter)
    topology = desc.harbor.topology
    assert topology is not None
    assert topology.status == "described"
    services = {s.name: s for s in topology.services}
    assert list(services) == ["main", "api", "db"]
    main = services["main"]
    assert main.origin == "harbor_base+task_overlay"
    assert main.build_context == "environment"
    assert main.dockerfile == "environment/Dockerfile"
    assert topology.main_built_from == "environment/Dockerfile"
    assert set(main.depends_on) == {"api", "db"}
    assert set(main.networks) == {"default", "backend"}
    assert services["api"].build_context == "environment/api"
    assert services["api"].ports == ("8080:8080",)
    assert services["db"].image == "postgres:16.4"
    assert [(n.name, n.internal, n.external) for n in topology.networks] == [("backend", True, False)]
    assert [(v.name, v.external) for v in topology.volumes] == [("dbdata", False)]
    assert desc.runtime is not None
    assert desc.runtime.compose is not None
    assert desc.runtime.compose.services == ("main", "api", "db")
    assert desc.network is not None
    assert desc.network.services == ("main", "api", "db")
    assert any("never publishes ports" in k for k in desc.known_unknowns)
    plan = adapter.plan(desc, RunKind.REFERENCE, PlanOptions())
    assert [(layer.order, layer.kind) for layer in plan.compose_layers] == [
        (1, "harbor_base"),
        (2, "task_overlay"),
        (3, "boundary_override"),
    ]
    assert plan.compose_layers[1].path == "environment/docker-compose.yaml"
    assert plan.services == ("main", "api", "db")
    assert plan.network_mode == "internal"
    assert plan.build is not None
    assert plan.build.compose_file == "environment/docker-compose.yaml"
    assert all(p.service == "main" for p in plan.phases), "agent and shared verifier run in main"
    data = (hfx.fixtures / "tasks/compose/environment/docker-compose.yaml").read_bytes()
    expected = derive_component_digests(
        [
            IdentityFile(
                "environment/docker-compose.yaml",
                ComponentClass.RUNTIME_TOPOLOGY,
                "sha256:" + hashlib.sha256(data).hexdigest(),
                len(data),
            )
        ]
    )[ComponentClass.RUNTIME_TOPOLOGY]
    digest = desc.harbor.component_digests[ComponentClass.RUNTIME_TOPOLOGY]
    assert digest.digest == expected
    assert digest.files == 1
    caps = adapter.capabilities(desc)
    assert caps.supports_multi_container is True
    assert caps.supports_fresh_reset is True
    evidence(
        "compose_001_topology",
        {
            "topology": topology.model_dump(mode="json"),
            "layers": [layer.model_dump(mode="json") for layer in plan.compose_layers],
            "runtime_topology_digest": digest.model_dump(mode="json"),
        },
    )


@pytest.mark.case("ADAPTER-COMPOSE-001")
def test_compose_anchors_merge_keys_and_external_volumes_are_described(hfx: Any) -> None:
    text = (
        "x-common: &common\n  restart: unless-stopped\n  environment:\n    A: b\n"
        "services:\n  cache:\n    <<: *common\n    image: redis:7\n    container_name: fixed\n"
        "volumes:\n  shared:\n    external: true\n    name: host-volume\n"
    )
    desc = hfx.describe_path(_with_compose(hfx, "hello-anchors", text))
    topology = desc.harbor.topology
    assert topology is not None
    assert topology.status == "described"
    assert [(v.name, v.external, v.external_name) for v in topology.volumes] == [("shared", True, "host-volume")]
    assert desc.harbor.restricted == ()
    caps = HarborAdapter().capabilities(desc)
    assert caps.supports_fresh_reset is False, "a fixed container_name is reused across runs"
    assert any("stand-in" in k for k in desc.known_unknowns)


# ---------------------------------------------------------------- ADAPTER-RESTRICT-001
RESTRICTED_FIXTURES = [
    ("tasks/r-priv", "services.main.privileged", "privileged"),
    ("tasks/r-nethost", "services.api.network_mode", "host network"),
    ("tasks/r-sock", "services.main.volumes[0]", "docker.sock"),
    ("tasks/r-bind", "services.main.volumes[0]", "outside the task directory"),
]


@pytest.mark.case("ADAPTER-RESTRICT-001")
@pytest.mark.parametrize(("rel", "key", "reason"), RESTRICTED_FIXTURES)
def test_restricted_compose_features_are_listed_and_refused(
    hfx: Any, evidence: EvidenceWriter, rel: str, key: str, reason: str
) -> None:
    adapter = HarborAdapter()
    desc = hfx.describe(rel, adapter)
    restricted = {r.key: r.reason for r in desc.harbor.restricted}
    assert key in restricted, restricted
    assert reason in restricted[key], restricted
    assert any(key in k and "restricted compose feature" in k for k in desc.known_unknowns)
    assert any(o.rule == "OBS-COMPOSE-RESTRICTED-FEATURE" for o in desc.observations)
    with pytest.raises(BoundaryError) as refused:
        adapter.plan(desc, RunKind.REFERENCE, PlanOptions())
    assert refused.value.code is ErrorCode.SCOPE_VIOLATION
    assert key in refused.value.detail
    for kind in ALL_KINDS:
        with pytest.raises(BoundaryError) as each:
            adapter.plan(desc, kind, PROBE)
        assert each.value.code is ErrorCode.SCOPE_VIOLATION
    assert not any(adapter.capabilities(desc).__getattribute__(f) for f in desc.capabilities)
    evidence(f"restrict_001_{Path(rel).name}", {"restricted": restricted, "error": refused.value.to_payload()})


@pytest.mark.case("ADAPTER-RESTRICT-001")
@pytest.mark.parametrize(
    ("service_yaml", "key"),
    [
        ("pid: host", "services.main.pid"),
        ("ipc: host", "services.main.ipc"),
        ("cap_add: [SYS_ADMIN]", "services.main.cap_add"),
        ("devices: ['/dev/kvm:/dev/kvm']", "services.main.devices"),
        ("security_opt: ['seccomp:unconfined']", "services.main.security_opt"),
        ("volumes: ['/etc:/host-etc:ro']", "services.main.volumes[0]"),
        ("volumes: [{type: bind, source: ../.., target: /x}]", "services.main.volumes[0]"),
        ("volumes: ['${HOME}:/home']", "services.main.volumes[0]"),
        ("network_mode: 'container:other'", "services.main.network_mode"),
        ("extra_hosts: ['h:host-gateway']", "services.main.extra_hosts"),
        ("build: {context: ../../..}", "services.main.build.context"),
        ("env_file: /etc/environment", "services.main.env_file"),
        ("use_api_socket: true", "services.main.use_api_socket"),
        ("privileged: 'yes'", "services.main.privileged"),
    ],
)
def test_more_restricted_features_are_refused(hfx: Any, service_yaml: str, key: str) -> None:
    text = f"services:\n  main:\n    {service_yaml}\n"
    desc = hfx.describe_path(_with_compose(hfx, "hello-r", text))
    assert key in {r.key for r in desc.harbor.restricted}, desc.harbor.restricted
    with pytest.raises(BoundaryError) as refused:
        HarborAdapter().plan(desc, RunKind.REFERENCE, PlanOptions())
    assert refused.value.code is ErrorCode.SCOPE_VIOLATION


@pytest.mark.case("ADAPTER-RESTRICT-001")
def test_safe_overlay_features_are_not_restricted(hfx: Any) -> None:
    text = (
        "services:\n  main:\n    privileged: false\n    security_opt: ['no-new-privileges:true']\n"
        "    volumes: ['data:/data', './fixtures:/fixtures:ro']\n    network_mode: none\n"
        "volumes:\n  data: {}\n"
    )
    copy = _with_compose(hfx, "hello-ok", text)
    desc = hfx.describe_path(copy)
    assert desc.harbor.restricted == ()
    assert desc.harbor.topology is not None
    assert desc.harbor.topology.bind_mounts == ("environment/fixtures",)
    assert any("not applied by Boundary" in k for k in desc.known_unknowns)
    HarborAdapter().plan(desc, RunKind.REFERENCE, PlanOptions())


@pytest.mark.case("ADAPTER-RESTRICT-001")
@pytest.mark.parametrize(
    ("rel", "location"),
    [
        ("tasks/bad-toml", "task.toml:line 20, column 13"),
        ("tasks/bad-netmode", "task.toml:[environment].network_mode"),
        ("tasks/no-envdef", "environment/"),
    ],
)
def test_invalid_tasks_are_described_with_the_defect_and_never_planned(
    hfx: Any, evidence: EvidenceWriter, rel: str, location: str
) -> None:
    adapter = HarborAdapter()
    desc = hfx.describe(rel, adapter)
    locations = [d.location for d in desc.harbor.defects]
    assert location in locations, locations
    assert any(k.startswith(location) for k in desc.known_unknowns)
    errors = {}
    for kind in ALL_KINDS:
        with pytest.raises(BoundaryError) as refused:
            adapter.plan(desc, kind, PROBE)
        assert refused.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
        assert location in refused.value.detail
        errors[kind.value] = refused.value.to_payload()
    assert not any(desc.capabilities.values())
    evidence(f"restrict_001_invalid_{Path(rel).name}", {"defects": locations, "errors": errors})


# ---------------------------------------------------------------- ADAPTER-YAMLBOMB-001
def _peak_rss_bytes() -> int | None:
    """Process peak resident set (Windows PeakWorkingSetSize, POSIX ru_maxrss), or ``None``."""
    if sys.platform == "win32":

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = Counters()
        counters.cb = ctypes.sizeof(Counters)
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        ok = kernel32.K32GetProcessMemoryInfo(
            ctypes.c_void_p(kernel32.GetCurrentProcess()), ctypes.byref(counters), counters.cb
        )
        return int(counters.PeakWorkingSetSize) if ok else None
    else:
        import resource

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return int(peak) * (1 if sys.platform == "darwin" else 1024)


@pytest.mark.case("ADAPTER-YAMLBOMB-001")
def test_alias_bomb_is_refused_before_expansion_with_bounded_memory(
    hfx: Any, evidence: EvidenceWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = (hfx.fixtures / "tasks/bomb/environment/docker-compose.yaml").read_text(encoding="utf-8")
    constructed: list[str] = []
    real_load = yaml.load

    def spy_load(*args: Any, **kwargs: Any) -> Any:
        constructed.append("yaml.load")
        return real_load(*args, **kwargs)

    monkeypatch.setattr(yaml, "load", spy_load)
    rss_before = _peak_rss_bytes()
    tracemalloc.start()
    try:
        with pytest.raises(BoundaryError) as refused:
            compose.load_compose(text)
        _, traced_peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    rss_after = _peak_rss_bytes()
    assert refused.value.code is ErrorCode.INPUT_TOO_LARGE
    assert "alias bomb" in refused.value.detail
    assert constructed == [], "nothing is constructed before the expansion check"
    assert traced_peak < 16 * 1024 * 1024, traced_peak
    if rss_before is not None and rss_after is not None:
        assert rss_after - rss_before < 64 * 1024 * 1024
    adapter = HarborAdapter()
    desc = hfx.describe("tasks/bomb", adapter)
    topology = desc.harbor.topology
    assert topology is not None
    assert topology.status == "unknown"
    assert "INPUT_TOO_LARGE" in str(topology.error)
    assert desc.runtime is not None
    assert desc.runtime.compose is None
    with pytest.raises(BoundaryError) as planned:
        adapter.plan(desc, RunKind.NOP, PlanOptions())
    assert planned.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    assert "topology unknown" in planned.value.detail
    evidence(
        "yamlbomb_001_alias_bomb",
        {
            "error": refused.value.to_payload(),
            "tracemalloc_peak_bytes": traced_peak,
            "process_peak_rss_before": rss_before,
            "process_peak_rss_after": rss_after,
            "constructed_before_refusal": constructed,
            "topology": topology.model_dump(mode="json"),
        },
    )


@pytest.mark.case("ADAPTER-YAMLBOMB-001")
def test_oversize_compose_file_is_refused_unread(hfx: Any, evidence: EvidenceWriter) -> None:
    copy = hfx.copy("tasks/hello", "hello-big")
    target = copy / "environment" / "docker-compose.yaml"
    line = "# " + "x" * 1022 + "\n"
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write("services:\n  main: {}\n")
        for _ in range(5 * 1024):
            handle.write(line)
    size = target.stat().st_size
    assert size >= 5 * 1024 * 1024
    tracemalloc.start()
    try:
        desc = hfx.describe_path(copy)
        _, traced_peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    topology = desc.harbor.topology
    assert topology is not None
    assert topology.status == "unknown"
    assert "INPUT_TOO_LARGE" in str(topology.error)
    assert traced_peak < 16 * 1024 * 1024, "the reader stops at 1 MiB + 1 byte"
    with pytest.raises(BoundaryError) as planned:
        HarborAdapter().plan(desc, RunKind.REFERENCE, PlanOptions())
    assert planned.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    os.remove(target)
    evidence(
        "yamlbomb_001_oversize",
        {"bytes": size, "tracemalloc_peak_bytes": traced_peak, "topology": topology.model_dump(mode="json")},
    )


@pytest.mark.case("ADAPTER-YAMLBOMB-001")
@pytest.mark.parametrize(
    ("text", "code", "fragment"),
    [
        ("a: " + "[" * 70 + "]" * 70, ErrorCode.INPUT_TOO_LARGE, "nesting"),
        ("x: &a 1\ny: [" + ", ".join(["*a"] * 1001) + "]", ErrorCode.INPUT_TOO_LARGE, "aliases"),
        ("a: 1\n---\nb: 2\n", ErrorCode.INVALID_ARGUMENT, "more than one YAML document"),
        ("services:\n  main: {}\n  main: {}\n", ErrorCode.INVALID_ARGUMENT, "duplicate mapping key"),
        ("a: *missing\n", ErrorCode.INVALID_ARGUMENT, "undefined anchor"),
        ("a: [1, 2\n", ErrorCode.INVALID_ARGUMENT, "not valid YAML"),
        ("a: !!python/object:os.system x\n", ErrorCode.INVALID_ARGUMENT, "tag"),
        ("services:\n  main:\n    volumes: !reset []\n", ErrorCode.INVALID_ARGUMENT, "tag"),
    ],
)
def test_yaml_limits_and_malformed_documents(text: str, code: ErrorCode, fragment: str) -> None:
    with pytest.raises(BoundaryError) as refused:
        compose.load_compose(text)
    assert refused.value.code is code
    assert fragment in refused.value.detail


@pytest.mark.case("ADAPTER-YAMLBOMB-001")
def test_large_but_legitimate_compose_is_accepted() -> None:
    services = "".join(f"  s{i}:\n    image: alpine:3.20\n    environment: {{K: '{i}'}}\n" for i in range(60))
    doc = compose.load_compose("services:\n" + services)
    assert len(doc["services"]) == 60
    assert compose.scan_yaml("x: &a [1, 2]\ny: *a\n") > 0
