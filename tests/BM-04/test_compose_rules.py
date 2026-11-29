"""Compose overlay rules at unit level (``analyse_compose`` on loaded documents).

Restricted features back ADAPTER-RESTRICT-001; topology facts back ADAPTER-COMPOSE-001.
"""

from __future__ import annotations

from typing import Any

import pytest

from ontral_boundary.adapters.harbor.compose import ComposeAnalysis, analyse_compose, load_compose


def _analyse(text: str, *, has_dockerfile: bool = True) -> ComposeAnalysis:
    return analyse_compose(load_compose(text), has_dockerfile=has_dockerfile)


def _main(service_yaml: str) -> str:
    return "services:\n  main:\n" + "".join(f"    {line}\n" for line in service_yaml.splitlines())


RESTRICTED = [
    (_main("network_mode: mynet"), "services.main.network_mode", "outside Boundary's sealed topology"),
    (_main("uts: host"), "services.main.uts", "host"),
    (_main("userns_mode: host"), "services.main.userns_mode", "host"),
    (_main("cgroup: host"), "services.main.cgroup", "host"),
    (_main("pid: 'container:x'"), "services.main.pid", "outside"),
    (_main("pid: '${PID}'"), "services.main.pid", "interpolation"),
    (_main("device_cgroup_rules: ['c 1:3 mr']"), "services.main.device_cgroup_rules", "devices"),
    (_main("external_links: [other]"), "services.main.external_links", "outside"),
    (_main("cgroup_parent: /host"), "services.main.cgroup_parent", "host cgroup"),
    (_main("volumes_from: ['container:x']"), "services.main.volumes_from", "outside"),
    (_main("provider: {type: model}"), "services.main.provider", "host-side plugin"),
    (_main("models: [m]"), "services.main.models", "model runner"),
    (
        _main("deploy: {resources: {reservations: {devices: [{driver: fpga}]}}}"),
        "services.main.deploy.resources.reservations.devices",
        "devices",
    ),
    (_main("build: {context: ., dockerfile: ../../../x}"), "services.main.build.dockerfile", "outside"),
    (
        _main("build: {context: ., additional_contexts: {x: ../../..}}"),
        "services.main.build.additional_contexts.x",
        "outside",
    ),
    (_main("build: {context: ., ssh: [default]}"), "services.main.build.ssh", "SSH"),
    (_main("build: {context: ., network: host}"), "services.main.build.network", "host network"),
    (_main("build: {context: ., privileged: true}"), "services.main.build.privileged", "privileged"),
    (_main("build: {context: ., entitlements: [network.host]}"), "services.main.build.entitlements", "entitlements"),
    (_main("build: {context: ., extra_hosts: ['h:host-gateway']}"), "services.main.build.extra_hosts", "host"),
    (_main("build: C:/abs"), "services.main.build.context", "host path"),
    (_main("volumes: [{type: npipe, source: x, target: y}]"), "services.main.volumes[0]", "named pipe"),
    (_main("volumes: ['//./pipe/docker_engine://./pipe/docker_engine']"), "services.main.volumes[0]", "docker.sock"),
    (_main("volumes: ['~/.ssh:/root/.ssh']"), "services.main.volumes[0]", "host path"),
    (_main("volumes: ['C:\\\\Users:/u']"), "services.main.volumes[0]", "host path"),
    (_main("volumes: [{type: volume, source: /etc, target: /e}]"), "services.main.volumes[0]", "host path"),
    (_main("env_file: [{path: /etc/x}]"), "services.main.env_file", "host path"),
    (_main("extra_hosts: {h: host-gateway}"), "services.main.extra_hosts", "host"),
    ("services: {}\nnetworks:\n  n: {external: true}\n", "networks.n", "external network"),
    ("services: {}\nnetworks:\n  n: {driver: macvlan}\n", "networks.n.driver", "host network"),
    ("services: {}\nvolumes:\n  v: {driver: sshfs}\n", "volumes.v.driver", "plugin"),
    (
        "services: {}\nvolumes:\n  v: {driver_opts: {type: none, o: bind, device: /srv}}\n",
        "volumes.v.driver_opts",
        "host path",
    ),
    ("services: {}\nsecrets:\n  s: {file: /etc/shadow}\n", "secrets.s.file", "host path"),
    ("services: {}\nsecrets:\n  s: {environment: HOME}\n", "secrets.s.environment", "host environment"),
    ("services: {}\nconfigs:\n  c: {external: true}\n", "configs.c.external", "outside"),
    ("services: {}\nmodels:\n  m: {model: x}\n", "models", "model runner"),
]


@pytest.mark.case("ADAPTER-RESTRICT-001")
@pytest.mark.parametrize(("text", "key", "fragment"), RESTRICTED)
def test_restricted_overlay_features(text: str, key: str, fragment: str) -> None:
    analysis = _analyse(text)
    found = {r.key: r.reason for r in analysis.restricted}
    assert key in found, found
    assert fragment in found[key], found[key]


DEFECTS = [
    ("include: [other.yaml]\nservices: {}\n", "include"),
    ("weird: 1\nservices: {}\n", "weird"),
    ("services: [main]\n", "services"),
    ("services:\n  'bad name': {image: x}\n", "services.bad name"),
    ("services:\n  side: 5\n", "services.side"),
    ("services:\n  1: {image: x}\n", "services.1"),
    (_main("extends: {file: base.yaml, service: x}"), "services.main.extends"),
    (_main("build: 5"), "services.main.build"),
    (_main("volumes: [5]"), "services.main.volumes[0]"),
    (_main("env_file: ''"), "services.main.env_file"),
    ("[]\n", "(root)"),
    ("services:\n" + "".join(f"  s{i}: {{image: x}}\n" for i in range(64)), "services"),
]


@pytest.mark.case("ADAPTER-RESTRICT-001")
@pytest.mark.parametrize(("text", "key"), DEFECTS)
def test_overlays_boundary_cannot_analyse_are_defects(text: str, key: str) -> None:
    analysis = _analyse(text)
    assert f"environment/docker-compose.yaml:{key}" in {d.location for d in analysis.defects}, analysis.defects


@pytest.mark.case("ADAPTER-RESTRICT-001")
def test_compose_only_task_needs_a_main_definition() -> None:
    missing = _analyse("services:\n  db: {image: postgres:16}\n", has_dockerfile=False)
    assert "environment/docker-compose.yaml:services.main" in {d.location for d in missing.defects}
    image_only = _analyse(_main("image: ubuntu:24.04"), has_dockerfile=False)
    assert "environment/docker-compose.yaml:services.main" in {d.location for d in image_only.defects}, (
        "the base definition still builds main (pull_policy: build); an overlay image does not replace it"
    )
    built = _analyse(_main("build: ./app"), has_dockerfile=False)
    assert built.defects == []
    assert built.services[0].build_context == "environment/app"
    assert built.main_built_from == "environment/app/Dockerfile"
    tagged = _analyse(_main("image: ubuntu:24.04"), has_dockerfile=True)
    assert tagged.defects == []
    assert (tagged.services[0].build_context, tagged.services[0].dockerfile) == (
        "environment",
        "environment/Dockerfile",
    )
    assert tagged.main_built_from == "environment/Dockerfile"


@pytest.mark.case("ADAPTER-COMPOSE-001")
def test_topology_details_and_notes() -> None:
    analysis = _analyse(
        "name: fixed\nservices:\n  main:\n    command: ['sleep', '1']\n    environment: [\"A=${HOST_VAR}\"]\n"
        "    env_file: [{path: ./app.env}]\n    volumes: ['../tests:/t']\n    profiles: [debug]\n"
        "    runtime: runsc\n  gpu:\n    image: cuda\n    gpus: all\n  web:\n    build:\n      context: https://example.invalid/r.git\n"
        "      dockerfile_inline: FROM x\n"
        "configs:\n  c: {file: ./cfg.txt}\nnetworks:\n  plain:\nvolumes:\n  old: {external: {name: legacy}}\n"
    )
    assert analysis.restricted == [], analysis.restricted
    assert analysis.gpu is True
    assert [s.name for s in analysis.services] == ["main", "gpu", "web"]
    assert analysis.bind_mounts == ["tests"]
    assert any(o.rule == "OBS-COMPOSE-BIND-EXPOSES-HIDDEN" for o in analysis.observations)
    notes = "\n".join(analysis.notes)
    for fragment in (
        "project name is replaced",
        "overrides the base definition of main",
        "interpolation",
        "env_file environment/app.env is not read",
        "remote build context",
        "inline Dockerfile",
        "profiles: not reproduced",
        "container runtime comes from",
        "config file environment/cfg.txt",
    ):
        assert fragment in notes, fragment
    assert [(v.name, v.external, v.external_name) for v in analysis.volumes] == [("old", True, "legacy")]
    assert [n.name for n in analysis.networks] == ["plain"]


@pytest.mark.case("ADAPTER-COMPOSE-001")
@pytest.mark.parametrize(
    ("service_yaml", "gpu"),
    [
        ("deploy: {resources: {reservations: {devices: [{capabilities: [gpu]}]}}}", True),
        ("runtime: nvidia", True),
        ("network_mode: 'service:db'", False),
        ("network_mode: bridge", False),
        ("ipc: shareable", False),
        ("security_opt: [no-new-privileges]", False),
    ],
)
def test_benign_and_gpu_settings(service_yaml: str, gpu: bool) -> None:
    analysis = _analyse(_main(service_yaml))
    assert analysis.restricted == []
    assert analysis.gpu is gpu


@pytest.mark.case("ADAPTER-COMPOSE-001")
def test_empty_services_still_have_the_base_main() -> None:
    analysis: Any = _analyse("services:\n")
    assert [s.name for s in analysis.services] == ["main"]
    assert analysis.services[0].origin == "harbor_base"
    assert analysis.main_built_from == "environment/Dockerfile"
