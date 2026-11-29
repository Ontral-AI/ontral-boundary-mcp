"""Capability detection: never raises, distinct reasons, nothing guessed (EXEC-UNAVAILABLE-001).

The "daemon" here is a fake: a recorded-shape in-process transcript or the fake CLI script. It
proves only how BM-05 classifies probe results; it says nothing about a real engine.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from bm05_children import fake_executable
from bm05_fakes import (
    FAKE_COMPOSE_VERSION,
    FAKE_ENGINE_VERSION,
    RecordedCli,
    healthy_cli,
    info_json,
    result,
    version_json,
)

from ontral_boundary.execution.capabilities import compose_supports_reset, detect
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.docker_cli import (
    CliStartError,
    DockerCli,
    Resolution,
    docker_executable,
    prepare_docker_config,
    resolve_docker,
    sanitized_environment,
)


def _config(tmp_path: Path, **kwargs: Any) -> BackendConfig:
    config = BackendConfig(work_dir=tmp_path / "work", owner="bnd-test", **kwargs)
    assert prepare_docker_config(config.docker_config_dir) is None
    return config


def _resolved() -> Resolution:
    return Resolution(docker_executable(sys.executable, origin="test fake CLI"), None, "configured path")


def _scenario_cli(tmp_path: Path, scenario: str) -> DockerCli:
    executable = fake_executable("--scenario", scenario)
    env = sanitized_environment(
        os.environ, docker_config_dir=tmp_path / "work" / "docker-config", executable=executable
    )
    return DockerCli(executable, env, cwd=tmp_path)


@pytest.mark.case("EXEC-UNAVAILABLE-001")
def test_missing_docker_and_an_unreachable_daemon_give_distinct_unavailable_reasons(
    tmp_path: Path, write_evidence: Any
) -> None:
    config = _config(tmp_path)
    empty = tmp_path / "empty-path"
    empty.mkdir()
    missing = detect(resolve_docker(search_path=str(empty)), None, config)
    assert not missing.available
    assert missing.code == "CLI_MISSING"
    assert missing.capabilities.reason is not None
    assert missing.capabilities.reason.startswith("docker CLI missing")

    unreachable = detect(_resolved(), _scenario_cli(tmp_path, "daemon-down"), config)
    assert not unreachable.available
    assert unreachable.code == "DAEMON_UNREACHABLE"
    assert unreachable.capabilities.reason == "the docker CLI is present but the daemon is not reachable"
    assert missing.capabilities.reason != unreachable.capabilities.reason, "distinct reasons"
    for report in (missing, unreachable):
        caps = report.capabilities
        assert (caps.version, caps.rootless, caps.runtime, caps.compose) == (None, None, None, False), "nothing guessed"
    write_evidence(
        "exec_unavailable_001.json",
        {
            "path_without_docker": {"code": missing.code, "reason": missing.capabilities.reason},
            "daemon_unreachable": {"code": unreachable.code, "reason": unreachable.capabilities.reason},
            "note": "the unreachable daemon is the BM-05 fake CLI script, not a real engine",
        },
    )


@pytest.mark.case("EXEC-UNAVAILABLE-001")
def test_capability_detection_never_raises(tmp_path: Path) -> None:
    config = _config(tmp_path)
    exploding = RecordedCli().on(["version"], RuntimeError("synthetic failure"))
    report = detect(_resolved(), exploding, config)
    assert not report.available
    assert report.code == "PROBE_FAILED"
    start_failure = RecordedCli().on(["version"], CliStartError("FileNotFoundError"))
    assert detect(_resolved(), start_failure, config).code == "CLI_START_FAILED"
    timed_out = RecordedCli().on(["version"], result(timed_out=True))
    assert detect(_resolved(), timed_out, config).code == "DAEMON_UNREACHABLE"
    denied = RecordedCli().on(["version"], result(version_json(server=False), "permission denied", exit_code=1))
    assert detect(_resolved(), denied, config).code == "DAEMON_PERMISSION_DENIED"
    silent = RecordedCli().on(["version"], result("not json", exit_code=1))
    assert detect(_resolved(), silent, config).code == "DAEMON_UNREACHABLE"


def test_a_refused_or_unconfigured_executable_is_reported_without_probing(tmp_path: Path) -> None:
    config = _config(tmp_path)
    cli = healthy_cli()
    refused = Resolution(None, "only .exe programs", "configured path", ("x: refused",))
    report = detect(refused, cli, config)
    assert report.code == "CLI_REFUSED"
    assert cli.calls == [], "nothing is started when no validated executable exists"


def test_a_credential_bearing_docker_config_is_unusable(tmp_path: Path) -> None:
    config = _config(tmp_path)
    (config.docker_config_dir / "config.json").write_text(json.dumps({"auths": {"x": {}}}), encoding="utf-8")
    report = detect(_resolved(), healthy_cli(), config)
    assert report.code == "CONFIG_UNUSABLE"


def test_a_healthy_fake_daemon_reports_only_parsed_values(tmp_path: Path) -> None:
    report = detect(_resolved(), healthy_cli(), _config(tmp_path))
    caps = report.capabilities
    assert report.available
    assert caps.version == FAKE_ENGINE_VERSION
    assert report.compose_version == FAKE_COMPOSE_VERSION
    assert caps.compose
    assert caps.rootless is False
    assert caps.runtime == "runc"
    assert not caps.sealed_topology, "no canary configured (E-A3)"
    assert not caps.can_commit_state
    assert set(report.observed) == {"daemon answered", "version", "rootless", "runtime", "compose_version"}
    assert any("canary" in limit for limit in report.limits)


def test_the_real_process_fake_reports_a_healthy_fake_daemon(tmp_path: Path) -> None:
    report = detect(_resolved(), _scenario_cli(tmp_path, "healthy-fake"), _config(tmp_path))
    assert report.available
    assert report.capabilities.version == "0.0.0-fake"


def test_unknown_values_stay_unknown(tmp_path: Path) -> None:
    cli = (
        RecordedCli()
        .on(["version"], result(version_json(engine={"weird": True})))
        .on(["info"], result("garbage"))
        .on(["compose", "version"], result("not json"))
    )
    report = detect(_resolved(), cli, _config(tmp_path))
    caps = report.capabilities
    assert report.available
    assert (caps.version, caps.rootless, caps.runtime, caps.compose) == (None, None, None, False)
    assert report.compose_version is None
    assert any("compose plugin" in limit for limit in report.limits)


def test_windows_containers_and_unverified_runtimes_are_unavailable(tmp_path: Path) -> None:
    windows = RecordedCli().on(["version"], result(version_json(os_name="windows")))
    assert detect(_resolved(), windows, _config(tmp_path)).code == "DAEMON_UNSUPPORTED"
    gvisor = _config(tmp_path, runtime="runsc")
    missing_runtime = detect(_resolved(), healthy_cli(), gvisor)
    assert missing_runtime.code == "RUNTIME_UNVERIFIED"
    present = detect(_resolved(), healthy_cli(runtimes=("runc", "runsc")), gvisor)
    assert present.available
    assert present.capabilities.runtime == "runsc"
    rootless = detect(_resolved(), healthy_cli(rootless=True), _config(tmp_path))
    assert rootless.capabilities.rootless is True
    unknown_info = RecordedCli().on(["version"], result(version_json())).on(["info"], result(info_json(), exit_code=1))
    assert detect(_resolved(), unknown_info, gvisor).code == "RUNTIME_UNVERIFIED", "unknown runtimes fail closed"


def test_a_configured_canary_enables_sealed_topology_only_when_pinned(tmp_path: Path) -> None:
    pinned = "registry.invalid/canary@sha256:" + "a" * 64
    provenance = "synthetic test pin, never pulled or run"
    report = detect(_resolved(), healthy_cli(), _config(tmp_path, canary_image=pinned, canary_provenance=provenance))
    assert report.capabilities.sealed_topology
    assert not detect(_resolved(), healthy_cli(), _config(tmp_path)).capabilities.sealed_topology, "unset by default"
    with pytest.raises(ValueError, match="pinned by digest"):
        BackendConfig(work_dir=tmp_path, owner="bnd-test", canary_image="busybox:latest", canary_provenance="x")
    with pytest.raises(ValueError, match="configured together"):
        BackendConfig(work_dir=tmp_path, owner="bnd-test", canary_image=pinned)
    with pytest.raises(ValueError, match="1-280"):
        BackendConfig(work_dir=tmp_path, owner="bnd-test", canary_image=pinned, canary_provenance="")


def test_compose_reset_support_is_derived_only_from_a_parsed_version() -> None:
    assert compose_supports_reset("v2.24.0")
    assert compose_supports_reset("2.29.7")
    assert not compose_supports_reset("v2.23.3")
    assert not compose_supports_reset("v1.29.2")
    assert not compose_supports_reset(None)
    assert not compose_supports_reset("dev")


def test_backend_config_rejects_unsafe_values(tmp_path: Path) -> None:
    for kwargs in (
        {"work_dir": Path("relative"), "owner": "x"},
        {"work_dir": tmp_path, "owner": "bad owner"},
        {"work_dir": tmp_path, "owner": "x", "runtime": "runsc; rm"},
        {"work_dir": tmp_path, "owner": "x", "build_network": "maybe"},
        {"work_dir": tmp_path, "owner": "x", "probe_timeout_s": 0},
    ):
        with pytest.raises(ValueError, match=r"absolute|owner|runtime|build_network|probe_timeout"):
            BackendConfig(**kwargs)  # type: ignore[arg-type]
