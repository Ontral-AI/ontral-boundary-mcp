"""Windows Docker Desktop CLI plugin discovery through Boundary's own Docker configuration (BM-05 item 22).

On the real Windows Docker Desktop host, ``docker compose version --format json`` under the sanitized
environment failed with ``unknown flag: --format``: the CLI looks for its system plugins below
``%ProgramFiles%``, which the allowlist does not pass. Boundary names the plugin directory of the
*selected* Docker Desktop CLI in ``cliPluginsExtraDirs`` instead, derived from that executable only.

The trees here are Docker Desktop-shaped directories under ``tmp_path`` holding dummy files that are
never started, and ``windows=True`` runs the Windows derivation on every platform. They prove the
derivation, the configuration Boundary writes and the refusals only. Whether the real CLI then finds the
real plugin is a separate host gate (a real ``docker compose version --format json`` under Boundary's
environment and configuration); nothing here claims it.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path

import pytest
from bm05_fakes import RecordedCli, healthy_cli, info_json, recorded_resolution, result, version_json

from ontral_boundary.execution.capabilities import detect
from ontral_boundary.execution.compose_override import CLI_ENV_NAMES
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.docker_cli import (
    ENV_PASSTHROUGH,
    IS_WINDOWS,
    PLUGIN_DIRS_KEY,
    DockerCli,
    DockerExecutable,
    Resolution,
    approved_plugin_dir,
    desktop_plugin_dirs,
    docker_config_problem,
    docker_executable,
    prepare_docker_config,
    sanitized_environment,
)
from ontral_boundary.execution.run import DockerBackend


def _dummy(path: Path) -> Path:
    """A placeholder program file for path checks only; it is never started."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"MZ" if IS_WINDOWS else b"\x7fELF")
    path.chmod(0o755)
    return path


def _desktop(root: Path, *, plugin: bool = True) -> tuple[DockerExecutable, Path]:
    """``<root>/Docker/Docker/resources/bin/docker.exe`` and ``<root>/Docker/cli-plugins[/docker-compose.exe]``."""
    vendor = root / "Docker"
    cli = _dummy(vendor / "Docker" / "resources" / "bin" / "docker.exe")
    plugins = vendor / "cli-plugins"
    plugins.mkdir()
    if plugin:
        _dummy(plugins / "docker-compose.exe")
    return docker_executable(cli, origin="test Docker Desktop layout (never started)"), plugins


def _real(path: Path) -> str:
    return str(Path(os.path.realpath(path)))


def _config(config_dir: Path) -> object:
    return json.loads((config_dir / "config.json").read_text(encoding="utf-8"))


def _symlink(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError):
        pytest.skip("this filesystem or account cannot create symbolic links")


# --------------------------------------------------------------------------------------------
# Discovery and the configuration Boundary writes
# --------------------------------------------------------------------------------------------
def test_the_docker_desktop_plugin_directory_of_the_selected_cli_is_discovered(tmp_path: Path) -> None:
    executable, plugins = _desktop(tmp_path / "Program Files")
    found = desktop_plugin_dirs(executable, windows=True)
    assert found == (_real(plugins),)
    assert Path(found[0]).is_absolute()
    assert approved_plugin_dir(Path(found[0]))
    assert desktop_plugin_dirs(executable, windows=False) == (), "inert off Windows: POSIX never names one"
    assert desktop_plugin_dirs(None, windows=True) == ()


def test_the_generated_config_names_only_the_approved_directory_and_no_credentials(tmp_path: Path) -> None:
    executable, plugins = _desktop(tmp_path / "Program Files")
    config_dir = tmp_path / "work" / "docker-config"
    assert prepare_docker_config(config_dir, executable=executable, windows=True) is None
    assert _config(config_dir) == {PLUGIN_DIRS_KEY: [_real(plugins)]}, "one absolute approved entry, nothing else"
    assert docker_config_problem(config_dir) is None
    assert [p.name for p in config_dir.iterdir()] == ["config.json"], "no staging file is left behind"
    before = (config_dir / "config.json").read_bytes()
    assert prepare_docker_config(config_dir, executable=executable, windows=True) is None
    assert (config_dir / "config.json").read_bytes() == before, "idempotent"
    assert prepare_docker_config(config_dir, executable=executable, windows=False) is None
    assert (config_dir / "config.json").read_text(encoding="utf-8") == "{}\n", "off Windows: the historical {}"


def test_boundarys_own_file_is_refreshed_and_an_owner_file_is_left_unchanged(tmp_path: Path) -> None:
    executable, plugins = _desktop(tmp_path / "Program Files")
    config_dir = tmp_path / "docker-config"
    assert prepare_docker_config(config_dir) is None
    assert (config_dir / "config.json").read_text(encoding="utf-8") == "{}\n", "no executable: unchanged behaviour"
    assert prepare_docker_config(config_dir, executable=executable, windows=True) is None
    assert _config(config_dir) == {PLUGIN_DIRS_KEY: [_real(plugins)]}, "an earlier Boundary {} is brought up to date"
    owner = json.dumps({"detachKeys": "ctrl-x,x"})
    (config_dir / "config.json").write_text(owner, encoding="utf-8")
    assert prepare_docker_config(config_dir, executable=executable, windows=True) is None
    assert (config_dir / "config.json").read_text(encoding="utf-8") == owner, "an owner's safe file is never rewritten"


# --------------------------------------------------------------------------------------------
# Missing or unexpected installations: nothing is named, compose stays unsupported
# --------------------------------------------------------------------------------------------
def _no_compose_plugin(root: Path) -> DockerExecutable:
    return _desktop(root, plugin=False)[0]


def _compose_plugin_is_a_directory(root: Path) -> DockerExecutable:
    executable, plugins = _desktop(root, plugin=False)
    (plugins / "docker-compose.exe").mkdir()
    return executable


def _no_plugin_directory(root: Path) -> DockerExecutable:
    executable, plugins = _desktop(root, plugin=False)
    plugins.rmdir()
    return executable


def _another_program_in_the_installation(root: Path) -> DockerExecutable:
    executable, _ = _desktop(root)
    return docker_executable(_dummy(Path(executable.path).with_name("com.docker.cli.exe")), origin="test")


def _unexpected_layout(root: Path) -> DockerExecutable:
    cli = _dummy(root / "Docker" / "bin" / "docker.exe")
    _dummy(root / "Docker" / "cli-plugins" / "docker-compose.exe")
    _dummy(root / "cli-plugins" / "docker-compose.exe")
    return docker_executable(cli, origin="test")


def _vendor_not_named_docker(root: Path) -> DockerExecutable:
    cli = _dummy(root / "Acme" / "Docker" / "resources" / "bin" / "docker.exe")
    _dummy(root / "Acme" / "cli-plugins" / "docker-compose.exe")
    return docker_executable(cli, origin="test")


def _program_with_fixed_arguments(root: Path) -> DockerExecutable:
    executable, _ = _desktop(root)
    return docker_executable(executable.path, origin="test", fixed_args=["--fake"])


NEGATIVE_LAYOUTS: dict[str, Callable[[Path], DockerExecutable]] = {
    "no-compose-plugin": _no_compose_plugin,
    "compose-plugin-is-a-directory": _compose_plugin_is_a_directory,
    "no-plugin-directory": _no_plugin_directory,
    "another-program": _another_program_in_the_installation,
    "unexpected-layout": _unexpected_layout,
    "vendor-not-named-docker": _vendor_not_named_docker,
    "fixed-arguments": _program_with_fixed_arguments,
}


@pytest.mark.parametrize("build", list(NEGATIVE_LAYOUTS.values()), ids=list(NEGATIVE_LAYOUTS))
def test_without_an_approved_directory_nothing_is_named(
    tmp_path: Path, build: Callable[[Path], DockerExecutable]
) -> None:
    executable = build(tmp_path / "Program Files")
    assert desktop_plugin_dirs(executable, windows=True) == ()
    config_dir = tmp_path / "docker-config"
    assert prepare_docker_config(config_dir, executable=executable, windows=True) is None
    assert _config(config_dir) == {}


def test_a_failing_plugin_probe_never_reports_compose(tmp_path: Path) -> None:
    config = BackendConfig(work_dir=tmp_path / "work", owner="bnd-test")
    assert prepare_docker_config(config.docker_config_dir) is None
    undiscovered = (
        RecordedCli()
        .on(["version"], result(version_json()))
        .on(["info"], result(info_json()))
        .on(["compose", "version"], result("", "unknown flag: --format", exit_code=125))
    )
    report = detect(recorded_resolution(), undiscovered, config)
    assert report.available
    assert report.capabilities.compose is False
    assert report.compose_version is None
    assert any("compose plugin is missing" in limit for limit in report.limits)


def test_links_out_of_the_installation_are_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    _dummy(outside / "cli-plugins" / "docker-compose.exe")
    executable, plugins = _desktop(tmp_path / "linked-directory", plugin=False)
    plugins.rmdir()
    _symlink(plugins, outside / "cli-plugins")
    assert desktop_plugin_dirs(executable, windows=True) == (), "a plugin directory linked out of the installation"
    executable, plugins = _desktop(tmp_path / "linked-plugin", plugin=False)
    _symlink(plugins / "docker-compose.exe", outside / "cli-plugins" / "docker-compose.exe")
    assert desktop_plugin_dirs(executable, windows=True) == (), "a compose plugin linked out of the installation"
    genuine, genuine_plugins = _desktop(tmp_path / "genuine")
    assert approved_plugin_dir(Path(_real(genuine_plugins)))
    alias = tmp_path / "alias"
    alias.mkdir()
    _symlink(alias / "Docker", Path(genuine.path).parents[3])
    assert not approved_plugin_dir(alias / "Docker" / "cli-plugins"), "an aliased installation is not the real one"


def test_a_tampered_plugin_entry_makes_the_config_unusable_and_is_never_rewritten(tmp_path: Path) -> None:
    executable, plugins = _desktop(tmp_path / "Program Files")
    rogue = tmp_path / "rogue" / "Docker" / "cli-plugins"
    _dummy(rogue / "docker-compose.exe")  # a plugin without a Docker Desktop installation around it
    approved = _real(plugins)
    config = BackendConfig(work_dir=tmp_path / "work", owner="bnd-test")
    config_dir = config.docker_config_dir
    config_dir.mkdir(parents=True)
    tampered: list[object] = [
        [str(rogue)],
        ["Docker/cli-plugins"],
        [approved, str(rogue)],
        [approved + os.sep + ".." + os.sep + "cli-plugins"],
        approved,
        [7],
    ]
    for entries in tampered:
        text = json.dumps({PLUGIN_DIRS_KEY: entries})
        (config_dir / "config.json").write_text(text, encoding="utf-8")
        assert "did not approve" in (docker_config_problem(config_dir) or ""), entries
        assert prepare_docker_config(config_dir, executable=executable, windows=True) is not None
        assert (config_dir / "config.json").read_text(encoding="utf-8") == text, "reported, never repaired silently"
        assert detect(recorded_resolution(), healthy_cli(), config).code == "CONFIG_UNUSABLE"
    (config_dir / "config.json").write_text(json.dumps({PLUGIN_DIRS_KEY: [approved], "credsStore": "x"}), "utf-8")
    assert "credentials" in (docker_config_problem(config_dir) or ""), "an approved entry never excuses credentials"


# --------------------------------------------------------------------------------------------
# The host environment: never a source of plugin directories, never passed to the CLI
# --------------------------------------------------------------------------------------------
def test_host_program_files_and_docker_variables_reach_neither_the_cli_nor_its_config(tmp_path: Path) -> None:
    executable, plugins = _desktop(tmp_path / "trusted")
    _desktop(tmp_path / "hostile")  # a complete Docker Desktop-shaped tree the host variables point at
    hostile = str(tmp_path / "hostile")
    host = {
        "ProgramFiles": hostile,
        "ProgramW6432": hostile,
        "ProgramData": hostile,
        "CommonProgramFiles": hostile,
        "DOCKER_CONFIG": hostile,
        "DOCKER_CLI_PLUGIN_EXTRA_DIRS": hostile,
        "DOCKER_CONTEXT": "hostile",
        "DOCKER_CERT_PATH": hostile,
        "DOCKER_AUTH_CONFIG": json.dumps({"auths": {"registry.invalid": {"auth": "dGVzdC1zZWNyZXQ="}}}),
        "HTTPS_PROXY": "http://proxy.invalid:3128",
        "HOME": hostile,
        "USERPROFILE": hostile,
        "APPDATA": hostile,
        "PATH": hostile,
        "DOCKER_HOST": "tcp://10.0.0.5:2376",
        "SYSTEMROOT": "C:\\Windows",
    }
    config_dir = tmp_path / "work" / "docker-config"
    env = sanitized_environment(host, docker_config_dir=config_dir, executable=executable)
    assert set(env.variables) == {"SYSTEMROOT", "DOCKER_CONFIG", "PATH"}
    assert env.variables["DOCKER_CONFIG"] == str(config_dir)
    assert not any(hostile in value for value in env.variables.values())
    assert prepare_docker_config(config_dir, executable=executable, windows=True) is None
    assert _config(config_dir) == {PLUGIN_DIRS_KEY: [_real(plugins)]}, "from the executable, never from the host"
    assert ENV_PASSTHROUGH == (
        "SYSTEMROOT",
        "WINDIR",
        "SYSTEMDRIVE",
        "TEMP",
        "TMP",
        "XDG_RUNTIME_DIR",
        "PYTHONPYCACHEPREFIX",
    ), "no ProgramFiles or other new host variable is passed through"
    assert (
        frozenset(
            {
                "systemroot",
                "windir",
                "systemdrive",
                "temp",
                "tmp",
                "xdg_runtime_dir",
                "pythonpycacheprefix",
                "path",
                "docker_config",
                "docker_host",
            }
        )
        == CLI_ENV_NAMES
    ), "compose interpolation sees no new variable"


def test_the_cli_child_never_receives_program_files_or_docker_credentials(fake_cli: DockerCli, tmp_path: Path) -> None:
    hostile = str(tmp_path / "hostile")
    host = {
        **os.environ,
        "ProgramFiles": hostile,
        "ProgramW6432": hostile,
        "ProgramData": hostile,
        "CommonProgramFiles": hostile,
        "DOCKER_CONFIG": hostile,
        "DOCKER_CLI_PLUGIN_EXTRA_DIRS": hostile,
        "DOCKER_AUTH_CONFIG": json.dumps({"auths": {"registry.invalid": {"auth": "dGVzdC1zZWNyZXQ="}}}),
        "HTTPS_PROXY": "http://proxy.invalid:3128",
        "USERPROFILE": hostile,
        "HOME": hostile,
    }
    config_dir = Path(fake_cli.environment.variables["DOCKER_CONFIG"])
    environment = sanitized_environment(host, docker_config_dir=config_dir, executable=fake_cli.executable)
    outcome = DockerCli(fake_cli.executable, environment, cwd=fake_cli.cwd).run(["env-json"], timeout_s=60)
    assert outcome.ok, outcome.stderr_text()
    seen = {name.upper(): value for name, value in json.loads(outcome.stdout_text()).items()}
    forbidden = {
        "PROGRAMFILES",
        "PROGRAMW6432",
        "PROGRAMDATA",
        "COMMONPROGRAMFILES",
        "DOCKER_CLI_PLUGIN_EXTRA_DIRS",
        "DOCKER_AUTH_CONFIG",
        "HTTPS_PROXY",
        "USERPROFILE",
        "HOME",
    }
    assert not forbidden & set(seen)
    assert seen["DOCKER_CONFIG"] == str(config_dir)
    assert not any(hostile in value for value in seen.values())
    assert "dGVzdC1zZWNyZXQ=" not in outcome.stdout_text()


# --------------------------------------------------------------------------------------------
# The backend: Boundary's configuration follows its resolution, before any CLI call
# --------------------------------------------------------------------------------------------
def test_the_backend_names_the_plugin_directory_of_its_resolution_only(tmp_path: Path) -> None:
    executable, plugins = _desktop(tmp_path / "trusted")
    _desktop(tmp_path / "hostile")
    hostile = str(tmp_path / "hostile")
    config = BackendConfig(work_dir=tmp_path / "work", owner="bnd-test")
    backend = DockerBackend(
        config,
        resolution=Resolution(executable, None, "test Docker Desktop layout (never started)"),
        host_env={"ProgramFiles": hostile, "ProgramW6432": hostile, "DOCKER_CONFIG": hostile},
    )
    try:
        expected = {PLUGIN_DIRS_KEY: [_real(plugins)]} if IS_WINDOWS else {}
        assert _config(config.docker_config_dir) == expected, "Windows only, and from the resolution only"
    finally:
        backend.close()
    faked = DockerBackend(
        BackendConfig(work_dir=tmp_path / "fake-work", owner="bnd-test"),
        cli=RecordedCli(),
        resolution=recorded_resolution(),
    )
    try:
        assert _config(faked.config.docker_config_dir) == {}, "a test interpreter is never a Docker Desktop CLI"
    finally:
        faked.close()


# The plugin directory must be tied to the selected CLI, not just Docker-shaped.
def test_config_plugin_binding_to_selected_executable(tmp_path: Path) -> None:
    selected, selected_dir = _desktop(tmp_path / "selected")
    _, unrelated_dir = _desktop(tmp_path / "unrelated")
    config = BackendConfig(work_dir=tmp_path / "work", owner="bnd-test")
    cfg_dir = config.docker_config_dir
    assert prepare_docker_config(cfg_dir, executable=selected, windows=True) is None
    assert docker_config_problem(cfg_dir, executable=selected, windows=True) is None

    config_path = cfg_dir / "config.json"
    config_path.write_text(json.dumps({PLUGIN_DIRS_KEY: [str(unrelated_dir)]}), encoding="utf-8")
    assert approved_plugin_dir(unrelated_dir), "unrelated install passes layout checks"
    assert "does not match" in (docker_config_problem(cfg_dir, executable=selected, windows=True) or "")
    assert detect(Resolution(selected, None, "test"), healthy_cli(), config).code == "CONFIG_UNUSABLE"

    # A Boundary-owned file containing only its plugin key may be refreshed before probing.
    assert prepare_docker_config(cfg_dir, executable=selected, windows=True) is None
    assert _config(cfg_dir) == {PLUGIN_DIRS_KEY: [str(selected_dir)]}

    # Mixing a plausible but unrelated plugin with another owner setting must fail closed.
    planted = {PLUGIN_DIRS_KEY: [str(unrelated_dir)], "detachKeys": "ctrl-x,x"}
    text = json.dumps(planted)
    config_path.write_text(text, encoding="utf-8")
    assert "did not approve" in (docker_config_problem(cfg_dir, executable=selected, windows=True) or "")
    assert prepare_docker_config(cfg_dir, executable=selected, windows=True) is not None
    assert config_path.read_text(encoding="utf-8") == text, "untrusted config never repaired silently"
    assert detect(Resolution(selected, None, "test"), healthy_cli(), config).code == "CONFIG_UNUSABLE"
