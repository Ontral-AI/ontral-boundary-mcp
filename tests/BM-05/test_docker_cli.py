"""The docker CLI wrapper: executable selection, argv-only invocation, environment, caps, timeouts.

Real-process tests start the fake CLI script (``fakes/fake_docker.py``) through the backend's
executable seam; nothing here starts the real ``docker`` binary. The fake proves process handling
only (argv passing, environment, output caps, timeouts, cancellation, tree kill).
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import shutil
import sys
import threading
import time
from pathlib import Path
from typing import Any, cast

import pytest

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.redaction import REDACTED
from ontral_boundary.execution.docker_cli import (
    ENV_PASSTHROUGH,
    IS_WINDOWS,
    MAX_STREAM_BYTES,
    CliStartError,
    DockerCli,
    ExecutableRefusedError,
    check_executable,
    docker_config_problem,
    docker_executable,
    prepare_docker_config,
    redact_argv,
    resolve_docker,
    sanitized_environment,
    validate_args,
)

GH = "ghp_" + "SyntheticTestTokenNotReal" + "0" * 11  # synthetic, never a real token


def _pid_alive(pid: int) -> bool:
    if IS_WINDOWS:
        kernel32 = cast(Any, ctypes).WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


# --------------------------------------------------------------------------------------------
# Executable selection
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "name", ["docker.bat", "docker.cmd", "docker.ps1", "docker.vbs", "docker.com", "docker.py", "docker.pyw"]
)
def test_interpreted_windows_file_types_are_refused(tmp_path: Path, name: str) -> None:
    script = tmp_path / name
    script.write_text("@echo off\n", encoding="utf-8")
    if not IS_WINDOWS:
        pytest.skip("Windows file-type routing exists only on Windows; POSIX refusal is tested separately")
    with pytest.raises(ExecutableRefusedError) as caught:
        check_executable(script)
    assert caught.value.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE
    assert "interpreter" in caught.value.reason


def test_relative_missing_and_non_file_paths_are_refused(tmp_path: Path) -> None:
    for bad, reason in (
        ("docker", "absolute"),
        (str(tmp_path / "nope.exe"), "does not exist"),
        (str(tmp_path), "regular"),
    ):
        with pytest.raises(ExecutableRefusedError) as caught:
            check_executable(bad)
        assert reason in caught.value.reason
    with pytest.raises(ExecutableRefusedError):
        check_executable("")


@pytest.mark.skipif(not IS_WINDOWS, reason="the .exe-only rule is Windows-specific")
def test_only_exe_programs_are_accepted_on_windows(tmp_path: Path) -> None:
    other = tmp_path / "docker.bin"
    other.write_bytes(b"MZ")
    with pytest.raises(ExecutableRefusedError) as caught:
        check_executable(other)
    assert ".exe" in caught.value.reason
    assert check_executable(sys.executable).casefold().endswith(".exe")


@pytest.mark.skipif(IS_WINDOWS, reason="POSIX script detection")
def test_posix_scripts_are_refused(tmp_path: Path) -> None:  # pragma: no cover - POSIX only
    script = tmp_path / "docker"
    script.write_text('#!/bin/sh\nexec podman "$@"\n', encoding="utf-8")
    script.chmod(0o755)
    with pytest.raises(ExecutableRefusedError) as caught:
        check_executable(script)
    assert "script" in caught.value.reason


def test_path_lookup_records_and_never_uses_interpreted_candidates(tmp_path: Path) -> None:
    first, second = tmp_path / "a", tmp_path / "b"
    first.mkdir()
    second.mkdir()
    if IS_WINDOWS:
        (first / "docker.cmd").write_text("@echo off\n", encoding="utf-8")
        (first / "docker.bat").write_text("@echo off\n", encoding="utf-8")
    resolution = resolve_docker(search_path=os.pathsep.join(["relative-dir", str(first)]))
    assert resolution.executable is None
    assert "no usable docker CLI" in (resolution.reason or "")
    assert resolution.lookup.startswith("PATH lookup over 2")
    if IS_WINDOWS:
        assert len(resolution.refused) == 2
        assert all("interpreted file type, never used" in r for r in resolution.refused)
        # A docker.exe later on the PATH is selected (validated as a program file; never started here).
        (second / "docker.exe").write_bytes(b"MZ")
        found = resolve_docker(search_path=os.pathsep.join([str(first), str(second)]))
        assert found.executable is not None
        assert found.executable.path == str((second / "docker.exe").resolve())
        assert found.executable.origin == "PATH lookup"
        assert len(found.refused) == 2


def _program(path: Path) -> Path:
    """A dummy program file for resolution only; it is never started."""
    path.write_bytes(b"MZ" if IS_WINDOWS else b"\x7fELF")
    path.chmod(0o755)
    return path


def test_relative_path_entries_are_never_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """E-A4 (a), R5M-7: a docker program reachable only through '.' or a relative entry is never chosen."""
    name = "docker.exe" if IS_WINDOWS else "docker"
    cwd = tmp_path / "cwd"
    (cwd / "sub").mkdir(parents=True)
    _program(cwd / name)
    _program(cwd / "sub" / name)
    monkeypatch.chdir(cwd)
    only_relative = resolve_docker(search_path=os.pathsep.join([".", "sub", "./sub", "", ".."]))
    assert only_relative.executable is None
    assert only_relative.refused == (), "relative entries are skipped, never even examined"
    assert only_relative.reason == "no usable docker CLI was found on the PATH"
    absolute = tmp_path / "absolute"
    absolute.mkdir()
    real = _program(absolute / name)
    found = resolve_docker(search_path=os.pathsep.join([".", "sub", str(absolute)]))
    assert found.executable is not None
    assert found.executable.path == str(real.resolve()), "only the absolute entry is searched"
    assert found.refused == ()


def test_an_extension_less_docker_shim_first_on_the_path_is_never_selected(tmp_path: Path) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()
    for shim in ("docker", "docker-compose"):
        (first / shim).write_text("#!/bin/sh\nexec something-else\n", encoding="utf-8")
        (first / shim).chmod(0o755)
    real = _program(second / ("docker.exe" if IS_WINDOWS else "docker"))
    found = resolve_docker(search_path=os.pathsep.join([str(first), str(second)]))
    assert found.executable is not None
    assert found.executable.path == str(real.resolve())


def test_configured_path_wins_and_a_refused_configuration_is_reported(tmp_path: Path) -> None:
    configured = resolve_docker(sys.executable, search_path="")
    assert configured.executable is not None
    assert configured.lookup == "configured path"
    assert configured.executable.prefix == (configured.executable.path,)
    bad = tmp_path / ("docker.cmd" if IS_WINDOWS else "missing-docker")
    if IS_WINDOWS:
        bad.write_text("@echo off\n", encoding="utf-8")
    refused = resolve_docker(bad, search_path="")
    assert refused.executable is None
    assert refused.refused
    assert refused.reason


def test_resolution_masks_credential_shaped_paths_in_its_record(tmp_path: Path) -> None:
    directory = tmp_path / GH
    directory.mkdir()
    refused = resolve_docker(directory / "docker.exe", search_path="")
    assert refused.executable is None
    assert all(GH not in r for r in refused.refused)


def test_fixed_arguments_are_validated() -> None:
    with pytest.raises(ExecutableRefusedError):
        docker_executable(sys.executable, origin="test", fixed_args=["ok", "bad\x00"])


# --------------------------------------------------------------------------------------------
# Environment and Docker configuration
# --------------------------------------------------------------------------------------------
def test_the_child_environment_is_a_fixed_allowlist(tmp_path: Path) -> None:
    executable = docker_executable(sys.executable, origin="test")
    host = {
        "AWS_SECRET_ACCESS_KEY": "test-secret",
        "DOCKER_CERT_PATH": "/home/user/.docker",
        "DOCKER_TLS_VERIFY": "1",
        "HTTPS_PROXY": "http://proxy.invalid:3128",
        "HOME": "/home/user",
        "PATH": "/home/user/bin:/usr/bin",
        "SYSTEMROOT": "C:\\Windows",
        "TEMP": "C:\\temp",
        "DOCKER_HOST": "tcp://10.0.0.5:2376",
        "PYTHONPYCACHEPREFIX": "C:\\cache",
    }
    env = sanitized_environment(host, docker_config_dir=tmp_path / "cfg", executable=executable)
    assert set(env.variables) == {"SYSTEMROOT", "TEMP", "PYTHONPYCACHEPREFIX", "DOCKER_CONFIG", "PATH"}
    assert env.variables["DOCKER_CONFIG"] == str(tmp_path / "cfg")
    assert "/home/user/bin" not in env.variables["PATH"]
    assert env.notes == ("DOCKER_HOST with a non-local scheme was not passed (local daemons only)",)
    local = sanitized_environment(
        {"DOCKER_HOST": "npipe:////./pipe/docker_engine"}, docker_config_dir=tmp_path / "cfg", executable=executable
    )
    assert local.variables["DOCKER_HOST"] == "npipe:////./pipe/docker_engine"
    with pytest.raises(TypeError):
        env.variables["X"] = "y"  # type: ignore[index]


def test_the_docker_config_directory_is_boundary_owned_and_credential_free(tmp_path: Path) -> None:
    config = tmp_path / "docker-config"
    assert prepare_docker_config(config) is None
    assert json.loads((config / "config.json").read_text("utf-8")) == {}
    (config / "config.json").write_text(json.dumps({"credsStore": "desktop"}), encoding="utf-8")
    assert "credentials" in (docker_config_problem(config) or "")
    assert prepare_docker_config(config) is not None
    (config / "config.json").write_text("{not json", encoding="utf-8")
    assert "unreadable" in (docker_config_problem(config) or "")
    assert docker_config_problem(Path("relative")) is not None


def test_the_fake_cli_child_sees_only_the_allowlist(fake_cli: DockerCli, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test-secret")
    environment = sanitized_environment(
        os.environ,
        docker_config_dir=Path(fake_cli.environment.variables["DOCKER_CONFIG"]),
        executable=fake_cli.executable,
    )
    cli = DockerCli(fake_cli.executable, environment, cwd=fake_cli.cwd)
    result = cli.run(["env-json"], timeout_s=60)
    assert result.ok, result.stderr_text()
    seen = json.loads(result.stdout_text())
    assert "AWS_SECRET_ACCESS_KEY" not in seen
    assert "test-secret" not in result.stdout_text()
    # The launch environment: the host allowlist (ENV_PASSTHROUGH, which includes XDG_RUNTIME_DIR
    # for rootless engines) plus the three variables the sanitizer sets; nothing else from the host.
    launched = set(environment.variables)
    assert launched - set(ENV_PASSTHROUGH) <= {"DOCKER_CONFIG", "DOCKER_HOST", "PATH"}
    assert {name: seen.get(name) for name in launched} == dict(environment.variables)
    # What the child reports also includes what its own startup adds: Windows process creation
    # (SYSTEMROOT-derived names, COMSPEC, PATHEXT), the venv launcher, CPython's C-locale
    # coercion (PEP 538 sets LC_CTYPE when a child starts with no locale variable), and macOS
    # CoreFoundation (sets __CF_USER_TEXT_ENCODING in a process that links it and lacks it).
    added = set(seen) - launched
    assert added <= {
        "SYSTEMROOT",
        "WINDIR",
        "SYSTEMDRIVE",
        "TEMP",
        "TMP",
        "COMSPEC",
        "PATHEXT",
        "__PYVENV_LAUNCHER__",
        "LC_CTYPE",
        "__CF_USER_TEXT_ENCODING",
    }
    if "LC_CTYPE" in added:
        assert not IS_WINDOWS
        assert seen["LC_CTYPE"] in {"C.UTF-8", "C.utf8", "UTF-8"}
    if "__CF_USER_TEXT_ENCODING" in added:
        assert sys.platform == "darwin"
        assert re.fullmatch(r"0x[0-9A-Fa-f]+:0x[0-9A-Fa-f]+:0x[0-9A-Fa-f]+", seen["__CF_USER_TEXT_ENCODING"])
    assert seen.get("DOCKER_HOST", "npipe://").startswith(("unix://", "npipe://")), "only a local engine address"


# --------------------------------------------------------------------------------------------
# Argument vectors and redaction
# --------------------------------------------------------------------------------------------
def test_shell_metacharacters_reach_the_program_verbatim(fake_cli: DockerCli) -> None:
    hostile = ["; rm -rf / &&", "$(whoami)", "`id`", "a|b", "> out", "%PATH%", '"quoted" & calc', "^&^|"]
    result = fake_cli.run(["argv-json", *hostile], timeout_s=60)
    assert result.ok, result.stderr_text()
    assert json.loads(result.stdout_text()) == hostile


def test_argument_vectors_are_validated() -> None:
    with pytest.raises(BoundaryError) as caught:
        validate_args("version")
    assert caught.value.code is ErrorCode.INVALID_ARGUMENT
    for bad in (["ok", "nul\x00"], ["x" * 40_000], ["a"] * 5000):
        with pytest.raises(BoundaryError):
            validate_args(bad)


def test_redaction_masks_tokens_and_withholds_secret_assignments() -> None:
    argv = ["run", "-e", "AWS_SECRET_ACCESS_KEY=test-secret", "--env=API_KEY=abc123", "-e", "LANG=C", f"img:{GH}"]
    redacted = redact_argv(argv)
    assert redacted[2] == f"AWS_SECRET_ACCESS_KEY={REDACTED}"
    assert redacted[3] == f"--env=API_KEY={REDACTED}"
    assert redacted[5] == "LANG=C"
    assert GH not in " ".join(redacted)
    long = "x" * 5000 + " " + GH
    assert all(len(a) <= 4096 for a in redact_argv([long]))
    assert GH not in redact_argv(["a" * 4090 + " " + GH])[0], "masked over the full text before the clip"


# --------------------------------------------------------------------------------------------
# Output caps, timeouts, cancellation, tree kill, stdin
# --------------------------------------------------------------------------------------------
def test_output_is_capped_with_a_digest_of_the_retained_prefix(fake_cli: DockerCli) -> None:
    cap = 1024 * 1024  # the frozen interface: output capped at 1 MiB per stream
    assert cap == MAX_STREAM_BYTES
    flood = 3 * cap + 123
    result = fake_cli.run(["flood", str(flood)], timeout_s=120)
    assert result.ok, result.stderr_text()
    assert len(result.stdout.data) == cap
    assert result.stdout.total_bytes == flood
    assert result.stdout.truncated
    assert result.stdout.digest == "sha256:" + hashlib.sha256(b"x" * cap).hexdigest()
    errs = fake_cli.run(["flood", str(cap + 1), "stderr"], timeout_s=120)
    assert errs.stderr.truncated
    assert not errs.stdout.truncated


def test_a_larger_stdout_cap_is_bounded_and_honoured(fake_cli: DockerCli) -> None:
    result = fake_cli.run(["flood", str(2 * MAX_STREAM_BYTES)], timeout_s=120, stdout_cap=4 * MAX_STREAM_BYTES)
    assert not result.stdout.truncated
    assert len(result.stdout.data) == 2 * MAX_STREAM_BYTES
    with pytest.raises(BoundaryError):
        fake_cli.run(["exit", "0"], timeout_s=10, stdout_cap=10**12)
    for bad in (0, -1, 10**9):
        with pytest.raises(BoundaryError):
            fake_cli.run(["exit", "0"], timeout_s=bad)


def test_a_timeout_kills_the_call_and_records_it(fake_cli: DockerCli) -> None:
    started = time.monotonic()
    result = fake_cli.run(["sleep", "60"], timeout_s=1.0)
    assert result.timed_out
    assert not result.cancelled
    assert result.exit_code is None, "a killed call has no observed exit code"
    assert time.monotonic() - started < 30


def test_cancellation_kills_the_call(fake_cli: DockerCli) -> None:
    token = CancelToken()
    threading.Timer(0.5, token.cancel, kwargs={"reason": "test"}).start()
    result = fake_cli.run(["sleep", "60"], timeout_s=120, cancel=token)
    assert result.cancelled
    assert not result.timed_out
    assert result.exit_code is None


def test_the_whole_process_tree_is_killed_and_reaped(fake_cli: DockerCli, tmp_path: Path) -> None:
    pidfile = tmp_path / "grandchild.pid"
    result = fake_cli.run(["spawn-and-sleep", str(pidfile)], timeout_s=5.0)
    assert result.timed_out
    deadline = time.monotonic() + 20
    while not pidfile.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    grandchild = int(pidfile.read_text("utf-8"))
    deadline = time.monotonic() + 20
    while _pid_alive(grandchild) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not _pid_alive(grandchild), "the grandchild survived the tree kill"


def test_stdin_is_fed_and_exit_codes_are_observed(fake_cli: DockerCli) -> None:
    payload = os.urandom(200_000)
    result = fake_cli.run(["stdin-digest"], timeout_s=60, stdin=payload)
    assert json.loads(result.stdout_text()) == {"sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)}
    failed = fake_cli.run(["exit", "3", "daemon says no"], timeout_s=60)
    assert failed.exit_code == 3
    assert not failed.ok
    assert failed.stderr_text() == "daemon says no"
    assert failed.argv_redacted == ("exit", "3", "daemon says no")


def test_a_program_that_vanished_is_a_typed_start_error(tmp_path: Path) -> None:
    copy = tmp_path / ("python-copy.exe" if IS_WINDOWS else "python-copy")
    shutil.copy2(sys.executable, copy)
    executable = docker_executable(copy, origin="test")
    copy.unlink()
    environment = sanitized_environment({}, docker_config_dir=tmp_path / "cfg", executable=executable)
    cli = DockerCli(executable, environment, cwd=tmp_path)
    with pytest.raises(CliStartError) as caught:
        cli.run(["version"], timeout_s=10)
    assert caught.value.code is ErrorCode.EXECUTION_BACKEND_UNAVAILABLE


@pytest.mark.skipif(not IS_WINDOWS, reason="job-object containment is Windows-specific")
def test_a_call_that_cannot_be_contained_is_refused(fake_cli: DockerCli, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed: without a kill-on-close job object the child is killed before it ever runs."""
    from ontral_boundary.execution import _winproc

    monkeypatch.setattr(_winproc, "create_kill_on_close_job", lambda: None)
    with pytest.raises(CliStartError) as caught:
        fake_cli.run(["sleep", "60"], timeout_s=30)
    assert "contained" in caught.value.reason
