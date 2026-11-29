"""The BM-05 test harness itself: the DOCKER authorisation guard, collection and child bytecode.

These run now. They prove that the 11 DOCKER cases exist with real markers, that without the
owner's switch every one of them is skipped with the Phase E reason before any fixture runs, and
that fake-CLI children carry the parent's bytecode settings.
"""

from __future__ import annotations

import ast
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from bm05_guard import DOCKER_SWITCH, NOT_AUTHORISED, docker_authorisation

from ontral_boundary.execution.docker_cli import DockerCli

HERE = Path(__file__).resolve().parent
DOCKER_CASES = {
    "EXEC-ISOLATION-001",
    "EXEC-TIMEOUT-001",
    "EXEC-CANCEL-001",
    "EXEC-EXTVOL-001",
    "EXEC-OFFLINE-001",
    "EXEC-ENV-001",
    "EXEC-SEALED-001",
    "EXEC-RECEIPT-001",
    "EXEC-NOPORTS-001",
    "EXEC-ORPHAN-001",
    "EXEC-OUTPUTCAP-001",
}


def test_without_the_switch_nothing_is_resolved_and_the_reason_is_the_phase_e_one(tmp_path: Path) -> None:
    exe = tmp_path / "docker.exe"
    exe.write_bytes(b"MZ")  # resolution only; never started
    exe.chmod(0o755)
    path = str(tmp_path)
    assert docker_authorisation({"PATH": path}) == NOT_AUTHORISED
    assert docker_authorisation({DOCKER_SWITCH: "yes", "PATH": path}) == NOT_AUTHORISED, "exactly 1"
    assert docker_authorisation({DOCKER_SWITCH: "", "PATH": path}) == NOT_AUTHORISED
    assert NOT_AUTHORISED.endswith("Docker execution not authorised (Phase E)")


def test_with_the_switch_a_resolved_non_shell_executable_is_still_required(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    missing = docker_authorisation({DOCKER_SWITCH: "1", "PATH": str(empty)})
    assert missing is not None
    assert missing.startswith("NOT_RUN: authorised, but no non-shell docker executable")
    if sys.platform == "win32":
        scripts = tmp_path / "scripts"
        scripts.mkdir()
        (scripts / "docker.cmd").write_text("@echo off\n", encoding="ascii")
        (scripts / "docker.bat").write_text("@echo off\n", encoding="ascii")
        refused = docker_authorisation({DOCKER_SWITCH: "1", "PATH": str(scripts)})
        assert refused is not None
        assert refused.startswith("NOT_RUN"), "a script is never the docker executable"
        assert docker_authorisation({DOCKER_SWITCH: "1", "PATH": "relative-dir"}) is not None
        real = tmp_path / "bin"
        real.mkdir()
        (real / "docker.exe").write_bytes(b"MZ")  # resolution only; never started
        assert docker_authorisation({DOCKER_SWITCH: "1", "PATH": str(real)}) is None


def _docker_profile_module() -> ast.Module:
    return ast.parse((HERE / "test_docker_profile.py").read_text(encoding="utf-8"))


def _is_case_mark(decorator: ast.expr) -> bool:
    return (
        isinstance(decorator, ast.Call)
        and isinstance(decorator.func, ast.Attribute)
        and decorator.func.attr == "case"
        and bool(decorator.args)
        and isinstance(decorator.args[0], ast.Constant)
    )


def _decorator_cases(function: ast.FunctionDef) -> list[str]:
    return [
        str(d.args[0].value)
        for d in function.decorator_list
        if _is_case_mark(d) and isinstance(d, ast.Call) and isinstance(d.args[0], ast.Constant)
    ]


def test_every_docker_case_has_a_real_docker_marked_test() -> None:
    module = _docker_profile_module()
    marks = [
        node
        for node in module.body
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in node.targets)
    ]
    assert len(marks) == 1
    assert ast.unparse(marks[0].value) == "pytest.mark.docker", "every test in the module is docker-marked"
    tests = [n for n in module.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
    cases = [case for test in tests for case in _decorator_cases(test)]
    assert sorted(cases) == sorted(DOCKER_CASES), "each of the 11 DOCKER cases exactly once"
    for test in tests:
        body = ast.unparse(test)
        assert "assert " in body, f"{test.name} has real assertions"
        assert "write_evidence" in body, f"{test.name} records its evidence"


def test_collected_docker_tests_carry_the_guard_skip_first(request: pytest.FixtureRequest) -> None:
    reason = docker_authorisation()
    if reason is None:
        pytest.skip("this session is authorised for the DOCKER profile; the guard is not in force")
    docker_items = [
        item
        for item in request.session.items
        if item.get_closest_marker("docker") is not None and Path(str(item.path)).resolve().is_relative_to(HERE)
    ]
    for item in docker_items:  # empty when the run deselects docker tests (-m "not docker")
        first = next(item.iter_markers(name="skip"))
        assert first.kwargs.get("reason") == reason, item.nodeid


def _plugin_file(plugin: object) -> Path | None:
    name = getattr(plugin, "__file__", None)
    return Path(str(name)).resolve() if name else None


def test_the_setup_guard_runs_before_any_other_setup_hook(request: pytest.FixtureRequest) -> None:
    conftest = (HERE / "conftest.py").resolve()
    setup = [i for i in request.config.hook.pytest_runtest_setup.get_hookimpls() if _plugin_file(i.plugin) == conftest]
    assert len(setup) == 1
    assert setup[0].tryfirst, "the guard skips before pytest's own setup runs fixtures"
    collection = request.config.hook.pytest_collection_modifyitems.get_hookimpls()
    assert any(i.tryfirst and _plugin_file(i.plugin) == conftest for i in collection)


def test_fakes_are_never_collected(request: pytest.FixtureRequest) -> None:
    fakes = (HERE / "fakes").resolve()
    assert not [item for item in request.session.items if Path(str(item.path)).resolve().is_relative_to(fakes)]


def test_fake_cli_children_carry_the_parents_bytecode_settings(fake_cli: DockerCli) -> None:
    result = fake_cli.run(["prefix-json"], timeout_s=60)
    reported: dict[str, Any] = json.loads(result.stdout_text())
    assert reported == {"pycache_prefix": sys.pycache_prefix, "dont_write_bytecode": sys.dont_write_bytecode}
    argv = list(fake_cli.executable.prefix)
    # The validated program is the real interpreter file (a POSIX venv's python is a symlink to
    # it); with -I the child needs only the standard library, which the fake CLI uses.
    assert argv[:2] == [os.path.realpath(sys.executable), "-I"]
    if sys.pycache_prefix:
        assert argv[2:4] == ["-X", f"pycache_prefix={sys.pycache_prefix}"]
