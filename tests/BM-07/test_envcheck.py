"""ORACLE-ENV-001 offline part: the like-for-like environment observation of ``bm07_envcheck``.

No Docker, no network. The ``env`` outputs below have the shape a busybox container prints:
Docker's defaults (image ``PATH``, ``HOSTNAME``, ``HOME``) and the variables ``sh`` itself exports
at start-up (``PWD``, ``SHLVL``). These tests pin the premise that makes the DOCKER comparison
like-for-like (the control runs the oracle's command through the oracle's interpreter, and only
the oracle's ``docker exec`` gets an ``-e``), show that the old directly-executed control is not
equated with the oracle, and prove that each kind of leak (a host secret by name or by value, an
unexpected key, a shell-only variable on one side, a default replaced by a host value, the host
environment on both sides) is reported, by name only, never by value.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

import pytest
from bm07_envcheck import ENV_CONTROL_ARGV, PRINT_ENV_ORACLE, compare_environments, exec_options

from ontral_boundary.execution.docker_cli import DockerExecutable, redact_argv, sanitized_environment
from ontral_boundary.execution.plan import exec_argv
from ontral_boundary.oracle.mechanisms import oracle_argv, staging_path
from ontral_boundary.oracle.service import RUN_ID_VARIABLE

ORACLE_LAB = Path(__file__).resolve().parent / "fixtures" / "oracle_lab"
CONTAINER = "bnd-bm07-envcheck"
RUN_ID = "run_bm07_env_0a1b2c3d"
CANARIES: Mapping[str, str] = {
    "BOUNDARY_BM07_FAKE_TOKEN": "bm07-fake-token-canary-5e1f0c",
    "GITHUB_TOKEN": "bm07-github-token-canary-5e1f0c",
}
DOCKER_DEFAULTS: Mapping[str, str] = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOSTNAME": "4f2a9c1e7b3d",
    "HOME": "/root",
}
SHELL_CREATED: Mapping[str, str] = {"SHLVL": "1", "PWD": "/"}
RUN: Mapping[str, str] = {RUN_ID_VARIABLE: RUN_ID}
BEYOND = "oracle: keys beyond the control and BOUNDARY_RUN_ID: "
RUN_ID_PROBLEM = "oracle: BOUNDARY_RUN_ID is missing or not this run's ID"


def _printed(*parts: Mapping[str, str]) -> str:
    """``env``-style output of the merged ``parts`` (a later part replaces an earlier value)."""
    merged: dict[str, str] = {}
    for part in parts:
        merged.update(part)
    return "".join(f"{key}={value}\n" for key, value in merged.items())


CONTROL = _printed(DOCKER_DEFAULTS, SHELL_CREATED)  # ``sh -c env``, no -e
ORACLE = _printed(DOCKER_DEFAULTS, RUN, SHELL_CREATED)  # ``sh <staged print_env.sh>``, -e BOUNDARY_RUN_ID
DIRECT = _printed(DOCKER_DEFAULTS)  # ``env`` exec'd directly: the old, unlike control


def _problems(
    *, control: str = CONTROL, oracle: str = ORACLE, canaries: Mapping[str, str] = CANARIES
) -> tuple[str, ...]:
    problems = compare_environments(control=control, oracle=oracle, run_id=RUN_ID, host_canaries=canaries).problems
    for value in CANARIES.values():
        assert value not in "\n".join(problems)  # a problem names a variable, never echoes a value
    return problems


def _oracle_command() -> list[str]:
    return oracle_argv(staging_path("R1", PRINT_ENV_ORACLE))


# -- the like-for-like premise, from the genuine source ---------------------------------------------
@pytest.mark.case("ORACLE-ENV-001")
def test_the_control_runs_the_oracles_command_through_the_oracles_interpreter() -> None:
    body = (ORACLE_LAB / PRINT_ENV_ORACLE).read_text(encoding="utf-8")
    assert body.split() == ["env"]
    assert _oracle_command() == ["sh", "/boundary/oracle/R1/print_env.sh"]
    assert (_oracle_command()[0], "-c", body.strip()) == ENV_CONTROL_ARGV


@pytest.mark.case("ORACLE-ENV-001")
def test_docker_exec_gives_the_control_no_env_and_the_oracle_only_boundary_run_id() -> None:
    control = redact_argv(exec_argv(CONTAINER, ENV_CONTROL_ARGV))
    oracle = redact_argv(exec_argv(CONTAINER, _oracle_command(), env={RUN_ID_VARIABLE: RUN_ID}))
    assert exec_options(control, ENV_CONTROL_ARGV) == []
    assert exec_options(oracle, _oracle_command()) == ["-e", RUN_ID_VARIABLE]


@pytest.mark.case("ORACLE-ENV-001")
def test_the_exec_check_catches_the_host_environment_passed_wholesale() -> None:
    host = {**CANARIES, "USERPROFILE": "C:\\Users\\host", RUN_ID_VARIABLE: RUN_ID}
    options = exec_options(exec_argv(CONTAINER, _oracle_command(), env=host), _oracle_command())
    assert options == [
        "-e",
        "BOUNDARY_BM07_FAKE_TOKEN",
        "-e",
        RUN_ID_VARIABLE,
        "-e",
        "GITHUB_TOKEN",
        "-e",
        "USERPROFILE",
    ]
    assert not any(value in "\n".join(options) for value in CANARIES.values())


@pytest.mark.case("ORACLE-ENV-001")
def test_the_docker_cli_environment_carries_no_host_canary(tmp_path: Path) -> None:
    host = {**CANARIES, "PATH": "/usr/bin", "SYSTEMROOT": "C:\\Windows", "TEMP": str(tmp_path / "bm07")}
    executable = DockerExecutable(path=str(tmp_path / "bin" / "docker"), prefix=("docker",), origin="test")
    variables = sanitized_environment(host, docker_config_dir=tmp_path / "docker", executable=executable).variables
    for name, value in CANARIES.items():
        assert name not in variables
        assert value not in "\n".join(variables.values())


# -- the comparison -----------------------------------------------------------------------------
@pytest.mark.case("ORACLE-ENV-001")
def test_a_like_for_like_control_matches_the_oracle_up_to_boundary_run_id() -> None:
    observation = compare_environments(control=CONTROL, oracle=ORACLE, run_id=RUN_ID, host_canaries=CANARIES)
    assert observation.problems == ()
    assert observation.control_keys == ("HOME", "HOSTNAME", "PATH", "PWD", "SHLVL")
    assert observation.oracle_keys == (RUN_ID_VARIABLE, "HOME", "HOSTNAME", "PATH", "PWD", "SHLVL")
    assert observation.to_record()["problems"] == []


@pytest.mark.case("ORACLE-ENV-001")
def test_a_directly_executed_control_is_not_equated_with_the_oracles_shell() -> None:
    """The root cause: ``env`` exec'd directly lacks what the oracle's ``sh`` creates; it is reported."""
    assert _problems(control=DIRECT) == (BEYOND + "['PWD', 'SHLVL']",)


@pytest.mark.case("ORACLE-ENV-001")
@pytest.mark.parametrize(
    ("oracle", "expected"),
    [
        pytest.param(
            _printed(DOCKER_DEFAULTS, RUN, SHELL_CREATED, {"GITHUB_TOKEN": CANARIES["GITHUB_TOKEN"]}),
            (
                "oracle: host variable GITHUB_TOKEN is present",
                "oracle: the value of host variable GITHUB_TOKEN is present",
                BEYOND + "['GITHUB_TOKEN']",
            ),
            id="host-secret-by-name",
        ),
        pytest.param(
            _printed(DOCKER_DEFAULTS, RUN, SHELL_CREATED, {"CI_AUTH": CANARIES["BOUNDARY_BM07_FAKE_TOKEN"]}),
            ("oracle: the value of host variable BOUNDARY_BM07_FAKE_TOKEN is present", BEYOND + "['CI_AUTH']"),
            id="host-secret-value-renamed",
        ),
        pytest.param(
            _printed(DOCKER_DEFAULTS, RUN, SHELL_CREATED, {"BOUNDARY_DEBUG": "1"}),
            (BEYOND + "['BOUNDARY_DEBUG']",),
            id="unexpected-key",
        ),
        pytest.param(
            _printed(DOCKER_DEFAULTS, RUN, SHELL_CREATED, {"OLDPWD": "/"}),
            (BEYOND + "['OLDPWD']",),
            id="shell-only-variable-on-one-side",
        ),
        pytest.param(
            _printed(DOCKER_DEFAULTS, RUN, SHELL_CREATED, {"HOME": "/home/host-user"}),
            ("oracle: values differ from the control for ['HOME']",),
            id="default-replaced-by-host-value",
        ),
        pytest.param(CONTROL, (RUN_ID_PROBLEM,), id="run-id-missing"),
        pytest.param(
            _printed(DOCKER_DEFAULTS, {RUN_ID_VARIABLE: "run_bm07_env_other"}, SHELL_CREATED),
            (RUN_ID_PROBLEM,),
            id="run-id-of-another-run",
        ),
        pytest.param(
            _printed({k: v for k, v in DOCKER_DEFAULTS.items() if k != "HOSTNAME"}, RUN, SHELL_CREATED),
            ("oracle: control keys absent from the oracle: ['HOSTNAME']",),
            id="control-key-absent",
        ),
        pytest.param(
            "",
            (
                "oracle: printed no environment",
                RUN_ID_PROBLEM,
                "oracle: control keys absent from the oracle: ['HOME', 'HOSTNAME', 'PATH', 'PWD', 'SHLVL']",
            ),
            id="no-output",
        ),
    ],
)
def test_every_difference_from_the_like_for_like_control_is_reported(oracle: str, expected: tuple[str, ...]) -> None:
    assert _problems(oracle=oracle) == expected


@pytest.mark.case("ORACLE-ENV-001")
def test_a_host_environment_on_both_sides_is_caught_by_the_canaries_not_by_equality() -> None:
    host = {**CANARIES, "USERPROFILE": "C:\\Users\\host"}
    control = _printed(DOCKER_DEFAULTS, SHELL_CREATED, host)
    oracle = _printed(DOCKER_DEFAULTS, RUN, SHELL_CREATED, host)
    assert _problems(control=control, oracle=oracle, canaries={"BOUNDARY_BM07_UNPLANTED": "bm07-unplanted"}) == ()
    leaks = [
        f"{side}: {problem}"
        for side in ("control", "oracle")
        for name in sorted(CANARIES)
        for problem in (f"host variable {name} is present", f"the value of host variable {name} is present")
    ]
    assert _problems(control=control, oracle=oracle) == tuple(leaks)


@pytest.mark.case("ORACLE-ENV-001")
def test_the_control_must_not_carry_boundary_run_id() -> None:
    control = _printed(DOCKER_DEFAULTS, SHELL_CREATED, RUN)
    assert _problems(control=control) == ("control: BOUNDARY_RUN_ID is present, but the control is given no -e",)


@pytest.mark.case("ORACLE-ENV-001")
@pytest.mark.parametrize("canaries", [{}, {"GITHUB_TOKEN": ""}], ids=["none", "empty-value"])
def test_an_unarmed_negative_control_is_a_problem(canaries: Mapping[str, str]) -> None:
    assert _problems(canaries=canaries) == ("no armed host canary: the negative control is missing",)


@pytest.mark.case("ORACLE-ENV-001")
def test_unparseable_and_repeated_lines_are_reported_by_number_without_their_values() -> None:
    oracle = ORACLE + f"MULTI=first\n{CANARIES['GITHUB_TOKEN']}\nHOME=/root\n"
    assert _problems(oracle=oracle) == (
        "oracle: unparseable or repeated line(s) [8, 9]",
        "oracle: the value of host variable GITHUB_TOKEN is present",
        BEYOND + "['MULTI']",
    )


# -- reading a recorded docker exec -------------------------------------------------------------
def test_exec_options_reduce_every_env_assignment_to_its_name() -> None:
    argv = ["exec", "-e", "A=1", "--env", "B=2", "--env=C=3", "--user", "1000", CONTAINER, *ENV_CONTROL_ARGV]
    assert exec_options(argv, ENV_CONTROL_ARGV) == ["-e", "A", "--env", "B", "--env=C", "--user", "1000"]


@pytest.mark.parametrize(
    "argv",
    [
        ["run", CONTAINER, *ENV_CONTROL_ARGV],
        ["exec", CONTAINER, "env"],
        ["exec", *ENV_CONTROL_ARGV],
        ["exec", CONTAINER, *ENV_CONTROL_ARGV, "extra"],
    ],
    ids=["not-exec", "other-command", "no-container", "extra-argument"],
)
def test_exec_options_refuse_an_argv_that_is_not_an_exec_of_the_command(argv: list[str]) -> None:
    with pytest.raises(ValueError, match="not a docker exec of the expected command"):
        exec_options(argv, ENV_CONTROL_ARGV)
