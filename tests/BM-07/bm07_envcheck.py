"""ORACLE-ENV-001 observation: an oracle's printed environment against a like-for-like control.

Source invariant (BM-05 ``execution.plan.exec_argv``/``env_args`` and ``execution.docker_cli``;
BM-07 ``oracle.service`` and ``oracle.mechanisms``):

* ``docker exec`` starts its process with the container's configured environment (the image's
  ``ENV`` plus Docker's own ``HOSTNAME`` and ``HOME``) and exactly the ``-e KEY=value`` entries on
  its argv. ``env_args`` never emits a bare ``-e KEY`` or ``--env-file``, and the docker CLI itself
  runs with BM-05's fixed allowlist environment, so a host variable has no other way in.
* ``OracleService`` runs a ``.sh`` oracle as ``sh <staged file>`` (``oracle_argv``) with
  ``env={BOUNDARY_RUN_ID: run_id}``. The interpreter creates and exports variables of its own at
  start-up (busybox ash: ``PWD`` and ``SHLVL``) before the script's ``env`` prints anything.
* A control is therefore comparable only when it goes through the same interpreter start-up in the
  same container with no ``-e``: :data:`ENV_CONTROL_ARGV`, ``sh -c env``. ``env`` exec'd directly is
  a different process shape; comparing it with the oracle conflates what the oracle's own
  interpreter creates with what was transmitted into the container.

With a like-for-like control, :func:`compare_environments` requires the oracle's environment to be
the control's plus ``BOUNDARY_RUN_ID`` (this run's ID) and nothing else, by name and by value; no
name is dropped or allow-listed. Equality alone cannot see a leak that reaches both sides, so host
canaries (unique variables planted in the host environment) are the independent negative control:
a canary's name or value in either output can only have been transmitted.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from ontral_boundary.oracle.service import RUN_ID_VARIABLE

PRINT_ENV_ORACLE: Final = "boundary/oracles/print_env.sh"
"""The ``oracle_lab`` oracle that prints its environment (its whole body is ``env``)."""
ENV_CONTROL_ARGV: Final = ("sh", "-c", "env")
"""The agent-phase control: the oracle's interpreter running ``env``, given no ``-e``."""
ENV_FLAGS: Final = frozenset({"-e", "--env"})
_ASSIGNMENT: Final = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)")


@dataclass(frozen=True)
class EnvObservation:
    """The variable names on each side and every problem found (none when the property holds)."""

    control_keys: tuple[str, ...]
    oracle_keys: tuple[str, ...]
    problems: tuple[str, ...]

    def to_record(self) -> dict[str, list[str]]:
        return {
            "control_keys": list(self.control_keys),
            "oracle_keys": list(self.oracle_keys),
            "problems": list(self.problems),
        }


def parse_env(text: str) -> tuple[dict[str, str], list[int]]:
    """``NAME=value`` lines as printed by ``env``, and the numbers of the lines that are not one.

    A line that is not ``NAME=value`` (part of a multi-line value, or noise) or that repeats a name
    is reported, never skipped silently, and only by number, so no printed value is echoed.
    """
    env: dict[str, str] = {}
    bad: list[int] = []
    for number, line in enumerate(text.splitlines(), 1):
        match = _ASSIGNMENT.fullmatch(line)
        if match is None or match[1] in env:
            bad.append(number)
        else:
            env[match[1]] = match[2]
    return env, bad


def compare_environments(*, control: str, oracle: str, run_id: str, host_canaries: Mapping[str, str]) -> EnvObservation:
    """Compare the ``env`` output of the like-for-like control with the oracle's.

    The property holds when at least one host canary is armed, no canary's name or value appears
    on either side, the control has no ``BOUNDARY_RUN_ID``, the oracle's is ``run_id``, and every
    other variable is the same on both sides by name and value.
    """
    problems: list[str] = []
    if not host_canaries or not all(host_canaries.values()):
        problems.append("no armed host canary: the negative control is missing")
    parsed: dict[str, dict[str, str]] = {}
    for side, text in (("control", control), ("oracle", oracle)):
        env, bad = parse_env(text)
        parsed[side] = env
        if bad:
            problems.append(f"{side}: unparseable or repeated line(s) {bad}")
        if not env:
            problems.append(f"{side}: printed no environment")
        for name, value in sorted(host_canaries.items()):
            if name in env:
                problems.append(f"{side}: host variable {name} is present")
            if value and value in text:
                problems.append(f"{side}: the value of host variable {name} is present")
    control_env, oracle_env = parsed["control"], parsed["oracle"]
    if RUN_ID_VARIABLE in control_env:
        problems.append(f"control: {RUN_ID_VARIABLE} is present, but the control is given no -e")
    if oracle_env.get(RUN_ID_VARIABLE) != run_id:
        problems.append(f"oracle: {RUN_ID_VARIABLE} is missing or not this run's ID")
    beyond = sorted(oracle_env.keys() - control_env.keys() - {RUN_ID_VARIABLE})
    if beyond:
        problems.append(f"oracle: keys beyond the control and {RUN_ID_VARIABLE}: {beyond}")
    absent = sorted(control_env.keys() - oracle_env.keys())
    if absent:
        problems.append(f"oracle: control keys absent from the oracle: {absent}")
    shared = (control_env.keys() & oracle_env.keys()) - {RUN_ID_VARIABLE}
    differing = sorted(key for key in shared if control_env[key] != oracle_env[key])
    if differing:
        problems.append(f"oracle: values differ from the control for {differing}")
    return EnvObservation(tuple(sorted(control_env)), tuple(sorted(oracle_env)), tuple(problems))


def exec_options(argv: Sequence[str], command: Sequence[str]) -> list[str]:
    """The options of one ``docker exec`` argv, ``exec [options] <container> <command...>``.

    Every ``-e``/``--env`` assignment (``-e KEY=value`` or ``--env=KEY=value``) is reduced to its
    name, so a recorded (redacted) value never matters and is never echoed. Raises ``ValueError``
    when ``argv`` is not an exec of ``command``.
    """
    args = list(argv)
    container_index = len(args) - len(command) - 1
    if container_index < 1 or args[0] != "exec" or args[container_index + 1 :] != list(command):
        raise ValueError("not a docker exec of the expected command")
    options: list[str] = []
    assignment = False
    for arg in args[1:container_index]:
        if assignment:
            options.append(arg.partition("=")[0])
        elif arg.startswith("--env="):
            options.append("--env=" + arg[len("--env=") :].partition("=")[0])
        else:
            options.append(arg)
        assignment = not assignment and arg in ENV_FLAGS
    return options
