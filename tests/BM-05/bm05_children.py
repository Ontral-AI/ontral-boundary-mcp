"""The argv prefix for every Python child the BM-05 tests start (bytecode containment, P5 section 3).

``python -I`` ignores ``PYTHONPYCACHEPREFIX``, and a parent whose prefix came from ``-X`` may have no
such variable to pass on, so every child gets the parent's own setting explicitly:
``-X pycache_prefix=<parent's sys.pycache_prefix>`` when the parent has one, and ``-B`` when the
parent writes no bytecode. Nothing is hard-coded; the value is read from the running parent.
"""

from __future__ import annotations

import sys
from pathlib import Path

from ontral_boundary.execution.docker_cli import DockerExecutable, docker_executable


def child_python(*flags: str) -> list[str]:
    """``[sys.executable, *flags]`` plus the parent's bytecode settings (for example ``child_python("-I")``)."""
    args = [sys.executable, *flags]
    if sys.pycache_prefix:
        args += ["-X", f"pycache_prefix={sys.pycache_prefix}"]
    if sys.dont_write_bytecode:
        args.append("-B")
    return args


FAKE_DOCKER = Path(__file__).resolve().parent / "fakes" / "fake_docker.py"


def fake_executable(*scenario: str) -> DockerExecutable:
    """The validated interpreter running the fake CLI script, with the parent's bytecode settings.

    Started as ``[python, -I, -X pycache_prefix=..., fake_docker.py, *scenario, <docker args>]``.
    """
    return docker_executable(
        sys.executable, origin="test fake CLI", fixed_args=[*child_python("-I")[1:], str(FAKE_DOCKER), *scenario]
    )
