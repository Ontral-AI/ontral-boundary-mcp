"""How the BM-14 tests launch Python children, so that their bytecode never lands outside the project.

Every child is isolated (``-I``), and ``-I`` ignores every ``PYTHON*`` environment variable, so an
inherited ``PYTHONPYCACHEPREFIX`` would not reach it. The parent's own ``sys.pycache_prefix`` is
therefore passed explicitly with ``-X pycache_prefix=...`` (nothing is hard-coded: when the parent
has no prefix, none is passed). ``-B`` is always passed as before, so a child writes no bytecode at
all; the prefix also decides where it *reads* cached bytecode from. A child launched with a
constructed environment additionally carries ``PYTHONPYCACHEPREFIX`` through, so a launch that ever
drops ``-I`` still keeps its cache beneath the same prefix.

``child_report()`` is what a child writes about itself, and what the containment test compares
with the parent (Phase D item S6).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from typing import Any, Final

PYCACHE_ENV: Final = "PYTHONPYCACHEPREFIX"


def isolated_flags() -> list[str]:
    """Interpreter flags for an isolated test child: ``-I -B`` plus the parent's ``pycache_prefix``."""
    flags = ["-I", "-B"]
    prefix = sys.pycache_prefix
    if prefix:
        flags += ["-X", f"pycache_prefix={prefix}"]
    return flags


def child_argv(*args: str) -> list[str]:
    """``[sys.executable, *isolated_flags(), *args]``: the argument vector of an isolated child."""
    return [sys.executable, *isolated_flags(), *args]


def with_pycache_env(env: Mapping[str, str]) -> dict[str, str]:
    """``env`` plus the parent's bytecode prefix as ``PYTHONPYCACHEPREFIX`` (when the parent has one)."""
    out = dict(env)
    prefix = os.environ.get(PYCACHE_ENV) or sys.pycache_prefix
    if prefix:
        out[PYCACHE_ENV] = prefix
    return out


def child_report() -> dict[str, Any]:
    """The bytecode settings of the running interpreter (written by children, compared by tests)."""
    return {
        "pycache_prefix": sys.pycache_prefix,
        "dont_write_bytecode": sys.dont_write_bytecode,
        "isolated": bool(sys.flags.isolated),
    }


def parent_expectation() -> dict[str, Any]:
    """What ``child_report()`` must say in a child this process launched with ``child_argv``."""
    return {"pycache_prefix": sys.pycache_prefix, "dont_write_bytecode": True, "isolated": True}


__all__ = ["PYCACHE_ENV", "child_argv", "child_report", "isolated_flags", "parent_expectation", "with_pycache_env"]
