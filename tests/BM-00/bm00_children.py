"""The argv prefix for every Python child the BM-00 tests start (Phase D S6, P4 section 7).

``python -I`` ignores every ``PYTHON*`` variable, including ``PYTHONPYCACHEPREFIX``, and a parent
whose prefix came from ``-X pycache_prefix`` may have no such variable to pass on at all. Either
way a child would write stdlib ``.pyc`` files next to the shared interpreter. So every child gets
the parent's own setting explicitly: ``-X pycache_prefix=<parent's sys.pycache_prefix>`` when the
parent has one and ``-B`` when the parent writes no bytecode. Nothing is hard-coded; the value is
read from the running parent.
"""

from __future__ import annotations

import sys


def child_python(*flags: str) -> list[str]:
    """``[sys.executable, *flags]`` plus the parent's bytecode settings (for example ``child_python("-I")``)."""
    args = [sys.executable, *flags]
    if sys.pycache_prefix:
        args += ["-X", f"pycache_prefix={sys.pycache_prefix}"]
    if sys.dont_write_bytecode:
        args.append("-B")
    return args
