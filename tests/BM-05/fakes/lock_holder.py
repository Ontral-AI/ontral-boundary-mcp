"""E-R2 liveness child: takes one Boundary instance lock, says so, then sleeps. Test-only code.

Started as ``[python, -I, -X pycache_prefix=..., lock_holder.py, <lock path>]``. It acquires the
lock with :class:`ontral_boundary.execution.ownership.InstanceLock` (the backend's own code),
prints ``LOCKED`` and sleeps until the test kills it, so the test can show that a live process's
lock is never taken and a killed process's lock is released by the OS. It starts nothing.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

from ontral_boundary.execution.ownership import InstanceLock


def main(path: str) -> int:
    lock = InstanceLock(Path(path))
    if not lock.try_acquire():
        sys.stdout.write("BUSY\n")
        return 1
    sys.stdout.write("LOCKED\n")
    sys.stdout.flush()
    time.sleep(120)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
