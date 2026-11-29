"""Measure BM-05's compose analysis on worst-case documents: CPU time in a pinned, untraced child (R5-1).

Usage: ``[python, -I, -X pycache_prefix=..., measure_compose.py, <tmpdir>, <mode>, <n>]``. It pins
itself to the logical processor it starts on, writes one compose file at
``<tmpdir>/snapshot/environment/docker-compose.yaml``, times ``analyse()`` with
``time.process_time`` and prints one JSON line. Test-only code; it starts nothing.

Modes: ``single`` (one plain scalar of ``n`` sexagesimal groups), ``many16`` (``n`` list entries of
exactly 16 groups, the most the bound allows), ``bigints`` (``n`` integers of 4,300 digits, the
most the int conversion allows), ``plain`` (one plain scalar of ``n`` letters).
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

BODY = "services:\n  main:\n    image: alpine:3.20\n"


def _pin() -> bool:
    if sys.platform == "win32":
        kernel32: Any = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        kernel32.GetCurrentProcessorNumber.restype = ctypes.c_ulong
        kernel32.SetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        cpu = int(kernel32.GetCurrentProcessorNumber())
        return bool(kernel32.SetProcessAffinityMask(kernel32.GetCurrentProcess(), 1 << cpu))
    elif sys.platform == "linux":
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
        return True
    else:
        return False


def _text(mode: str, n: int) -> str:
    if mode == "single":
        return "x-s: 1" + ":1" * (n - 1) + "\n" + BODY
    if mode == "many16":
        return "x-l:\n" + ("  - 59" + ":59" * 15 + "\n") * n + BODY
    if mode == "bigints":
        return "x-l:\n" + ("  - 1" + "0" * 4299 + "\n") * n + BODY
    if mode == "plain":
        return "x-s: " + "a" * n + "\n" + BODY
    raise SystemExit(f"unknown mode {mode}")


def main(tmp: Path, mode: str, n: int) -> int:
    pinned = _pin()
    env = tmp / "snapshot" / "environment"
    env.mkdir(parents=True, exist_ok=True)
    text = _text(mode, n)
    (env / "docker-compose.yaml").write_text(text, encoding="utf-8", newline="\n")
    from ontral_boundary.contracts.errors import BoundaryError
    from ontral_boundary.execution.compose_override import analyse

    record: dict[str, object] = {
        "mode": mode,
        "n": n,
        "bytes": len(text.encode("utf-8")),
        "pinned": pinned,
        "traced": sys.gettrace() is not None,
        "python": sys.version.split()[0],
    }
    start = time.process_time()
    try:
        analyse(tmp / "snapshot", "environment/docker-compose.yaml", ("main",))
        record["outcome"] = "accepted"
    except BoundaryError as exc:
        record["outcome"] = f"{exc.code.value}: {exc.detail[:120]}"
    record["cpu_s"] = round(time.process_time() - start, 3)
    sys.stdout.write(json.dumps(record) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])))
