"""A process-launch spy for EXEC-NOHOSTCODE-001.

Two independent instruments, both active only inside :func:`spying`:

* a PEP 578 audit hook (``sys.addaudithook``) recording every ``subprocess.Popen``, ``os.system``,
  ``os.exec``, ``os.spawn``, ``os.posix_spawn`` and ``os.startfile`` event, whichever API raised it;
* wrappers around ``subprocess.Popen`` (to record the ``shell`` argument, which the audit event
  does not carry), ``os.system``, ``os.popen``, every ``os.exec*``/``os.spawn*`` function,
  ``os.startfile`` and the ``asyncio`` subprocess functions. The ``os.*`` wrappers refuse to run.

An audit hook cannot be removed once installed, so it is installed once per process and records
only while a spy is active.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest

_EVENTS = frozenset({"subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.startfile"})
_ACTIVE: list[SpyLog] = []
_STATE = {"hooked": False}


@dataclass
class SpyLog:
    """Everything a spied block tried to launch."""

    audit: list[tuple[str, tuple[Any, ...]]] = field(default_factory=list)
    popen: list[dict[str, Any]] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)

    def launches(self) -> list[Any]:
        """The ``args`` of every ``subprocess.Popen`` audit event (a command-line string on Windows)."""
        return [args[1] for event, args in self.audit if event == "subprocess.Popen"]

    def to_json(self) -> dict[str, Any]:
        return {
            "audit_events": [[event, [str(a)[:300] for a in args[:2]]] for event, args in self.audit],
            "popen_calls": [
                {k: (v if isinstance(v, bool) else str(v)[:300]) for k, v in c.items()} for c in self.popen
            ],
            "refused_calls": self.refused,
        }


def _hook(event: str, args: tuple[Any, ...]) -> None:
    if _ACTIVE and event in _EVENTS:
        _ACTIVE[-1].audit.append((event, args))


def _install_hook() -> None:
    if not _STATE["hooked"]:
        sys.addaudithook(_hook)
        _STATE["hooked"] = True


@contextlib.contextmanager
def spying(monkeypatch: pytest.MonkeyPatch) -> Iterator[SpyLog]:
    """Record every process launch attempted inside the block (see the module docstring)."""
    _install_hook()
    log = SpyLog()
    real_popen = subprocess.Popen

    class RecordingPopen(real_popen):  # type: ignore[misc,valid-type]
        def __init__(self, args: Any, *rest: Any, **kwargs: Any) -> None:
            log.popen.append(
                {
                    "args": args,
                    "shell": bool(kwargs.get("shell", False)),
                    "executable": kwargs.get("executable"),
                    "cwd": kwargs.get("cwd"),
                }
            )
            super().__init__(args, *rest, **kwargs)

    def refusing(name: str) -> Any:
        def _refuse(*_: Any, **__: Any) -> Any:
            log.refused.append(name)
            raise AssertionError(f"{name} must never be called by BM-05")

        return _refuse

    monkeypatch.setattr(subprocess, "Popen", RecordingPopen)
    for name in ("system", "popen", "startfile", "posix_spawn", "posix_spawnp"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, refusing(f"os.{name}"))
    for name in dir(os):
        if name.startswith(("exec", "spawn")) and callable(getattr(os, name)):
            monkeypatch.setattr(os, name, refusing(f"os.{name}"))
    for name in ("create_subprocess_exec", "create_subprocess_shell"):
        monkeypatch.setattr(asyncio, name, refusing(f"asyncio.{name}"))
    _ACTIVE.append(log)
    try:
        yield log
    finally:
        _ACTIVE.remove(log)
