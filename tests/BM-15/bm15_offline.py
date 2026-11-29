"""CLI-OFFLINE-001 evidence helpers: what BM-05 wrote and logged for each build, and the checks on it.

:func:`recording` observes, without changing anything, the two records BM-05 itself produces for a
build:

* every compose override it renders (``execution.run.render_override``, wrapped and called through
  unchanged), which is the file Docker Compose is given (``build.network: none`` offline);
* every ``exec.build`` event it logs on ``ontral_boundary.execution`` (``offline=``, ``exit_code=``).

:func:`build_offline_problems` then checks each receipt phase *named* ``build`` (compose builds run as
``docker compose ... build``, single-container builds as ``docker build``) against those records and
returns every reason a build is not proven offline. No phase at all is a problem, never a pass.

:class:`EventStream` is a live ``docker events`` subscription. :func:`image_events` keeps the image
events reported at or after ``t0``, and :func:`pulls` picks the pulls among them (CLI-OFFLINE-001's
daemon-side evidence).

The child-process driver of the DOCKER test imports this module by path, so it uses the same code.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import logging
import subprocess
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

EXECUTION_LOGGER = "ontral_boundary.execution"


@dataclass
class BuildRecord:
    """Overrides BM-05 rendered (``project_name``, ``offline``, ``text``) and its ``exec.build`` events."""

    overrides: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {"overrides": list(self.overrides), "build_events": list(self.events)}


class _Capture(logging.Handler):
    def __init__(self, record: BuildRecord) -> None:
        super().__init__(logging.INFO)
        self._record = record

    def emit(self, rec: logging.LogRecord) -> None:
        if getattr(rec, "boundary_event", None) == "exec.build":
            fields = getattr(rec, "boundary_fields", None)
            self._record.events.append(dict(fields) if isinstance(fields, dict) else {})


@contextlib.contextmanager
def recording() -> Iterator[BuildRecord]:
    """Record BM-05's compose overrides and ``exec.build`` events for the duration of the block."""
    import ontral_boundary.execution.run as run_module

    record = BuildRecord()
    original = run_module.render_override  # type: ignore[attr-defined]

    def observed(project: Any, **kwargs: Any) -> str:
        text: str = original(project, **kwargs)
        record.overrides.append(
            {"project_name": kwargs.get("project_name"), "offline": kwargs.get("offline"), "text": text}
        )
        return text

    logger = logging.getLogger(EXECUTION_LOGGER)
    handler = _Capture(record)
    level = logger.level
    run_module.render_override = observed  # type: ignore[attr-defined]
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    try:
        yield record
    finally:
        run_module.render_override = original  # type: ignore[attr-defined]
        logger.removeHandler(handler)
        logger.setLevel(level)


def _compose_problems(project: str | None, overrides: Sequence[dict[str, Any]]) -> list[str]:
    import yaml

    if not overrides:
        return [f"compose build of {project}: BM-05 rendered no override for this project"]
    problems: list[str] = []
    for override in overrides:
        document = yaml.safe_load(str(override.get("text") or "")) or {}
        services = document.get("services") if isinstance(document, dict) else None
        built = {
            str(name): body.get("build")
            for name, body in (services or {}).items()
            if isinstance(body, dict) and "build" in body
        }
        if not built:
            problems.append(f"compose build of {project}: the override builds no service")
        for name, build in built.items():
            network = build.get("network") if isinstance(build, dict) else None
            if network != "none":
                problems.append(f"compose build of {project}: service {name} builds with network {network!r}")
    return problems


def build_offline_problems(receipts: Sequence[Any], record: BuildRecord) -> tuple[list[dict[str, Any]], list[str]]:
    """``(checked build phases, problems)``: every reason a build of the audit is not proven offline."""
    phases = [(receipt, phase) for receipt in receipts for phase in receipt.phases if phase.name == "build"]
    problems: list[str] = []
    if not phases:
        problems.append("no receipt phase is named 'build': nothing shows how the images were built")
    by_project: dict[str | None, list[dict[str, Any]]] = {}
    for override in record.overrides:
        by_project.setdefault(override.get("project_name"), []).append(override)
    checked: list[dict[str, Any]] = []
    for receipt, phase in phases:
        argv = [str(a) for a in phase.argv_redacted]
        entry: dict[str, Any] = {"receipt": str(getattr(receipt, "receipt_id", "")), "argv": argv}
        if argv[:1] == ["compose"]:
            project = argv[argv.index("--project-name") + 1] if "--project-name" in argv[:-1] else None
            entry["project"] = project
            problems += _compose_problems(project, by_project.get(project, []))
        elif argv[:1] == ["build"]:
            pairs = list(itertools.pairwise(argv))
            if ("--network", "none") not in pairs and "--network=none" not in argv:
                problems.append(f"docker build without --network none: {argv[:6]}")
        else:
            problems.append(f"a build phase with an unrecognized command: {argv[:3]}")
        checked.append(entry)
    if len(record.events) < len(phases):
        problems.append(f"{len(phases)} build phases but {len(record.events)} exec.build events")
    for event in record.events:
        if event.get("offline") is not True:
            problems.append(f"exec.build {event.get('run_id')}: offline={event.get('offline')!r}")
        if event.get("exit_code") != 0:
            problems.append(f"exec.build {event.get('run_id')}: exit code {event.get('exit_code')!r}")
    return checked, problems


def since_argument(t0_ns: int) -> str:
    """``docker events --since`` value for ``t0_ns`` (Unix seconds with nanoseconds, never rounded down)."""
    return f"{t0_ns // 1_000_000_000}.{t0_ns % 1_000_000_000:09d}"


def events_argv(docker: Sequence[str], t0_ns: int) -> list[str]:
    """A streaming subscription to the daemon's image events from ``t0_ns`` (no ``--until``).

    ``docker`` is BM-05's validated argv prefix (``DockerExecutable.prefix``), never a display string.
    """
    return [*docker, "events", "--since", since_argument(t0_ns), "--filter", "type=image", "--format", "{{json .}}"]


def image_events(lines: Iterable[str], t0_ns: int) -> tuple[list[dict[str, Any]], int]:
    """``(events at or after t0_ns, malformed lines)``: an event before ``t0`` (the setup's pulls) is dropped."""
    kept: list[dict[str, Any]] = []
    malformed = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            stamp = int(event["timeNano"])
        except (ValueError, KeyError, TypeError):
            malformed += 1
            continue
        if isinstance(event, dict) and stamp >= t0_ns:
            kept.append(event)
    return kept, malformed


def pulls(events: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The image ``pull`` events (``Action``, or the legacy ``status`` field)."""
    return [e for e in events if str(e.get("Action") or e.get("status") or "").split(":", 1)[0] == "pull"]


class EventStream:
    """A live ``docker events`` subscription written to ``path`` (a file, so no pipe can fill up).

    ``start`` before the window opens, ``stop`` after it closes. ``stop`` waits until the stream has
    been quiet for ``quiet_s`` (at most ``settle_s``), so events the daemon reports just after the
    window still arrive, then ends the subscription. ``alive_at_stop`` is False when the subscription
    ended on its own: it did not observe the whole window.
    """

    def __init__(self, argv: Sequence[str], env: Mapping[str, str] | None, path: Path) -> None:
        self.argv = list(argv)
        self.env = dict(env) if env is not None else None
        self.path = path
        self.alive_at_stop = False
        self.exit_code: int | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._out: IO[bytes] | None = None

    def start(self) -> None:
        self._out = self.path.open("wb")
        self._proc = subprocess.Popen(self.argv, stdout=self._out, stderr=subprocess.DEVNULL, env=self.env)

    def running(self) -> bool:
        """True while the subscription's process has not exited."""
        return self._proc is not None and self._proc.poll() is None

    def stop(self, *, quiet_s: float = 2.0, settle_s: float = 20.0) -> list[str]:
        assert self._proc is not None
        assert self._out is not None
        deadline = time.monotonic() + settle_s
        size, quiet_since = -1, time.monotonic()
        while time.monotonic() < deadline and self._proc.poll() is None:
            now_size = self.path.stat().st_size
            if now_size != size:
                size, quiet_since = now_size, time.monotonic()
            elif time.monotonic() - quiet_since >= quiet_s:
                break
            time.sleep(0.2)
        self.alive_at_stop = self._proc.poll() is None
        if self.alive_at_stop:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=10)
        self.exit_code = self._proc.returncode
        self._out.close()
        return self.path.read_text(encoding="utf-8", errors="replace").splitlines()


__all__ = [
    "BuildRecord",
    "EventStream",
    "build_offline_problems",
    "events_argv",
    "image_events",
    "pulls",
    "recording",
    "since_argument",
]
