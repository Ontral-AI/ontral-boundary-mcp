"""Conformance kit: a reusable self-test that any adapter runs against its own fixtures.

Usage in a third-party adapter's test suite (pytest)::

    from ontral_boundary.adapters import conformance_kit as kit

    def test_my_adapter_conforms(fixture_roots):
        fixtures = [kit.KitFixture("task", fixture_roots.task),
                    kit.KitFixture("not-mine", fixture_roots.other, expect="not_detected")]
        kit.assert_conformant(MyAdapter(), fixtures)

:func:`run` returns a :class:`KitReport`; :func:`assert_conformant` raises ``AssertionError``
with the rendered report when any check fails. The checks:

* **no execution**: ``detect``, ``describe`` and ``plan`` run inside :class:`ExecutionSpy`.
  It records, and blocks, every attempt to start a process (``subprocess``, ``os.system``,
  ``os.exec*``, ``os.spawn*``, ``os.posix_spawn*``, ``os.fork``, ``os.startfile`` and
  ``_winapi.CreateProcess``), to connect, bind or send on a socket, or to resolve a host name.
  The record is checked even when the adapter swallows the exception.
* **refusal**: a fixture the adapter must not recognize is not detected, and ``describe`` raises
  UNSUPPORTED_ENVIRONMENT instead of returning a partial description.
* **determinism**: ``describe`` twice on the same tree gives the same description.
* **unknowns reported**: every expected known-unknown fragment appears.
* **truthful capabilities**: ``supports_reference_solution`` / ``supports_nop_control`` are True
  exactly when those plans succeed. ``supports_fresh_reset`` is refused when two runs' plans pin
  a container or project name (or call a container CLI). ``supports_hidden_oracle`` is refused
  when the verification phase's copies are also copied in during the agent phase.
* **plans**: every argv element is a string without NUL, no phase runs a shell with a command
  string, no argv starts a container CLI, copy sources are relative and stay inside the task,
  and destinations are absolute container paths.
* **reward**: for an adapter that also parses rewards, missing, empty and garbage reward files
  are UNKNOWN, never ``"0"``.
"""

from __future__ import annotations

import hashlib
import importlib
import os
import posixpath
import socket
import subprocess
import sys
from collections.abc import Callable, Iterator, Sequence
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any, Literal

from ontral_boundary.contracts.enums import Phase, RewardStatus, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import (
    AdapterCapabilities,
    AdapterDescription,
    CollectedFile,
    CollectedFiles,
    DetectResult,
    EnvironmentAdapter,
    FileEntry,
    PlanOptions,
    RunPlan,
)
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.walk import bounded_walk

from .base import masked, masked_display

SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash", "fish", "cmd", "cmd.exe", "powershell", "pwsh"})
CONTAINER_CLIS = frozenset({"docker", "podman", "nerdctl", "kubectl", "docker-compose", "ctr", "crictl"})
PINNED_NAME_KEYS = frozenset({"container_name", "container", "project", "project_name", "compose_project"})
_SPAWN_NAMES = (
    "system",
    "popen",
    "execv",
    "execve",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execvp",
    "execvpe",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "posix_spawn",
    "posix_spawnp",
    "fork",
    "forkpty",
    "startfile",
)
_SOCKET_METHODS = ("connect", "connect_ex", "bind", "sendto", "sendmsg")
_RESOLVERS = ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr", "create_connection")


class ExecutionAttemptedError(RuntimeError):
    """Raised by :class:`ExecutionSpy` in place of a process start or network operation."""


class ExecutionSpy(AbstractContextManager["ExecutionSpy"]):
    """Context manager that records and blocks process creation and network I/O.

    ``calls`` lists ``"<target>: <first argument>"`` for every attempt, in order. Everything is
    restored on exit. A spy is not re-entrant, and it is not a security sandbox: it proves the
    absence of the ordinary entry points that untrusted-content handling must never reach.
    """

    def __init__(self) -> None:
        self.calls: list[str] = []
        self._saved: list[tuple[object, str, object]] = []

    def __enter__(self) -> ExecutionSpy:
        self._patch(subprocess.Popen, "__init__", "subprocess.Popen")
        for name in _SPAWN_NAMES:
            if hasattr(os, name):
                self._patch(os, name, f"os.{name}")
        for name in _SOCKET_METHODS:
            if hasattr(socket.socket, name):  # sendmsg does not exist on Windows
                self._patch(socket.socket, name, f"socket.socket.{name}")
        for name in _RESOLVERS:
            self._patch(socket, name, f"socket.{name}")
        if sys.platform == "win32":
            winapi = importlib.import_module("_winapi")
            self._patch(winapi, "CreateProcess", "_winapi.CreateProcess")
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        while self._saved:
            owner, name, original = self._saved.pop()
            setattr(owner, name, original)

    def _patch(self, owner: object, name: str, label: str) -> None:
        original = getattr(owner, name)
        self._saved.append((owner, name, original))
        calls = self.calls

        def blocked(*args: Any, **kwargs: Any) -> Any:
            first = (
                args[1]
                if label.startswith(("subprocess.Popen", "socket.socket")) and len(args) > 1
                else (args[0] if args else "")
            )
            calls.append(f"{label}: {masked_display(str(first), 120)}")
            raise ExecutionAttemptedError(f"{label} is not allowed during static inspection")

        setattr(owner, name, blocked)


@contextmanager
def _spied() -> Iterator[ExecutionSpy]:
    with ExecutionSpy() as spy:
        yield spy


@dataclass(frozen=True, slots=True)
class KitFixture:
    """One fixture tree for the kit.

    ``expect`` is what the adapter must report: a ``task``, a ``dataset`` or ``not_detected``.
    ``walk`` defaults to BM-01's ``bounded_walk`` of ``root``. ``expected_unknowns`` are text
    fragments that must appear in ``known_unknowns``. ``plan_kinds`` are planned (in addition
    to the capability checks) and must succeed.
    """

    name: str
    root: SafePath
    expect: Literal["task", "dataset", "not_detected"] = "task"
    walk: tuple[FileEntry, ...] | None = None
    expected_unknowns: tuple[str, ...] = ()
    plan_kinds: tuple[RunKind, ...] = ()


@dataclass(frozen=True, slots=True)
class KitCheck:
    name: str
    fixture: str
    passed: bool
    message: str


@dataclass(frozen=True, slots=True)
class KitReport:
    adapter: str
    checks: tuple[KitCheck, ...]

    @property
    def passed(self) -> bool:
        """True when there is at least one check and every check passed."""
        return bool(self.checks) and all(c.passed for c in self.checks)

    def failures(self) -> tuple[KitCheck, ...]:
        return tuple(c for c in self.checks if not c.passed)

    def render(self) -> str:
        """One line per check: ``PASS|FAIL <check> [<fixture>] <message>``."""
        lines = [f"conformance kit for adapter {self.adapter!r}: {'PASS' if self.passed else 'FAIL'}"]
        lines.extend(f"{'PASS' if c.passed else 'FAIL'} {c.name} [{c.fixture}] {c.message}" for c in self.checks)
        return "\n".join(lines)


@dataclass(slots=True)
class _Run:
    adapter: EnvironmentAdapter
    checks: list[KitCheck] = field(default_factory=list)

    def check(self, name: str, fixture: str, passed: bool, message: str) -> None:
        self.checks.append(KitCheck(name, fixture, passed, message))

    def call(self, name: str, fixture: str, func: Callable[[], Any]) -> tuple[Any, BaseException | None]:
        """Call ``func`` under the spy; record ``<name>.no_execution``; return (result, error)."""
        result: Any = None
        error: BaseException | None = None
        with _spied() as spy:
            try:
                result = func()
            except Exception as exc:  # noqa: BLE001 - the kit reports, it does not crash
                error = exc
        self.check(
            f"{name}.no_execution",
            fixture,
            not spy.calls,
            "no process or network call" if not spy.calls else "attempted: " + masked("; ".join(spy.calls[:5])),
        )
        return result, error


def run(adapter: EnvironmentAdapter, fixtures: Sequence[KitFixture]) -> KitReport:
    """Run every check against ``adapter`` and ``fixtures`` (see the module docstring)."""
    state = _Run(adapter)
    name = getattr(adapter, "name", "?")
    candidate: object = adapter
    state.check(
        "protocol",
        "-",
        isinstance(candidate, EnvironmentAdapter)
        and isinstance(name, str)
        and bool(name)
        and isinstance(getattr(adapter, "version", None), str),
        "implements EnvironmentAdapter with a name and a version",
    )
    for fixture in fixtures:
        _check_fixture(state, fixture)
    return KitReport(adapter=str(name), checks=tuple(state.checks))


def assert_conformant(adapter: EnvironmentAdapter, fixtures: Sequence[KitFixture]) -> KitReport:
    """:func:`run`, raising ``AssertionError`` with the rendered report on any failure."""
    report = run(adapter, fixtures)
    if not report.passed:
        raise AssertionError(report.render())
    return report


def _walk(fixture: KitFixture) -> tuple[FileEntry, ...]:
    if fixture.walk is not None:
        return fixture.walk
    return tuple(e.as_port_entry() for e in bounded_walk(fixture.root))


def _check_fixture(state: _Run, fixture: KitFixture) -> None:
    adapter, label = state.adapter, fixture.name
    walk = _walk(fixture)
    detected, error = state.call("detect", label, lambda: adapter.detect(fixture.root))
    if error is not None or not isinstance(detected, DetectResult):
        state.check(
            "detect.result", label, False, f"detect failed: {type(error).__name__ if error else 'no DetectResult'}"
        )
        return
    if fixture.expect == "not_detected":
        state.check(
            "detect.result",
            label,
            not detected.detected,
            "not detected" if not detected.detected else "detected a directory it must refuse",
        )
        _, error = state.call("describe", label, lambda: adapter.describe(fixture.root, walk))
        refused = isinstance(error, BoundaryError) and error.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
        state.check(
            "describe.refuses",
            label,
            refused,
            "describe raised UNSUPPORTED_ENVIRONMENT"
            if refused
            else "describe did not refuse with UNSUPPORTED_ENVIRONMENT (a partial description must never be returned)",
        )
        return
    ok = detected.detected and detected.adapter == adapter.name and detected.layout == fixture.expect
    state.check(
        "detect.result",
        label,
        ok,
        f"detected as {detected.layout}"
        if ok
        else f"expected a detected {fixture.expect}, got detected={detected.detected} layout={detected.layout}",
    )
    desc, error = state.call("describe", label, lambda: adapter.describe(fixture.root, walk))
    if error is not None or not isinstance(desc, AdapterDescription):
        state.check(
            "describe.result", label, False, f"describe failed: {type(error).__name__ if error else 'wrong type'}"
        )
        return
    again, _ = state.call("describe", label, lambda: adapter.describe(fixture.root, walk))
    same = isinstance(again, AdapterDescription) and again.model_dump(mode="json") == desc.model_dump(mode="json")
    state.check("describe.deterministic", label, same, "two describes agree" if same else "two describes differ")
    state.check(
        "describe.result",
        label,
        desc.adapter == adapter.name and desc.adapter_version == adapter.version,
        "description names the adapter and its version",
    )
    missing = [u for u in fixture.expected_unknowns if not any(u in k for k in desc.known_unknowns)]
    state.check(
        "unknowns.reported",
        label,
        not missing,
        "expected known unknowns reported" if not missing else f"missing known unknowns: {missing}",
    )
    caps, error = state.call("capabilities", label, lambda: adapter.capabilities(desc))
    if error is not None or not isinstance(caps, AdapterCapabilities):
        state.check("capabilities.type", label, False, "capabilities() must return AdapterCapabilities")
        return
    if fixture.expect == "task":
        _check_capabilities(state, label, desc, caps)
    for kind in fixture.plan_kinds:
        plan, error = state.call("plan", label, lambda kind=kind: adapter.plan(desc, kind, PlanOptions()))  # type: ignore[misc]
        state.check(
            f"plan.{kind.value}",
            label,
            isinstance(plan, RunPlan),
            "planned"
            if isinstance(plan, RunPlan)
            else f"plan failed: {type(error).__name__ if error else 'wrong type'}",
        )
        if isinstance(plan, RunPlan):
            _check_plan(state, label, plan)
    _check_reward(state, label, desc)


def _plan(state: _Run, label: str, desc: AdapterDescription, kind: RunKind, seed: int = 1) -> RunPlan | BaseException:
    plan, error = state.call("plan", label, lambda: state.adapter.plan(desc, kind, PlanOptions(seed=seed)))
    if isinstance(plan, RunPlan):
        return plan
    return error if error is not None else TypeError("plan returned no RunPlan")


def _check_capabilities(state: _Run, label: str, desc: AdapterDescription, caps: AdapterCapabilities) -> None:
    reference = _plan(state, label, desc, RunKind.REFERENCE)
    has_agent = isinstance(reference, RunPlan) and any(p.name.split(".")[0] == "agent" for p in reference.phases)
    state.check(
        "capabilities.reference_solution",
        label,
        caps.supports_reference_solution == has_agent,
        f"supports_reference_solution={caps.supports_reference_solution} and a reference plan "
        f"{'with' if has_agent else 'without'} an agent phase",
    )
    nop = _plan(state, label, desc, RunKind.NOP)
    nop_ok = isinstance(nop, RunPlan) and not any(p.name.split(".")[0] == "agent" for p in nop.phases)
    state.check(
        "capabilities.nop_control",
        label,
        caps.supports_nop_control == nop_ok,
        f"supports_nop_control={caps.supports_nop_control}; the nop plan "
        + ("exists and has no agent phase" if nop_ok else "is refused or has an agent phase"),
    )
    for plan in (p for p in (reference, nop) if isinstance(p, RunPlan)):
        _check_plan(state, label, plan)
    if caps.supports_fresh_reset:
        first = _plan(state, label, desc, RunKind.NOP, seed=1)
        second = _plan(state, label, desc, RunKind.NOP, seed=2)
        if isinstance(first, RunPlan) and isinstance(second, RunPlan):
            pinned = _pinned_names(first) & _pinned_names(second)
            state.check(
                "capabilities.fresh_reset",
                label,
                not pinned,
                "two runs' plans share no container or project name"
                if not pinned
                else "supports_fresh_reset is claimed but plans for two runs reuse the container name(s) "
                f"{sorted(pinned)}",
            )
        else:
            state.check(
                "capabilities.fresh_reset", label, False, "supports_fresh_reset is claimed but nop cannot be planned"
            )
    if caps.supports_hidden_oracle and isinstance(nop, RunPlan) and isinstance(reference, RunPlan):
        leaked = _verify_copies(nop) & _agent_copies(reference)
        state.check(
            "capabilities.hidden_oracle",
            label,
            not leaked,
            "verification files enter only the verification phase"
            if not leaked
            else f"verification copies also enter the agent phase: {sorted(leaked)}",
        )


def _pinned_names(plan: RunPlan) -> set[str]:
    names: set[str] = set()

    def visit(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if key in PINNED_NAME_KEYS and isinstance(item, str) and item:
                    names.add(item)
                visit(item)
        elif isinstance(value, list):
            for item in value:
                visit(item)

    visit(plan.model_dump(mode="json"))
    for phase in plan.phases:
        argv = list(phase.argv)
        if argv and posixpath.basename(argv[0]) in CONTAINER_CLIS:
            names.update(a for a in argv[1:] if not a.startswith("-"))
    return names


def _agent_copies(plan: RunPlan) -> set[str]:
    return {c.src for p in plan.phases if p.name.split(".")[0] == "agent" for c in p.copy_in}


def _verify_copies(plan: RunPlan) -> set[str]:
    return {c.src for p in plan.phases if p.name.split(".")[0] == "verify" for c in p.copy_in}


def _check_plan(state: _Run, label: str, plan: RunPlan) -> None:
    problems: list[str] = []
    for phase in plan.phases:
        raw: list[object] = list(phase.argv)
        argv = [a for a in raw if isinstance(a, str) and "\x00" not in a]
        if not raw or len(argv) != len(raw):
            problems.append(f"{phase.name}: argv elements must be non-empty strings without NUL")
            continue
        program = posixpath.basename(argv[0].replace("\\", "/")).lower()
        if program in SHELLS and any(a in ("-c", "/c", "-command", "-Command") for a in argv[1:]):
            problems.append(f"{phase.name}: runs a shell with a command string")
        if program in CONTAINER_CLIS:
            problems.append(f"{phase.name}: calls a container CLI ({program}); only the backend does that")
        if phase.name.split(".")[0] not in ("agent", "verify"):
            problems.append(f"{phase.name}: phase names start with agent or verify")
        for copy in phase.copy_in:
            src = copy.src.replace("\\", "/")
            if src.startswith("/") or posixpath.normpath(src).startswith("..") or ":" in src.split("/")[0]:
                problems.append(f"{phase.name}: copy source {copy.src!r} is not inside the task")
            if not copy.dest.startswith("/"):
                problems.append(f"{phase.name}: copy destination {copy.dest!r} is not an absolute container path")
    state.check(
        f"plan.{plan.kind.value}.shape",
        label,
        not problems,
        "argv and copy specs are well formed" if not problems else masked("; ".join(problems[:5])),
    )


def _check_reward(state: _Run, label: str, desc: AdapterDescription) -> None:
    parse = getattr(state.adapter, "parse", None)
    collect = getattr(state.adapter, "collect_paths", None)
    if not callable(parse) or not callable(collect):
        return
    paths: list[str] = list(collect(desc, Phase.VERIFY))
    samples: list[tuple[str, CollectedFiles]] = [("no files", CollectedFiles())]
    for path in paths:
        for data_label, data in (("empty", b""), ("garbage", b"\x00not a reward\x00")):
            file = CollectedFile(
                path=path, sha256="sha256:" + hashlib.sha256(data).hexdigest(), size=len(data), data=data
            )
            samples.append((f"{data_label} {path}", CollectedFiles(files=(file,))))
    bad: list[str] = []
    for sample_label, files in samples:
        observation, error = state.call("reward.parse", label, lambda files=files: parse(files, None))  # type: ignore[misc]
        status = getattr(observation, "status", None)
        value = getattr(observation, "value", None)
        if error is not None or status is not RewardStatus.UNKNOWN or value is not None:
            bad.append(f"{sample_label}: {status} {value!r}")
    state.check(
        "reward.never_zero",
        label,
        not bad,
        "missing, empty and garbage rewards are UNKNOWN" if not bad else masked("; ".join(bad[:5])),
    )


__all__ = [
    "CONTAINER_CLIS",
    "PINNED_NAME_KEYS",
    "SHELLS",
    "ExecutionAttemptedError",
    "ExecutionSpy",
    "KitCheck",
    "KitFixture",
    "KitReport",
    "assert_conformant",
    "run",
]
