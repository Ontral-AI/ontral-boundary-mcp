"""An in-process recorded fake of the docker CLI port for BM-05 unit tests.

:class:`RecordedCli` replays canned :class:`CliResult` values chosen by argument prefix and records
every call. The transcripts are **synthetic and recorded-shape**: they imitate what the docker CLI
prints, they are not output of a real engine, and version strings carry a ``-fake`` suffix so
nothing can mistake them for observed engine data. A fake proves command construction and error
handling only; it is never evidence of isolation, cleanup, limits or reachability.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import posixpath
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

from bm05_tars import GOOD_REWARD, member, tar

from ontral_boundary.contracts.engine import CancelToken

if TYPE_CHECKING:
    from bm05_fake_engine import FakeEngine

from ontral_boundary.execution.docker_cli import (
    MAX_STREAM_BYTES,
    CapturedStream,
    CliResult,
    Resolution,
    docker_executable,
    redact_argv,
)

FAKE_ENGINE_VERSION = "0.0.0-fake"
FAKE_COMPOSE_VERSION = "v2.29.0-fake"


def result(
    stdout: bytes | str = b"",
    stderr: bytes | str = b"",
    *,
    exit_code: int | None = 0,
    timed_out: bool = False,
    cancelled: bool = False,
    argv: Sequence[str] = (),
) -> CliResult:
    """A canned CLI result (timestamps are the replay time)."""
    out = stdout.encode() if isinstance(stdout, str) else stdout
    err = stderr.encode() if isinstance(stderr, str) else stderr
    now = datetime.now(UTC)
    return CliResult(
        argv_redacted=redact_argv(argv),
        exit_code=None if (timed_out or cancelled) else exit_code,
        timed_out=timed_out,
        cancelled=cancelled,
        stdout=CapturedStream.of(out[:MAX_STREAM_BYTES], len(out)),
        stderr=CapturedStream.of(err[:MAX_STREAM_BYTES], len(err)),
        started_at=now,
        ended_at=now,
        duration_ms=0,
    )


Responder = CliResult | BaseException | Callable[[tuple[str, ...]], CliResult]


@dataclass(frozen=True)
class Like:
    """A prefix element matching any argument that fully matches ``pattern`` (e.g. an engine-chosen ID)."""

    pattern: str

    def matches(self, value: str) -> bool:
        return re.fullmatch(self.pattern, value) is not None


ANY_ID = Like(r"[0-9a-f]{64}")
"""Any full container or network ID (the engine chooses them; Boundary targets containers by ID)."""


@dataclass
class Call:
    args: tuple[str, ...]
    timeout_s: float
    stdin: bytes | None
    stdout_cap: int
    cancelled_at_call: bool


@dataclass
class RecordedCli:
    """Replay responses by the longest matching argument prefix; unknown calls exit 125."""

    responses: dict[tuple[str | Like, ...], Responder] = field(default_factory=dict)
    calls: list[Call] = field(default_factory=list)

    def on(self, prefix: Sequence[str | Like], response: Responder) -> Self:
        self.responses[tuple(prefix)] = response
        return self

    def _lookup(self, values: tuple[str, ...]) -> Responder | None:
        """The response of the longest matching prefix (an exact prefix wins over a :class:`Like` one)."""
        for size in range(len(values), -1, -1):
            exact = self.responses.get(values[:size])
            if exact is not None:
                return exact
            for prefix, response in self.responses.items():
                if (
                    len(prefix) == size
                    and any(isinstance(p, Like) for p in prefix)
                    and all(
                        p.matches(v) if isinstance(p, Like) else p == v for p, v in zip(prefix, values, strict=False)
                    )
                ):
                    return response
        return None

    def run(
        self,
        args: Sequence[str],
        *,
        timeout_s: float,
        cancel: CancelToken | None = None,
        stdin: bytes | None = None,
        stdout_cap: int = MAX_STREAM_BYTES,
    ) -> CliResult:
        values = tuple(args)
        self.calls.append(Call(values, timeout_s, stdin, stdout_cap, bool(cancel and cancel.cancelled)))
        response = self._lookup(values)
        if response is None:
            return dataclasses.replace(self._fallback(values), argv_redacted=redact_argv(values))
        if isinstance(response, BaseException):
            raise response
        answer = response(values) if callable(response) else response
        return dataclasses.replace(answer, argv_redacted=redact_argv(values))

    def _fallback(self, values: tuple[str, ...]) -> CliResult:
        """The answer to a call no registered prefix matches (a stateful subclass overrides it)."""
        return result(stderr=f"fake docker: unknown command {values[:2]}", exit_code=125, argv=values)

    def commands(self) -> list[tuple[str, ...]]:
        return [c.args for c in self.calls]


def version_json(*, server: bool = True, os_name: str = "linux", engine: Any = FAKE_ENGINE_VERSION) -> str:
    data: dict[str, Any] = {"Client": {"Version": FAKE_ENGINE_VERSION, "Os": "windows"}, "Server": None}
    if server:
        data["Server"] = {"Version": engine, "Os": os_name, "Arch": "amd64"}
    return json.dumps(data)


def info_json(*, rootless: bool = False, runtimes: tuple[str, ...] = ("runc",), default: str = "runc") -> str:
    options = ["name=seccomp,profile=builtin"] + (["name=rootless"] if rootless else [])
    return json.dumps(
        {"SecurityOptions": options, "Runtimes": {name: {} for name in runtimes}, "DefaultRuntime": default}
    )


def healthy_cli(**info: Any) -> RecordedCli:
    """A recorded-shape fake whose daemon answers (synthetic transcripts, never a real engine)."""
    return (
        RecordedCli()
        .on(["version"], result(version_json()))
        .on(["info"], result(info_json(**info)))
        .on(["compose", "version"], result(json.dumps({"version": FAKE_COMPOSE_VERSION})))
    )


UNREACHABLE_STDERR = (
    "Cannot connect to the Docker daemon at npipe:////./pipe/docker_engine. Is the docker daemon running?"
)


def recorded_resolution() -> Resolution:
    """A resolution naming this interpreter as metadata only; a :class:`RecordedCli` never starts it."""
    return Resolution(docker_executable(sys.executable, origin="recorded fake (never started)"), None, "recorded fake")


def _write_iid(args: tuple[str, ...]) -> CliResult:
    iidfile = Path(args[args.index("--iidfile") + 1])
    iidfile.write_text("sha256:" + hashlib.sha256(args[-1].encode()).hexdigest(), encoding="ascii")
    return result(stderr="fake build: synthetic image ID", argv=args)


def _copy(args: tuple[str, ...]) -> CliResult:
    if args[1] == "-":
        return result(argv=args)
    path = args[1].partition(":")[2]
    return result(tar(member(posixpath.basename(path), GOOD_REWARD)), argv=args)


def fake_id(text: str) -> str:
    """A synthetic 64-hex identifier derived from ``text`` (container or image IDs in transcripts)."""
    return hashlib.sha256(text.encode()).hexdigest()


def compose_subcommand(args: Sequence[str]) -> tuple[str, ...]:
    """The part of a ``docker compose`` call after its global options (the last ``--file`` value)."""
    values = tuple(args)
    last = max(i for i, a in enumerate(values) if a == "--file")
    return values[last + 2 :]


def _compose(args: tuple[str, ...]) -> CliResult:
    sub = compose_subcommand(args)
    if sub[:1] == ("ps",):
        return result(fake_id(f"container:{sub[-1]}"), argv=args)
    return result(argv=args)


def _inspect(args: tuple[str, ...]) -> CliResult:
    if "{{.Image}}" in args:
        return result("sha256:" + fake_id(f"image:{args[-1]}"), argv=args)
    return result("true", argv=args)


def backend_cli(**info: Any) -> FakeEngine:
    """A stateful fake engine (:class:`bm05_fake_engine.FakeEngine`) answering every command DockerBackend sends.

    Its daemon answers like :func:`healthy_cli`; every resource lives in the engine's own object
    table, so creation, inspection and verified removal behave consistently. Tests still override
    single commands with :meth:`RecordedCli.on`.
    """
    from bm05_fake_engine import FakeEngine

    engine = FakeEngine()
    engine.responses.update(healthy_cli(**info).responses)
    return engine
