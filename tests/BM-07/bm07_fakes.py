"""In-process fakes and builders for BM-07 unit and fixture tests.

A fake proves only the seam it exercises: what BM-07 asks the sandbox to do (staging, argv,
environment, phase names, timeouts) and how it reads the answers. Isolation, real file visibility
and credential exclusion inside a container are proven only by the DOCKER-profile tests.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import RequirementKind, SpecStatus
from ontral_boundary.contracts.ports import CollectedFile, CollectedFiles, ExecResult, RunHandle
from ontral_boundary.contracts.records import (
    BoundarySpec,
    ExpectedOutput,
    OracleSpec,
    Requirement,
    RewardSpec,
)
from ontral_boundary.oracle.service import PRECHECK_ARGV
from ontral_boundary.spec.model import ItemApproval, LoadedSpec, SpecStatusReport

RUN = RunHandle(run_id="run_bm07_fake_0001", project="bnd-fake", services=("main",))
CONTAINER_DEFAULTS: Mapping[str, str] = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/root",
}


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def cfile(path: str, data: bytes) -> CollectedFile:
    return CollectedFile(path=path, sha256=sha(data), size=len(data), data=data)


def collected(*files: tuple[str, bytes], truncated: bool = False) -> CollectedFiles:
    return CollectedFiles(files=tuple(cfile(p, d) for p, d in files), truncated=truncated)


def requirement(rid: str, oracle: OracleSpec | None = None) -> Requirement:
    return Requirement(id=rid, statement=f"{rid} holds", kind=RequirementKind.SUCCESS_CONDITION, oracle=oracle)


def command(path: str, timeout_s: int | None = None, kind: str = "command") -> OracleSpec:
    return OracleSpec.model_validate({"type": kind, "path": path, "timeout_s": timeout_s})


def reference(normalization: str, *expects: tuple[str, str]) -> OracleSpec:
    return OracleSpec.model_validate(
        {
            "type": "reference_output",
            "normalization": normalization,
            "expects": [ExpectedOutput(output_path=p, digest=d).model_dump() for p, d in expects],
        }
    )


def boundary_spec(*requirements: Requirement, threshold: str = "1") -> BoundarySpec:
    return BoundarySpec(
        schema_version="boundary.spec.v1",
        task="reservation-lab",
        reward=RewardSpec(pass_threshold=threshold),
        requirements=requirements,
    )


def loaded(spec: BoundarySpec) -> LoadedSpec:
    return LoadedSpec(
        spec=spec, spec_id="spec_00000000000bm007", path="boundary.spec.toml", file_digest=sha(b"spec"), referenced=()
    )


def status_report(status: SpecStatus, approved: Sequence[str], unapproved: Sequence[str] = ()) -> SpecStatusReport:
    """BM-03's public per-requirement approval record (``is_approved``)."""
    items = tuple(ItemApproval(i, "APPROVED") for i in approved) + tuple(
        ItemApproval(i, "UNAPPROVED") for i in unapproved
    )
    return SpecStatusReport(spec_id="spec_00000000000bm007", status=status, items=items, next_actions=())


@dataclass
class MemorySink:
    """``EvidenceSink``/``OutputSink`` stand-in: bytes by sha256 digest, with their kinds."""

    objects: dict[str, bytes] = field(default_factory=dict)
    kinds: dict[str, str] = field(default_factory=dict)

    def put(self, data: bytes, *, kind: str) -> str:
        digest = sha(data)
        self.objects[digest] = data
        self.kinds[digest] = kind
        return digest

    def get(self, digest: str) -> bytes | None:
        return self.objects.get(digest)


@dataclass(frozen=True)
class Exec:
    """What a faked oracle does: its exit code, stdout, and whether it outlived its timeout."""

    exit_code: int | None = 0
    stdout: bytes = b""
    timed_out: bool = False
    truncated: bool = False


Behaviour = Exec | Callable[[Mapping[str, str]], Exec]


@dataclass
class Call:
    op: str
    phase: str | None = None
    argv: tuple[str, ...] = ()
    env: dict[str, str] | None = None
    src: str | None = None
    dest: str | None = None
    timeout_s: float | None = None
    cancel: CancelToken | None = None


class FakeSandbox:
    """Records BM-05 calls and models the container's files (dest path -> bytes).

    ``scripts`` maps a staged oracle path to its behaviour. The staging pre-check answers from
    the modeled files, so a planted ``/boundary/oracle`` is visible to it. An exec of an
    unstaged oracle fails like a missing file (exit 127).
    """

    def __init__(
        self,
        sink: MemorySink,
        snapshot: Mapping[str, bytes],
        scripts: Mapping[str, Behaviour] | None = None,
        container: dict[str, bytes] | None = None,
    ) -> None:
        self.sink = sink
        self.snapshot = dict(snapshot)
        self.scripts = dict(scripts or {})
        self.container: dict[str, bytes] = dict(container or {})
        self.calls: list[Call] = []
        self.on_exec: Callable[[tuple[str, ...]], None] | None = None

    def _result(self, run_exec: Exec, stderr: bytes = b"") -> ExecResult:
        return ExecResult(
            exit_code=None if run_exec.timed_out else run_exec.exit_code,
            timed_out=run_exec.timed_out,
            stdout_digest=self.sink.put(run_exec.stdout, kind="stdout"),
            stderr_digest=self.sink.put(stderr, kind="stderr"),
            truncated=run_exec.truncated,
            duration_ms=1,
        )

    def exec_in(
        self,
        h: RunHandle,
        service: str,
        argv: Sequence[str],
        timeout_s: float,
        *,
        env: Mapping[str, str] | None = None,
        phase: str = "exec",
        cancel: CancelToken | None = None,
    ) -> ExecResult:
        self.calls.append(
            Call("exec", phase, tuple(argv), dict(env) if env is not None else None, timeout_s=timeout_s, cancel=cancel)
        )
        if self.on_exec is not None:
            self.on_exec(tuple(argv))
        if tuple(argv) == PRECHECK_ARGV:
            planted = any(p == "/boundary/oracle" or p.startswith("/boundary/oracle/") for p in self.container)
            return self._result(Exec(exit_code=1 if planted else 0))
        target = argv[-1]
        if target not in self.container:
            return self._result(Exec(exit_code=127), stderr=b"not found")
        behaviour = self.scripts.get(target, Exec())
        return self._result(behaviour(dict(env or {})) if callable(behaviour) else behaviour)

    def copy_in(self, h: RunHandle, service: str, src: str, dest: str) -> None:
        self.calls.append(Call("copy_in", src=src, dest=dest))
        self.container[dest] = self.snapshot[src]

    def staged(self) -> list[str]:
        return [c.dest for c in self.calls if c.op == "copy_in" and c.dest is not None]

    def oracle_execs(self) -> list[Call]:
        return [c for c in self.calls if c.op == "exec" and c.argv != PRECHECK_ARGV]


def environment_printer(env: Mapping[str, str]) -> Exec:
    """An oracle that prints its environment (container defaults plus what it was given)."""
    merged = {**CONTAINER_DEFAULTS, **env}
    return Exec(exit_code=0, stdout="".join(f"{k}={v}\n" for k, v in sorted(merged.items())).encode())
