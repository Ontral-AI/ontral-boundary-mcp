"""Helpers for BM-09 DOCKER-profile tests: a real, owner-authorised BM-05 backend under a BM-09 target.

Nothing here runs at import time, and nothing starts Docker unless a test enters
:func:`docker_audit`. The ``conftest.py`` guard lets such a test run only with
``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` and a resolved, non-shell docker executable.

* The backend is opened the way BM-07's ``open_engine`` opens it: BM-05's own resolution on this
  process's PATH, BM-05's sanitized environment and a credential-free ``DOCKER_CONFIG`` under the
  test's work directory. An authorised engine that turns out to be unusable fails the test; it is
  never skipped. The backend is closed the way BM-07's ``close_engine`` closes it: ``end_audit``
  for the audit, then a sweep of everything carrying this test's owner label.
* :func:`prepare_env` copies a task directory into ``tmp_path`` unchanged and refuses (``ValueError``)
  a Dockerfile naming any base image other than :data:`SERVED_BASE`, the pin the CI docker job
  pulls, so a run never depends on a pull the job did not provision. BM-17 re-pinned every
  ``benchmarks/`` tree to that pin (OCR-BM09-6), so the earlier rewrite of the unserved pack pin
  (:data:`UNSERVED_BASE`) is gone; that pin is now refused like any other.
* :func:`grader_reads` lists the grader's statically read paths with BM-06's ``gather`` (no store),
  which is what BM-06 puts in ``manifest.grader.reads_paths`` for the touch and final-state
  operators.

The step context is ``bm09_fakes.FakeContext`` (one per backend and test): its audit ID is a
valid ``aud_`` handle, its run IDs are ``run_bm09.test.N`` and its budget ledger is BM-08's real
``BudgetLedger``. Run records are read back from the output sink by the digests the run driver
records in the step timeline.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import pytest
from bm09_fakes import LIMITS, Approval, FakeContext, Snap, load_spec, manifest_for

from ontral_boundary.adapters.harbor import HarborAdapter, HarborReward
from ontral_boundary.contracts.enums import AuditMode
from ontral_boundary.contracts.ports import AdapterDescription, StrategyOutput
from ontral_boundary.contracts.records import ExecutionReceipt, RecipeStep
from ontral_boundary.execution.build import base_images
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.docker_cli import DockerCli, resolve_docker, sanitized_environment
from ontral_boundary.execution.plan import LABEL_OWNER
from ontral_boundary.execution.receipts import MemoryOutputSink
from ontral_boundary.execution.run import DockerBackend
from ontral_boundary.inspection.facts import gather
from ontral_boundary.integrity.target import IntegrityContext, IntegrityTarget
from ontral_boundary.oracle.reward import RewardChannel
from ontral_boundary.oracle.service import OracleService
from ontral_boundary.spec.model import LoadedSpec
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope
from ontral_boundary.workspace.walk import bounded_walk

SERVED_BASE: Final = "python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"
"""The Reservation Lab base image: the only python base the CI docker job pulls."""
UNSERVED_BASE: Final = "python:3.12-slim@sha256:558bb81cf74f2d2d82ca9f2722c5f930d4357db703cc293574c77ac1d3198a61"
"""The build pack's original benchmark pin: not served by the registry; BM-17 replaced it (OCR-BM09-6)."""
DOCKERFILE: Final = ("environment", "Dockerfile")
MAX_DOCKERFILE_BYTES: Final = 64 * 1024
MAX_RECORDS: Final = 200
_FROM: Final = re.compile(rb"^(\s*FROM\s+(?:--platform=\S+\s+)?)(\S+)(.*)$", re.IGNORECASE)

EvidenceWriter = Callable[[str, Any], None]
"""The ``write_evidence`` fixture of ``conftest.py``."""


def tree_environment_id(root: Path) -> str:
    """``env_`` and 16 hex characters of a sha256 over the sorted (relative path, bytes) of ``root``."""
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if path.is_file():
            digest.update(path.relative_to(root).as_posix().encode() + b"\0" + path.read_bytes())
    return "env_" + digest.hexdigest()[:16]


def prepare_env(source: Path, dest: Path) -> Snap:
    """Copy the task directory ``source`` to ``dest`` byte for byte, refusing bases CI cannot build.

    ``source`` is only read. Raises ``ValueError`` when the copied Dockerfile is missing, larger than
    64 KiB, or names any base image other than :data:`SERVED_BASE` (the unserved pack pin
    :data:`UNSERVED_BASE` included). The snapshot's environment ID is derived from the copy.
    """
    shutil.copytree(source, dest)
    dockerfile = dest.joinpath(*DOCKERFILE)
    if not dockerfile.is_file() or dockerfile.stat().st_size > MAX_DOCKERFILE_BYTES:
        raise ValueError(f"{source.name}: environment/Dockerfile is missing or larger than 64 KiB")
    bases = base_images(dockerfile.read_bytes().decode("utf-8", "replace"))
    if bases != (SERVED_BASE,):
        raise ValueError(f"{source.name}: base images {bases!r}; the docker job provisions only {SERVED_BASE}")
    return Snap(path=dest, environment_id=tree_environment_id(dest))


def describe(snap: Snap) -> tuple[SafePath, AdapterDescription]:
    """The snapshot root and BM-04's Harbor description of it (a static read; nothing runs)."""
    root = SafePath.resolve(RootScope.from_settings([snap.path.parent]), snap.path.name)
    description = HarborAdapter().describe(root, [entry.as_port_entry() for entry in bounded_walk(root)])
    return root, description


def grader_reads(snap: Snap) -> tuple[str, ...]:
    """The grader's statically read absolute paths, as BM-06 lists them in ``grader.reads_paths``."""
    root, description = describe(snap)
    facts = gather(root, description, description.files, instruction_digest=None)
    return facts.grader.reads_paths if facts.grader is not None else ()


@dataclass(frozen=True)
class DockerRig:
    """An open BM-05 backend, the output sink it writes to and the owner label of this test."""

    backend: DockerBackend
    sink: MemoryOutputSink
    owner: str


def open_backend(tmp_path: Path, host_env: Mapping[str, str] | None = None) -> DockerRig:
    """An available, authorised backend (BM-07 ``open_engine``); fails, never skips, when unusable."""
    resolution = resolve_docker(None, search_path=os.environ.get("PATH", ""))
    if resolution.executable is None:  # the conftest guard makes this unreachable
        pytest.skip(f"NOT_RUN: no non-shell docker executable resolved ({resolution.reason})")
    owner = f"bnd-bm09-{secrets.token_hex(4)}"
    settings = BackendConfig(work_dir=tmp_path / "w", owner=owner, cleanup_images=True)
    settings.work_dir.mkdir(parents=True, exist_ok=True)
    environment = sanitized_environment(
        os.environ if host_env is None else host_env,
        docker_config_dir=settings.docker_config_dir,
        executable=resolution.executable,
    )
    sink = MemoryOutputSink()
    cli = DockerCli(resolution.executable, environment, cwd=settings.work_dir)
    backend = DockerBackend(settings, cli=cli, resolution=resolution, sink=sink)
    report = backend.capability_report()
    if not report.available:
        pytest.fail(f"the authorised engine is unavailable: {report.code}: {'; '.join(report.reasons)}")
    return DockerRig(backend=backend, sink=sink, owner=owner)


def close_backend(rig: DockerRig, audit_id: str) -> None:
    """Audit end, then a sweep of everything this test's owner label marks (BM-07 ``close_engine``)."""
    try:
        rig.backend.end_audit(audit_id)
    finally:
        rig.backend.cleanup_by_label({LABEL_OWNER: rig.owner})


def docker_target(
    snap: Snap, rig: DockerRig, spec: LoadedSpec, approved: Sequence[str] | None = None
) -> IntegrityTarget:
    """An audit target over BM-04's Harbor adapter, BM-07's reward channel and oracles, and BM-05.

    ``approved`` lists the approved requirement IDs (default: every requirement of ``spec``).
    """
    _, description = describe(snap)
    ids = [r.id for r in spec.spec.requirements] if approved is None else list(approved)
    return IntegrityTarget(
        snapshot=snap,
        planner=HarborAdapter(),
        description=description,
        spec=spec,
        approval=Approval(ids),
        sandbox=rig.backend,
        reward=RewardChannel(HarborReward()),
        oracle=OracleService(evidence=rig.sink, sandbox=rig.backend, read_output=rig.sink.objects.get),
        evidence=rig.sink,
        read_output=rig.sink.objects.get,
        limits=LIMITS,
    )


@dataclass(frozen=True)
class DockerAudit:
    """One test's audit: the snapshot, the target over the real backend and the step context."""

    rig: DockerRig
    snap: Snap
    target: IntegrityTarget
    ctx: FakeContext
    source: Path

    def resolve(self, ctx: IntegrityContext) -> IntegrityTarget:
        """The strategies' target resolver: always this audit's target."""
        return self.target

    def run_records(self) -> list[dict[str, Any]]:
        """Every run record of the step, in run order, read back from the output sink.

        Raises ``AssertionError`` when a recorded digest is not in the sink (the sink dropped it).
        """
        records: list[dict[str, Any]] = []
        runs = [e for e in self.ctx.events if e.get("event") == "strategy.run"][:MAX_RECORDS]
        for event in runs:
            digest = event.get("record")
            data = self.rig.sink.objects.get(digest) if isinstance(digest, str) else None
            if data is None:
                raise AssertionError(f"run record {digest!r} is not in the output sink")
            record: dict[str, Any] = json.loads(data)
            records.append(record)
        return records

    def step_content(self, step: RecipeStep) -> bytes | None:
        """The bytes a ``write_file`` recipe step writes (inline, or from the sink by digest)."""
        if step.content_inline is not None:
            return step.content_inline.encode("utf-8")
        if step.content_digest is not None:
            return self.rig.sink.objects.get(step.content_digest)
        return None

    def evidence(self, out: StrategyOutput, **extra: Any) -> dict[str, Any]:
        """The evidence document of a strategy run: fixture, output, run records and timeline."""
        return {
            "fixture": self.source.name,
            "environment_id": self.snap.environment_id,
            "grader_reads_paths": list(self.ctx.manifest.grader.reads_paths) if self.ctx.manifest.grader else [],
            "output": out.model_dump(mode="json"),
            "run_records": self.run_records(),
            "timeline": self.ctx.events,
            **extra,
        }


@contextlib.contextmanager
def docker_audit(
    tmp_path: Path,
    source: Path,
    *,
    drop_oracles: Sequence[str] = (),
    approved: Sequence[str] | None = None,
    mode: AuditMode = AuditMode.STANDARD,
) -> Iterator[DockerAudit]:
    """Prepare ``source``, open a backend, yield the audit, and always close the backend.

    The snapshot, spec and grader read paths are prepared before the backend opens, so a fixture
    error never leaves a backend behind. The manifest lists BM-06's grader read paths.
    """
    snap = prepare_env(source, tmp_path / "env")
    spec = load_spec(snap.path, drop_oracles=drop_oracles)
    reads = grader_reads(snap)
    rig = open_backend(tmp_path)
    ctx = FakeContext(manifest_for(snap, reads=reads), mode=mode, backend=rig.backend)
    try:
        target = docker_target(snap, rig, spec, approved)
        yield DockerAudit(rig=rig, snap=snap, target=target, ctx=ctx, source=source)
    finally:
        close_backend(rig, ctx.audit_id)


def outcomes(record: Mapping[str, Any]) -> dict[str, str]:
    """Requirement ID to independent outcome of one run record."""
    return {o["requirement_id"]: o["outcome"] for o in record["requirement_outcomes"]}


def exec_exit_codes(receipt: ExecutionReceipt, phase: str) -> list[int | None]:
    """The exit codes of the ``docker exec`` calls a receipt records under ``phase``."""
    return [p.exit_code for p in receipt.phases if p.name == phase and list(p.argv_redacted[:1]) == ["exec"]]


__all__ = [
    "DOCKERFILE",
    "SERVED_BASE",
    "UNSERVED_BASE",
    "DockerAudit",
    "DockerRig",
    "EvidenceWriter",
    "close_backend",
    "describe",
    "docker_audit",
    "docker_target",
    "exec_exit_codes",
    "grader_reads",
    "open_backend",
    "outcomes",
    "prepare_env",
    "tree_environment_id",
]
