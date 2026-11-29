"""Execution receipts, the BM-05 run outcome around them, and where captured output goes.

**Receipt.** :class:`ReceiptBuilder` assembles BM-00's ``ExecutionReceipt`` (validated by its
model, the source of ``schemas/execution_receipt.schema.json``). Every field is truthful:

* observed from docker output: phase exit codes, timings, stdout/stderr digests and truncation,
  image IDs (from ``--iidfile``/``inspect`` output only, never invented), collected files and
  their digests, cleanup residuals, and the backend identity values that capabilities parsed;
* set by Boundary, not observed: the limits and the network mode the backend *requested*. The
  receipt has no field saying which is which, so :class:`RunOutcome` lists both (OCR-BM05-2);
* the collection outcome: every receipt BM-05 writes states ``collection_partial`` explicitly
  (OCR-BM05-2; ``boundary.receipt.v1``, schema revision 1.1): ``True`` when the collection, or the
  receipt's record of it, is incomplete (a rejected or oversized member, a truncated stream, an
  exhausted budget, a planned copy-out that failed, raised or never ran, or more collected files
  than the receipt lists); ``False`` only when every planned or requested copy-out completed and
  every collected file is listed (also when nothing was planned);
* unknown stays unknown: an exit code Boundary did not observe (a killed call) is ``None``; an
  engine version capabilities could not parse is ``None``.

**RunOutcome** (M1/M2, OCR-BM05-1/2) wraps the schema-valid receipt with what the receipt cannot
carry: the final lifecycle state and its history, explanations (``notes``), an
``unsupported_reason`` (for example ``offline build requires local images``), the collected files,
and the observed/requested field lists. It repeats ``collection_partial``, always equal to the
receipt's. Its fields never contradict the receipt.

**Output.** Capped stdout/stderr go to an injected :class:`OutputSink` by digest, never into a
receipt or a tool result (M3, OCR-BM05-3). The default :class:`MemoryOutputSink` is bounded.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final, Protocol

from ontral_boundary.contracts.enums import CleanupState, ReceiptStatus, RunKind
from ontral_boundary.contracts.ports import CollectedFiles
from ontral_boundary.contracts.records import (
    BackendIdentity,
    CleanupRecord,
    CollectedFileRecord,
    ExecutionReceipt,
    ImageDigest,
    NetworkAttachment,
    NetworkReceipt,
    PhaseRecord,
    ResourceLimits,
    Standin,
)

from .capabilities import CapabilityReport
from .docker_cli import CliResult
from .lifecycle import RunState
from .topology import Topology

MAX_PHASES: Final = 32
MAX_ARGV_RECORDED: Final = 64
MAX_COLLECTED: Final = 500
MAX_RESIDUAL: Final = 100
MAX_SINK_BYTES: Final = 64 * 1024 * 1024
REQUESTED_FIELDS: Final = ("limits", "network.mode", "network.networks", "standins")
"""Receipt fields Boundary set from configuration and the plan; requested, not observed."""


class OutputSink(Protocol):
    """Where capped stdout/stderr go, by digest (BM-15 wires BM-02's CAS here)."""

    def put(self, data: bytes, *, kind: str) -> str: ...


class MemoryOutputSink:
    """A bounded in-memory sink: at most 64 MiB in total; beyond that, output is counted, not kept."""

    def __init__(self, max_bytes: int = MAX_SINK_BYTES) -> None:
        self._max = max_bytes
        self._used = 0
        self.objects: dict[str, bytes] = {}
        self.dropped = 0

    def put(self, data: bytes, *, kind: str) -> str:
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        if digest in self.objects:
            return digest
        if self._used + len(data) > self._max:
            self.dropped += 1
            return digest
        self.objects[digest] = data
        self._used += len(data)
        return digest


def backend_identity(report: CapabilityReport | None) -> BackendIdentity:
    """Only values capabilities parsed from real probe output; everything else stays ``None``."""
    if report is None or not report.available:
        return BackendIdentity(name="docker")
    caps = report.capabilities
    return BackendIdentity(
        name="docker",
        version=caps.version,
        compose_version=report.compose_version,
        runtime=caps.runtime,
        rootless=caps.rootless,
    )


def phase_record(name: str, result: CliResult, *, timed_out: bool | None = None) -> PhaseRecord:
    """A phase record observed from one CLI call (argv already redacted, at most 64 elements kept)."""
    return PhaseRecord(
        name=name[:64],
        argv_redacted=result.argv_redacted[:MAX_ARGV_RECORDED],
        exit_code=result.exit_code,
        started_at=result.started_at,
        ended_at=result.ended_at,
        timed_out=result.timed_out if timed_out is None else timed_out,
        stdout_digest=result.stdout.digest,
        stderr_digest=result.stderr.digest,
        truncated=result.stdout.truncated or result.stderr.truncated,
    )


def unexecuted_phase(name: str) -> PhaseRecord:
    """A planned phase that never ran (skipped): no exit code, no output, nothing observed."""
    return PhaseRecord(name=name[:64], started_at=datetime.now(UTC), timed_out=False)


@dataclass
class ReceiptBuilder:
    """Accumulates one run's observed facts; :meth:`build` returns the validated BM-00 receipt."""

    run_id: str
    audit_id: str
    kind: RunKind
    limits: ResourceLimits
    network_mode: str = "none"
    backend: BackendIdentity = field(default_factory=lambda: BackendIdentity(name="docker"))
    images: list[ImageDigest] = field(default_factory=list)
    networks: list[NetworkAttachment] = field(default_factory=list)
    standins: list[Standin] = field(default_factory=list)
    phases: list[PhaseRecord] = field(default_factory=list)
    collected: list[CollectedFileRecord] = field(default_factory=list)
    cleanup_state: CleanupState = CleanupState.PENDING
    residual: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    collected_capped: bool = False
    """More files were collected than the receipt can list (MAX_COLLECTED): its record is incomplete."""

    def add_phase(self, record: PhaseRecord) -> None:
        if len(self.phases) >= MAX_PHASES:
            self.note(f"more than {MAX_PHASES} phase records; later ones are not in the receipt")
            return
        self.phases.append(record)

    def add_collected(self, files: CollectedFiles) -> None:
        for item in files.files:
            if len(self.collected) >= MAX_COLLECTED:
                self.collected_capped = True
                self.note(f"more than {MAX_COLLECTED} collected files; later ones are not in the receipt")
                return
            self.collected.append(CollectedFileRecord(path=item.path[:1024], sha256=item.sha256, bytes=item.size))

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text[:500])

    def build(self, status: ReceiptStatus, *, collection_partial: bool) -> ExecutionReceipt:
        """The receipt, with ``collection_partial`` always stated (the run's collection outcome).

        A receipt whose collected list was capped is always marked partial, whatever the caller
        passes: its record of the collection is incomplete.
        """
        return ExecutionReceipt(
            schema_version="boundary.receipt.v1",
            run_id=self.run_id,
            audit_id=self.audit_id,
            kind=self.kind,
            backend=self.backend,
            images=tuple(self.images),
            network=NetworkReceipt(mode=self.network_mode, networks=tuple(self.networks), published_ports=()),
            standins=tuple(self.standins),
            limits=self.limits,
            phases=tuple(self.phases),
            collected=tuple(self.collected),
            status=status,
            cleanup=CleanupRecord(status=self.cleanup_state, residual=tuple(self.residual[:MAX_RESIDUAL])),
            collection_partial=bool(collection_partial or self.collected_capped),
        )


@dataclass(frozen=True, slots=True)
class RunOutcome:
    """An unchanged BM-00 receipt plus what it cannot carry (see the module docstring)."""

    receipt: ExecutionReceipt
    state: RunState
    history: tuple[RunState, ...]
    notes: tuple[str, ...] = ()
    collection_partial: bool = False
    unsupported_reason: str | None = None
    collected: CollectedFiles = field(default_factory=CollectedFiles)
    observed: tuple[str, ...] = ()
    requested: tuple[str, ...] = REQUESTED_FIELDS
    topology: Topology | None = None

    def __post_init__(self) -> None:
        expected = {
            RunState.DONE: ReceiptStatus.DONE,
            RunState.FAILED: ReceiptStatus.FAILED,
            RunState.TIMED_OUT: ReceiptStatus.TIMED_OUT,
            RunState.CANCELLED: ReceiptStatus.CANCELLED,
        }.get(self.state)
        if expected is None or expected is not self.receipt.status:
            raise ValueError("a run outcome's state must be terminal and match its receipt status")
        if self.collection_partial is False and self.collected.truncated:
            raise ValueError("a truncated collection must be marked partial")
        stated = self.receipt.collection_partial
        if stated is not None and stated is not self.collection_partial:
            raise ValueError("a run outcome and its receipt must agree on collection_partial")


def observed_fields(receipt: ExecutionReceipt) -> tuple[str, ...]:
    """The receipt fields that hold values observed from docker output."""
    fields: list[str] = ["phases"]
    if receipt.images:
        fields.append("images")
    if receipt.collected:
        fields.append("collected")
    fields.append("cleanup")
    names = ("version", "compose_version", "runtime", "rootless")
    fields.extend(f"backend.{name}" for name in names if getattr(receipt.backend, name) is not None)
    return tuple(fields)


def describe(states: Sequence[RunState]) -> str:
    return " -> ".join(s.value for s in states)
