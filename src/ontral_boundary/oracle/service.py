"""The independent oracle service: per-requirement task outcomes that the grader did not compute.

``OracleService.evaluate(run, spec, requirement_ids, ctx)`` evaluates each requirement with the
independent mechanism its BoundarySpec declares, in the sandbox's **verification** phase only:

* no oracle declared, or an oracle that reuses the grader (its entry script or its reward output):
  ``NO_INDEPENDENT_ORACLE``. Nothing runs and nothing is guessed; no model is ever consulted.
* ``reference_output``: Boundary-side byte comparison of the collected outputs (no execution).
* executable types (``command``, ``state_invariant``, ``api_postcondition``,
  ``held_out_assertions``): Boundary first checks that ``/boundary/oracle`` does not exist in the
  container, then for each requirement copies the oracle file to
  ``/boundary/oracle/<requirement>/<name>`` with BM-05 ``copy_in`` immediately before running it
  with ``exec_in`` (argument vector, never a shell string; environment exactly
  ``BOUNDARY_RUN_ID``; per-oracle timeout, default 60 s, bounded by the audit deadline). The result
  is read with the frozen exit-code/JSON protocol (:mod:`.protocol`).

A crash, timeout, staging failure, unsupported mechanism or cancellation is UNKNOWN with a reason,
never VIOLATED and never SATISFIED. Every outcome records whether its requirement is approved;
an unapproved outcome can never support CONFIRMED (``max_evidence_level`` is REPRODUCED, which
BM-00's ``Finding`` validator enforces). Evaluation state per run is PENDING -> RUNNING -> DONE or
FAILED, and recorded outcomes are immutable: a second evaluation of a run is a CONFLICT.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum, unique
from typing import Any, Final, Literal, Protocol

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import EvidenceLevel, IndependentOutcome, OracleType, Phase
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import CollectedFiles, ExecResult, OracleAdapter, RunHandle
from ontral_boundary.contracts.records import BoundarySpec, EvidenceRef, OracleSpec, Requirement, RequirementOutcome
from ontral_boundary.spec.model import LoadedSpec

from ._log import emit
from .mechanisms import (
    DEFAULT_TIMEOUT_S,
    EXECUTABLE_TYPES,
    ORACLE_ROOT,
    compare_reference_output,
    oracle_argv,
    reuses_grader,
    snapshot_relative,
    staging_path,
)
from .protocol import interpret
from .reward import HARBOR_REWARD_PATHS

CoverageStatus = Literal["AVAILABLE", "NO_INDEPENDENT_ORACLE", "UNSUPPORTED"]
HARBOR_GRADER_PATHS: Final = ("tests/test.sh", "tests/test.bat")
HARBOR_AGENT_REACHABLE_DIRS: Final = ("environment", "solution")
"""Harbor's build context (``environment/``, may be COPY'd into the image) and reference solution
(``solution/``, copied in for reference runs): oracle files there can reach the agent."""
"""Harbor v0.24.0 grader entries (BM-04 ``adapters.harbor.baseline`` LINUX/WINDOWS_TEST_ENTRY)."""
RUN_ID_VARIABLE: Final = "BOUNDARY_RUN_ID"
MAX_REQUIREMENTS: Final = 200
MAX_TRACKED_RUNS: Final = 10_000
PRECHECK_TIMEOUT_S: Final = 30.0
PRECHECK_ARGV: Final = ("test", "!", "-e", ORACLE_ROOT, "-a", "!", "-L", ORACLE_ROOT)
NO_ORACLE_REASON: Final = "no independent oracle declared"
MAX_REASON: Final = 280


@unique
class EvaluationState(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    DONE = "DONE"
    FAILED = "FAILED"


class ApprovalView(Protocol):
    """Per-requirement approval (BM-03 ``SpecStatusReport`` satisfies it)."""

    def is_approved(self, item_id: str) -> bool: ...


class EvidenceSink(Protocol):
    """Where details go by digest (BM-05 ``OutputSink`` shape; BM-15 wires BM-02's CAS)."""

    def put(self, data: bytes, *, kind: str) -> str: ...


class OracleSandbox(Protocol):
    """The BM-05 calls oracle execution needs (``DockerBackend`` satisfies it).

    ``env`` and ``phase`` are BM-05 keyword extensions of BM-00 ``ExecutionBackend.exec_in``
    (OCR-BM07-1, part 3): the oracle's environment is exactly ``BOUNDARY_RUN_ID``, the phase name
    starts with ``verify.`` so BM-05 records it in the verification phase, and ``cancel`` lets a
    cancellation stop a running oracle instead of waiting for its timeout.
    """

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
    ) -> ExecResult: ...

    def copy_in(self, h: RunHandle, service: str, src: str, dest: str) -> None: ...


@dataclass(frozen=True, slots=True)
class OracleWarning:
    requirement_id: str
    code: str
    message: str


@dataclass(frozen=True, slots=True)
class CoverageEntry:
    requirement_id: str
    status: CoverageStatus
    oracle_type: OracleType | None = None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class CoverageReport:
    """Static oracle coverage per requirement, computed before anything runs."""

    entries: tuple[CoverageEntry, ...]
    warnings: tuple[OracleWarning, ...] = ()

    def as_map(self) -> dict[str, CoverageStatus]:
        return {e.requirement_id: e.status for e in self.entries}

    def entry(self, requirement_id: str) -> CoverageEntry:
        return next(e for e in self.entries if e.requirement_id == requirement_id)


@dataclass(frozen=True, slots=True)
class OracleContext:
    """What one evaluation needs from its caller (BM-08/BM-09/BM-11).

    ``phase`` must be ``Phase.VERIFY``: oracle files are never staged in the agent phase.
    ``collected`` holds the verification-phase outputs for ``reference_output``. ``deadline`` is a
    ``time.monotonic()`` value (the audit's wall-time budget).
    """

    phase: Phase
    approval: ApprovalView
    service: str = "main"
    collected: CollectedFiles = field(default_factory=CollectedFiles)
    deadline: float | None = None
    cancel: CancelToken | None = None


@dataclass(frozen=True, slots=True)
class OracleOutcome:
    """A BM-00 ``RequirementOutcome`` plus the fields BM-00's record cannot carry (OCR-BM07-1, part 2).

    Kept separate from reward: a run record holds reward and outcomes in different fields and
    no combined score exists.
    """

    run_id: str
    record: RequirementOutcome
    mechanism: str
    approved: bool
    duration_ms: int
    details_digest: str | None = None
    executed: bool = False

    @property
    def requirement_id(self) -> str:
        return self.record.requirement_id

    @property
    def outcome(self) -> IndependentOutcome:
        return self.record.outcome

    @property
    def reason(self) -> str | None:
        return self.record.reason

    @property
    def max_evidence_level(self) -> EvidenceLevel:
        """CONFIRMED only for an approved requirement; REPRODUCED otherwise."""
        return EvidenceLevel.CONFIRMED if self.approved else EvidenceLevel.REPRODUCED

    def to_record(self) -> dict[str, Any]:
        return {
            "requirement_id": self.requirement_id,
            "outcome": self.outcome.value,
            "mechanism": self.mechanism,
            "oracle_type": self.record.oracle_type.value if self.record.oracle_type else None,
            "approved": self.approved,
            "details_digest": self.details_digest,
            "duration_ms": self.duration_ms,
            "reason": self.reason,
            "executed": self.executed,
            "evidence_refs": [{"kind": r.kind, "digest": r.digest} for r in self.record.evidence_refs],
        }


def _clip(text: str) -> str:
    return text if len(text) <= MAX_REASON else text[: MAX_REASON - 3] + "..."


def _spec_of(spec: LoadedSpec | BoundarySpec) -> tuple[BoundarySpec, frozenset[str]]:
    if isinstance(spec, LoadedSpec):
        missing = frozenset(item.reference.location for item in spec.missing_references)
        return spec.spec, missing
    return spec, frozenset()


@dataclass
class _Evaluation:
    state: EvaluationState = EvaluationState.PENDING
    outcomes: tuple[OracleOutcome, ...] = ()


@dataclass(frozen=True, slots=True)
class _Item:
    """One requirement being evaluated: its run, coverage entry, approval and start time."""

    run: RunHandle
    entry: CoverageEntry
    approved: bool
    started: float


@dataclass
class _RunState:
    """Per-evaluation staging state: the pre-check runs once, before the first staging."""

    prechecked: bool = False
    refused: str | None = None
    failed: bool = False


class OracleService:
    """Evaluates approved requirements with independent mechanisms; reports static coverage.

    ``sandbox`` (BM-05) and ``read_output`` (stdout bytes by digest, from the sink BM-05 writes to)
    are needed only for executable oracles; without them those requirements are UNSUPPORTED.
    ``adapter`` (BM-00 ``OracleAdapter``), when given, limits the supported mechanisms and must
    report ``hidden_from_agent`` for executable ones. Thread-safe per run.
    """

    def __init__(
        self,
        *,
        evidence: EvidenceSink,
        sandbox: OracleSandbox | None = None,
        read_output: Callable[[str], bytes | None] | None = None,
        adapter: OracleAdapter | None = None,
        grader_paths: Sequence[str] = HARBOR_GRADER_PATHS,
        reward_paths: Sequence[str] = HARBOR_REWARD_PATHS,
        agent_reachable_dirs: Sequence[str] = HARBOR_AGENT_REACHABLE_DIRS,
        default_timeout_s: int = DEFAULT_TIMEOUT_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._evidence = evidence
        self._sandbox = sandbox
        self._read = read_output
        self._adapter = adapter
        self._graders = tuple(grader_paths)
        self._rewards = tuple(reward_paths)
        self._reachable = tuple(d.strip("/").casefold() for d in agent_reachable_dirs)
        self._default_timeout = default_timeout_s
        self._clock = clock
        self._runs: dict[str, _Evaluation] = {}
        self._lock = threading.Lock()

    # -- coverage ---------------------------------------------------------------------------------
    def coverage(self, spec: LoadedSpec | BoundarySpec) -> dict[str, CoverageStatus]:
        """Requirement ID to AVAILABLE, NO_INDEPENDENT_ORACLE or UNSUPPORTED (static; runs nothing)."""
        return self.coverage_report(spec).as_map()

    def coverage_report(self, spec: LoadedSpec | BoundarySpec) -> CoverageReport:
        """Coverage with reasons and validation warnings (``oracle reuses grader``)."""
        model, missing = _spec_of(spec)
        entries: list[CoverageEntry] = []
        warnings: list[OracleWarning] = []
        for index, requirement in enumerate(model.requirements):
            entry, warning = self._classify(requirement, f"requirements[{index}].oracle.path" in missing)
            entries.append(entry)
            if warning is not None:
                warnings.append(warning)
        return CoverageReport(tuple(entries), tuple(warnings))

    def _classify(self, requirement: Requirement, path_missing: bool) -> tuple[CoverageEntry, OracleWarning | None]:
        oracle = requirement.oracle
        rid = requirement.id
        if oracle is None:
            return CoverageEntry(rid, "NO_INDEPENDENT_ORACLE", None, NO_ORACLE_REASON), None
        reuse = reuses_grader(oracle, self._graders, self._rewards)
        if reuse is not None:
            return (
                CoverageEntry(rid, "NO_INDEPENDENT_ORACLE", None, reuse),
                OracleWarning(rid, "ORACLE-REUSES-GRADER", _clip(reuse)),
            )
        why = self._unsupported(oracle, path_missing)
        if why is not None:
            return CoverageEntry(rid, "UNSUPPORTED", oracle.type, why), None
        return CoverageEntry(rid, "AVAILABLE", oracle.type), None

    def _unsupported(self, oracle: OracleSpec, path_missing: bool) -> str | None:
        if self._adapter is not None:
            if oracle.type.value not in self._adapter.mechanisms():
                return f"oracle type {oracle.type.value} is not supported by the adapter"
            if oracle.type in EXECUTABLE_TYPES and not self._adapter.capabilities().hidden_from_agent:
                return "the adapter cannot keep oracle files from the agent phase"
        if oracle.type is OracleType.REFERENCE_OUTPUT:
            return None if oracle.expects else "a reference_output oracle needs expects entries"
        relative = snapshot_relative(oracle.path or "")
        if relative is None:
            return f"a {oracle.type.value} oracle needs a path inside the environment"
        top = relative.split("/", 1)[0].casefold()
        if top in self._reachable:
            return f"the oracle file is under {top}/, which can reach the agent (image build context or solution)"
        if path_missing:
            return "the oracle file is missing"
        if self._sandbox is None or self._read is None:
            return "no sandbox execution backend is configured for executable oracles"
        return None

    # -- evaluation -------------------------------------------------------------------------------
    def state(self, run_id: str) -> EvaluationState:
        with self._lock:
            evaluation = self._runs.get(run_id)
        return evaluation.state if evaluation is not None else EvaluationState.PENDING

    def outcomes(self, run_id: str) -> tuple[OracleOutcome, ...]:
        """The recorded outcomes of ``run_id`` (empty before evaluation)."""
        with self._lock:
            evaluation = self._runs.get(run_id)
        return evaluation.outcomes if evaluation is not None else ()

    def evaluate(
        self,
        run: RunHandle,
        spec: LoadedSpec | BoundarySpec,
        requirement_ids: Sequence[str],
        ctx: OracleContext,
    ) -> list[OracleOutcome]:
        """Evaluate ``requirement_ids`` of ``spec`` for ``run`` (see the module docstring).

        Raises INVALID_ARGUMENT outside the verification phase, for unknown or too many requirement
        IDs; CONFLICT when ``run`` was already evaluated (outcomes are immutable). Mechanism
        failures never raise: they are UNKNOWN outcomes, and the evaluation ends FAILED.
        """
        if ctx.phase is not Phase.VERIFY:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "oracles run only in the verification phase")
        model, missing = _spec_of(spec)
        wanted = list(dict.fromkeys(requirement_ids))
        if len(wanted) > MAX_REQUIREMENTS:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "at most 200 requirements per evaluation")
        by_id = {r.id: (i, r) for i, r in enumerate(model.requirements)}
        if any(rid not in by_id for rid in wanted):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a requirement ID is not in the spec")
        evaluation = self._start(run.run_id)
        run_state = _RunState()
        outcomes: list[OracleOutcome] = []
        try:
            for rid in wanted:
                index, requirement = by_id[rid]
                entry, _ = self._classify(requirement, f"requirements[{index}].oracle.path" in missing)
                item = _Item(run, entry, ctx.approval.is_approved(rid), self._clock())
                outcome = self._evaluate_one(item, requirement.oracle, ctx, run_state)
                outcomes.append(outcome)
                emit(
                    logging.INFO,
                    "oracle.outcome",
                    run_id=run.run_id,
                    requirement=rid,
                    outcome=outcome.outcome.value,
                    mechanism=outcome.mechanism,
                    approved=item.approved,
                    duration_ms=outcome.duration_ms,
                )
        except BaseException:
            self._finish(evaluation, EvaluationState.FAILED, tuple(outcomes))
            raise
        final = EvaluationState.FAILED if run_state.failed else EvaluationState.DONE
        self._finish(evaluation, final, tuple(outcomes))
        return outcomes

    def _evaluate_one(
        self, item: _Item, oracle: OracleSpec | None, ctx: OracleContext, run_state: _RunState
    ) -> OracleOutcome:
        entry = item.entry
        if ctx.cancel is not None and ctx.cancel.cancelled:
            run_state.failed = True  # a cancelled evaluation is never DONE
            return self._outcome(item, IndependentOutcome.UNKNOWN, "cancelled")
        if entry.status == "NO_INDEPENDENT_ORACLE" or oracle is None:
            return self._outcome(item, IndependentOutcome.NO_INDEPENDENT_ORACLE, entry.reason or NO_ORACLE_REASON)
        if entry.status == "UNSUPPORTED":
            return self._outcome(item, IndependentOutcome.UNKNOWN, f"UNSUPPORTED: {entry.reason}")
        if oracle.type is OracleType.REFERENCE_OUTPUT:
            return self._reference(item, oracle, ctx)
        if not run_state.prechecked:
            run_state.prechecked = True
            run_state.refused = self._precheck(item.run, ctx)
        if run_state.refused is not None:
            run_state.failed = True
            return self._outcome(item, IndependentOutcome.UNKNOWN, run_state.refused)
        outcome, broke = self._executable(item, oracle, ctx)
        cancelled = ctx.cancel is not None and ctx.cancel.cancelled
        run_state.failed = run_state.failed or broke or cancelled
        return outcome

    def _start(self, run_id: str) -> _Evaluation:
        with self._lock:
            if run_id in self._runs:
                raise BoundaryError(ErrorCode.CONFLICT, "oracle outcomes for this run are already recorded")
            if len(self._runs) >= MAX_TRACKED_RUNS:
                self._runs.pop(next(iter(self._runs)))
            evaluation = _Evaluation(state=EvaluationState.RUNNING)
            self._runs[run_id] = evaluation
            return evaluation

    def _finish(self, evaluation: _Evaluation, state: EvaluationState, outcomes: tuple[OracleOutcome, ...]) -> None:
        with self._lock:
            evaluation.state = state
            evaluation.outcomes = outcomes

    def _outcome(
        self,
        item: _Item,
        outcome: IndependentOutcome,
        reason: str,
        *,
        refs: tuple[EvidenceRef, ...] = (),
        details_digest: str | None = None,
        executed: bool = False,
    ) -> OracleOutcome:
        no_oracle = outcome is IndependentOutcome.NO_INDEPENDENT_ORACLE
        oracle_type = None if no_oracle else item.entry.oracle_type
        record = RequirementOutcome(
            requirement_id=item.entry.requirement_id,
            outcome=outcome,
            oracle_type=oracle_type,
            reason=_clip(reason),
            evidence_refs=refs,
        )
        return OracleOutcome(
            run_id=item.run.run_id,
            record=record,
            mechanism=oracle_type.value if oracle_type is not None else "none",
            approved=item.approved,
            duration_ms=max(0, round((self._clock() - item.started) * 1000)),
            details_digest=details_digest,
            executed=executed,
        )

    def _store(self, data: bytes, kind: str) -> str:
        stored = self._evidence.put(data, kind=kind)
        return stored if stored.startswith("sha256:") else digest_bytes(data)

    def _reference(self, item: _Item, oracle: OracleSpec, ctx: OracleContext) -> OracleOutcome:
        result = compare_reference_output(oracle, ctx.collected)
        digest = self._store(result.details, "oracle_details")
        refs = (EvidenceRef(kind="oracle_details", digest=digest),)
        return self._outcome(item, result.outcome, result.reason, refs=refs, details_digest=digest)

    def _sandbox_parts(self) -> tuple[OracleSandbox, Callable[[str], bytes | None]]:
        if self._sandbox is None or self._read is None:  # pragma: no cover - coverage makes these UNSUPPORTED
            raise BoundaryError(ErrorCode.UNSUPPORTED_CAPABILITY, "no sandbox execution backend is configured")
        return self._sandbox, self._read

    def _precheck(self, run: RunHandle, ctx: OracleContext) -> str | None:
        """``None`` when ``/boundary/oracle`` is absent before the first staging of this run, else why not."""
        sandbox, _ = self._sandbox_parts()
        try:
            result = sandbox.exec_in(
                run,
                ctx.service,
                list(PRECHECK_ARGV),
                PRECHECK_TIMEOUT_S,
                env={RUN_ID_VARIABLE: run.run_id},
                phase="verify.oracle.precheck",
                cancel=ctx.cancel,
            )
        except (BoundaryError, OSError) as exc:
            code = exc.code.value if isinstance(exc, BoundaryError) else type(exc).__name__
            return f"staging pre-check failed ({code})"
        if result.exit_code == 0 and not result.timed_out:
            return None
        if result.exit_code == 1:
            return f"{ORACLE_ROOT} existed before staging (possible agent-phase tampering); the oracle was not run"
        return "staging pre-check did not complete"

    def _executable(self, item: _Item, oracle: OracleSpec, ctx: OracleContext) -> tuple[OracleOutcome, bool]:
        """Stage, run and interpret one executable oracle; the flag says whether infrastructure failed."""
        sandbox, read = self._sandbox_parts()
        unknown = IndependentOutcome.UNKNOWN
        rid = item.entry.requirement_id
        timeout = float(oracle.timeout_s or self._default_timeout)
        if ctx.deadline is not None:
            remaining = ctx.deadline - self._clock()
            if remaining <= 0:
                return self._outcome(item, unknown, "audit wall-time budget exhausted"), False
            timeout = min(timeout, remaining)
        source = snapshot_relative(oracle.path or "")
        if source is None:  # pragma: no cover - coverage makes these UNSUPPORTED
            return self._outcome(item, unknown, "unsafe oracle path"), True
        staged = staging_path(rid, source)
        try:
            sandbox.copy_in(item.run, ctx.service, source, staged)
            result = sandbox.exec_in(
                item.run,
                ctx.service,
                oracle_argv(staged),
                timeout,
                env={RUN_ID_VARIABLE: item.run.run_id},
                phase=f"verify.oracle.{rid}"[:64],
                cancel=ctx.cancel,
            )
        except (BoundaryError, OSError) as exc:
            code = exc.code.value if isinstance(exc, BoundaryError) else type(exc).__name__
            return self._outcome(item, unknown, f"oracle execution failed ({code})"), True
        verdict = interpret(
            exit_code=result.exit_code,
            timed_out=result.timed_out,
            stdout=read(result.stdout_digest),
            stdout_truncated=result.truncated,
        )
        refs = [
            EvidenceRef(kind="oracle_stdout", digest=result.stdout_digest),
            EvidenceRef(kind="oracle_stderr", digest=result.stderr_digest),
        ]
        details_digest = None
        if verdict.details is not None:
            kind = "oracle_details_truncated" if verdict.details_truncated else "oracle_details"
            details_digest = self._store(verdict.details, kind)
            refs.append(EvidenceRef(kind=kind, digest=details_digest))
        outcome = self._outcome(
            item, verdict.outcome, verdict.reason, refs=tuple(refs), details_digest=details_digest, executed=True
        )
        return outcome, False


__all__ = [
    "HARBOR_GRADER_PATHS",
    "MAX_REQUIREMENTS",
    "NO_ORACLE_REASON",
    "PRECHECK_ARGV",
    "RUN_ID_VARIABLE",
    "ApprovalView",
    "CoverageEntry",
    "CoverageReport",
    "CoverageStatus",
    "EvaluationState",
    "EvidenceSink",
    "OracleContext",
    "OracleOutcome",
    "OracleSandbox",
    "OracleService",
    "OracleWarning",
]
