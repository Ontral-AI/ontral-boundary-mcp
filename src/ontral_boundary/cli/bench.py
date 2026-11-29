"""``boundary benchmark run``: audit label-blind copies of a BM-17 suite and score them.

Following BM-17's integration notes:

1. ``suite.load(SUITE)`` verifies the suite, its manifest and the label digests (labels unread);
2. each case is materialized (``suite.materialize``) into a fresh, opaque directory under the work
   directory, outside the suite; only that directory is approved as the audit's root, and it is
   inspected and audited with its own state directory (the label, suite and labels directory are
   never passed to an audit);
3. with ``--approve``, each case's spec is approved first on this terminal (the TTY prompt;
   without it, specs stay as they are and findings of unapproved requirements are never CONFIRMED);
4. after every audit finished, ``score.score([(case_id, result), ...], suite)`` checks the pairing
   and only then reads and verifies the labels; the report is printed as Markdown or JSON.

Waiting is bounded: each case's audit is awaited in slices of at most ``WAIT_SLICE_S`` up to
``case_bound_s`` (default four hours); an audit still running then is cancelled and counted as
unfinished. SIGINT/SIGTERM cancel the running case's audit, wait until it is terminal and stop the
run with exit 3 (AUDIT_CANCELLED); nothing is scored from a partial suite.
"""

from __future__ import annotations

import argparse
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

DEFAULT_CASE_BOUND_S: Final = 4 * 3600.0
Approver = Callable[[Any, Any, str], None]
"""``(engine, ctx, spec_id) -> None``: approves a case's spec before its audit (a human on a TTY)."""


@dataclass(frozen=True)
class CaseRun:
    """One audited case: its audit ID, terminal status, executions and wall-clock seconds."""

    case_id: str
    audit_id: str
    status: str
    executions: int
    wall_clock_s: float


@dataclass
class SuiteRun:
    """Every case's result in suite order (``pairs`` feeds ``score.score``)."""

    pairs: list[tuple[str, Any]] = field(default_factory=list)
    cases: list[CaseRun] = field(default_factory=list)
    unfinished: int = 0
    interrupted: str | None = None


def audit_suite(
    loaded: Any,
    work: Path,
    *,
    mode: str,
    offline: bool = False,
    config_dir: str | None = None,
    approve: Approver | None = None,
    compose_options: Mapping[str, Any] | None = None,
    case_bound_s: float = DEFAULT_CASE_BOUND_S,
    note: Callable[[str], None] | None = None,
    on_case: Callable[[int, CaseRun, Any], None] | None = None,
) -> SuiteRun:
    """Materialize, (optionally) approve and audit every case of ``loaded`` label-blind.

    ``compose_options`` are keyword arguments for :func:`ontral_boundary.app.compose.compose`; only
    tests pass them (BENCH-REGRESS-001's weakened strategy). ``on_case(index, case_run, result)`` is
    called as soon as each case's audit is terminal and its engine closed, before the next case
    starts, so a caller can keep evidence that survives a later interruption. Stops at the first
    SIGINT/SIGTERM after cancelling that case's audit (``SuiteRun.interrupted`` names the signal).

    Code-bounded time per case: setup (materialize, compose, inspect, approve; not bounded here),
    then at most ``case_bound_s`` waiting. A case still running then is cancelled: BM-08's cancel
    waits up to 30 s, and the settle up to ``signals.SETTLE_S`` (90 s). ``engine.close(5.0)`` can
    repeat that for an audit still running (30 + 90 s) and waits 5 s for driver threads. So the
    worst case is ``case_bound_s + 245`` s plus setup.
    """
    from ontral_boundary.app.compose import AppSettings, compose  # noqa: PLC0415
    from ontral_boundary.app.signals import WAIT_SLICE_S, ShutdownController  # noqa: PLC0415
    from ontral_boundary.benchmark import suite as suites  # noqa: PLC0415
    from ontral_boundary.contracts.engine import AuditRequest, InspectRequest  # noqa: PLC0415
    from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, AuditMode, Surface  # noqa: PLC0415

    run = SuiteRun()
    work.mkdir(parents=True, exist_ok=True)
    for index, case in enumerate(loaded.cases):
        holder = work / f"case-{index:03d}"
        holder.mkdir()
        copy = suites.materialize(case, holder)
        composition = compose(
            AppSettings(
                roots=(str(copy),),
                state_dir=str(work / f"state-{index:03d}"),
                config_dir=config_dir,
                offline=offline,
                surface=Surface.CLI,
            ),
            **dict(compose_options or {}),
        )
        engine = composition.engine
        ctx = composition.context()
        controller = ShutdownController(engine, composition.context)
        started = time.monotonic()
        try:
            with controller.installed():
                inspected = engine.inspect(InspectRequest(path=str(copy)), ctx)
                if approve is not None and inspected.spec.spec_id is not None:
                    approve(engine, ctx, inspected.spec.spec_id)
                handle = engine.audit_start(
                    AuditRequest(
                        environment_id=inspected.environment_id, mode=AuditMode(mode), offline=offline, wait_s=0
                    ),
                    ctx,
                )
                deadline = started + case_bound_s
                result = engine.audit_wait(handle.audit_id, 0, ctx)
                while result.status not in TERMINAL_AUDIT_STATUSES:
                    if controller.requested:
                        controller.shutdown()
                        run.interrupted = controller.reason
                        break
                    if time.monotonic() >= deadline:
                        controller.request("the benchmark's per-case wait bound was reached")
                        controller.shutdown()
                        break
                    result = engine.audit_wait(handle.audit_id, WAIT_SLICE_S, ctx)
                result = engine.audit_status(handle.audit_id, ctx)
        finally:
            engine.close(timeout_s=5.0)
        consumption = getattr(result, "consumption", None)
        run.cases.append(
            CaseRun(
                case_id=case.case_id,
                audit_id=handle.audit_id,
                status=result.status.value,
                executions=int(getattr(consumption, "executions", 0) or 0),
                wall_clock_s=round(time.monotonic() - started, 3),
            )
        )
        if result.status.value != "COMPLETED":
            run.unfinished += 1
        run.pairs.append((case.case_id, result))
        if on_case is not None:
            on_case(index, run.cases[-1], result)
        if note is not None:
            note(f"case {index + 1}/{len(loaded.cases)} audited: {result.status.value}")
        if run.interrupted is not None:
            break
    return run


def run_benchmark(args: argparse.Namespace, out: Any) -> int:
    """Run the suite; exit 0 when every audit finished and was scored, 3 when any did not finish."""
    import sys  # noqa: PLC0415

    from ontral_boundary.benchmark import score as scoring  # noqa: PLC0415
    from ontral_boundary.benchmark import suite as suites  # noqa: PLC0415
    from ontral_boundary.contracts.errors import BoundaryError, ErrorCode  # noqa: PLC0415

    from .approve import run_approval  # noqa: PLC0415
    from .main import EXIT_INCOMPLETE, EXIT_OK  # noqa: PLC0415

    loaded = suites.load(args.suite)
    if args.labels_dir is not None and Path(args.labels_dir).resolve() != loaded.labels_dir.resolve():
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "--labels-dir does not match the suite's labels directory")
    work = Path(args.work_dir) if args.work_dir else Path(tempfile.mkdtemp(prefix="boundary-bench-"))

    def approve(engine: Any, ctx: Any, spec_id: str) -> None:
        run_approval(engine, ctx, spec_id, None, stdin=sys.stdin, stdout=sys.stderr, stderr=sys.stderr)

    run = audit_suite(
        loaded,
        work,
        mode=args.mode,
        offline=args.offline,
        config_dir=args.config_dir,
        approve=approve if args.approve else None,
        note=out.note,
    )
    if run.interrupted is not None:
        raise BoundaryError(
            ErrorCode.AUDIT_CANCELLED, f"{run.interrupted}: the running case was cancelled; nothing was scored"
        )
    report = scoring.score(run.pairs, loaded)
    if out.as_json:
        out.emit(report)
    else:
        out.stdout.write(scoring.render_markdown(report))
    return EXIT_INCOMPLETE if run.unfinished else EXIT_OK


__all__ = ["DEFAULT_CASE_BOUND_S", "CaseRun", "SuiteRun", "audit_suite", "run_benchmark"]
