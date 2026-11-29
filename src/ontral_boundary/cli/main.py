"""``boundary`` CLI and the ``ontral-boundary-mcp`` entry point (stdlib ``argparse``).

Commands follow the CLI reference (``docs/pack/contracts/06_CLI_REFERENCE.md``). Every command
accepts ``--json`` (exactly one JSON document on stdout: the engine record, or ``{"error": ...}``),
``--root PATH`` (repeatable; default the current directory), ``--state-dir PATH`` and
``--config-dir PATH``. Logs and progress go to stderr; with ``--json`` stdout carries nothing else.

Exit codes: 0 no confirmed failures; 1 confirmed failures; 2 usage or input error; 3 incomplete or
unsupported; 4 internal error (a correlation ID is printed; the traceback goes only to the local log,
``<state dir>/logs/boundary-cli.log``, created on the first error; stderr never shows a traceback).

``boundary audit`` always waits: the audit runs on this process's threads, so returning early would
end it with the process (there is no ``--no-wait``; poll a running audit with ``boundary status``
from another shell). Closing the engine cancels any owned audit still running and waits for it.

Importing this module is cheap: the engine, Docker tooling, providers and renderers are imported
only by the command that needs them, so ``boundary --help`` stays fast.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Final, TextIO

from ontral_boundary import __version__

EXIT_OK: Final = 0
EXIT_CONFIRMED: Final = 1
EXIT_USAGE: Final = 2
EXIT_INCOMPLETE: Final = 3
EXIT_INTERNAL: Final = 4
_USAGE_CODES: Final = frozenset(
    {
        "INVALID_ARGUMENT",
        "INVALID_SPEC",
        "SPEC_NOT_APPROVED",
        "MISSING_ORACLE",
        "AUTHORIZATION_REQUIRED",
        "SCOPE_VIOLATION",
        "NOT_FOUND",
        "HANDLE_EXPIRED",
        "CONFLICT",
        "INPUT_TOO_LARGE",
    }
)
_INCOMPLETE_CODES: Final = frozenset(
    {
        "UNSUPPORTED_ENVIRONMENT",
        "UNSUPPORTED_CAPABILITY",
        "EXECUTION_BACKEND_UNAVAILABLE",
        "BUDGET_EXHAUSTED",
        "AUDIT_CANCELLED",
        "EVIDENCE_INCOMPLETE",
    }
)
DEFAULT_AUDIT_WAIT_BOUND_S: Final = 4 * 3600.0
_LOG: Final = logging.getLogger("ontral_boundary.cli")


class UsageError(Exception):
    """A command-line usage problem (exit 2)."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:  # argparse's contract: never returns
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(EXIT_USAGE)


# --------------------------------------------------------------------------------------------
# Exit codes
# --------------------------------------------------------------------------------------------
def exit_code_for_error(code: str) -> int:
    """Exit code of a ``BoundaryError`` code (usage 2, incomplete/unsupported 3, internal 4)."""
    if code in _USAGE_CODES:
        return EXIT_USAGE
    if code in _INCOMPLETE_CODES:
        return EXIT_INCOMPLETE
    return EXIT_INTERNAL


def exit_code_for_audit(result: Any) -> int:
    """Exit code of an ``AuditResult``.

    FAILED is an internal error (4); INCOMPLETE, CANCELLED or still running is 3; a completed audit
    with confirmed failures is 1; a completed audit where any in-scope property is UNSUPPORTED is
    3 (for example Docker missing); otherwise 0.
    """
    status = result.status.value
    if status == "FAILED":
        return EXIT_INTERNAL
    if status != "COMPLETED":
        return EXIT_INCOMPLETE
    if result.overall is not None and result.overall.verdict.value == "CONFIRMED_FAILURES":
        return EXIT_CONFIRMED
    if result.counts is not None and result.counts.confirmed > 0:
        return EXIT_CONFIRMED
    if any(p.verdict.value == "UNSUPPORTED" for p in result.properties):
        return EXIT_INCOMPLETE
    return EXIT_OK


# --------------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------------
class Output:
    """Where a command writes: one JSON document (``--json``) or human text; diagnostics to stderr."""

    def __init__(self, *, as_json: bool, stdout: TextIO, stderr: TextIO, verbose: bool) -> None:
        self.as_json = as_json
        self.stdout = stdout
        self.stderr = stderr
        self.verbose = verbose
        self._emitted = False

    def emit(self, document: Any) -> None:
        """Print the single JSON document (``model_dump`` for records)."""
        if self._emitted:
            raise RuntimeError("one JSON document per command")
        self._emitted = True
        data = document.model_dump(mode="json") if hasattr(document, "model_dump") else document
        self.stdout.write(json.dumps(data, indent=2, sort_keys=False, ensure_ascii=False) + "\n")
        self.stdout.flush()

    def note(self, text: str) -> None:
        """A human note on stderr (never on stdout)."""
        self.stderr.write(text + "\n")
        self.stderr.flush()

    def renderer(self) -> Any:
        from .render import Renderer  # noqa: PLC0415

        return Renderer(self.stdout)


# --------------------------------------------------------------------------------------------
# Parser
# --------------------------------------------------------------------------------------------
def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="print exactly one JSON document to stdout")
    parser.add_argument(
        "--root", action="append", default=None, metavar="PATH", help="approved root (repeatable; default: .)"
    )
    parser.add_argument("--state-dir", default=None, metavar="PATH", help="state directory (default <root>/.boundary)")
    parser.add_argument(
        "--config-dir",
        default=None,
        metavar="PATH",
        help="user config directory (default <user config dir>/ontral-boundary)",
    )
    parser.add_argument("--allow-broad-root", action="store_true", help="allow a home or filesystem root as a root")
    parser.add_argument("--verbose", action="store_true", help="mirror the audit timeline to stderr")


def build_parser() -> argparse.ArgumentParser:  # noqa: PLR0915 - one flat table of the CLI reference
    """The ``boundary`` argument parser (synopses from the CLI reference)."""
    parser = _Parser(prog="boundary", description="Ontral Boundary: scoped integrity audits of RL environments.")
    parser.add_argument("--version", action="version", version=f"boundary {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)

    p = sub.add_parser("inspect", help="read-only inspection (no Docker needed)")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--adapter", default="auto")
    p.add_argument("--include-files", action="store_true")
    _common(p)

    spec = sub.add_parser("spec", help="BoundarySpec: draft, validate, approve").add_subparsers(
        dest="spec_command", required=True, parser_class=_Parser
    )
    p = spec.add_parser("draft", help="draft a non-authoritative spec")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--write", default=None, metavar="FILE", help="write the draft TOML (refuses to overwrite)")
    _common(p)
    p = spec.add_parser("validate", help="validate the spec, its status and oracle coverage")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--spec", default="boundary.spec.toml", metavar="FILE")
    _common(p)
    p = spec.add_parser("approve", help="approve requirements on an interactive terminal (TTY only)")
    p.add_argument("spec_id")
    p.add_argument("--requirement", action="append", default=None, metavar="ID")
    _common(p)

    p = sub.add_parser("audit", help="audit an environment")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--mode", choices=("quick", "standard", "deep"), default="quick")
    p.add_argument("--offline", action="store_true", help="no network for builds and runs; local images only")
    p.add_argument("--budget-wall-time", type=int, default=None, metavar="S")
    p.add_argument("--max-executions", type=int, default=None, metavar="N")
    p.add_argument("--checks", action="append", default=None, metavar="FAMILY")
    p.add_argument("--idempotency-key", default=None, metavar="KEY")
    p.add_argument("--no-evidence", action="store_true", help="do not write the evidence packet at the end")
    _common(p)

    p = sub.add_parser("status", help="current state of an audit")
    p.add_argument("audit_id")
    p.add_argument("--wait", type=int, default=0, metavar="S")
    _common(p)
    p = sub.add_parser("cancel", help="cancel an audit (partial evidence kept)")
    p.add_argument("audit_id")
    p.add_argument("--reason", default=None)
    _common(p)
    p = sub.add_parser("confirm", help="confirm a finding on fresh state")
    p.add_argument("finding_id")
    p.add_argument("--reproductions", type=int, default=3, metavar="N")
    p.add_argument("--no-controls", action="store_true")
    _common(p)
    p = sub.add_parser("diff", help="which evidence a change invalidates")
    p.add_argument("base", help="audit ID, environment ID or packet file")
    p.add_argument("target", help="environment directory, environment ID or packet file")
    _common(p)

    ev = sub.add_parser("evidence", help="evidence packets").add_subparsers(
        dest="evidence_command", required=True, parser_class=_Parser
    )
    p = ev.add_parser("build", help="write a Boundary Evidence Format v1 packet")
    p.add_argument("audit_id")
    p.add_argument("--format", action="append", choices=("json", "markdown", "html"), default=None)
    p.add_argument("--sign", action="store_true")
    p.add_argument("--output-dir", default=None, metavar="DIR")
    p.add_argument("--allow-incomplete", action="store_true")
    _common(p)
    p = ev.add_parser("show", help="render a verified packet (never an unverified report)")
    p.add_argument("id", help="packet ID or packet.json path")
    _common(p)
    p = ev.add_parser("verify", help="verify a packet or witness")
    p.add_argument("file")
    p.add_argument("--check-environment", action="store_true")
    p.add_argument("--environment", default=None, metavar="PATH")
    p.add_argument("--require-signature", action="store_true")
    p.add_argument("--packet-only", action="store_true")
    p.add_argument("--require-report", action="append", choices=("markdown", "html"), default=None)
    _common(p)

    wit = sub.add_parser("witness", help="BoundaryWitness files").add_subparsers(
        dest="witness_command", required=True, parser_class=_Parser
    )
    p = wit.add_parser("show", help="show a witness")
    p.add_argument("witness_id")
    _common(p)
    p = wit.add_parser("replay", help="replay a witness on fresh state")
    p.add_argument("file", help="witness directory/file path or witness ID")
    p.add_argument("--reproductions", type=int, default=3, metavar="N")
    p.add_argument("--against", choices=("same", "current"), default="same")
    p.add_argument("--environment", default=None, metavar="PATH", help="target version for --against current")
    _common(p)

    p = sub.add_parser("doctor", help="environment report for support (no secrets)")
    p.add_argument("--prepare", action="append", nargs="?", const="", default=None, metavar="IMAGES_TOML")
    p.add_argument("--rekey", action="store_true", help="create a new store key (only when none exists)")
    _common(p)

    mcp = sub.add_parser("mcp", help="MCP server").add_subparsers(
        dest="mcp_command", required=True, parser_class=_Parser
    )
    p = mcp.add_parser("serve", help="serve MCP over stdio")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--stdio", action="store_true")
    # Hidden until REMOTE_MODE_READY (OCR-BM16-4): never shown in --help. Optional HOST:PORT replaces [remote].bind.
    group.add_argument("--http", nargs="?", const="", default=None, help=argparse.SUPPRESS)
    _common(p)

    bench = sub.add_parser("benchmark", help="environment-integrity benchmark").add_subparsers(
        dest="benchmark_command", required=True, parser_class=_Parser
    )
    p = bench.add_parser("run", help="audit label-blind copies of a suite and score them")
    p.add_argument("suite", nargs="?", default="benchmarks/integrity-v0")
    p.add_argument("--labels-dir", default=None, metavar="DIR")
    p.add_argument("--mode", choices=("quick", "standard", "deep"), default="standard")
    p.add_argument("--work-dir", default=None, metavar="DIR")
    p.add_argument("--approve", action="store_true", help="approve each case's spec on this TTY first")
    p.add_argument("--offline", action="store_true")
    _common(p)

    p = sub.add_parser("gc", help="delete expired logs and unreferenced artifacts")
    p.add_argument("--older-than", type=int, default=None, metavar="DAYS")
    _common(p)
    return parser


# --------------------------------------------------------------------------------------------
# Session: one composed engine per command
# --------------------------------------------------------------------------------------------
class Session:
    """The composed engine and call context of one command (composition is lazy)."""

    def __init__(self, args: argparse.Namespace, *, offline: bool = False, consent: Any | None = None) -> None:
        from ontral_boundary.app.compose import AppSettings, compose  # noqa: PLC0415
        from ontral_boundary.contracts.enums import Surface  # noqa: PLC0415

        roots = tuple(args.root) if args.root else (".",)
        self.composition = compose(
            AppSettings(
                roots=roots,
                state_dir=args.state_dir,
                config_dir=args.config_dir,
                allow_broad_root=args.allow_broad_root,
                offline=offline,
                surface=Surface.CLI,
            ),
            consent=consent,
        )
        self.engine = self.composition.engine
        self.ctx = self.composition.context()

    def close(self) -> None:
        self.engine.close(timeout_s=5.0)


def absolute(path: str | None) -> str | None:
    """A command-line path made absolute against the shell's working directory (shell semantics)."""
    import os  # noqa: PLC0415

    return None if path is None else os.path.abspath(path)


def _environment_id(session: Session, path_or_id: str) -> str:
    from ontral_boundary.contracts.engine import InspectRequest  # noqa: PLC0415

    if path_or_id.startswith("env_") and not Path(path_or_id).exists():
        return path_or_id
    return str(session.engine.inspect(InspectRequest(path=str(absolute(path_or_id))), session.ctx).environment_id)


class _TimelineTail:
    """Mirrors new timeline events of an audit to stderr (``--verbose``), bounded per poll."""

    def __init__(self, session: Session, audit_id: str, out: Output) -> None:
        self._out = out
        self._offset = 0
        with session.engine.sessions.open() as store:
            self._path = Path(store.log_path(audit_id))

    def poll(self) -> None:
        try:
            if self._path.is_symlink() or not self._path.is_file():
                return
            with self._path.open("rb") as handle:
                handle.seek(self._offset)
                chunk = handle.read(256 * 1024)
        except OSError:
            return
        if not chunk:
            return
        end = chunk.rfind(b"\n")
        if end < 0:
            return
        self._offset += end + 1
        from .render import clean  # noqa: PLC0415

        for line in chunk[: end + 1].decode("utf-8", "replace").splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            raw_fields = event.get("fields")
            fields: dict[str, Any] = raw_fields if isinstance(raw_fields, dict) else {}
            name = event.get("event")
            step = fields.get("step_id")
            self._out.note(f"  [timeline] {clean(name or '?', 80)}{' ' + clean(step, 80) if step else ''}")


def _wait_audit(
    session: Session,
    audit_id: str,
    out: Output,
    *,
    bound_s: float = DEFAULT_AUDIT_WAIT_BOUND_S,
    controller: Any | None = None,
) -> tuple[Any, bool]:
    """Wait for ``audit_id`` in bounded slices; returns ``(result, interrupted)``.

    A shutdown request (SIGINT/SIGTERM) ends the wait; the caller then cancels owned audits.
    """
    from ontral_boundary.app.signals import WAIT_SLICE_S  # noqa: PLC0415
    from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES  # noqa: PLC0415

    tail = _TimelineTail(session, audit_id, out) if out.verbose else None
    deadline = time.monotonic() + bound_s
    last = ""
    while True:
        result = session.engine.audit_wait(audit_id, WAIT_SLICE_S, session.ctx)
        if tail is not None:
            tail.poll()
        if result.status in TERMINAL_AUDIT_STATUSES:
            return result, False
        if controller is not None and controller.requested:
            return result, True
        if not out.as_json:
            line = f"audit {audit_id}: {result.status.value}"
            if line != last:
                out.note(line)
                last = line
        if time.monotonic() >= deadline:
            return result, False


# --------------------------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------------------------
def cmd_inspect(args: argparse.Namespace, out: Output) -> int:
    from ontral_boundary.contracts.engine import InspectRequest  # noqa: PLC0415

    session = Session(args)
    try:
        result = session.engine.inspect(
            InspectRequest(path=str(absolute(args.path)), adapter=args.adapter, include_files=args.include_files),
            session.ctx,
        )
        warnings = session.engine.repository_warnings(str(absolute(args.path)), session.ctx)
        for warning in (*session.composition.config.warnings, *warnings):
            out.note(f"warning: {warning}")
        if out.as_json:
            out.emit(result)
            return EXIT_OK
        with session.engine.sessions.open() as store:
            manifest = store.environments.get(result.environment_id)
        out.renderer().inspect(result, manifest)
        return EXIT_OK
    finally:
        session.close()


def cmd_spec(args: argparse.Namespace, out: Output) -> int:
    from ontral_boundary.contracts.engine import SpecDraftRequest, SpecValidateRequest  # noqa: PLC0415

    session = Session(args)
    try:
        if args.spec_command == "approve":
            from .approve import run_approval  # noqa: PLC0415

            code, result = run_approval(
                session.engine,
                session.ctx,
                args.spec_id,
                args.requirement,
                stdin=sys.stdin,
                stdout=sys.stdout if not out.as_json else sys.stderr,
                stderr=sys.stderr,
            )
            if result is not None and out.as_json:
                out.emit(result)
            return code
        environment_id = _environment_id(session, args.path)
        if args.spec_command == "draft":
            req = SpecDraftRequest(environment_id=environment_id)
            result = session.engine.spec_draft(req, session.ctx)
            if args.write:
                target = Path(args.write)
                with target.open("x", encoding="utf-8", newline="\n") as handle:
                    handle.write(session.engine.spec_draft_toml(req, session.ctx))
                out.note(f"draft written to {target} (status DRAFT: a human must review and approve it)")
            if out.as_json:
                out.emit(result)
            else:
                out.renderer().line(f"Draft {result.draft_spec_id} (DRAFT, never authoritative)")
                for item in result.requirements:
                    out.renderer().line(f"  {item.id}: {item.statement}")
            return EXIT_OK
        validated = session.engine.spec_validate(
            SpecValidateRequest(environment_id=environment_id, spec_path=args.spec), session.ctx
        )
        if out.as_json:
            out.emit(validated)
        else:
            render = out.renderer()
            render.line(f"Spec {validated.spec_id}: {validated.status.value}")
            for issue in validated.issues:
                render.line(f"  {issue.severity} {issue.code}: {issue.message}")
            for cov in validated.oracle_coverage:
                render.line(f"  oracle {cov.requirement_id}: {cov.status}")
            render.next_actions(validated.next_actions)
        has_error = any(i.severity == "ERROR" for i in validated.issues)
        return EXIT_USAGE if has_error else EXIT_OK
    finally:
        session.close()


def cmd_audit(args: argparse.Namespace, out: Output) -> int:
    from ontral_boundary.app.signals import ShutdownController  # noqa: PLC0415
    from ontral_boundary.contracts.engine import AuditRequest  # noqa: PLC0415
    from ontral_boundary.contracts.records import Budget  # noqa: PLC0415

    session = Session(args, offline=args.offline)
    controller = ShutdownController(session.engine, lambda: session.ctx)
    try:
        environment_id = _environment_id(session, args.path)
        budget = None
        if args.budget_wall_time is not None or args.max_executions is not None:
            budget = Budget(wall_time_s=args.budget_wall_time, max_executions=args.max_executions)
        req = AuditRequest(
            environment_id=environment_id,
            mode=args.mode,
            checks=tuple(args.checks) if args.checks else None,
            budget=budget,
            offline=args.offline,
            wait_s=0,
            idempotency_key=args.idempotency_key,
        )
        with controller.installed():
            handle = session.engine.audit_start(req, session.ctx)
            if not out.as_json:
                out.note(f"audit {handle.audit_id} started ({args.mode})")
            # The audit runs on this process's threads, so the command always waits for it: there is
            # no --no-wait (the process would exit and take the audit with it).
            result, interrupted = _wait_audit(session, handle.audit_id, out, controller=controller)
            if interrupted:
                report = controller.shutdown()
                out.note(f"{report.reason}: cancelled {len(report.cancelled)} audit(s) owned by this process")
                result = session.engine.audit_status(handle.audit_id, session.ctx)
                if out.as_json:
                    out.emit(result)
                else:
                    out.renderer().audit(result)
                return EXIT_INCOMPLETE
        evidence_path = None if args.no_evidence else _audit_evidence(session, result, out)
        if out.as_json:
            out.emit(result)
            if evidence_path:
                out.note(f"Evidence: {evidence_path}")
        else:
            out.renderer().audit(result, evidence_path=evidence_path)
        if _backend_unsupported(result):
            out.note(DOCTOR_HINT)
        return exit_code_for_audit(result)
    finally:
        session.close()


def _audit_evidence(session: Session, result: Any, out: Output) -> str | None:
    """Build the evidence packet of a finished audit (JSON and Markdown) and return the report path.

    An audit that did not complete, or whose evidence BM-13 refuses as incomplete, gets no packet
    here (``boundary evidence build --allow-incomplete`` writes one labelled INCOMPLETE).
    """
    from ontral_boundary.contracts.engine import EvidenceRequest  # noqa: PLC0415
    from ontral_boundary.contracts.errors import BoundaryError  # noqa: PLC0415

    if result.status.value != "COMPLETED":
        return None
    try:
        built = session.engine.evidence_build(EvidenceRequest(audit_id=result.audit_id), session.ctx)
    except BoundaryError as exc:
        out.note(f"evidence not written ({exc.code.value}); run boundary evidence build {result.audit_id}")
        return None
    report = next((f.path for f in built.files if f.format == "markdown"), None)
    return report or (built.files[0].path if built.files else None)


def cmd_status(args: argparse.Namespace, out: Output) -> int:
    session = Session(args)
    try:
        if args.wait > 0:
            result = session.engine.audit_wait(args.audit_id, min(args.wait, 110), session.ctx)
        else:
            result = session.engine.audit_status(args.audit_id, session.ctx)
        if out.as_json:
            out.emit(result)
        else:
            out.renderer().audit(result)
        return exit_code_for_audit(result)
    finally:
        session.close()


def cmd_cancel(args: argparse.Namespace, out: Output) -> int:
    session = Session(args)
    try:
        result = session.engine.cancel(args.audit_id, args.reason, session.ctx)
        if out.as_json:
            out.emit(result)
        else:
            out.renderer().mapping(f"Cancel {result.audit_id}: {result.status}", result.model_dump(mode="json"))
        return EXIT_INCOMPLETE if result.status != "ALREADY_TERMINAL" else EXIT_OK
    finally:
        session.close()


def _confirm_exit(result: Any) -> int:
    status = result.status.value
    if status != "COMPLETED":
        return EXIT_INCOMPLETE
    outcome = result.outcome.value if result.outcome is not None else None
    if outcome == "CONFIRMED":
        return EXIT_CONFIRMED
    if outcome in ("NOT_REPRODUCED", None):
        return EXIT_OK
    return EXIT_INCOMPLETE


def cmd_confirm(args: argparse.Namespace, out: Output, *, witness: bool = False) -> int:
    from ontral_boundary.app.signals import ShutdownController  # noqa: PLC0415
    from ontral_boundary.contracts.engine import ConfirmRequest, confirm_result_from  # noqa: PLC0415

    session = Session(args)
    controller = ShutdownController(session.engine, lambda: session.ctx)
    try:
        if witness:
            target = args.file
            fields: dict[str, Any] = (
                {"witness_id": target} if target.startswith("wit_") and not Path(target).exists() else {}
            )
            if not fields:
                fields = {"witness_path": absolute(target)}
            req = ConfirmRequest(reproductions=args.reproductions, wait_s=0, **fields)
            with controller.installed():
                handle = session.engine.confirm_replay(
                    req, session.ctx, against=args.against, environment_path=absolute(args.environment)
                )
                result, interrupted = _wait_audit(session, handle.audit_id, out, controller=controller)
        else:
            req = ConfirmRequest(
                finding_id=args.finding_id,
                reproductions=args.reproductions,
                include_controls=not args.no_controls,
                wait_s=0,
            )
            with controller.installed():
                handle = session.engine.confirm_start(req, session.ctx)
                result, interrupted = _wait_audit(session, handle.audit_id, out, controller=controller)
        if interrupted:
            controller.shutdown()
            result = session.engine.audit_status(handle.audit_id, session.ctx)
        confirmed = confirm_result_from(result)
        if out.as_json:
            out.emit(confirmed)
        else:
            out.renderer().mapping(f"Confirmation {confirmed.audit_id}", confirmed.model_dump(mode="json"))
        return EXIT_INCOMPLETE if interrupted else _confirm_exit(confirmed)
    finally:
        session.close()


def cmd_diff(args: argparse.Namespace, out: Output) -> int:
    from ontral_boundary.contracts.engine import DiffBaseRef, DiffRequest  # noqa: PLC0415

    session = Session(args)
    try:
        base = args.base
        if base.startswith("aud_"):
            ref = DiffBaseRef(audit_id=base)
        elif base.startswith("env_") and not Path(base).exists():
            ref = DiffBaseRef(environment_id=base)
        else:
            ref = DiffBaseRef(packet_path=absolute(base))
        target = args.target
        if target.startswith("env_") and not Path(target).exists():
            req = DiffRequest(base=ref, target_environment_id=target)
        else:
            req = DiffRequest(base=ref, target_path=absolute(target))
        result = session.engine.diff(req, session.ctx)
        if out.as_json:
            out.emit(result)
        else:
            render = out.renderer()
            render.line(f"Diff {result.diff_id}")
            for decision in result.evidence[:200]:
                data = decision.model_dump(mode="json")
                render.line(f"  {data.get('decision', '?')}: {data.get('evidence_id', data)}")
            render.next_actions(result.next_actions)
        return EXIT_OK
    finally:
        session.close()


def cmd_evidence(args: argparse.Namespace, out: Output) -> int:
    from ontral_boundary.contracts.engine import EvidenceRequest, VerifyRequest  # noqa: PLC0415

    session = Session(args)
    try:
        if args.evidence_command == "build":
            req = EvidenceRequest(
                audit_id=args.audit_id,
                formats=tuple(dict.fromkeys(args.format)) if args.format else ("json", "markdown"),
                output_dir=absolute(args.output_dir),
                sign=args.sign,
            )
            result = session.engine.evidence_build(req, session.ctx, allow_incomplete=args.allow_incomplete)
            if out.as_json:
                out.emit(result)
            else:
                render = out.renderer()
                render.line(f"Packet {result.packet_id} ({result.completeness.status})")
                for item in result.files:
                    render.line(f"  {item.format}: {item.path}")
            return EXIT_OK if result.completeness.status == "COMPLETE" else EXIT_INCOMPLETE
        if args.evidence_command == "verify":
            from ontral_boundary.evidence.verify import VerifyPolicy  # noqa: PLC0415

            target = args.file
            if target.startswith("evp_") and not Path(target).exists():
                vreq = VerifyRequest(packet_id=target, check_environment=args.check_environment)
            elif target.startswith("wit_") or Path(target).name.startswith("wit_") or "witness" in Path(target).name:
                vreq = VerifyRequest(witness_path=absolute(target), check_environment=args.check_environment)
            else:
                vreq = VerifyRequest(packet_path=absolute(target), check_environment=args.check_environment)
            policy = VerifyPolicy(
                require_signature=args.require_signature,
                bundle=not args.packet_only,
                require_reports=tuple(args.require_report or ()),
            )
            verified = session.engine.verify(
                vreq, session.ctx, environment_path=absolute(args.environment), policy=policy
            )
            if out.as_json:
                out.emit(verified)
            else:
                render = out.renderer()
                render.line(f"Verified: {verified.verified} (signature {verified.signature})")
                for check in verified.checks:
                    render.line(f"  {check.result:<11} {check.check} {check.detail or ''}")
            return EXIT_OK if verified.verified else EXIT_USAGE
        return _evidence_show(session, args, out)
    finally:
        session.close()


def _evidence_show(session: Session, args: argparse.Namespace, out: Output) -> int:
    """Render a packet only after verification passed (OCR-BM13-4); never print bundle files."""
    from ontral_boundary.contracts.engine import VerifyRequest  # noqa: PLC0415
    from ontral_boundary.evidence.verify import VerifyPolicy  # noqa: PLC0415

    target = args.id
    if target.startswith("evp_") and not Path(target).exists():
        vreq = VerifyRequest(packet_id=target)
    else:
        vreq = VerifyRequest(packet_path=absolute(target))
    verified = session.engine.verify(vreq, session.ctx, policy=VerifyPolicy(bundle=vreq.packet_path is not None))
    if not verified.verified:
        out.note("the packet did not verify; refusing to show it (run boundary evidence verify for details)")
        if out.as_json:
            out.emit(verified)
        return EXIT_USAGE
    packet_id = target if vreq.packet_id is not None else None
    if packet_id is None:
        raw = json.loads(Path(target).read_bytes()[: 64 * 1024 * 1024])
        packet_id = str(raw.get("packet_id")) if isinstance(raw, dict) else None
    if packet_id is None:
        out.note("the packet has no packet_id")
        return EXIT_USAGE
    content = session.engine.read_resource(f"boundary://evidence/{packet_id}/report", session.ctx)
    if out.as_json:
        out.emit({"packet_id": packet_id, "verified": True, "report_markdown": content.text})
    else:
        out.stdout.write(content.text if content.text.endswith("\n") else content.text + "\n")
    return EXIT_OK


def cmd_witness(args: argparse.Namespace, out: Output) -> int:
    if args.witness_command == "replay":
        return cmd_confirm(args, out, witness=True)
    from ontral_boundary.contracts.engine import GetRequest  # noqa: PLC0415

    session = Session(args)
    try:
        if out.as_json:
            out.emit(session.engine.get(GetRequest(id=args.witness_id, max_bytes=200_000), session.ctx))
        else:
            content = session.engine.read_resource(f"boundary://witness/{args.witness_id}/markdown", session.ctx)
            out.stdout.write(content.text if content.text.endswith("\n") else content.text + "\n")
        return EXIT_OK
    finally:
        session.close()


def cmd_doctor(args: argparse.Namespace, out: Output) -> int:
    from .doctor import run_doctor  # noqa: PLC0415

    return run_doctor(args, out)


def cmd_mcp(args: argparse.Namespace, out: Output) -> int:
    from .serve import serve  # noqa: PLC0415

    return serve(args, out)


def cmd_benchmark(args: argparse.Namespace, out: Output) -> int:
    from .bench import run_benchmark  # noqa: PLC0415

    return run_benchmark(args, out)


def cmd_gc(args: argparse.Namespace, out: Output) -> int:
    from ontral_boundary.store.retention import gc  # noqa: PLC0415

    session = Session(args)
    try:
        user = session.composition.config.user
        days = args.older_than or (user.retention.days if user is not None and user.retention is not None else 30)
        with session.engine.sessions.open() as store:
            report = gc(store, retention_days=days)
        data = report.to_json() if hasattr(report, "to_json") else {"report": str(report)}
        if out.as_json:
            out.emit(data)
        else:
            out.renderer().mapping(f"gc (older than {days} days)", data)
        return EXIT_OK
    finally:
        session.close()


COMMANDS: Final[dict[str, Callable[[argparse.Namespace, Output], int]]] = {
    "inspect": cmd_inspect,
    "spec": cmd_spec,
    "audit": cmd_audit,
    "status": cmd_status,
    "cancel": cmd_cancel,
    "confirm": cmd_confirm,
    "diff": cmd_diff,
    "evidence": cmd_evidence,
    "witness": cmd_witness,
    "doctor": cmd_doctor,
    "mcp": cmd_mcp,
    "benchmark": cmd_benchmark,
    "gc": cmd_gc,
}


class _NoTraceback(logging.Formatter):
    """``LEVEL name: message`` only: never a traceback, never the exception's text."""

    def format(self, record: logging.LogRecord) -> str:
        suffix = " (details in the local log)" if record.exc_info else ""
        return f"{record.levelname} {record.name}: {record.getMessage()}{suffix}"


def _linked(path: Path) -> bool:
    """True when ``path`` is a symlink or a Windows reparse point (junction); an unreadable entry counts too."""
    import os  # noqa: PLC0415
    import stat  # noqa: PLC0415

    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    return stat.S_ISLNK(info.st_mode) or bool(reparse)


class _LocalLog(logging.Handler):
    """ERROR records with their traceback, appended to ``<state>/logs/boundary-cli.log``.

    The file (and its directory) is created on the first error only, so a refused startup leaves no
    state directory behind. A link (symlink or Windows junction) at **any** component from the state
    directory down to the log file is refused, checked before anything is created and again after
    (the state directory may live inside a repository). A write failure is dropped silently (never
    printed to stderr).
    """

    def __init__(self) -> None:
        super().__init__(logging.ERROR)
        self.path: Path | None = None
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        path = self.path
        if path is None:
            return
        try:
            text = self.format(record)
            chain = (path.parent.parent, path.parent, path)  # <state>, <state>/logs, the log file
            if any(_linked(component) for component in chain):
                return
            path.parent.mkdir(parents=True, exist_ok=True)
            if any(_linked(component) for component in chain):
                return
            with path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(text + "\n")
        except Exception:  # noqa: BLE001 - logging must never raise or print into the user's streams
            return


_STDERR_HANDLER: Final = logging.StreamHandler(sys.stderr)
_STDERR_HANDLER.setFormatter(_NoTraceback())
_LOCAL_LOG: Final = _LocalLog()
LOCAL_LOG_NAME: Final = "boundary-cli.log"
DOCTOR_HINT: Final = "hint: run 'boundary doctor' to see what this machine provides"


def local_log_path(args: argparse.Namespace) -> Path:
    """Where this command's internal errors are logged: ``<state dir>/logs/boundary-cli.log``."""
    from ontral_boundary.store.layout import resolve_state_dir  # noqa: PLC0415

    roots = getattr(args, "root", None) or ["."]
    return resolve_state_dir(getattr(args, "state_dir", None), roots[0]) / "logs" / LOCAL_LOG_NAME


def log_locally(logger_name: str, message: str) -> None:
    """Record ``message`` at ERROR in the local log only (the caller prints its own one-line note)."""
    record = logging.getLogger(logger_name).makeRecord(logger_name, logging.ERROR, __file__, 0, message, (), None)
    _LOCAL_LOG.handle(record)


def _configure_logging(verbose: bool, err_stream: TextIO, log_path: Path | None) -> None:
    """Logs go to this command's stderr (never stdout, never a traceback) and errors to the local log.

    WARNING by default, INFO with ``--verbose``. Tracebacks are written only to the local log
    named in INTERNAL_ERROR payloads (``boundary-cli.log`` in the state directory's ``logs``).
    """
    root = logging.getLogger("ontral_boundary")
    _STDERR_HANDLER.setStream(err_stream)
    _LOCAL_LOG.path = log_path
    for handler in (_STDERR_HANDLER, _LOCAL_LOG):
        if handler not in root.handlers:
            root.addHandler(handler)
    root.setLevel(logging.INFO if verbose else logging.WARNING)


def _backend_unsupported(result: Any) -> bool:
    """True when a property is UNSUPPORTED because no execution backend is available (doctor hint)."""
    for item in getattr(result, "properties", ()) or ():
        reason = (getattr(item, "reason", None) or "").lower()
        if item.verdict.value == "UNSUPPORTED" and (
            "backend unavailable" in reason or "no execution backend" in reason
        ):
            return True
    return False


def run(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None, stderr: TextIO | None = None) -> int:
    """Run one ``boundary`` command and return its exit code (never raises for command failures)."""
    from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, wrap_exception  # noqa: PLC0415

    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    out = Output(as_json=bool(args.json), stdout=out_stream, stderr=err_stream, verbose=bool(args.verbose))
    log_path = local_log_path(args)
    _configure_logging(bool(args.verbose), err_stream, log_path)
    try:
        return COMMANDS[args.command](args, out)
    except BoundaryError as exc:
        if out.as_json and not out._emitted:
            out.emit(exc.to_payload())
        else:
            out.note(f"error: {exc.code.value}: {exc.message}")
        if exc.code.value == "INTERNAL_ERROR":
            out.note(f"the local log is {log_path}")
        if exc.code.value in ("EXECUTION_BACKEND_UNAVAILABLE", "UNSUPPORTED_CAPABILITY"):
            out.note(DOCTOR_HINT)
        return exit_code_for_error(exc.code.value)
    except KeyboardInterrupt:
        if out.as_json and not out._emitted:
            out.emit(BoundaryError(ErrorCode.AUDIT_CANCELLED, "interrupted").to_payload())
        out.note("interrupted")
        return EXIT_INCOMPLETE
    except Exception as exc:  # noqa: BLE001 - the CLI boundary: report a correlation ID, never a traceback
        wrapped = wrap_exception(exc)
        _LOG.error("boundary %s failed (%s)", args.command, wrapped.correlation_id, exc_info=exc)
        if out.as_json and not out._emitted:
            out.emit(wrapped.to_payload())
        else:
            out.note(f"error: INTERNAL_ERROR ({wrapped.correlation_id})")
        out.note(f"the local log is {log_path}")
        return EXIT_INTERNAL


def main(argv: Sequence[str] | None = None) -> None:
    """``boundary`` console script."""
    raise SystemExit(run(argv))


def serve_stdio_main(argv: Sequence[str] | None = None) -> None:
    """``ontral-boundary-mcp``: equivalent to ``boundary mcp serve --stdio --root .``.

    Accepts the common flags (``--root``, ``--state-dir``, ``--config-dir``, ``--allow-broad-root``).
    Protocol messages only on stdout; logs on stderr.
    """
    extra = list(sys.argv[1:] if argv is None else argv)
    raise SystemExit(run(["mcp", "serve", "--stdio", *extra]))


__all__ = [
    "EXIT_CONFIRMED",
    "EXIT_INCOMPLETE",
    "EXIT_INTERNAL",
    "EXIT_OK",
    "EXIT_USAGE",
    "build_parser",
    "exit_code_for_audit",
    "exit_code_for_error",
    "log_locally",
    "main",
    "run",
    "serve_stdio_main",
]
