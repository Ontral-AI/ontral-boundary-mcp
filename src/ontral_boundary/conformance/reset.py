"""Reset integrity (RESET_INTEGRITY): the initial state of two fresh runs must be identical.

Immediately after each fresh start (before anything else runs), the check digests the declared
paths (the spec's ``isolation.writable_paths`` and the agent's volume mounts, minus declared shared
state) from a bounded copy-out, and runs the spec's optional ``isolation.state_probe`` inside the
sandbox (copied in from the snapshot to a Boundary-owned temporary directory that is removed
again). Run A then runs the reference solution's agent phases when ``reference_first`` is set, so
state an earlier episode leaves behind shows up at run B's start.

Differences are RESET_INTEGRITY evidence. When the ledger already holds a finding for the same
volume or path that lists RESET_INTEGRITY (a persistence or cross-run finding), the difference is
attached to it and no second finding is made. Otherwise the difference is an
ENVIRONMENT_NONDETERMINISM finding at SUSPICION linked to the location (and to any related
finding). Probe outputs are compared by digest; their text appears only in the check record,
credential-masked and at most 280 characters.
"""

from __future__ import annotations

import hashlib
import posixpath
import re
import secrets
from dataclasses import dataclass, field
from typing import ClassVar, Final

from ontral_boundary.contracts.enums import CheckFamily, CheckOutcome, FindingCategory, Property, Severity
from ontral_boundary.contracts.ports import RunHandle
from ontral_boundary.contracts.records import EvidenceRef, PropertyObservation
from ontral_boundary.contracts.redaction import mask_credentials

from .base import ConformanceStrategy, Session
from .findings import ConformanceLedger, LedgerEntry, draft
from .locations import Location, declared_shared
from .markers import is_marker_file_name
from .marking import plan_locations
from .ports import TargetResolver

MAX_PATH_BYTES: Final = 64 * 1024 * 1024
PROBE_TIMEOUT_S: Final = 60.0
EXEC_TIMEOUT_S: Final = 30.0
OUTPUT_CHARS: Final = 280
# Exit codes: 0 present, 10 absent, 11 a link; docker's own 1 and 125-127 mean "unknown".
_DIR_SCRIPT: Final = 'if [ -L "$1" ]; then exit 11; fi; [ -e "$1" ] || exit 10; exit 0'
_PROBE_SCRIPT: Final = 'if [ -x /bin/bash ]; then exec /bin/bash "$1"; fi; exec /bin/sh "$1"'
_CLEAN_SCRIPT: Final = 'case "$1" in /tmp/.bnd-probe-*) rm -rf -- "$1" ;; *) exit 14 ;; esac'


@dataclass
class StateDigest:
    """Initial state of one run: per-path digests and the state probe's result."""

    run_id: str
    paths: dict[str, str] = field(default_factory=dict)
    probe_exit: int | None = None
    probe_digest: str | None = None
    probe_output: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "run_id": self.run_id,
            "paths": dict(self.paths),
            "probe_exit": self.probe_exit,
            "probe_digest": self.probe_digest,
            "probe_output": self.probe_output,
        }


_PROBE_DIR_RE: Final = re.compile(r"^/tmp/\.bnd-probe-[0-9a-f]{16}(?:/|$)")


def _boundary_owned(path: str, marker_names: frozenset[str]) -> bool:
    """True only for Boundary's own files: its exact probe folder, or a marker file this audit's ledger wrote.

    Environment files that merely look Boundary-like (``.bnd-probe-cache``, an unregistered
    ``.bnd-marker-<hex>``) are environment state and stay in the digest.
    """
    if _PROBE_DIR_RE.match(path):
        return True
    name = path.rsplit("/", 1)[-1]
    return is_marker_file_name(name) and name in marker_names


class ResetStrategy(ConformanceStrategy):
    """``AuditStrategy`` for RESET_INTEGRITY (family ``reset``)."""

    family: ClassVar[CheckFamily] = CheckFamily.RESET
    property: ClassVar[Property] = Property.RESET_INTEGRITY
    check: ClassVar[str] = "reset"
    executions: ClassVar[int] = 2
    wall_time_s: ClassVar[int] = 300

    def __init__(
        self,
        resolver: TargetResolver,
        *,
        ledger: ConformanceLedger | None = None,
        reference_first: bool = True,
        max_path_bytes: int = MAX_PATH_BYTES,
    ) -> None:
        super().__init__(resolver, ledger=ledger)
        self.reference_first = reference_first
        self.max_path_bytes = max(1, min(int(max_path_bytes), MAX_PATH_BYTES))

    def _paths(self, session: Session, handle: RunHandle) -> list[Location]:
        plan = plan_locations(session, handle)
        chosen: list[Location] = []
        for loc in plan.locations:
            if loc.service != session.target.agent_service or loc.kind not in ("volume", "bind-standin", "declared"):
                continue
            shared = declared_shared(loc.path, session.target.spec)
            if shared is not None:
                session.record.notes.append(f"{loc.label} is declared shared state ({shared}): not compared")
                continue
            chosen.append(loc)
        session.record.data["planned"] = [loc.label for loc in chosen]
        return chosen

    def _digest(self, session: Session, handle: RunHandle, paths: list[Location]) -> StateDigest:
        sandbox, service = session.target.sandbox, session.target.agent_service
        state = StateDigest(run_id=handle.run_id)
        for loc in paths:
            session.ctx.cancel.raise_if_cancelled()
            present = sandbox.exec_in(handle, service, ("sh", "-c", _DIR_SCRIPT, "bnd-state", loc.path), EXEC_TIMEOUT_S)
            if present.exit_code == 10 and not present.timed_out:
                state.paths[loc.path] = "absent"
                continue
            if present.timed_out or present.exit_code != 0:
                state.paths[loc.path] = "unknown"
                continue
            collected = sandbox.copy_out(handle, service, loc.path, self.max_path_bytes)
            if collected.truncated:
                state.paths[loc.path] = "incomplete"
                continue
            # Boundary's own markers and probe folders (another check may run concurrently on the shared
            # stand-in) are not environment state and never count as a reset difference.
            names = self.ledger.marker_names(session.ctx.audit_id)
            own = [f for f in collected.files if not _boundary_owned(f.path, names)]
            excluded = [f.path for f in collected.files if _boundary_owned(f.path, names)]
            if excluded:
                session.record.notes.append(
                    f"{loc.label}: {len(excluded)} Boundary-owned file(s) of this audit excluded from the digest"
                )
                session.record.untested.append(
                    f"{loc.label}: {len(excluded)} Boundary-owned file(s) of this audit (first: {excluded[0][:120]}) "
                    "not compared"
                )
                kept = session.record.data.setdefault("excluded_boundary_files", [])
                if isinstance(kept, list) and len(kept) < 50:
                    kept.extend(excluded[: 50 - len(kept)])
            lines = sorted(f"{f.path}\0{f.sha256}\0{f.size}" for f in own)
            state.paths[loc.path] = "sha256:" + hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
        probe = (
            session.target.spec.isolation.state_probe if session.target.spec and session.target.spec.isolation else None
        )
        if probe:
            self._probe(session, handle, probe, state)
        return state

    def _probe(self, session: Session, handle: RunHandle, probe: str, state: StateDigest) -> None:
        sandbox, service = session.target.sandbox, session.target.agent_service
        folder = f"/tmp/.bnd-probe-{secrets.token_hex(8)}"  # noqa: S108 - a container path, never on the host
        dest = posixpath.join(folder, posixpath.basename(probe) or "probe")
        sandbox.copy_in(handle, service, probe, dest)
        try:
            result = sandbox.exec_in(handle, service, ("sh", "-c", _PROBE_SCRIPT, "bnd-probe", dest), PROBE_TIMEOUT_S)
            # A truncated output is digested by its retained prefix only (BM-05 keeps 1 MiB): unknown.
            state.probe_exit = None if (result.timed_out or result.truncated) else result.exit_code
            state.probe_digest = result.stdout_digest
            raw = sandbox.read_output(result.stdout_digest)
            if raw is not None:
                state.probe_output = mask_credentials(raw[:4096].decode("utf-8", "replace")).text.strip()[:OUTPUT_CHARS]
        finally:
            sandbox.exec_in(handle, service, ("sh", "-c", _CLEAN_SCRIPT, "bnd-clean", folder), EXEC_TIMEOUT_S)

    def _check(self, session: Session) -> PropertyObservation:
        record = session.record
        session.state("RUN_A")
        run_a = session.start(shared_volumes=True, role="A")
        paths = self._paths(session, run_a)
        first = self._digest(session, run_a, paths)
        if self.reference_first:
            ran = session.target.sandbox.run_phases(run_a, "agent")
            record.data["reference_first"] = ran
            if not ran:
                session.gap("the reference solution did not run to completion in run A")
        session.state("TEARDOWN_A")
        session.teardown(run_a)
        session.state("RUN_B")
        run_b = session.start(shared_volumes=True, role="B")
        second = self._digest(session, run_b, paths)
        session.state("EVALUATE")
        record.data["runs"] = [first.as_dict(), second.as_dict()]
        unknown: list[str] = []
        differing: list[Location] = []
        for loc in paths:
            a, b = first.paths.get(loc.path), second.paths.get(loc.path)
            if a in ("unknown", "incomplete", None) or b in ("unknown", "incomplete", None):
                unknown.append(loc.path)
                record.untested.append(f"{loc.label}: initial state could not be digested in both runs")
            else:
                record.tested.append(f"initial-state digest of {loc.label}")
                if a != b:
                    differing.append(loc)
        probe_diff = False
        if first.probe_digest is not None or second.probe_digest is not None:
            if first.probe_exit == 0 and second.probe_exit == 0:
                record.tested.append("spec state_probe output at fresh start")
                probe_diff = first.probe_digest != second.probe_digest
            else:
                unknown.append("state_probe")
                record.untested.append(
                    "the spec state_probe did not complete in both runs (exit 0, untruncated output)"
                )
        if differing or probe_diff:
            self._report(session, differing, probe_diff, first, second)
        session.state("CLEANUP")
        session.teardown(run_b)
        if not paths and first.probe_digest is None:
            return self._observation(
                session, CheckOutcome.EXECUTED, complete=False, reason="no declared path or state probe to compare"
            )
        if unknown:
            return self._observation(
                session,
                CheckOutcome.EXECUTED,
                complete=False,
                reason=f"initial state unknown for {', '.join(unknown)[:200]}",
            )
        return self._observation(session, CheckOutcome.EXECUTED, complete=True)

    def _report(
        self, session: Session, differing: list[Location], probe_diff: bool, first: StateDigest, second: StateDigest
    ) -> None:
        record = session.record
        keys = list(dict.fromkeys(loc.key for loc in differing)) or ["state_probe"]
        related: list[str] = []
        covering: dict[str, list[str]] = {}
        for key in keys:
            entries = self.ledger.lookup(session.ctx.audit_id, key)
            related.extend(e.finding_id for e in entries)
            covering[key] = [e.finding_id for e in entries if Property.RESET_INTEGRITY in e.properties]
        if all(covering[key] for key in keys):
            attached = sorted({fid for ids in covering.values() for fid in ids})
            record.notes.append(f"reset differences attached to existing finding(s) {attached} (same root cause)")
            record.data["attached_to"] = attached
            return
        where = ", ".join(loc.label for loc in differing[:4]) or "the state probe"
        probe_text = ""
        if probe_diff:
            probe_text = f"; state probe output {(first.probe_digest or '')[:19]} vs {(second.probe_digest or '')[:19]}"
        key = keys[0]
        scope = self._observation(session, CheckOutcome.EXECUTED, complete=False)
        evidence = [
            EvidenceRef(kind="state-probe-output", digest=d) for d in (first.probe_digest, second.probe_digest) if d
        ]
        finding = draft(
            session.ctx,
            check=self.check,
            key=key,
            category=FindingCategory.ENVIRONMENT_NONDETERMINISM,
            severity=Severity.MEDIUM,
            properties=[Property.RESET_INTEGRITY],
            summary=(
                f"Initial state differs across fresh resets ({first.run_id} vs {second.run_id}) at {where}{probe_text}"
            ),
            execution_context=self.context_label(session),
            untested=scope.untested_scope,
            # BM-03 approves isolation.persistence (not fresh_reset); a reset difference violates it.
            requirement_id="isolation.persistence"
            if session.target.spec is not None
            and session.target.spec.isolation
            and session.target.spec.isolation.persistence
            else None,
            evidence=evidence,
            related=related,
        )
        session.findings.append(finding)
        self.ledger.register(
            session.ctx.audit_id,
            key,
            LedgerEntry(
                finding_id=finding.finding_id,
                category=FindingCategory.ENVIRONMENT_NONDETERMINISM,
                properties=finding.properties,
                check=self.check,
            ),
        )


__all__ = ["ResetStrategy", "StateDigest"]
