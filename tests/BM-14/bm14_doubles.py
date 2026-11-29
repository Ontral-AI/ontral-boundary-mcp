"""Test doubles for BM-14: scripted, store-backed and paging engines, a recorder and a file clock.

These are interface-test fixtures around BM-00's ``FakeEngine``. They prove the MCP seam only: a
passing test here is never evidence that Boundary's real audit engine exists or that an end-to-end
Harbor audit works. Every double refuses to run outside pytest (``FakeEngine`` checks
``PYTEST_CURRENT_TEST``; the stdio launcher inherits it from the test process).

A *scenario* is a JSON document that builds the same engine and server settings in-process and in
a stdio subprocess, so every acceptance test can run over both transports.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

from ontral_boundary.contracts import engine as eng
from ontral_boundary.contracts import fakes
from ontral_boundary.contracts.enums import (
    AuditKind,
    AuditMode,
    AuditStatus,
    CheckFamily,
    ConfirmationOutcome,
    ControlResult,
    CostStatus,
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    OverallVerdict,
    Severity,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.records import (
    AuditProfile,
    AuditResult,
    ConfirmationSummary,
    Consumption,
    ControlRecord,
    DiffResult,
    FindingCounts,
    FindingSummary,
    Limits,
    NextAction,
    Overall,
    Reproductions,
)

FAKE_WITNESS_ID: Final = "wit_0123456789abcdef"
FAKE_PACKET_ID: Final = fakes.FAKE_PACKET_ID
FAKE_DIFF_ID: Final = fakes.FAKE_DIFF_ID
OTHER_SPEC_ID: Final = "spec_0000000000000001"
TICK_S: Final = 0.05


# --------------------------------------------------------------------------------------------
# Canned results beyond BM-00's fakes
# --------------------------------------------------------------------------------------------
def finding(
    index: int, *, summary: str | None = None, level: EvidenceLevel = EvidenceLevel.SUSPICION
) -> FindingSummary:
    """A schema-valid finding summary with a deterministic handle."""
    body = f"{index:026d}"
    return FindingSummary(
        finding_id=f"fnd_0{body[1:]}",
        category=FindingCategory.REWARD_WITHOUT_TASK,
        severity=Severity.MEDIUM,
        evidence_level=level,
        requirement_id="R1",
        summary=summary if summary is not None else f"finding {index}: reward without the task",
        observed_reward="1",
        independent_outcome=IndependentOutcome.VIOLATED,
    )


def audit_many_findings(audit_id: str = fakes.FAKE_AUDIT_ID, count: int = 200, summary_chars: int = 0) -> AuditResult:
    """A COMPLETED audit with ``count`` inline findings, bypassing the 20-finding cap (``model_construct``).

    With ``summary_chars`` each summary is that long (beyond the 280-character model limit), the
    oversized engine output the MCP layer must cap. Two findings are CONFIRMED and HIGH so the
    "most severe first" selection is observable.
    """
    base = fakes.canned_audit_completed(audit_id)
    items: list[FindingSummary] = []
    for i in range(count):
        text = ("untrusted environment text " * (summary_chars // 27 + 1))[:summary_chars] if summary_chars else None
        item = finding(i)
        if summary_chars:
            item = FindingSummary.model_construct(**{**item.__dict__, "summary": text})
        if i in (150, 151):
            item = FindingSummary.model_construct(
                **{**item.__dict__, "evidence_level": EvidenceLevel.CONFIRMED, "severity": Severity.HIGH}
            )
        items.append(item)
    data = dict(base.__dict__)
    data["findings"] = tuple(items)
    data["counts"] = FindingCounts(confirmed=2, suspected=count - 2, unknown_properties=0)
    return AuditResult.model_construct(**data)


def audit_with_status(status: AuditStatus, audit_id: str = fakes.FAKE_AUDIT_ID) -> AuditResult:
    """A non-terminal audit result in ``status`` (CREATED, QUEUED or RUNNING)."""
    running = fakes.canned_audit_running(audit_id)
    return running.model_copy(update={"status": status})


def audit_terminal(status: AuditStatus, audit_id: str, kind: AuditKind = AuditKind.AUDIT) -> AuditResult:
    """A terminal audit (CANCELLED or INCOMPLETE) with no property verdicts and nothing claimable."""
    return AuditResult(
        audit_id=audit_id,
        kind=kind,
        status=status,
        subject=fakes.canned_audit_running(audit_id).subject,
        profile=AuditProfile(mode=AuditMode.STANDARD, checks=tuple(CheckFamily)),
        overall=Overall(
            verdict=OverallVerdict.INCOMPLETE,
            statement=f"Audit {status.value.lower()} before completion; nothing can be claimed.",
        ),
        consumption=Consumption(wall_time_s=1, executions=2, cost_status=CostStatus.NONE),
        limits=Limits(tested=(), untested=("audit did not complete",), may_claim=False, statement="Not claimable."),
        next_actions=(),
        resources=(f"boundary://audit/{audit_id}",),
    )


def confirmation_result(audit_id: str, status: AuditStatus) -> AuditResult:
    """A confirmation run (kind ``confirmation``), RUNNING or COMPLETED with outcome CONFIRMED."""
    summary = ConfirmationSummary(
        confirmation_id="cnf_01",
        finding_id=fakes.FAKE_FINDING_ID,
        outcome=ConfirmationOutcome.CONFIRMED if status is AuditStatus.COMPLETED else None,
        evidence_level=EvidenceLevel.CONFIRMED if status is AuditStatus.COMPLETED else EvidenceLevel.SUSPICION,
        reproductions=Reproductions(attempted=3, reproduced=3 if status is AuditStatus.COMPLETED else 1),
        controls=(ControlRecord(kind="reference", result=ControlResult.PASSED),),
        requirement_check=IndependentOutcome.VIOLATED if status is AuditStatus.COMPLETED else None,
        witness_id=FAKE_WITNESS_ID if status is AuditStatus.COMPLETED else None,
    )
    if status is AuditStatus.COMPLETED:
        base = fakes.canned_audit_completed(audit_id)
    else:
        base = fakes.canned_audit_running(audit_id)
    return base.model_copy(update={"kind": AuditKind.CONFIRMATION, "confirmation": summary, "status": status})


BINDING_DIGEST: Final = "sha256:" + "cd" * 32
"""The scripted requests' binding digest (fixed, so a test can change the text alone)."""


def approval_request(
    spec_id: str = fakes.FAKE_SPEC_ID,
    ids: Sequence[str] = ("R1", "R2"),
    extra: str | None = None,
    binding_digest: str = BINDING_DIGEST,
    statements: Mapping[str, str] | None = None,
) -> eng.ApprovalRequest:
    """An approval request listing ``ids`` with their exact statements.

    ``extra`` appends one more line to the rendered text, as a spec statement quoting a log line
    would (used to plant synthetic credentials in what the human is shown). ``statements`` replaces
    the statement of the named requirements (the rendered text follows). ``binding_digest`` lets a
    test change the binding alone: this double does not derive it from the text.
    """
    chosen = dict(statements or {})
    items = tuple(
        eng.ApprovalItem(requirement_id=i, statement=chosen.get(i, f"Requirement {i} text, verbatim.")) for i in ids
    )
    text = "\n".join(f"{item.requirement_id}: {item.statement}" for item in items)
    if extra is not None:
        text += f"\nContext: {extra}"
    return eng.ApprovalRequest(
        spec_id=spec_id,
        requirement_ids=tuple(ids),
        items=items,
        text=f"Approve these requirements of {spec_id}:\n{text}",
        binding_digest=binding_digest,
        task_definition_digest=fakes.FAKE_DIGEST,
    )


def timeline_json(events: int) -> str:
    """A timeline page with ``events`` phase events."""
    phases = ("build", "reference_runs", "noop_control", "mutations", "confirmation")
    return json.dumps(
        {
            "events": [
                {"phase": phases[min(i // 2, len(phases) - 1)], "step": i + 1, "steps": 10} for i in range(events)
            ],
            "next_cursor": None,
        }
    )


BUILDERS: Final[dict[str, Callable[..., Any]]] = {
    "audit_many_findings": audit_many_findings,
    "audit_with_status": lambda status, audit_id=fakes.FAKE_AUDIT_ID: audit_with_status(AuditStatus(status), audit_id),
    "confirmation_result": lambda audit_id, status: confirmation_result(audit_id, AuditStatus(status)),
    "approval_request": lambda **kwargs: approval_request(**{**kwargs, "ids": tuple(kwargs.get("ids", ("R1", "R2")))}),
    "canned_audit_completed": fakes.canned_audit_completed,
    "canned_audit_running": fakes.canned_audit_running,
    "resource": lambda uri, mime, text: eng.ResourceContent(uri=uri, mime_type=mime, text=text),
    "timeline": lambda events, audit_id=fakes.FAKE_AUDIT_ID: eng.ResourceContent(
        uri=f"boundary://audit/{audit_id}/timeline", mime_type="application/json", text=timeline_json(events)
    ),
}


# --------------------------------------------------------------------------------------------
# Response specs (JSON) <-> scripted responses
# --------------------------------------------------------------------------------------------
_MODELS: Final[dict[str, type[Any]]] = {
    name: getattr(eng, name)
    for name in (
        "InspectResult",
        "SpecDraftResult",
        "SpecValidateResult",
        "ApprovalRequest",
        "SpecApproveResult",
        "AuditHandle",
        "CancelResult",
        "EvidenceBuildResult",
        "VerifyResult",
        "GetResult",
        "ResourceContent",
    )
} | {"AuditResult": AuditResult, "DiffResult": DiffResult}


class UnexpectedEngineError(RuntimeError):
    """An exception that is not a BoundaryError (the MCP layer must wrap it as INTERNAL_ERROR)."""


def response_from_spec(spec: Mapping[str, Any]) -> Any:
    """Turn one JSON response spec into a model instance or an exception to raise."""
    if "model" in spec:
        return _MODELS[str(spec["model"])].model_validate(spec["data"])
    if "builder" in spec:
        return BUILDERS[str(spec["builder"])](**dict(spec.get("kwargs") or {}))
    if "error" in spec:
        actions = [NextAction.model_validate(a) for a in spec.get("next_actions") or ()]
        return BoundaryError(ErrorCode(str(spec["error"])), str(spec.get("detail", "scripted")), next_actions=actions)
    if "crash" in spec:
        return UnexpectedEngineError(str(spec["crash"]))
    raise ValueError(f"unknown response spec: {sorted(spec)}")


def model_spec(model: Any) -> dict[str, Any]:
    """The JSON response spec for a schema-valid model instance."""
    return {"model": type(model).__name__, "data": model.model_dump(mode="json")}


# --------------------------------------------------------------------------------------------
# File clock and file-backed nonce store (shared across server processes)
# --------------------------------------------------------------------------------------------
class FileClock:
    """``time.time()`` plus an offset read from a file (tests move it to expire request state)."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def offset(self) -> float:
        try:
            return float(self.path.read_text(encoding="utf-8") or "0")
        except (FileNotFoundError, ValueError):
            return 0.0

    def advance(self, seconds: float) -> None:
        self.path.write_text(str(self.offset() + seconds), encoding="utf-8")

    def __call__(self) -> float:
        return time.time() + self.offset()


class FileNonceStore:
    """``NonceStore`` shared by several processes: one exclusive-create file per used nonce."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        directory.mkdir(parents=True, exist_ok=True)

    def consume(self, nonce: str, expires_at: float) -> bool:
        safe = "".join(ch for ch in nonce if ch.isalnum() or ch in "-_")[:64]
        try:
            with (self.directory / f"{safe}.used").open("x", encoding="utf-8") as handle:
                handle.write(str(expires_at))
        except FileExistsError:
            return False
        return True


# --------------------------------------------------------------------------------------------
# Atomic JSON files (several processes may read while one writes)
# --------------------------------------------------------------------------------------------
_LOCK = threading.Lock()


def write_json(path: Path, data: Any) -> None:
    tmp = path.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    for _ in range(200):
        try:
            os.replace(tmp, path)
        except PermissionError:
            time.sleep(0.01)
        else:
            return
    raise TimeoutError(f"could not replace {path.name}")


def read_json(path: Path) -> Any:
    for _ in range(200):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise
        except (PermissionError, ValueError):
            time.sleep(0.01)
    raise TimeoutError(f"could not read {path.name}")


# --------------------------------------------------------------------------------------------
# Store-backed engine: audits live in files, so separate server processes share them
# --------------------------------------------------------------------------------------------
@dataclass
class StoreConfig:
    directory: Path
    duration_s: float = 1.0
    phases: int = 10


def audit_path(store: Path, audit_id: str) -> Path:
    return store / "audits" / f"{audit_id}.json"


def create_audit(store: Path, audit_id: str, *, kind: str, principal: str, driver: str) -> None:
    (store / "audits").mkdir(parents=True, exist_ok=True)
    record = {
        "audit_id": audit_id,
        "kind": kind,
        "principal": principal,
        "status": "RUNNING",
        "events": [],
        "driver": driver,
    }
    with _LOCK:
        write_json(audit_path(store, audit_id), record)


def drive_audit(store: Path, audit_id: str, *, duration_s: float, phases: int) -> None:
    """Advance the audit's timeline until ``duration_s`` passes, then mark it COMPLETED (unless cancelled)."""
    names = ("build", "reference_runs", "noop_control", "mutations", "confirmation")
    deadline = time.monotonic() + duration_s
    step = 0
    while True:
        time.sleep(max(duration_s / max(phases, 1), TICK_S))
        with _LOCK:
            record = read_json(audit_path(store, audit_id))
            if record["status"] != "RUNNING":
                return
            if time.monotonic() >= deadline:
                record["status"] = "COMPLETED"
            else:
                step += 1
                record["events"].append(
                    {
                        "phase": names[min(step * len(names) // (phases + 1), len(names) - 1)],
                        "step": step,
                        "steps": phases,
                    }
                )
            write_json(audit_path(store, audit_id), record)
            if record["status"] == "COMPLETED":
                return


class StoreEngine(fakes.FakeEngine):
    """``FakeEngine`` whose audits, confirmations and cancellations live in a shared directory.

    Audits started here are driven by a daemon thread of this process; audits created by
    ``audit_owner.py`` are driven by that separate process (the "CLI owner"). Handles are bound to
    the principal that created them: another principal gets NOT_FOUND.
    """

    def __init__(self, config: StoreConfig) -> None:
        super().__init__()
        self.config = config

    def _record(self, audit_id: str, ctx: eng.CallContext) -> dict[str, Any]:
        try:
            record: dict[str, Any] = read_json(audit_path(self.config.directory, audit_id))
        except FileNotFoundError:
            raise BoundaryError(ErrorCode.NOT_FOUND, "unknown audit handle") from None
        if record["principal"] != ctx.principal.subject:
            raise BoundaryError(ErrorCode.NOT_FOUND, "unknown audit handle")
        return record

    def _result(self, record: Mapping[str, Any]) -> AuditResult:
        audit_id = str(record["audit_id"])
        kind = AuditKind(record["kind"])
        status = AuditStatus(record["status"])
        if kind is AuditKind.CONFIRMATION and status in (AuditStatus.RUNNING, AuditStatus.COMPLETED):
            return confirmation_result(audit_id, status)
        if status is AuditStatus.RUNNING:
            return fakes.canned_audit_running(audit_id).model_copy(update={"kind": kind})
        if status is AuditStatus.COMPLETED:
            return fakes.canned_audit_completed(audit_id).model_copy(update={"kind": kind})
        return audit_terminal(status, audit_id, kind)

    def _start(self, kind: AuditKind, key: str | None, ctx: eng.CallContext) -> eng.AuditHandle:
        store = self.config.directory
        if key is not None:
            index = store / "idempotency" / f"{key}.json"
            index.parent.mkdir(parents=True, exist_ok=True)
            if index.exists():
                return eng.AuditHandle(
                    audit_id=read_json(index)["audit_id"], kind=kind, status=AuditStatus.RUNNING, created=False
                )
        audit_id = mint_handle("aud")
        create_audit(store, audit_id, kind=kind.value, principal=ctx.principal.subject, driver="thread")
        if key is not None:
            write_json(store / "idempotency" / f"{key}.json", {"audit_id": audit_id})
        threading.Thread(
            target=drive_audit,
            args=(store, audit_id),
            kwargs={"duration_s": self.config.duration_s, "phases": self.config.phases},
            daemon=True,
        ).start()
        return eng.AuditHandle(audit_id=audit_id, kind=kind, status=AuditStatus.QUEUED, created=True)

    def audit_start(self, req: eng.AuditRequest, ctx: eng.CallContext) -> eng.AuditHandle:
        self.calls.append(fakes.FakeCall("audit_start", req, ctx.surface.value))
        return self._start(AuditKind.AUDIT, req.idempotency_key, ctx)

    def confirm_start(self, req: eng.ConfirmRequest, ctx: eng.CallContext) -> eng.AuditHandle:
        self.calls.append(fakes.FakeCall("confirm_start", req, ctx.surface.value))
        return self._start(AuditKind.CONFIRMATION, None, ctx)

    def audit_status(self, audit_id: str, ctx: eng.CallContext) -> AuditResult:
        self.calls.append(fakes.FakeCall("audit_status", {"audit_id": audit_id}, ctx.surface.value))
        return self._result(self._record(audit_id, ctx))

    def audit_wait(self, audit_id: str, wait_s: float, ctx: eng.CallContext) -> AuditResult:
        self.calls.append(fakes.FakeCall("audit_wait", {"audit_id": audit_id, "wait_s": wait_s}, ctx.surface.value))
        deadline = time.monotonic() + max(0.0, wait_s)
        while True:
            result = self._result(self._record(audit_id, ctx))
            if result.status is not AuditStatus.RUNNING or time.monotonic() >= deadline or ctx.cancel.cancelled:
                return result
            time.sleep(TICK_S)

    def cancel(self, audit_id: str, reason: str | None, ctx: eng.CallContext) -> eng.CancelResult:
        self.calls.append(fakes.FakeCall("cancel", {"audit_id": audit_id, "reason": reason}, ctx.surface.value))
        with _LOCK:
            record = self._record(audit_id, ctx)
            if record["status"] != "RUNNING":
                status = "ALREADY_TERMINAL"
            else:
                record["status"] = "CANCELLED"
                write_json(audit_path(self.config.directory, audit_id), record)
                status = "CANCELLED"
        return eng.CancelResult(
            audit_id=audit_id,
            status=status,  # type: ignore[arg-type]
            partial_evidence_retained=True,
            next_actions=(),
        )

    def read_resource(self, uri: str, ctx: eng.CallContext) -> eng.ResourceContent:
        self.calls.append(fakes.FakeCall("read_resource", {"uri": uri}, ctx.surface.value))
        parts = uri.removeprefix("boundary://audit/").split("/", 1)
        if not uri.startswith("boundary://audit/"):
            raise BoundaryError(ErrorCode.NOT_FOUND, "unknown resource")
        record = self._record(parts[0].split("?", 1)[0], ctx)
        if len(parts) == 1:
            text = json.dumps(self._result(record).model_dump(mode="json"), sort_keys=True)
        elif parts[1].startswith("timeline"):
            text = json.dumps({"events": record["events"], "next_cursor": None})
        else:
            raise BoundaryError(ErrorCode.NOT_FOUND, "unknown resource")
        return eng.ResourceContent(uri=uri, mime_type="application/json", text=text)


# --------------------------------------------------------------------------------------------
# Paging engine: one audit with many findings and every resource kind
# --------------------------------------------------------------------------------------------
FINDINGS_PER_RESOURCE_PAGE: Final = 25
WITNESS_DOC: Final[dict[str, Any]] = {
    "schema_version": "boundary.witness.v1",
    "witness_id": FAKE_WITNESS_ID,
    "finding_id": fakes.FAKE_FINDING_ID,
    "requirement": {"id": "R2", "statement": "Retrying with the same key creates no new reservation."},
    "note": "test fixture document, not a real witness",
}
FAKE_AWS_KEY: Final = "AKIAIOSFODNN7EXAMPLE"
"""AWS's documented example access key ID (not a real credential)."""
FAKE_GITHUB_TOKEN: Final = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
"""A made-up token in GitHub's personal-access-token shape (not a real credential)."""
LEAK: Final = f"key {FAKE_AWS_KEY} token {FAKE_GITHUB_TOKEN}"
FAKE_PASSWORD: Final = "hunter2hunter2"  # noqa: S105 - fake value from review finding R14-8
FAKE_AWS_SECRET: Final = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # noqa: S105 - fake value, see below
"""AWS's documented example secret access key (not a real credential)."""
KEYED_SECRETS: Final[dict[str, Any]] = {
    "PASSWORD": FAKE_PASSWORD,
    "AWS_SECRET_ACCESS_KEY": FAKE_AWS_SECRET,
    FAKE_AWS_KEY: "an access key ID used as a JSON key",
    "nested": {"credentials": [FAKE_PASSWORD, {"user": "ops"}], "tokens": 42},
}
"""Review finding R14-8's probes: secrets identified only by their key, and a credential as a key."""


def _compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


class PagedEngine(fakes.FakeEngine):
    """``FakeEngine`` serving an audit with ``count`` findings through ``get`` and ``read_resource``."""

    def __init__(self, count: int = 200, *, oversize_items: int = 0, secrets: bool = False) -> None:
        """``oversize_items`` > 0 makes every findings page that many items, ignoring ``max_bytes``.

        ``secrets`` plants fake credentials in the witness, its Markdown view and every finding
        summary, as an engine that failed to redact would.
        """
        super().__init__()
        self.audit_id = fakes.FAKE_AUDIT_ID
        summary = (lambda i: f"finding {i}: {LEAK}") if secrets else (lambda i: None)
        self.findings = [finding(i, summary=summary(i)).model_dump(mode="json") for i in range(count)]
        self.oversize_items = oversize_items
        self.witness = {**WITNESS_DOC, "note": f"leaked {LEAK}", "env": KEYED_SECRETS} if secrets else dict(WITNESS_DOC)
        self.markdown = f"# Witness\n\nThe grader log printed {LEAK}.\n" if secrets else "# fixture\n"

    def get(self, req: eng.GetRequest, ctx: eng.CallContext) -> eng.GetResult:
        self.calls.append(fakes.FakeCall("get", req, ctx.surface.value))
        if req.id == FAKE_WITNESS_ID:
            return eng.GetResult(
                id=req.id, kind="witness", content=self.witness, next_cursor=None, truncated=False, resource_uri=None
            )
        if req.id != self.audit_id or req.section != "findings":
            raise BoundaryError(ErrorCode.NOT_FOUND, "unknown object or section")
        start = int(req.cursor[1:]) if req.cursor else 0
        page: list[Any] = []
        index = start
        while index < len(self.findings):
            candidate = [*page, self.findings[index]]
            if len(_compact(candidate).encode("utf-8")) > req.max_bytes and not self.oversize_items:
                break
            page = candidate
            index += 1
            if self.oversize_items and len(page) >= self.oversize_items:
                break
        return eng.GetResult(
            id=req.id,
            kind="audit",
            section="findings",
            content=page,
            next_cursor=f"p{index}" if index < len(self.findings) else None,
            truncated=False,
            resource_uri=f"boundary://audit/{self.audit_id}/findings",
        )

    def read_resource(self, uri: str, ctx: eng.CallContext) -> eng.ResourceContent:
        self.calls.append(fakes.FakeCall("read_resource", {"uri": uri}, ctx.surface.value))
        prefix = f"boundary://audit/{self.audit_id}/findings"
        if uri == prefix or uri.startswith(prefix + "?cursor="):
            start = int(uri.split("?cursor=p", 1)[1]) if "?cursor=" in uri else 0
            end = min(start + FINDINGS_PER_RESOURCE_PAGE, len(self.findings))
            body = {
                "findings": self.findings[start:end],
                "next_cursor": f"p{end}" if end < len(self.findings) else None,
            }
            return eng.ResourceContent(uri=uri, mime_type="application/json", text=_compact(body))
        if uri == f"boundary://witness/{FAKE_WITNESS_ID}":
            return eng.ResourceContent(uri=uri, mime_type="application/json", text=_compact(self.witness))
        for template_uri, mime, ttl in RESOURCE_FIXTURES:
            if uri == template_uri:
                text = self.markdown if mime == "text/markdown" else _compact({"uri": uri, "fixture": True})
                return eng.ResourceContent(uri=uri, mime_type=mime, text=text, ttl_ms=ttl)
        raise BoundaryError(ErrorCode.NOT_FOUND, "unknown resource")


Mime = Literal["application/json", "text/markdown"]
RESOURCE_FIXTURES: Final[tuple[tuple[str, Mime, int | None], ...]] = (
    (f"boundary://environment/{fakes.FAKE_ENVIRONMENT_ID}", "application/json", None),
    (f"boundary://spec/{fakes.FAKE_SPEC_ID}", "application/json", None),
    (f"boundary://audit/{fakes.FAKE_AUDIT_ID}", "application/json", None),
    (f"boundary://audit/{fakes.FAKE_AUDIT_ID}/timeline", "application/json", None),
    (f"boundary://finding/{fakes.FAKE_FINDING_ID}", "application/json", None),
    (f"boundary://witness/{FAKE_WITNESS_ID}/markdown", "text/markdown", None),
    (f"boundary://evidence/{FAKE_PACKET_ID}", "application/json", 1000),
    (f"boundary://evidence/{FAKE_PACKET_ID}/report", "text/markdown", None),
    (f"boundary://diff/{FAKE_DIFF_ID}", "application/json", None),
)
"""One concrete URI per engine-served template (plus the findings and witness URIs served above).

``evidence`` carries an engine TTL shorter than the catalog's, which the server must honor (minimum).
"""


# --------------------------------------------------------------------------------------------
# Recorder: every engine call, in memory and (for subprocesses) as JSON lines in a file
# --------------------------------------------------------------------------------------------
def _summary(value: Any) -> Any:
    if isinstance(value, eng.HumanApproval):
        return {
            "spec_id": value.spec_id,
            "binding_digest": value.binding_digest,
            "decision": value.decision,
            "approved": list(value.approved_requirement_ids),
            "channel": value.channel.value,
            "principal": value.principal.subject,
            "client": value.client.model_dump(mode="json") if value.client else None,
        }
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    return value


@dataclass
class RecordingEngine:
    """Delegates every ``EngineAPI`` method to ``inner`` and records method, request and principal."""

    inner: Any
    calls_file: Path | None = None
    calls: list[dict[str, Any]] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def _record(self, method: str, request: Any, ctx: eng.CallContext) -> None:
        entry = {
            "method": method,
            "request": _summary(request),
            "surface": ctx.surface.value,
            "principal": ctx.principal.subject,
            "client": ctx.client.model_dump(mode="json") if ctx.client else None,
        }
        with self._lock:
            self.calls.append(entry)
            if self.calls_file is not None:
                with self.calls_file.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(entry, sort_keys=True) + "\n")

    def inspect(self, req: eng.InspectRequest, ctx: eng.CallContext) -> eng.InspectResult:
        self._record("inspect", req, ctx)
        result: eng.InspectResult = self.inner.inspect(req, ctx)
        return result

    def spec_draft(self, req: eng.SpecDraftRequest, ctx: eng.CallContext) -> eng.SpecDraftResult:
        self._record("spec_draft", req, ctx)
        result: eng.SpecDraftResult = self.inner.spec_draft(req, ctx)
        return result

    def spec_validate(self, req: eng.SpecValidateRequest, ctx: eng.CallContext) -> eng.SpecValidateResult:
        self._record("spec_validate", req, ctx)
        result: eng.SpecValidateResult = self.inner.spec_validate(req, ctx)
        return result

    def spec_approval_request(
        self, spec_id: str, requirement_ids: Sequence[str] | None, ctx: eng.CallContext
    ) -> eng.ApprovalRequest:
        self._record("spec_approval_request", {"spec_id": spec_id, "requirement_ids": requirement_ids}, ctx)
        result: eng.ApprovalRequest = self.inner.spec_approval_request(spec_id, requirement_ids, ctx)
        return result

    def spec_approve(self, approval: eng.HumanApproval, ctx: eng.CallContext) -> eng.SpecApproveResult:
        self._record("spec_approve", approval, ctx)
        result: eng.SpecApproveResult = self.inner.spec_approve(approval, ctx)
        return result

    def audit_start(self, req: eng.AuditRequest, ctx: eng.CallContext) -> eng.AuditHandle:
        self._record("audit_start", req, ctx)
        result: eng.AuditHandle = self.inner.audit_start(req, ctx)
        return result

    def audit_wait(self, audit_id: str, wait_s: float, ctx: eng.CallContext) -> AuditResult:
        self._record("audit_wait", {"audit_id": audit_id, "wait_s": round(wait_s, 3)}, ctx)
        result: AuditResult = self.inner.audit_wait(audit_id, wait_s, ctx)
        return result

    def audit_status(self, audit_id: str, ctx: eng.CallContext) -> AuditResult:
        self._record("audit_status", {"audit_id": audit_id}, ctx)
        result: AuditResult = self.inner.audit_status(audit_id, ctx)
        return result

    def cancel(self, audit_id: str, reason: str | None, ctx: eng.CallContext) -> eng.CancelResult:
        self._record("cancel", {"audit_id": audit_id, "reason": reason}, ctx)
        result: eng.CancelResult = self.inner.cancel(audit_id, reason, ctx)
        return result

    def confirm_start(self, req: eng.ConfirmRequest, ctx: eng.CallContext) -> eng.AuditHandle:
        self._record("confirm_start", req, ctx)
        result: eng.AuditHandle = self.inner.confirm_start(req, ctx)
        return result

    def diff(self, req: eng.DiffRequest, ctx: eng.CallContext) -> Any:
        self._record("diff", req, ctx)
        return self.inner.diff(req, ctx)

    def evidence_build(self, req: eng.EvidenceRequest, ctx: eng.CallContext) -> eng.EvidenceBuildResult:
        self._record("evidence_build", req, ctx)
        result: eng.EvidenceBuildResult = self.inner.evidence_build(req, ctx)
        return result

    def verify(self, req: eng.VerifyRequest, ctx: eng.CallContext) -> eng.VerifyResult:
        self._record("verify", req, ctx)
        result: eng.VerifyResult = self.inner.verify(req, ctx)
        return result

    def get(self, req: eng.GetRequest, ctx: eng.CallContext) -> eng.GetResult:
        self._record("get", req, ctx)
        result: eng.GetResult = self.inner.get(req, ctx)
        return result

    def read_resource(self, uri: str, ctx: eng.CallContext) -> eng.ResourceContent:
        self._record("read_resource", {"uri": uri}, ctx)
        result: eng.ResourceContent = self.inner.read_resource(uri, ctx)
        return result


def read_calls(path: Path) -> list[dict[str, Any]]:
    """Calls a subprocess recorded (JSON lines); empty when nothing was called."""
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


# --------------------------------------------------------------------------------------------
# Scenario -> engine and settings (shared by the in-process harness and the stdio launcher)
# --------------------------------------------------------------------------------------------
def build_engine(scenario: Mapping[str, Any]) -> RecordingEngine:
    """The engine a scenario describes, wrapped in a recorder."""
    kind = scenario.get("engine", "fake")
    inner: fakes.FakeEngine
    if kind == "store":
        store = scenario["store"]
        inner = StoreEngine(
            StoreConfig(Path(store["directory"]), float(store.get("duration_s", 1.0)), int(store.get("phases", 10)))
        )
    elif kind == "paged":
        paged = scenario.get("paged") or {}
        inner = PagedEngine(
            int(paged.get("count", 200)),
            oversize_items=int(paged.get("oversize_items", 0)),
            secrets=bool(paged.get("secrets", False)),
        )
    elif kind == "consent":
        from bm14_consent import ConsentEngine

        clock_file = scenario.get("clock_file")
        consent = scenario.get("consent") or {}
        inner = ConsentEngine(
            clock=FileClock(Path(clock_file)) if clock_file else time.time,
            profiles=[dict(p) for p in consent.get("profiles") or ()],
        )
    else:
        inner = fakes.FakeEngine()
    for method, specs in (scenario.get("script") or {}).items():
        inner.script(method, *(response_from_spec(s) for s in specs))
    calls_file = scenario.get("calls_file")
    if kind == "consent":
        from bm14_consent import ConsentRecordingEngine

        return ConsentRecordingEngine(inner, Path(calls_file) if calls_file else None)
    return RecordingEngine(inner, Path(calls_file) if calls_file else None)


def build_settings(scenario: Mapping[str, Any]) -> Any:
    """``ServerSettings`` for a scenario (roots, principal, channels, clock, key, nonce store).

    ``principal_issuer`` makes the principal ``remote`` (as BM-16's token-derived principals are);
    ``model_consent`` and ``model_audit_enabled`` stand for the operator's user config.
    """
    from ontral_boundary.contracts.enums import ApprovalChannel
    from ontral_boundary.mcp_server.settings import ServerSettings
    from ontral_boundary.workspace.scope import RootScope

    channels = tuple(ApprovalChannel(c) for c in scenario.get("approval_channels") or ("mcp_elicitation", "cli_tty"))
    key_file = scenario.get("state_key_file")
    clock_file = scenario.get("clock_file")
    nonce_dir = scenario.get("nonce_dir")
    issuer = scenario.get("principal_issuer")
    principal = eng.Principal(
        kind="remote" if issuer else "local",
        subject=str(scenario.get("principal", "tester")),
        issuer=str(issuer) if issuer else None,
    )
    return ServerSettings(
        roots=RootScope.from_settings([str(r) for r in scenario["roots"]]),
        authority=eng.AuthorityConfig(
            approval_channels=channels,
            model_audit_enabled=bool(scenario.get("model_audit_enabled", False)),
            model_consent=str(scenario.get("model_consent", "per_audit")),  # type: ignore[arg-type]
        ),
        principal=principal,
        request_state_key=bytes.fromhex(Path(key_file).read_text(encoding="utf-8")) if key_file else None,
        nonce_store=FileNonceStore(Path(nonce_dir)) if nonce_dir else None,
        clock=FileClock(Path(clock_file)) if clock_file else time.time,
        wait_step_s=float(scenario.get("wait_step_s", 0.05)),
        engine_call_timeout_s=float(scenario.get("engine_call_timeout_s", 30.0)),
        elicitation_timeout_s=float(scenario.get("elicitation_timeout_s", 30.0)),
    )


__all__ = [
    "BUILDERS",
    "FAKE_WITNESS_ID",
    "OTHER_SPEC_ID",
    "RESOURCE_FIXTURES",
    "FileClock",
    "FileNonceStore",
    "PagedEngine",
    "RecordingEngine",
    "StoreConfig",
    "StoreEngine",
    "UnexpectedEngineError",
    "approval_request",
    "audit_many_findings",
    "audit_terminal",
    "audit_with_status",
    "build_engine",
    "build_settings",
    "confirmation_result",
    "create_audit",
    "drive_audit",
    "finding",
    "model_spec",
    "read_calls",
    "response_from_spec",
    "timeline_json",
]
