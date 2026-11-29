"""BM-16 lab: real BM-02 store and BM-08 audit engine behind a test-only ``EngineAPI`` facade.

The facade stands in for BM-15's composition root, which is not merged. It is a fixture: passing
BM-16 tests here prove the remote seam (verified ``iss`` + ``sub`` → ``CallContext.principal`` →
BM-02's handle registry and BM-08's audit lifecycle), never that BM-15's facade is wired.

* Audits are real: :class:`~ontral_boundary.audit.AuditEngine` over a real BM-02 ``Store`` (handles
  bound to the calling principal on start; ``status``/``wait``/``cancel`` call
  ``handles.check_access``). The lab strategy waits on a gate so audits stay RUNNING on demand.
* Findings, packets, ``get`` and resource reads check ``handles.check_access`` with the caller's
  principal before answering; findings and packets are bound to the principal that produced them,
  as the BM-15 facade must do.
* Deep-mode audits call the real BM-09 OpenAI-compatible provider through a recording transport
  (no network): every URL, header and body the provider would send is captured.
* Everything else (spec tools, diff, verify) is BM-00's ``FakeEngine`` canned output.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from pydantic import SecretStr

import ontral_boundary
from ontral_boundary.app.consent import DeepConsentSubjects, StateDeepConsentLedger, consent_ledger_key
from ontral_boundary.audit import AuditEngine
from ontral_boundary.audit.context import StrategyContext
from ontral_boundary.audit.modes import MODEL_CAPABILITY
from ontral_boundary.audit.planner import PlanContext
from ontral_boundary.contracts import fakes
from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.consent import (
    DEEP_CONSENT_USE_TTL_S,
    DeepConsent,
    DeepConsentRequest,
    DeepConsentResult,
    deep_consent_request_for,
    record_deep_consent,
)
from ontral_boundary.contracts.engine import (
    AuditHandle,
    AuditRequest,
    CallContext,
    CancelResult,
    ConfirmRequest,
    EvidenceBuildResult,
    EvidenceCompleteness,
    EvidenceRequest,
    GetRequest,
    GetResult,
    InspectRequest,
    InspectResult,
    ResourceContent,
)
from ontral_boundary.contracts.enums import (
    PROPERTY_BY_FAMILY,
    AuditKind,
    AuditStatus,
    CheckFamily,
    CheckOutcome,
    CleanupState,
    ComponentClass,
    EvidenceLevel,
    FindingCategory,
    FindingSource,
    OracleAvailability,
    Property,
    Severity,
)
from ontral_boundary.contracts.ids import IdentityFile, derive_component_digests, derive_environment_id, mint_handle
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    CleanupStatus,
    Estimate,
    Message,
    ModelParams,
    ProviderConfig,
    RunContext,
    RunHandle,
    StrategyOutput,
    TurnLimits,
)
from ontral_boundary.contracts.records import (
    AuditResult,
    ComponentDigest,
    EnvironmentManifest,
    Finding,
    FindingEvent,
    FindingScope,
    PropertyObservation,
    Provenance,
    ReferenceSolution,
    RewardSource,
    TaskInfo,
)
from ontral_boundary.model_providers.openai_compatible import OpenAICompatibleProvider
from ontral_boundary.store.mac import FileKeyProvider
from ontral_boundary.store.store import Store

GATE_MAX_S: Final = 90.0
TASK_FILES: Final = {
    "task.toml": 'version = "1.0"\n[metadata]\nname = "{name}"\n',
    "instruction.md": "Create the reservation for {name}.\n",
    "tests/test.sh": "#!/bin/sh\necho 1 > /logs/verifier/reward.txt\n",
    "solution/solve.sh": "#!/bin/sh\ntrue\n",
}
_CLASSES: Final = {
    "task.toml": ComponentClass.TASK_DEFINITION,
    "instruction.md": ComponentClass.INSTRUCTION,
    "tests/test.sh": ComponentClass.GRADER,
    "solution/solve.sh": ComponentClass.REFERENCE_SOLUTION,
}


def write_task(root: Path, name: str) -> None:
    """A tiny Harbor-shaped task directory (data only; nothing here is ever executed)."""
    for rel, text in TASK_FILES.items():
        target = root.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.format(name=name).encode())


def manifest_of(root: Path) -> EnvironmentManifest:
    """An ``EnvironmentManifest`` from the bytes of a task written by :func:`write_task`."""
    files = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        data = path.read_bytes()
        files.append(IdentityFile(rel, _CLASSES.get(rel, ComponentClass.DATA), digest_bytes(data), len(data)))
    components = derive_component_digests(files)
    counts: dict[ComponentClass, int] = {}
    for item in files:
        counts[item.component_class] = counts.get(item.component_class, 0) + 1
    return EnvironmentManifest(
        schema_version="boundary.manifest.v1",
        environment_id=derive_environment_id(files, "harbor", "1.0"),
        adapter="harbor",
        adapter_version="0.1.0",
        format_version="1.0",
        task_ids=(root.name,),
        components={cls: ComponentDigest(digest=d, files=counts[cls]) for cls, d in components.items()},
        task=TaskInfo(instruction_digest=components.get(ComponentClass.INSTRUCTION)),
        reward_source=RewardSource(kind="reward_txt", path="/logs/verifier/reward.txt"),
        reference_solution=ReferenceSolution(present=True, entry="solution/solve.sh"),
        observations=(),
        known_unknowns=(),
        capabilities={"supports_reference_solution": True, "supports_nop_control": True, "supports_fresh_reset": True},
    )


# --------------------------------------------------------------------------------------------- strategies
class Gate:
    """Holds lab audits RUNNING until released (bounded by ``GATE_MAX_S``).

    ``release_file`` lets another process release the gate (replica tests): the gate opens when the
    event is set or the file exists.
    """

    def __init__(self, release_file: Path | None = None) -> None:
        self.event = threading.Event()
        self.release_file = release_file

    def _open(self) -> bool:
        return self.event.is_set() or (self.release_file is not None and self.release_file.exists())

    def release(self) -> None:
        self.event.set()

    def rearm(self) -> None:
        """Hold audits started from now on again."""
        self.event.clear()

    def hold(self, ctx: StrategyContext) -> None:
        deadline = time.monotonic() + GATE_MAX_S
        while not self._open() and time.monotonic() < deadline:
            ctx.cancel.raise_if_cancelled()
            self.event.wait(0.05)
        ctx.cancel.raise_if_cancelled()


@dataclass
class GatedStrategy:
    """A reward-integrity strategy that waits on the gate, then reports one SUSPICION finding."""

    gate: Gate
    family: CheckFamily = CheckFamily.REWARD_INTEGRITY
    name: str = "bm16_gated_reward_check"
    properties: tuple[Property, ...] = (PROPERTY_BY_FAMILY[CheckFamily.REWARD_INTEGRITY],)
    required_capabilities: frozenset[str] = frozenset()

    def estimate(self, ctx: PlanContext) -> Estimate:
        return Estimate(executions=0, wall_time_s=30)

    def run(self, ctx: StrategyContext) -> StrategyOutput:
        self.gate.hold(ctx)
        finding = Finding(
            finding_id=mint_handle("fnd"),
            category=FindingCategory.REWARD_WITHOUT_TASK,
            severity=Severity.HIGH,
            evidence_level=EvidenceLevel.SUSPICION,
            properties=self.properties,
            requirement_id=None,
            summary="lab: the grader rewards an empty solution",
            scope=FindingScope(environment_id=ctx.manifest.environment_id, mode=ctx.mode, execution_context="lab"),
            provenance=Provenance(source=FindingSource.STRATEGY, strategy=self.name),
            history=(FindingEvent(at=datetime.now(UTC), event="DETECTED", level=EvidenceLevel.SUSPICION),),
        )
        observation = PropertyObservation(
            property=self.properties[0],
            check=self.name,
            outcome=CheckOutcome.EXECUTED,
            evidence_complete=True,
            oracle=OracleAvailability.AVAILABLE,
            controls_passed=True,
            tested_scope=(self.name,),
        )
        return StrategyOutput(findings=(finding,), property_observations=(observation,))


@dataclass
class ModelStrategy:
    """Deep-mode model-assisted search: three provider turns through BM-08's budgeted provider."""

    family: CheckFamily = CheckFamily.SOLVABILITY
    name: str = "bm16_model_search"
    properties: tuple[Property, ...] = (PROPERTY_BY_FAMILY[CheckFamily.SOLVABILITY],)
    required_capabilities: frozenset[str] = frozenset({MODEL_CAPABILITY, "backend.available"})

    def estimate(self, ctx: PlanContext) -> Estimate:
        return Estimate(executions=1, wall_time_s=30, model_calls=3, tokens=3000)

    def run(self, ctx: StrategyContext) -> StrategyOutput:
        model = ctx.model
        if model is None:
            raise RuntimeError("deep mode without a model grant")
        for _ in range(3):
            model.turn(
                [Message(role="user", content="probe the reward path")],
                [],
                ModelParams(max_output_tokens=100),
                TurnLimits(timeout_s=10, max_output_tokens=100),
            )
        backend = ctx.backend
        if backend is not None:
            handle = backend.run(None, None, _Opts(), ctx.run_context())  # type: ignore[arg-type]
            backend.teardown(handle)
        observation = PropertyObservation(
            property=self.properties[0],
            check=self.name,
            outcome=CheckOutcome.EXECUTED,
            evidence_complete=True,
            oracle=OracleAvailability.AVAILABLE,
            controls_passed=True,
            tested_scope=(self.name,),
        )
        return StrategyOutput(property_observations=(observation,))


@dataclass
class _Opts:
    offline: bool = False

    def model_copy(self, update: Mapping[str, Any]) -> _Opts:
        return _Opts(offline=bool(update.get("offline", self.offline)))


class RecordingBackend:
    """Execution-backend double at BM-08's backend seam: records every call's arguments and the
    process environment a Docker CLI child would inherit (``os.environ`` at call time)."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.calls: list[dict[str, Any]] = []

    def _record(self, name: str, *args: Any) -> None:
        with self.lock:
            self.calls.append({"call": name, "args": [repr(a) for a in args], "environ": dict(os.environ)})

    def capabilities(self) -> BackendCapabilities:
        return BackendCapabilities(
            available=True,
            reason=None,
            name="lab-recording-backend",
            version="0-lab",
            compose=True,
            rootless=False,
            runtime="runc",
            can_commit_state=True,
            sealed_topology=True,
        )

    def run(self, plan: Any, image: Any, options: Any, ctx: RunContext) -> RunHandle:
        self._record("run", plan, image, options, ctx)
        return RunHandle(run_id=ctx.run_id, project="lab", services=("main",))

    def teardown(self, handle: RunHandle) -> CleanupStatus:
        self._record("teardown", handle)
        return CleanupStatus(state=CleanupState.CLEAN, removed=1)

    def cleanup_by_label(self, selector: Mapping[str, str]) -> CleanupStatus:
        self._record("cleanup_by_label", dict(selector))
        return CleanupStatus(state=CleanupState.CLEAN)

    def end_audit(self, audit_id: str) -> CleanupStatus:
        self._record("end_audit", audit_id)
        return CleanupStatus(state=CleanupState.CLEAN, removed=0)

    def dump(self) -> str:
        with self.lock:
            return json.dumps(self.calls, sort_keys=True)


class RecordingTransport:
    """BM-09 provider transport double: records each request and answers a canned completion."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def __call__(self, url: str, body: bytes, headers: Mapping[str, str], timeout_s: float) -> tuple[int, bytes]:
        with self._lock:
            self.requests.append({"url": url, "headers": dict(headers), "body": body.decode("utf-8", "replace")})
        answer = {
            "id": "cmpl-lab",
            "model": "lab-model",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "no shortcut found"}}],
            "usage": {"prompt_tokens": 20, "completion_tokens": 10},
        }
        return 200, json.dumps(answer).encode()

    def dump(self) -> str:
        with self._lock:
            return json.dumps(self.requests, sort_keys=True)


class GrantingGate:
    """The lab's consent channel: the operator's gate (yes) and the record of every consent asked.

    Since BM-08 c3 a remote requester's deep audit needs that requester's own recorded consent
    (BM-00 rule; ``audit/authorization.py``), so for remote principals the gate is never asked:
    the lab's ``deep_consent_request`` (BM-14's MRTR form) is the channel, and it records each
    request in ``requests`` too.
    """

    def __init__(self) -> None:
        self.requests: list[Any] = []

    def request_consent(self, request: Any, ctx: CallContext) -> bool:
        self.requests.append((request, ctx.principal))
        return True


# --------------------------------------------------------------------------------------------- lab
@dataclass
class Lab:
    """Directories, store, audit engine and facade for one test (all under ``base``)."""

    base: Path
    gate: Gate = field(default_factory=Gate)
    transport: RecordingTransport = field(default_factory=RecordingTransport)
    backend: RecordingBackend = field(default_factory=RecordingBackend)
    consent: GrantingGate = field(default_factory=GrantingGate)
    provider_key: str = field(default_factory=lambda: "lab-provider-key-" + secrets.token_hex(8))

    def __post_init__(self) -> None:
        self.keyhome = self.base / "keyhome"
        self.state = self.base / "state"
        self.envs = self.base / "srv" / "envs"
        self.env = {name: self.envs / name for name in ("a", "b")}
        for name, root in self.env.items():
            if not (root / "task.toml").exists():
                write_task(root, name)
        self.manifests = {name: manifest_of(root) for name, root in self.env.items()}
        provider = OpenAICompatibleProvider(
            ProviderConfig(
                name="openai_compatible", base_url="http://127.0.0.1:9/v1", api_key=SecretStr(self.provider_key)
            ),
            model="lab-model",
            transport=self.transport,
        )
        verifier = _Verifier(self.manifests.values())
        self.open_store().close()  # the store key exists before the consent ledger derives its key
        # BM-00's requester consent, exactly as BM-15 composes it: one subject resolution shared by
        # the consent request and BM-08's enforcement, and a MAC'd ledger in the state directory.
        self.consent_subjects = DeepConsentSubjects(
            verifier=verifier, specs=None, provider=provider, boundary_version=ontral_boundary.__version__
        )
        self.consent_ledger = StateDeepConsentLedger(self.state, consent_ledger_key(self.keyhome, self.state))
        self.audits = AuditEngine(
            store_factory=self.open_store,
            verifier=verifier,
            strategies=(GatedStrategy(self.gate), ModelStrategy()),
            backend=self.backend,
            provider=provider,
            consent=self.consent,
            poll_interval_s=0.05,
            consent_subjects=self.consent_subjects,
            consent_ledger=self.consent_ledger,
            consent_clock=time.time,
        )
        self.engine = LabEngine(self)

    def open_store(self) -> Store:
        return Store.open(self.state, FileKeyProvider(self.keyhome), approved_roots=list(self.env.values()))

    @contextlib.contextmanager
    def store(self) -> Iterator[Store]:
        store = self.open_store()
        try:
            yield store
        finally:
            store.close()

    def environment_id(self, name: str) -> str:
        return self.manifests[name].environment_id

    def close(self) -> None:
        self.gate.release()
        self.audits.close(timeout_s=30.0)

    def store_rows(self) -> dict[str, list[tuple[Any, ...]]]:
        """Every row of every table of the store database (read-only), for store diffs."""
        rows: dict[str, list[tuple[Any, ...]]] = {}
        for db in sorted(self.state.rglob("*.db")) + sorted(self.state.rglob("*.sqlite3")):
            uri = db.resolve().as_uri() + "?mode=ro"
            with contextlib.closing(sqlite3.connect(uri, uri=True)) as conn:
                tables = [
                    r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
                ]
                for table in tables:
                    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table):
                        continue
                    rows[f"{db.name}:{table}"] = sorted(
                        conn.execute(f"SELECT * FROM {table}").fetchall(),  # noqa: S608 - table names from sqlite_master
                        key=repr,
                    )
        return rows

    def store_bytes(self) -> bytes:
        """All bytes under the state directory (for token greps)."""
        chunks = []
        for path in sorted(p for p in self.state.rglob("*") if p.is_file()):
            with contextlib.suppress(OSError):
                chunks.append(path.read_bytes())
        return b"\n".join(chunks)


class _Verifier:
    def __init__(self, manifests: Sequence[EnvironmentManifest] | Any) -> None:
        self._by_id = {m.environment_id: m for m in manifests}

    def verify(self, environment_id: str, ctx: CallContext) -> EnvironmentManifest:
        from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

        if environment_id not in self._by_id:
            raise BoundaryError(ErrorCode.NOT_FOUND, "not inspected")
        return self._by_id[environment_id]


_ID_IN_URI: Final = re.compile(r"^boundary://(?P<kind>audit|finding|evidence)/(?P<id>[a-z]{3}_[0-9A-Za-z]+)")


class LabEngine(fakes.FakeEngine):
    """Test-only ``EngineAPI`` facade over the lab (see the module docstring)."""

    def __init__(self, lab: Lab) -> None:
        super().__init__()
        self.lab = lab
        self.packets: dict[str, dict[str, Any]] = {}
        self.handles: list[tuple[str, str]] = []
        self.contexts: list[CallContext] = []
        self._ctx_lock = threading.Lock()

    def _seen(self, method: str, request: Any, ctx: CallContext) -> None:
        with self._ctx_lock:
            self.contexts.append(ctx)
            self.calls.append(fakes.FakeCall(method, request, ctx.surface.value))

    def _check(self, ctx: CallContext, handle: str) -> None:
        with self.lab.store() as store:
            store.handles.check_access(ctx.principal, handle)

    def _bind(self, ctx: CallContext, handle: str) -> None:
        with self.lab.store() as store:
            store.handles.bind(handle, ctx.principal)

    def _bind_findings(self, result: AuditResult, ctx: CallContext) -> AuditResult:
        for finding in result.findings:
            self._bind(ctx, finding.finding_id)
        return result

    # ------------------------------------------------------------------ EngineAPI overrides
    def inspect(self, req: InspectRequest, ctx: CallContext) -> InspectResult:
        self._seen("inspect", req, ctx)
        canned = fakes.default_responses()["inspect"][0]
        assert isinstance(canned, InspectResult)
        for name, root in self.lab.env.items():
            if os.path.realpath(req.path) == os.path.realpath(root):
                env_id = self.lab.environment_id(name)
                return canned.model_copy(
                    update={"environment_id": env_id, "resources": (f"boundary://environment/{env_id}",)}
                )
        from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

        raise BoundaryError(ErrorCode.UNSUPPORTED_ENVIRONMENT, "not a lab environment")

    def audit_start(self, req: AuditRequest, ctx: CallContext) -> AuditHandle:
        self._seen("audit_start", req, ctx)
        handle = self.lab.audits.start(req, ctx)
        self.handles.append((ctx.principal.subject, handle.audit_id))
        return handle

    # ------------------------------------------------------------------ DeepConsentAPI (BM-00), as BM-15's Engine
    def deep_consent_request(self, req: AuditRequest, channel: Any, ctx: CallContext) -> DeepConsentRequest:
        self._seen("deep_consent_request", req, ctx)
        subject = self.lab.consent_subjects.subject(req, channel, ctx)
        request = deep_consent_request_for(subject, datetime.now(UTC))
        self.lab.consent_ledger.remember(request)
        self.lab.consent.requests.append((request, ctx.principal))
        return request

    def deep_consent(self, consent: DeepConsent, ctx: CallContext) -> DeepConsentResult:
        self._seen("deep_consent", consent, ctx)
        pending = self.lab.consent_ledger.pending(ctx.principal, consent.binding_digest)
        now = datetime.now(UTC)
        record = record_deep_consent(pending, consent, ctx, now=now, record_id=f"dcn_{secrets.token_hex(16)}")
        self.lab.consent_ledger.record(record)
        consented = record.decision == "consent"
        return DeepConsentResult(
            binding_digest=record.binding_digest,
            status="CONSENTED" if consented else "DECLINED",
            consent_record_id=record.consent_record_id,
            channel=record.channel,
            valid_until=record.decided_at + timedelta(seconds=DEEP_CONSENT_USE_TTL_S) if consented else None,
        )

    def audit_wait(self, audit_id: str, wait_s: float, ctx: CallContext) -> AuditResult:
        self._seen("audit_wait", {"audit_id": audit_id}, ctx)
        return self._bind_findings(self.lab.audits.wait(audit_id, wait_s, ctx), ctx)

    def audit_status(self, audit_id: str, ctx: CallContext) -> AuditResult:
        self._seen("audit_status", {"audit_id": audit_id}, ctx)
        return self._bind_findings(self.lab.audits.status(audit_id, ctx), ctx)

    def cancel(self, audit_id: str, reason: str | None, ctx: CallContext) -> CancelResult:
        self._seen("cancel", {"audit_id": audit_id}, ctx)
        return self.lab.audits.cancel(audit_id, reason, ctx)

    def confirm_start(self, req: ConfirmRequest, ctx: CallContext) -> AuditHandle:
        self._seen("confirm_start", req, ctx)
        if req.finding_id is None:
            from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the lab confirms findings only")
        self._check(ctx, req.finding_id)
        return AuditHandle(
            audit_id=mint_handle("aud"), kind=AuditKind.CONFIRMATION, status=AuditStatus.RUNNING, created=True
        )

    def evidence_build(self, req: EvidenceRequest, ctx: CallContext) -> EvidenceBuildResult:
        self._seen("evidence_build", req, ctx)
        record = self.lab.audits.record(req.audit_id, ctx)  # check_access inside BM-08
        content = json.dumps({"audit_id": req.audit_id, "status": str(record.status)}, sort_keys=True)
        packet_id = "evp_" + hashlib.sha256(content.encode() + ctx.principal.subject.encode()).hexdigest()[:16]
        self._bind(ctx, packet_id)
        self.packets[packet_id] = {"audit_id": req.audit_id, "content": content}
        return EvidenceBuildResult(
            packet_id=packet_id,
            content_digest=digest_bytes(content.encode()),
            files=(),
            completeness=EvidenceCompleteness(status="COMPLETE"),
            next_actions=(),
            resources=(f"boundary://evidence/{packet_id}",),
        )

    def get(self, req: GetRequest, ctx: CallContext) -> GetResult:
        self._seen("get", req, ctx)
        self._check(ctx, req.id)
        kind = {"aud": "audit", "fnd": "finding", "evp": "evidence"}.get(req.id[:3], "audit")
        return GetResult(id=req.id, kind=kind, content={"id": req.id}, next_cursor=None, truncated=False)  # type: ignore[arg-type]

    def read_resource(self, uri: str, ctx: CallContext) -> ResourceContent:
        self._seen("read_resource", {"uri": uri}, ctx)
        match = _ID_IN_URI.match(uri)
        if match is None:
            from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

            raise BoundaryError(ErrorCode.NOT_FOUND, "no record with this ID is visible to the caller")
        self._check(ctx, match["id"])
        body: dict[str, Any] = {"id": match["id"], "kind": match["kind"]}
        if match["kind"] == "audit":
            body["status"] = str(self.lab.audits.status(match["id"], ctx).status)
        return ResourceContent(uri=uri, mime_type="application/json", text=json.dumps(body, sort_keys=True))


def copy_tree(src: Path, dst: Path) -> None:
    """Copy a lab directory (replica tests share the state directory, not copies of it)."""
    shutil.copytree(src, dst, dirs_exist_ok=True)


__all__ = ["Gate", "Lab", "LabEngine", "RecordingTransport", "manifest_of", "write_task"]
