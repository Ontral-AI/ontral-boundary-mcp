"""Where packet inputs come from: the :class:`EvidenceSource` port and its BM-02 store adapter.

:class:`StoreEvidenceSource` reads only through public interfaces of merged dependencies:

* BM-02 ``Store`` repositories (every row MAC-verified on read): ``audits`` (the stored
  ``AuditResult`` and its last-update time), ``artifacts`` + ``cas`` (BM-08's full audit record
  ``audit_record.json`` and every artifact registered for the audit), ``findings``, ``receipts``,
  ``specs``, ``approvals``, ``environments`` (the ``EnvironmentManifest``) and ``identities`` (the
  per-file identity manifest, exported as the file-manifest artifact BM-12 diffs against);
* BM-08's public :class:`~ontral_boundary.audit.results.AuditRecord` model, to validate the full
  record (subject binding, plan, step outcomes, consumption, confirmation hand-offs);
* BM-11's :func:`~ontral_boundary.witness.bundle.load_bundle`, to verify witness bundles before
  they are referenced.

Anything missing or failing verification is never invented: it becomes an entry of
``EvidenceInputs.missing`` (so the packet is INCOMPLETE) or a limitation note.
Hidden evaluation material comes from an injected :class:`HiddenMaterialSource` (the composition
root reads it from the verified snapshot); without one, only credential masking applies and the
packet says so.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, Protocol, runtime_checkable

from pydantic import ValidationError

from ontral_boundary.audit.results import AuditRecord
from ontral_boundary.contracts.canonical import canonical_json, digest_bytes
from ontral_boundary.contracts.enums import AuditKind, ComponentClass, ConfirmationOutcome, Property
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import (
    ApprovalRef,
    AuditResult,
    BackendIdentity,
    BoundarySpec,
    ConfirmationRef,
    Finding,
    Subject,
)
from ontral_boundary.store.store import Store
from ontral_boundary.witness.bundle import load_bundle

from .bundle import OversizeError, member_path, read_regular
from .model import (
    MAX_ARTIFACT_BYTES,
    PACKET_FILE,
    REPORT_HTML_FILE,
    REPORT_MD_FILE,
    SIGNATURE_FILE,
    ArtifactInput,
    EvidenceInputs,
    HiddenMaterial,
    WitnessInput,
)

AUDIT_RECORD_NAME: Final = "audit_record.json"
FILE_MANIFEST_NAME: Final = "file_manifest.json"
ENVIRONMENT_MANIFEST_NAME: Final = "environment_manifest.json"
AUDIT_LOG_NAME: Final = "audit_log.jsonl"
MAX_LOG_BYTES: Final = 64 * 1024 * 1024
MAX_FINDINGS: Final = 1000
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_TEXT_TYPES: Final = ("text/", "application/json", "application/x-ndjson", "application/jsonl")
_BUNDLE_NAMES: Final = frozenset({PACKET_FILE, REPORT_MD_FILE, REPORT_HTML_FILE, SIGNATURE_FILE})
NO_HIDDEN_SOURCE_NOTE: Final = (
    "No hidden-material source was configured: credentials are masked, but grader, oracle and hidden fixture "
    "content is withheld only where Boundary recorded it by digest."
)


@runtime_checkable
class EvidenceSource(Protocol):
    """Provides verified packet inputs for one audit."""

    def load(self, audit_id: str) -> EvidenceInputs:
        """Inputs of ``audit_id``; ``NOT_FOUND`` for an unknown audit, ``STORE_INTEGRITY_ERROR`` when a
        record fails verification."""
        ...


@runtime_checkable
class HiddenMaterialSource(Protocol):
    """Hidden evaluation material of an environment version (grader, oracle, hidden fixture content)."""

    def hidden_material(self, subject: Subject, spec: BoundarySpec | None) -> HiddenMaterial: ...


HIDDEN_CLASSES: Final = frozenset(
    {ComponentClass.GRADER, ComponentClass.TESTS, ComponentClass.ORACLE, ComponentClass.REFERENCE_SOLUTION}
)
MAX_HIDDEN_FILE_BYTES: Final = 1024 * 1024
MAX_HIDDEN_TOTAL_BYTES: Final = 16 * 1024 * 1024
MAX_HIDDEN_FILES: Final = 2000


class TreeHiddenMaterial:
    """:class:`HiddenMaterialSource` reading hidden files of a verified environment copy (data only).

    Hidden files are those the identity manifest classifies as grader, tests, oracle or reference
    solution, plus every path the spec lists in ``isolation.hidden_paths`` (a trailing ``/`` names
    a directory). Their digests come from the store's identity manifest; their text is read from
    ``root`` (the verified snapshot, or the environment tree itself) with no-follow, size-capped
    reads, and is never executed or imported. Non-UTF-8 hidden files contribute their digest only
    (binary artifacts are never shipped). A hidden file that cannot be read, is too large, no
    longer matches its digest, or lies beyond the file or byte caps makes the material
    *incomplete*: redaction then fails closed (see :class:`~.redact.HiddenMatcher`).
    """

    def __init__(self, store: Store, root: Path) -> None:
        self._store = store
        self._root = root

    def hidden_material(self, subject: Subject, spec: BoundarySpec | None) -> HiddenMaterial:
        identity = self._store.identities.find(subject.environment_id)
        if identity is None:
            return HiddenMaterial()
        declared = tuple(spec.isolation.hidden_paths) if spec is not None and spec.isolation is not None else ()

        def hidden(path: str, cls: ComponentClass) -> bool:
            if cls in HIDDEN_CLASSES:
                return True
            return any(path == d or (d.endswith("/") and path.startswith(d)) for d in declared)

        texts: list[str] = []
        digests: set[str] = set()
        complete = True
        total = 0
        for path, cls, sha, _size in identity.files:
            if not hidden(str(path), ComponentClass(cls)):
                continue
            if len(digests) >= MAX_HIDDEN_FILES:
                complete = False  # more hidden files than are read: redaction fails closed
                break
            digests.add(str(sha))
            target = member_path(self._root, str(path))
            data: bytes | None = None
            if target is not None and total < MAX_HIDDEN_TOTAL_BYTES:
                try:
                    data = read_regular(target, MAX_HIDDEN_FILE_BYTES)
                except (OSError, OversizeError):
                    data = None
            if data is None or digest_bytes(data) != sha:
                complete = False  # unreadable, too large or changed since inspection
                continue
            total += len(data)
            try:
                texts.append(data.decode("utf-8"))
            except UnicodeDecodeError:
                continue  # binary hidden files are matched by digest; binary artifacts are never shipped
        return HiddenMaterial(texts=tuple(texts), digests=frozenset(digests), complete=complete)


def _is_text(media_type: str) -> bool:
    return media_type.startswith(_TEXT_TYPES) or media_type.endswith("+json")


def ms_to_datetime(ms: int) -> datetime:
    """UTC datetime of a millisecond Unix timestamp (exact, no float arithmetic)."""
    return _EPOCH + timedelta(milliseconds=ms)


class StoreEvidenceSource:
    """:class:`EvidenceSource` over a BM-02 store (see the module docstring).

    ``witness_dir`` is where BM-11 writes witness bundles (``<witness_dir>/<witness_id>/``).
    """

    def __init__(
        self,
        store: Store,
        *,
        witness_dir: Path | None = None,
        hidden: HiddenMaterialSource | None = None,
    ) -> None:
        self._store = store
        self._witness_dir = witness_dir
        self._hidden = hidden

    # -- helpers -------------------------------------------------------------------------------
    def _read_cas(self, digest: str, size: int | None) -> bytes | None:
        try:
            if not self._store.cas.exists(digest):
                return None
            data = self._store.cas.read(digest)
        except BoundaryError:
            return None
        if digest_bytes(data) != digest or (size is not None and len(data) != size) or len(data) > MAX_ARTIFACT_BYTES:
            return None
        return data

    def _exists(self, digest: str) -> bool:
        """True when the CAS holds an object under ``digest`` (whether or not it verifies)."""
        try:
            return self._store.cas.exists(digest)
        except BoundaryError:
            return True

    def _audit_record(self, audit_id: str, missing: list[str]) -> AuditRecord | None:
        records = [
            r
            for r in self._store.artifacts.query(audit_id=audit_id, kind="evidence")
            if r.artifact.name == AUDIT_RECORD_NAME
        ]
        if not records:
            missing.append("the full audit record (audit_record.json) is not in the store")
            return None
        chosen = max(records, key=lambda r: (r.created_ms, r.artifact_id))
        data = self._read_cas(chosen.artifact.sha256, chosen.artifact.bytes)
        if data is None:
            missing.append(f"the full audit record {chosen.artifact.sha256} is missing from the store")
            return None
        try:
            record = AuditRecord.model_validate(json.loads(data.decode("utf-8")))
        except (ValueError, ValidationError, UnicodeDecodeError):
            raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "the stored audit record does not validate") from None
        if record.audit_id != audit_id:
            raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "the stored audit record belongs to another audit")
        return record

    def _fallback_subject(self, summary_env: str, audit_id: str, notes: list[str]) -> Subject | None:
        audit = self._store.audits.get(audit_id)
        manifest = self._store.environments.find(summary_env)
        if manifest is None or audit.profile is None:
            return None
        notes.append(
            "The full audit record was not available: the subject binding comes from the environment manifest and "
            "the audit summary; image digests, seeds and model identity are not recorded."
        )
        summary = audit.subject
        return Subject(
            environment_id=manifest.environment_id,
            component_digests={cls: comp.digest for cls, comp in manifest.components.items()},
            adapter=manifest.adapter,
            adapter_version=manifest.adapter_version,
            format_version=manifest.format_version,
            task_id=manifest.task_ids[0] if manifest.task_ids else None,
            spec_id=summary.spec_id,
            spec_status=summary.spec_status,
            boundary_version=summary.boundary_version,
            backend=BackendIdentity(name=summary.execution_backend) if summary.execution_backend else None,
            offline=audit.profile.offline,
        )

    def _findings(self, ids: Sequence[str], audit_id: str, missing: list[str]) -> list[Finding]:
        if not ids:
            return list(self._store.findings.query(audit_id=audit_id))[:MAX_FINDINGS]
        out: list[Finding] = []
        for finding_id in list(dict.fromkeys(ids))[:MAX_FINDINGS]:
            found = self._store.findings.find(finding_id)
            if found is None:
                missing.append(f"finding {finding_id} is not in the store")
            else:
                out.append(found)
        return out

    @staticmethod
    def _confirmations(
        record: AuditRecord | None, findings: Sequence[Finding], audit: AuditResult
    ) -> list[ConfirmationRef]:
        """Confirmation references from BM-08's hand-offs and a confirmation run's own summary."""
        by_id = {f.finding_id: f for f in findings}
        out: dict[str, ConfirmationRef] = {}
        summary = audit.confirmation
        if summary is not None and summary.outcome is not None and summary.finding_id is not None:
            reps = summary.reproductions
            out[summary.confirmation_id] = ConfirmationRef(
                confirmation_id=summary.confirmation_id,
                finding_id=summary.finding_id,
                outcome=summary.outcome,
                attempted=reps.attempted if reps else None,
                reproduced=reps.reproduced if reps else None,
                cross_version=summary.cross_version,
            )
        if record is not None:
            for handoff in record.confirmations:
                if handoff.confirmation_id is None or handoff.outcome is None:
                    continue
                try:
                    outcome = ConfirmationOutcome(handoff.outcome)
                except ValueError:
                    continue
                finding = by_id.get(handoff.finding_id)
                reps = finding.reproductions if finding is not None else None
                out[handoff.confirmation_id] = ConfirmationRef(
                    confirmation_id=handoff.confirmation_id,
                    finding_id=handoff.finding_id,
                    outcome=outcome,
                    attempted=reps.attempted if reps is not None else None,
                    reproduced=reps.reproduced if reps is not None else None,
                )
        return [out[k] for k in sorted(out)]

    def _witnesses(self, findings: Sequence[Finding], notes: list[str]) -> list[WitnessInput]:
        out: list[WitnessInput] = []
        for witness_id in sorted({f.witness_id for f in findings if f.witness_id is not None}):
            loaded = None
            if self._witness_dir is not None:
                try:
                    loaded = load_bundle(self._witness_dir / witness_id)
                except BoundaryError:
                    loaded = None
            if loaded is not None and loaded.witness_id == witness_id:
                out.append(WitnessInput(witness_id, loaded.witness, loaded.json_bytes, dict(loaded.artifacts)))
                continue
            record = self._store.witnesses.find(witness_id)
            if record is not None and not any(r.kind == "artifact" for r in record.evidence_refs):
                notes.append(f"Witness {witness_id} was taken from the store record (its bundle was not found).")
                out.append(WitnessInput(witness_id, record, canonical_json(record), {}))
            else:
                out.append(WitnessInput(witness_id))
        return out

    def _artifacts(self, audit_id: str, missing: list[str]) -> list[ArtifactInput]:
        out: list[ArtifactInput] = []
        seen: set[tuple[str, str]] = set()
        for record in self._store.artifacts.query(audit_id=audit_id):
            art = record.artifact
            if art.name in _BUNDLE_NAMES or (art.name, art.sha256) in seen:
                continue
            seen.add((art.name, art.sha256))
            data = self._read_cas(art.sha256, art.bytes)
            corrupt = data is None and self._exists(art.sha256)
            out.append(
                ArtifactInput(art.name, art.media_type, art.sha256, art.bytes, data, _is_text(art.media_type), corrupt)
            )
        for receipt in self._store.receipts.query(audit_id=audit_id):
            data = canonical_json(receipt)
            name = f"receipt_{receipt.run_id}.json"[:128]
            out.append(ArtifactInput(name, "application/json", digest_bytes(data), len(data), data, True))
        log = self._store.log_path(audit_id)
        try:
            data = read_regular(log, MAX_LOG_BYTES)
        except FileNotFoundError:
            return out
        except OversizeError:
            missing.append(f"the audit log is larger than {MAX_LOG_BYTES} bytes and was not exported")
            return out
        except OSError:
            missing.append("the audit log could not be read (not a regular file)")
            return out
        out.append(ArtifactInput(AUDIT_LOG_NAME, "application/x-ndjson", digest_bytes(data), len(data), data, True))
        return out

    def _subject_inputs(self, subject: Subject, missing: list[str], artifacts: list[ArtifactInput]) -> _SubjectInputs:
        """Spec, approvals, file manifest and oracle digests of the subject; appends the manifest artifact."""
        spec = self._store.specs.find(subject.spec_id) if subject.spec_id is not None else None
        approvals: list[ApprovalRef] = []
        for record_id in subject.approval_record_ids:
            approval = self._store.approvals.find(record_id)
            if approval is None:
                missing.append(f"approval record {record_id} is not in the store")
            elif approval.decision == "approve":
                approvals.append(
                    ApprovalRef(record_id=record_id, channel=approval.channel, approved_at=approval.decided_at)
                )
        file_manifest: ArtifactInput | None = None
        oracle_digests: dict[str, str] = {}
        identity = self._store.identities.find(subject.environment_id)
        if identity is None:
            missing.append(f"the identity manifest of {subject.environment_id} is not in the store")
        else:
            body = {
                "adapter": identity.adapter,
                "adapter_format_version": identity.adapter_format_version,
                "files": [list(row) for row in identity.files],
            }
            data = canonical_json(body)
            file_manifest = ArtifactInput(
                FILE_MANIFEST_NAME, "application/json", digest_bytes(data), len(data), data, False
            )
            oracle_paths = {r.oracle.path for r in (spec.requirements if spec else ()) if r.oracle and r.oracle.path}
            oracle_digests = {str(row[0]): str(row[2]) for row in identity.files if row[0] in oracle_paths}
        manifest = self._store.environments.find(subject.environment_id)
        if manifest is not None:
            data = canonical_json(manifest)
            artifacts.append(
                ArtifactInput(ENVIRONMENT_MANIFEST_NAME, "application/json", digest_bytes(data), len(data), data)
            )
        return _SubjectInputs(spec, tuple(approvals), file_manifest, oracle_digests)

    # -- the port --------------------------------------------------------------------------------
    def load(self, audit_id: str) -> EvidenceInputs:
        """See :class:`EvidenceSource`. Raises ``NOT_FOUND`` for an unknown audit."""
        stored = self._store.audits.stored(audit_id)
        audit = stored.result
        missing: list[str] = []
        notes: list[str] = []
        record = self._audit_record(audit_id, missing) if audit.status.value in _TERMINAL else None
        subject = (
            record.subject
            if record is not None
            else self._fallback_subject(audit.subject.environment_id, audit_id, notes)
        )
        artifacts = self._artifacts(audit_id, missing)
        bound = self._subject_inputs(subject, missing, artifacts) if subject is not None else _SubjectInputs()
        findings = self._findings(record.finding_ids if record is not None else (), audit_id, missing)
        if audit.kind is AuditKind.CONFIRMATION:
            notes.append("This packet describes a confirmation run.")
        hidden = HiddenMaterial()
        if self._hidden is not None and subject is not None:
            hidden = self._hidden.hidden_material(subject, bound.spec)
        else:
            notes.append(NO_HIDDEN_SOURCE_NOTE)
        return EvidenceInputs(
            audit=audit,
            finished_at=ms_to_datetime(stored.updated_ms),
            subject=subject,
            budget=record.plan.budget if record is not None else None,
            consumption=record.consumption if record is not None else None,
            terminal_reason=stored.terminal_reason,
            spec=bound.spec,
            approvals=bound.approvals,
            findings=tuple(findings),
            confirmations=tuple(self._confirmations(record, findings, audit)),
            witnesses=tuple(self._witnesses(findings, notes)),
            artifacts=tuple(artifacts),
            file_manifest=bound.file_manifest,
            oracle_digests=bound.oracle_digests,
            hidden=hidden,
            unfinished=_unfinished(record),
            missing=tuple(missing),
            notes=tuple(notes),
        )


@dataclass(frozen=True, slots=True)
class _SubjectInputs:
    spec: BoundarySpec | None = None
    approvals: tuple[ApprovalRef, ...] = ()
    file_manifest: ArtifactInput | None = None
    oracle_digests: Mapping[str, str] = field(default_factory=dict)


def _unfinished(record: AuditRecord | None) -> frozenset[Property]:
    """Properties of planned steps that did not end DONE (they can never be PASS in an unfinished audit)."""
    if record is None:
        return frozenset()
    states = {s.step_id: s.state for s in record.steps}
    out: set[Property] = set()
    for step in record.plan.steps:
        if states.get(step.step_id) != "DONE":
            out.update(step.properties)
    return frozenset(out)


_TERMINAL: Final = frozenset({"COMPLETED", "INCOMPLETE", "CANCELLED", "FAILED"})


__all__ = [
    "AUDIT_LOG_NAME",
    "AUDIT_RECORD_NAME",
    "ENVIRONMENT_MANIFEST_NAME",
    "FILE_MANIFEST_NAME",
    "NO_HIDDEN_SOURCE_NOTE",
    "EvidenceSource",
    "HiddenMaterialSource",
    "StoreEvidenceSource",
    "TreeHiddenMaterial",
    "ms_to_datetime",
]
