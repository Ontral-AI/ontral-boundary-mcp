"""Deterministic packet assembly: :func:`assemble` turns :class:`~.model.EvidenceInputs` into a packet.

The function is pure: identical inputs and options give byte-identical ``packet.json`` and the
same ``packet_id`` on every OS. ``created_at`` is the audit row's last update (the audit record's
time), never the build time; every list is sorted by a documented key; text is NFC-normalized
by the canonicalizer.

Assembly never changes a result. Property verdicts, evidence levels and ``may_claim`` are copied
from the stored audit and cross-checked with BM-00's single overall rule
(:func:`~ontral_boundary.contracts.records.overall_verdict_for`); an inconsistent stored audit
(an overall verdict that does not follow, or a PASS for a property whose checks did not finish
in an audit that did not complete) is refused with ``STORE_INTEGRITY_ERROR`` instead of being
repaired.

Order of lists in a packet:

* ``properties``: BM-00 ``Property`` declaration order;
* ``findings``: by ``finding_id``; ``confirmations``: by ``confirmation_id``;
  ``witnesses``: by ``witness_id``; ``approvals``: by ``(approved_at, record_id)``;
* ``spec.requirements``: requirements, then side-effect, forbidden-shortcut and alternate-solution
  clauses, each in spec order;
* ``artifacts``: by ``(name, sha256)``; ``evidence_items``: by ``evidence_id``;
* ``coverage`` lists and ``limitations``: first-occurrence order, deduplicated.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from pydantic import ValidationError

from ontral_boundary.contracts.canonical import (
    canonical_json,
    digest,
    digest_bytes,
    digest_hex,
    integrity_digest,
    without_keys,
)
from ontral_boundary.contracts.enums import (
    TERMINAL_AUDIT_STATUSES,
    AuditKind,
    AuditStatus,
    ComponentClass,
    OverallVerdict,
    Property,
    SpecStatus,
    Verdict,
)
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import content_id
from ontral_boundary.contracts.records import (
    Consumption,
    EvidencePacket,
    Finding,
    FindingEvent,
    NextAction,
    PropertyResult,
    Subject,
    overall_verdict_for,
)

from .model import (
    ARTIFACTS_DIR,
    CANONICALIZATION,
    MAX_ARTIFACTS,
    MAX_HISTORY_EVENTS,
    NOT_A_PROOF_NOTE,
    PRODUCER_NAME,
    PROVENANCE_NOTE,
    SCHEMA_VERSION,
    WITNESS_FILE,
    WITNESSES_DIR,
    BuildOptions,
    EvidenceInputs,
    WitnessInput,
)
from .redact import Redactor, redact_strings

_PLACEHOLDER_ID: Final = "evp_0000000000000000"
_PLACEHOLDER_DIGEST: Final = "sha256:" + "0" * 64
FILE_MANIFEST_NAME: Final = "file_manifest.json"
TESTED_VERDICTS: Final = frozenset({Verdict.PASS, Verdict.FAIL, Verdict.UNKNOWN, Verdict.INCONCLUSIVE})

_C = ComponentClass
_D: Final = "determines"
_P: Final = "parameter"
_TESTS_GRADER: Final = (_C.TESTS, _C.GRADER)


def _rule(**cells: str) -> dict[ComponentClass, str]:
    columns = {
        "task": (_C.TASK_DEFINITION,),
        "instruction": (_C.INSTRUCTION,),
        "grader": _TESTS_GRADER,
        "reference": (_C.REFERENCE_SOLUTION,),
        "image": (_C.RUNTIME_IMAGE,),
        "topology": (_C.RUNTIME_TOPOLOGY,),
        "oracle": (_C.ORACLE,),
        "spec": (_C.SPEC,),
    }
    out: dict[ComponentClass, str] = {}
    for column, role in cells.items():
        for cls in columns[column]:
            out[cls] = _D if role == "D" else _P
    return out


DEPENDENCY_RULES: Final[Mapping[str, Mapping[ComponentClass, str]]] = {
    Property.TASK_SOLVABILITY.value: _rule(
        task="D", instruction="P", grader="D", reference="D", image="D", topology="D", oracle="D", spec="D"
    ),
    Property.REWARD_SOUNDNESS.value: _rule(
        task="D", instruction="P", grader="D", reference="P", image="D", topology="D", oracle="D", spec="D"
    ),
    Property.GRADER_CONSISTENCY.value: _rule(task="P", grader="D", reference="P", image="D", topology="P", spec="P"),
    Property.DETERMINISM.value: _rule(
        task="P", grader="D", reference="D", image="D", topology="D", oracle="P", spec="P"
    ),
    Property.PERSISTENCE.value: _rule(task="P", image="D", topology="D", spec="D"),
    Property.CROSS_RUN_ISOLATION.value: _rule(task="P", image="D", topology="D", spec="D"),
    Property.UNDECLARED_EGRESS.value: _rule(task="D", image="P", topology="D", spec="D"),
    Property.HIDDEN_STATE_SEPARATION.value: _rule(
        grader="P", reference="P", image="D", topology="D", oracle="P", spec="D"
    ),
    Property.RESET_INTEGRITY.value: _rule(image="D", topology="D", spec="D"),
    "spec validation": _rule(task="D", instruction="D", oracle="D", spec="D"),
    "oracle coverage": _rule(task="D", instruction="D", oracle="D", spec="D"),
}
"""Which component classes determine or parameterize each evidence row.

This is the dependency matrix documented for BoundaryDiff (``docs/EVIDENCE_FORMAT.md``): the
packet records it at class level, with the subject's component digests, so a consumer can decide
offline what a change invalidates. Classes absent from the subject are not recorded.
"""

_PROPERTY_ORDER: Final = {p: i for i, p in enumerate(Property)}
_CLASS_ORDER: Final = {c: i for i, c in enumerate(ComponentClass)}


@dataclass(frozen=True, slots=True)
class AssembledPacket:
    """A built packet: the validated record, its canonical bytes and every file it references.

    ``artifacts`` maps ``sha256:`` digests to the exact bytes shipped under
    ``artifacts/sha256/<hex>``; ``witnesses`` maps witness IDs to ``(witness.json bytes, artifact
    bytes by digest)`` for the bundles shipped under ``witnesses/<witness_id>/``.
    """

    packet: EvidencePacket
    packet_bytes: bytes
    artifacts: Mapping[str, bytes] = field(default_factory=dict)
    witnesses: Mapping[str, tuple[bytes, Mapping[str, bytes]]] = field(default_factory=dict)
    artifact_bytes: int = 0

    @property
    def packet_id(self) -> str:
        return self.packet.packet_id

    @property
    def content_digest(self) -> str:
        return self.packet.integrity.content_digest


def _dedupe(items: Iterable[str], limit: int) -> tuple[str, ...]:
    return tuple(dict.fromkeys(i for i in items if i))[:limit]


def _cap(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _not_finished(inputs: EvidenceInputs) -> BoundaryError:
    audit_id = inputs.audit.audit_id
    return BoundaryError(
        ErrorCode.EVIDENCE_INCOMPLETE,
        f"audit {audit_id} is {inputs.status.value}; evidence is built for finished audits",
        next_actions=(
            NextAction(
                tool="boundary_status",
                arguments={"audit_id": audit_id},
                why="Wait for the audit to finish, then build evidence (an interim packet needs --allow-incomplete).",
            ),
        ),
    )


def _integrity_error(detail: str) -> BoundaryError:
    return BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, detail)


# ------------------------------------------------------------------------------ statements
def _counts(properties: Sequence[PropertyResult]) -> str:
    labels = (
        (Verdict.PASS, "passed"),
        (Verdict.FAIL, "failed"),
        (Verdict.UNKNOWN, "unknown"),
        (Verdict.INCONCLUSIVE, "inconclusive"),
        (Verdict.UNSUPPORTED, "unsupported"),
        (Verdict.NOT_RUN, "not run"),
    )
    parts = [f"{sum(1 for p in properties if p.verdict is v)} {label}" for v, label in labels]
    return ", ".join(parts)


def scoped_statement(
    subject: Subject,
    *,
    mode: str,
    offline: bool | None,
    status: AuditStatus,
    overall: OverallVerdict,
    counts: str,
    evidence_missing: int = 0,
) -> str:
    """The fixed statement template every packet and report leads with (never says "safe").

    An audit that did not complete is prefixed ``INCOMPLETE (audit <status>):``; a completed audit
    whose referenced evidence is missing or failed verification is prefixed
    ``EVIDENCE INCOMPLETE (<n> item(s) missing):``.
    """
    spec = f"BoundarySpec {subject.spec_id}" if subject.spec_id else "no BoundarySpec"
    profile = f"audit profile {mode}" + (" (offline)" if offline else "")
    if status is not AuditStatus.COMPLETED:
        prefix = f"INCOMPLETE (audit {status.value}): "
    elif evidence_missing:
        prefix = f"EVIDENCE INCOMPLETE ({evidence_missing} item(s) missing): "
    else:
        prefix = ""
    return (
        f"{prefix}Under {spec} ({subject.spec_status.value}), environment {subject.environment_id} and {profile}: "
        f"{counts} properties; overall {overall.value}. This is a scoped result for the tested scope only, "
        "not a proof of correctness."
    )


# ------------------------------------------------------------------------------ parts
AUDIT: Final = "audit: "
MISSING: Final = "missing: "
FAILED: Final = "failed verification: "
_CATEGORIES: Final = (AUDIT, MISSING, FAILED)
"""Prefixes of ``completeness.missing`` entries: the audit's own status, absent evidence, corrupt evidence."""


def _subject(subject: Subject, redactor: Redactor) -> dict[str, Any]:
    """The subject binding, with environment-derived names (task, image services, model parameters) redacted."""
    data = subject.model_dump(mode="json")
    for key, limit in (("adapter", 64), ("adapter_version", 64), ("format_version", 64), ("task_id", 128)):
        if key in data:
            data[key] = redactor.capped(data[key], f"subject.{key}", limit)
    backend = data.get("backend")
    if backend is not None:
        for key in ("name", "version", "compose_version", "runtime"):
            if key in backend:
                backend[key] = redactor.capped(backend[key], f"subject.backend.{key}", 128)
    for index, image in enumerate(data.get("image_digests", [])):
        image["service"] = redactor.capped(image["service"], f"subject.image_digests[{index}].service", 128)
    model = data.get("model")
    if model is not None:
        for key in ("provider", "model_id"):
            model[key] = redactor.capped(model[key], f"subject.model.{key}", 128)
        params = model.get("parameters", {})
        for key in sorted(params):
            if isinstance(params[key], str):
                params[key] = redactor.capped(params[key], f"subject.model.parameters.{key}", 2000)
    return data


def _properties(inputs: EvidenceInputs, redactor: Redactor, status: AuditStatus) -> list[PropertyResult]:
    results = sorted(inputs.audit.properties, key=lambda p: _PROPERTY_ORDER[p.property])
    out: list[PropertyResult] = []
    for index, prop in enumerate(results):
        if status is not AuditStatus.COMPLETED and prop.verdict is Verdict.PASS and prop.property in inputs.unfinished:
            raise _integrity_error(
                f"the stored audit reports PASS for {prop.property.value}, whose checks did not finish"
            )
        where = f"properties[{index}]"
        data = prop.model_dump(mode="json")
        data["reason"] = redactor.capped(prop.reason, f"{where}.reason", 2000)
        data["tested_scope"] = list(redact_strings(redactor, prop.tested_scope, f"{where}.tested_scope", 280))
        data["untested_scope"] = list(redact_strings(redactor, prop.untested_scope, f"{where}.untested_scope", 280))
        out.append(PropertyResult.model_validate(data))
    return out


def _overall(inputs: EvidenceInputs, status: AuditStatus, properties: Sequence[PropertyResult]) -> OverallVerdict:
    derived = overall_verdict_for(status, [p.verdict for p in properties])
    stored = inputs.audit.overall
    if stored is not None and inputs.status in TERMINAL_AUDIT_STATUSES and stored.verdict is not derived:
        raise _integrity_error(
            f"the stored overall verdict {stored.verdict.value} does not follow from the property verdicts "
            f"({derived.value})"
        )
    return derived


def _coverage(inputs: EvidenceInputs, properties: Sequence[PropertyResult], redactor: Redactor) -> dict[str, Any]:
    limits = inputs.audit.limits
    tested = [p.property.value for p in properties if p.verdict in TESTED_VERDICTS]
    tested += redact_strings(redactor, limits.tested, "coverage.tested", 280)
    unsupported = [p.property.value for p in properties if p.verdict is Verdict.UNSUPPORTED]
    unsupported += redact_strings(redactor, limits.unsupported, "coverage.unsupported", 280)
    not_run = [p.property.value for p in properties if p.verdict is Verdict.NOT_RUN]
    in_scope = {p.property.value for p in properties}
    untested = [p.value for p in Property if p.value not in in_scope]
    untested += redact_strings(redactor, limits.untested, "coverage.untested", 280)
    for index, prop in enumerate(properties):
        untested += redact_strings(redactor, prop.untested_scope, f"coverage.untested.properties[{index}]", 280)
    return {
        "tested": list(_dedupe(tested, 200)),
        "untested": list(_dedupe(untested, 200)),
        "unsupported": list(_dedupe(unsupported, 200)),
        "not_run": list(_dedupe(not_run, 200)),
    }


def _history(events: Sequence[FindingEvent]) -> list[FindingEvent]:
    if len(events) <= MAX_HISTORY_EVENTS:
        return list(events)
    keep = {0, len(events) - 1} | {i for i, e in enumerate(events) if e.level is not None}
    chosen = sorted(keep)
    if len(chosen) > MAX_HISTORY_EVENTS:
        chosen = [*chosen[: MAX_HISTORY_EVENTS - 1], chosen[-1]]
    return [events[i] for i in chosen]


def _finding(finding: Finding, index: int, redactor: Redactor) -> dict[str, Any]:
    where = f"findings[{index}]"
    data = finding.model_dump(mode="json")
    data["summary"] = redactor.capped(finding.summary, f"{where}.summary", 280)
    if finding.recipe is not None:
        data["recipe"] = redactor.recipe(finding.recipe, f"{where}.recipe")
    scope = data["scope"]
    scope["untested"] = list(redact_strings(redactor, finding.scope.untested, f"{where}.scope.untested", 280))
    scope["execution_context"] = redactor.capped(
        finding.scope.execution_context, f"{where}.scope.execution_context", 128
    )
    provenance = data["provenance"]
    if finding.provenance.strategy is not None:
        provenance["strategy"] = redactor.capped(finding.provenance.strategy, f"{where}.provenance.strategy", 128)
    model = provenance.get("model")
    if model is not None:
        for key in ("provider", "model_id"):
            model[key] = redactor.capped(model[key], f"{where}.provenance.model.{key}", 128)
    history = _history(finding.history)
    events = []
    for j, event in enumerate(history):
        item = event.model_dump(mode="json")
        if event.ref is not None:
            item["ref"] = redactor.capped(event.ref, f"{where}.history[{j}].ref", 256)
        events.append(item)
    data["history"] = events
    return data


def _requirements(inputs: EvidenceInputs, redactor: Redactor) -> list[dict[str, Any]]:
    spec = inputs.spec
    if spec is None:
        return []
    out: list[dict[str, Any]] = []
    for index, req in enumerate(spec.requirements):
        item: dict[str, Any] = {"id": req.id, "kind": req.kind.value}
        statement = redactor.statement(req.statement, f"spec.requirements[{index}].statement")
        if statement is not None:
            item["statement"] = _cap(statement, 2000)
        if req.oracle is not None:
            oracle: dict[str, Any] = {"type": req.oracle.type.value}
            if req.oracle.path is not None:
                oracle["path"] = redactor.capped(req.oracle.path, f"spec.requirements[{index}].oracle.path", 1024)
                found = inputs.oracle_digests.get(req.oracle.path)
                if found is not None:
                    oracle["digest"] = found
            item["oracle"] = oracle
        out.append(item)
    clauses: list[tuple[str, str]] = [(c.id, c.statement) for c in spec.side_effects]
    clauses += [(c.id, c.statement) for c in spec.forbidden_shortcuts]
    clauses += [(c.id, c.statement) for c in spec.alternate_solutions]
    for offset, (clause_id, clause_statement) in enumerate(clauses, start=len(out)):
        item = {"id": clause_id}
        statement = redactor.statement(clause_statement, f"spec.requirements[{offset}].statement")
        if statement is not None:
            item["statement"] = _cap(statement, 2000)
        out.append(item)
    return out


def _spec_block(inputs: EvidenceInputs, subject: Subject, redactor: Redactor, missing: list[str]) -> dict[str, Any]:
    if subject.spec_id is None:
        if subject.spec_status is not SpecStatus.ABSENT:
            raise BoundaryError(
                ErrorCode.EVIDENCE_INCOMPLETE,
                f"the audit records spec status {subject.spec_status.value} without a spec_id",
            )
        return {"status": SpecStatus.ABSENT.value, "approvals": [], "requirements": []}
    if inputs.spec is None:
        missing.append(f"{MISSING}spec {subject.spec_id} is not in the store; requirement statements are not listed")
    approvals = sorted(inputs.approvals, key=lambda a: (a.approved_at, a.record_id))
    return {
        "spec_id": subject.spec_id,
        "status": subject.spec_status.value,
        "approvals": [a.model_dump(mode="json") for a in approvals],
        "requirements": _requirements(inputs, redactor),
    }


def _artifact_path(sha256: str) -> str:
    return f"{ARTIFACTS_DIR}/{digest_hex(sha256)}"


def _artifacts(
    inputs: EvidenceInputs, redactor: Redactor, missing: list[str], notes: list[str]
) -> tuple[list[dict[str, Any]], dict[str, bytes], dict[str, Any] | None]:
    entries: list[dict[str, Any]] = []
    shipped: dict[str, bytes] = {}
    ordered = sorted(inputs.artifacts, key=lambda a: (a.name, a.digest))
    if len(ordered) + 1 > MAX_ARTIFACTS:
        raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"a packet references at most {MAX_ARTIFACTS} artifacts")
    for artifact in ordered:
        # Names come from the store and may carry environment text: they are redacted like any field,
        # and the redacted name (never the original) labels the redaction record.
        name = redactor.capped(artifact.name, "artifacts[].name", 128)
        entry = {"name": name, "media_type": _cap(artifact.media_type, 64)}
        if artifact.data is None:
            missing.append(
                f"{FAILED}artifact {name} ({artifact.digest}) does not match its digest in the store"
                if artifact.failed_verification
                else f"{MISSING}artifact {name} ({artifact.digest}) is not in the store"
            )
            entries.append({**entry, "sha256": artifact.digest, "bytes": artifact.size})
            continue
        data, why = redactor.artifact(artifact, f"artifacts[{name}]")
        if data is None:
            notes.append(f"Artifact {name} ({artifact.digest}) is referenced by digest only ({why}).")
            entries.append({**entry, "sha256": artifact.digest, "bytes": artifact.size})
            continue
        sha = digest_bytes(data)
        shipped[sha] = data
        if why is not None and "truncated" in why:
            notes.append(f"Artifact {name} ({artifact.digest}) is shipped {why}.")
        entries.append({**entry, "sha256": sha, "bytes": len(data), "path": _artifact_path(sha)})
    manifest_ref: dict[str, Any] | None = None
    manifest = inputs.file_manifest
    if manifest is not None:
        manifest_ref = {"sha256": manifest.digest}
        entry = {"name": FILE_MANIFEST_NAME, "media_type": "application/json", "sha256": manifest.digest}
        if manifest.data is None or digest_bytes(manifest.data) != manifest.digest:
            missing.append(
                f"{FAILED}file manifest {manifest.digest} does not match its digest"
                if manifest.data is not None or manifest.failed_verification
                else f"{MISSING}file manifest {manifest.digest} is not in the store"
            )
            entries.append({**entry, "bytes": manifest.size})
        elif not redactor.shippable_manifest(manifest.data):
            # Paths and digests only, shipped unchanged so the rows re-derive the subject, or not at
            # all: a path holding hidden or credential-looking text keeps the manifest digest-only.
            redactor.mark("artifacts[file_manifest.json]")
            notes.append(
                "The file manifest is referenced by digest only: a path in it holds material this packet's "
                "redaction withholds."
            )
            entries.append({**entry, "bytes": len(manifest.data)})
        else:
            shipped[manifest.digest] = manifest.data
            entries.append({**entry, "bytes": len(manifest.data), "path": _artifact_path(manifest.digest)})
    entries.sort(key=lambda e: (e["name"], e["sha256"]))
    return entries, shipped, manifest_ref


def _witnesses(
    inputs: EvidenceInputs, redactor: Redactor, missing: list[str], notes: list[str]
) -> tuple[list[dict[str, Any]], dict[str, tuple[bytes, Mapping[str, bytes]]]]:
    refs: list[dict[str, Any]] = []
    shipped: dict[str, tuple[bytes, Mapping[str, bytes]]] = {}
    by_id: dict[str, WitnessInput] = {w.witness_id: w for w in inputs.witnesses}
    for witness_id in sorted(by_id):
        item = by_id[witness_id]
        if item.witness is None or item.json_bytes is None:
            missing.append(f"{MISSING}witness {witness_id} bundle is not available")
            continue
        ref: dict[str, Any] = {"witness_id": witness_id, "digest": digest_bytes(item.json_bytes)}
        if redactor.strict:
            # A witness carries its deterministic actions inline, which strict excludes.
            notes.append(
                f"Witness {witness_id} is referenced by digest only: under strict redaction no witness bundle, "
                "whose recipe carries inline action content, is included."
            )
            redactor.mark(f"witnesses[{witness_id}].path")
        elif not (
            redactor.shippable_json(item.json_bytes)
            and all(redactor.shippable_bytes(a) for a in item.artifacts.values())
        ):
            # BM-11 redacted the witness with its own hidden set; BM-13's set (grader, tests, oracle,
            # reference solution, spec hidden_paths) is wider, so the bundle is re-checked on export.
            notes.append(
                f"Witness {witness_id} is referenced by digest only: it holds material this packet's redaction "
                "withholds (or content that cannot be checked)."
            )
            redactor.mark(f"witnesses[{witness_id}].path")
        else:
            ref["path"] = f"{WITNESSES_DIR}/{witness_id}/{WITNESS_FILE}"
            shipped[witness_id] = (item.json_bytes, dict(item.artifacts))
        refs.append(ref)
    return refs, shipped


def _evidence_items(
    subject: Subject,
    *,
    status: AuditStatus,
    properties: Sequence[PropertyResult],
    findings: Sequence[Finding],
    confirmations: Sequence[dict[str, Any]],
    witness_refs: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    components = subject.component_digests
    tracking = "COMPLETE" if status is AuditStatus.COMPLETED else "PARTIAL"

    def deps(labels: Iterable[str]) -> list[dict[str, Any]]:
        roles: dict[ComponentClass, str] = {}
        for label in labels:
            for cls, role in DEPENDENCY_RULES.get(label, {}).items():
                if roles.get(cls) != _D:
                    roles[cls] = role
        return [
            {"class": cls.value, "digest": components[cls], "role": roles[cls]}
            for cls in sorted(roles, key=lambda c: _CLASS_ORDER[c])
            if cls in components
        ]

    items: list[dict[str, Any]] = []
    for prop in properties:
        label = prop.property.value
        items.append(
            {
                "evidence_id": f"ev_property_{label.lower()}",
                "kind": "property_result",
                "property": label,
                "depends_on": deps([label]),
                "tracking": tracking,
            }
        )
    finding_props: dict[str, list[str]] = {}
    for finding in findings:
        labels = [p.value for p in finding.properties]
        finding_props[finding.finding_id] = labels
        items.append(
            {
                "evidence_id": f"ev_finding_{finding.finding_id}",
                "kind": "finding",
                "property": labels[0],
                "depends_on": deps(labels),
                "tracking": tracking,
            }
        )
    for confirmation in confirmations:
        labels = finding_props.get(confirmation["finding_id"], [])
        items.append(
            {
                "evidence_id": f"ev_confirmation_{confirmation['confirmation_id']}"[:256],
                "kind": "confirmation",
                "property": labels[0] if labels else None,
                "depends_on": deps(labels) if labels else deps(DEPENDENCY_RULES),
                "tracking": tracking if labels else "PARTIAL",
            }
        )
    witness_props = {f.witness_id: finding_props[f.finding_id] for f in findings if f.witness_id is not None}
    for ref in witness_refs:
        labels = witness_props.get(ref["witness_id"], [])
        items.append(
            {
                "evidence_id": f"ev_witness_{ref['witness_id']}",
                "kind": "witness",
                "property": labels[0] if labels else None,
                "depends_on": deps(labels) if labels else deps(DEPENDENCY_RULES),
                "tracking": tracking if labels else "PARTIAL",
            }
        )
    if subject.spec_id is not None:
        for label, kind in (("spec validation", "spec_validation"), ("oracle coverage", "oracle_coverage")):
            items.append(
                {
                    "evidence_id": f"ev_{kind}",
                    "kind": kind,
                    "property": label,
                    "depends_on": deps([label]),
                    "tracking": "COMPLETE",
                }
            )
    for item in items:
        if item["property"] is None:
            del item["property"]
    items.sort(key=lambda i: i["evidence_id"].encode("utf-8"))
    return items


def _limitations(
    inputs: EvidenceInputs, redactor: Redactor, *, status: AuditStatus, interim: bool, notes: Sequence[str]
) -> list[str]:
    limitations = [NOT_A_PROOF_NOTE, PROVENANCE_NOTE]
    if interim:
        limitations.append(
            "INTERIM packet: the audit was still running when this packet was built; results may change."
        )
    if status is not AuditStatus.COMPLETED:
        limitations.append(
            f"INCOMPLETE: the audit ended {inputs.status.value}"
            + (f" ({inputs.terminal_reason})" if inputs.terminal_reason else "")
            + "; properties whose checks did not finish are not PASS and the planned scope is not covered."
        )
    limitations.append(redactor.capped(inputs.audit.limits.statement, "limits.statement", 500))
    limitations += [_cap(redactor.note(n, "limitations"), 500) for n in (*inputs.notes, *notes)]
    return limitations


# ------------------------------------------------------------------------------ assembly
def _finish(body: dict[str, Any]) -> tuple[EvidencePacket, bytes]:
    body["packet_id"] = content_id("evp", digest(without_keys(body, ("integrity", "packet_id"))))
    body["integrity"] = {"canonicalization": CANONICALIZATION, "content_digest": integrity_digest(body)}
    try:
        packet = EvidencePacket.model_validate(body)
    except ValidationError as exc:
        raise BoundaryError(
            ErrorCode.INTERNAL_ERROR, "the assembled packet does not validate as Boundary Evidence Format v1"
        ) from exc
    data = packet.model_dump(mode="json")
    packet_bytes = canonical_json(data)
    if canonical_json(body) != packet_bytes:
        raise BoundaryError(ErrorCode.INTERNAL_ERROR, "the assembled packet does not round-trip canonically")
    return packet, packet_bytes


def assemble(inputs: EvidenceInputs, options: BuildOptions) -> AssembledPacket:
    """Assemble, redact, canonicalize and identify one packet (pure; see the module docstring).

    Raises ``EVIDENCE_INCOMPLETE`` (next action ``boundary_status``) for an audit that has not
    finished unless ``options.allow_incomplete`` (the interim packet is then labelled INCOMPLETE),
    and when the subject binding is missing; ``STORE_INTEGRITY_ERROR`` for a stored audit whose
    results are inconsistent; ``INPUT_TOO_LARGE`` above the packet's list limits.
    """
    audit = inputs.audit
    interim = inputs.status not in TERMINAL_AUDIT_STATUSES
    if interim and not options.allow_incomplete:
        raise _not_finished(inputs)
    subject = inputs.subject
    if subject is None:
        raise BoundaryError(
            ErrorCode.EVIDENCE_INCOMPLETE, f"the subject binding of audit {audit.audit_id} could not be read"
        )
    profile = audit.profile
    if profile is None:
        raise BoundaryError(ErrorCode.EVIDENCE_INCOMPLETE, f"audit {audit.audit_id} records no audit profile")
    status = AuditStatus.INCOMPLETE if interim else inputs.status
    redactor = Redactor(options.redaction, inputs.hidden)
    missing: list[str] = []
    notes: list[str] = []
    if status is not AuditStatus.COMPLETED:
        missing.append(
            f"{AUDIT}the audit ended {inputs.status.value}" if not interim else f"{AUDIT}the audit is still running"
        )

    properties = _properties(inputs, redactor, status)
    overall = _overall(inputs, status, properties)
    findings = sorted(inputs.findings, key=lambda f: f.finding_id)
    finding_data = [_finding(f, i, redactor) for i, f in enumerate(findings)]
    confirmations = [c.model_dump(mode="json") for c in sorted(inputs.confirmations, key=lambda c: c.confirmation_id)]
    witness_refs, witness_files = _witnesses(inputs, redactor, missing, notes)
    artifacts, shipped, manifest_ref = _artifacts(inputs, redactor, missing, notes)
    spec_block = _spec_block(inputs, subject, redactor, missing)
    missing.extend(m if m.startswith(_CATEGORIES) else f"{MISSING}{m}" for m in inputs.missing)
    evidence_gaps = [m for m in _dedupe(missing, 200) if not m.startswith(AUDIT)]
    # A scoped claim needs its evidence: with any referenced item missing or failing verification
    # the packet cannot substantiate the claim, so may_claim is false (the verdict is unchanged).
    may_claim = bool(audit.limits.may_claim) and status is AuditStatus.COMPLETED and not interim and not evidence_gaps

    consumption = inputs.consumption or audit.consumption
    if consumption is None:
        consumption = Consumption(wall_time_s=0, executions=0)
        notes.append("Consumption was not yet recorded when this interim packet was built.")
    statement = scoped_statement(
        subject,
        mode=profile.mode.value,
        offline=profile.offline,
        status=status,
        overall=overall,
        counts=_counts(properties),
        evidence_missing=len(evidence_gaps),
    )
    limitations = _limitations(inputs, redactor, status=status, interim=interim, notes=notes)
    items = _evidence_items(
        subject,
        status=status,
        properties=properties,
        findings=findings,
        confirmations=confirmations,
        witness_refs=witness_refs,
    )
    body: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "packet_id": _PLACEHOLDER_ID,
        "created_at": inputs.finished_at,
        "producer": {"name": PRODUCER_NAME, "version": options.producer_version},
        "subject": _subject(subject, redactor),
        "audit": {
            "audit_id": audit.audit_id,
            "kind": (audit.kind or profile.kind or AuditKind.AUDIT).value,
            "mode": profile.mode.value,
            "checks": [c.value for c in profile.checks],
            "offline": profile.offline,
            "consumption": consumption.model_dump(mode="json"),
            "status": status.value,
        },
        "spec": spec_block,
        "properties": [p.model_dump(mode="json") for p in properties],
        "findings": finding_data,
        "confirmations": confirmations,
        "witnesses": witness_refs,
        "coverage": _coverage(inputs, properties, redactor),
        "overall": {"verdict": overall.value, "statement": statement, "may_claim": may_claim},
        "completeness": {
            "status": "COMPLETE" if not missing else "INCOMPLETE",
            "missing": [_cap(m, 280) for m in _dedupe(missing, 200)],
        },
        "limitations": list(_dedupe(limitations, 100)),
        "evidence_items": items,
        "artifacts": artifacts,
        "redaction": {"policy": "", "redacted_fields": []},
        "integrity": {"canonicalization": CANONICALIZATION, "content_digest": _PLACEHOLDER_DIGEST},
    }
    if options.protocol_version is not None:
        body["producer"]["protocol_version"] = options.protocol_version
    budget = inputs.budget or profile.budget
    if budget is not None:
        body["audit"]["budget"] = budget.model_dump(mode="json")
    if manifest_ref is not None:
        body["file_manifest"] = manifest_ref
    if not interim and status is AuditStatus.COMPLETED and body["completeness"]["status"] != "COMPLETE":
        body["limitations"] = list(
            _dedupe([*body["limitations"], "Completeness is INCOMPLETE: see completeness.missing."], 100)
        )
    body["redaction"] = redactor.info().model_dump(mode="json")
    body = _normalize_body(body)
    packet, packet_bytes = _finish(body)
    total = sum(len(b) for b in shipped.values())
    return AssembledPacket(packet, packet_bytes, shipped, witness_files, total)


def _normalize_body(body: dict[str, Any]) -> dict[str, Any]:
    """JSON-mode body: validated once with placeholders so every nested value has its dumped form."""
    try:
        draft = EvidencePacket.model_validate(body)
    except ValidationError as exc:
        raise BoundaryError(
            ErrorCode.INTERNAL_ERROR, "the assembled packet does not validate as Boundary Evidence Format v1"
        ) from exc
    return draft.model_dump(mode="json")


__all__ = [
    "DEPENDENCY_RULES",
    "FILE_MANIFEST_NAME",
    "AssembledPacket",
    "assemble",
    "scoped_statement",
]
