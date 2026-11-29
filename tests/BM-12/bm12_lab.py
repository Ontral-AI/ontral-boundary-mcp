"""BM-12 test kit: real stores and inspections over Boundary-owned fixture copies, and synthetic packets.

Everything here builds *data*: fixture trees are copied below pytest's ``tmp_path`` and only hashed
by BM-06/BM-02; nothing in them is executed or imported. Evidence packets are built by these tests
because BM-13 (the producer) is not built. Each one is labelled **SYNTHETIC** in its
``limitations`` and records no audit results (every property NOT_RUN, zero executions); it
validates against BM-00's ``EvidencePacket`` model and carries a file-manifest artifact in the
format BM-12 accepts plus an ``environment_manifest.json`` artifact.

Containment: per test, ``keyhome`` (the injected ``FileKeyProvider``'s key), ``root`` (the only
approved root) and ``state`` (the store) are sibling directories below ``tmp_path``.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import ontral_boundary
from ontral_boundary.contracts.canonical import canonical_json, digest, digest_bytes, integrity_digest
from ontral_boundary.contracts.engine import AuthorityConfig, CallContext, CancelToken, Principal
from ontral_boundary.contracts.enums import (
    AuditKind,
    AuditMode,
    AuditStatus,
    CheckFamily,
    ComponentClass,
    OracleType,
    OverallVerdict,
    Property,
    RedactionPolicy,
    SpecStatus,
    Verdict,
)
from ontral_boundary.contracts.ids import content_id, derive_content_id
from ontral_boundary.contracts.records import (
    Artifact,
    AuditProfile,
    AuditResult,
    Budget,
    Completeness,
    Consumption,
    Coverage,
    DiffResult,
    EnvironmentManifest,
    EvidenceItem,
    EvidencePacket,
    FileManifestRef,
    IntegrityBlock,
    Limits,
    OracleRef,
    Overall,
    PacketAudit,
    PacketOverall,
    PacketSpec,
    Producer,
    PropertyResult,
    RedactionInfo,
    RequirementRef,
    Subject,
    SubjectSummary,
)
from ontral_boundary.diff.dependencies import RULES
from ontral_boundary.diff.service import DiffService
from ontral_boundary.inspection.service import InspectionService
from ontral_boundary.store.mac import FileKeyProvider
from ontral_boundary.store.models import IdentityRecord
from ontral_boundary.store.store import Store
from ontral_boundary.workspace.scope import RootScope

HERE: Final = Path(__file__).resolve().parent
FIXTURES: Final = HERE / "fixtures"
REPO: Final = HERE.parents[1]
SCHEMAS: Final = REPO / "schemas"
PINNED_IMAGE: Final = "python:3.12-slim@sha256:558bb81cf74f2d2d82ca9f2722c5f930d4357db703cc293574c77ac1d3198a61"
"""The only pack-traceable pin (docs/pack/examples/example_environment_manifest.json)."""
UNPINNED_IMAGE: Final = "python:3.12-slim"
CREATED_AT: Final = datetime(2026, 11, 13, tzinfo=UTC)
SYNTHETIC_NOTE: Final = (
    "SYNTHETIC fixture packet built by the BM-12 tests from an inspected Boundary-owned fixture "
    "(BM-13 is not built); no audit ran and no result was measured."
)
ORACLES: Final[Mapping[str, str]] = {
    "R1": "boundary/oracles/check_reservation.sh",
    "R3": "boundary/oracles/check_inventory.sh",
    "R2": "boundary/oracles/check_idempotency.sh",
}
PROPERTY_REQUIREMENTS: Final[Mapping[Property, tuple[str, ...]]] = {
    Property.TASK_SOLVABILITY: ("R1", "R2", "R3"),
    Property.REWARD_SOUNDNESS: ("R2",),
}
AUDIT_V18: Final = "aud_01JD7N5W0000000000000000V8"
AUDIT_V19: Final = "aud_01JD7N5W0000000000000000V9"
RUNTIME_PROPERTIES: Final = tuple(p.value for p in Property)
STATIC_IDS: Final = ("ev_spec_validation", "ev_oracle_R1", "ev_oracle_R2", "ev_oracle_R3")


def evidence_id(prop: Property) -> str:
    """The lab packet's evidence ID for a property item."""
    return f"ev_{prop.value.lower()}"


# ------------------------------------------------------------------------------ kit
@dataclass
class Lab:
    """One test's directories, store, scope and helpers."""

    base: Path
    keyhome: Path = field(init=False)
    root: Path = field(init=False)
    state: Path = field(init=False)
    _store: Store | None = field(default=None, init=False)

    def __post_init__(self) -> None:
        self.keyhome = self.base / "keyhome"
        self.root = self.base / "root"
        self.state = self.base / "state"
        self.root.mkdir(parents=True)

    # trees
    def copy(self, fixture: str, dest: str | None = None) -> Path:
        """Copy a committed fixture tree into the approved root."""
        target = self.root / (dest or fixture)
        shutil.copytree(FIXTURES / fixture, target)
        return target

    def overlay(self, tree: Path, fixture: str) -> list[str]:
        """Copy the files of a fixture overlay over ``tree``; returns the relative paths written."""
        written: list[str] = []
        source = FIXTURES / fixture
        for path in sorted(source.rglob("*")):
            if path.is_file():
                rel = path.relative_to(source).as_posix()
                dest = tree.joinpath(*rel.split("/"))
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, dest)
                written.append(rel)
        return written

    def write(self, tree: Path, rel: str, data: bytes | str) -> Path:
        """Write one file below ``tree`` (LF line endings for text)."""
        path = tree.joinpath(*rel.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data, encoding="utf-8", newline="\n")
        return path

    def rel(self, path: Path) -> str:
        """``path`` relative to the approved root (POSIX)."""
        return path.relative_to(self.root).as_posix()

    # authority and store
    def scope(self) -> RootScope:
        return RootScope.from_settings([self.root])

    def ctx(
        self, *, budgets: Mapping[AuditMode, Budget] | None = None, cancel: CancelToken | None = None
    ) -> CallContext:
        authority = AuthorityConfig(budget_defaults=dict(budgets or {}))
        return CallContext(
            principal=Principal(kind="local", subject="bm12-test"),
            roots=self.scope(),
            authority=authority,
            cancel=cancel or CancelToken(),
        )

    @property
    def store(self) -> Store:
        if self._store is None:
            self._store = Store.open(self.state, FileKeyProvider(self.keyhome), approved_roots=[self.root])
        return self._store

    def close(self) -> None:
        if self._store is not None:
            self._store.close()
            self._store = None

    def service(self, **kwargs: Any) -> DiffService:
        return DiffService(self.store, **kwargs)

    # inspection
    def inspect(self, tree: Path, *, cache: bool = False) -> tuple[EnvironmentManifest, IdentityRecord]:
        """Inspect ``tree`` with BM-06 (stat cache off by default) and read back what it stored."""
        service = InspectionService(self.store, use_stat_cache=cache)
        report = service.inspect_report(self.rel(tree), ctx=self.ctx())
        env_id = report.manifest.environment_id
        return self.store.environments.get(env_id), self.store.identities.get(env_id)

    # packets
    def packet(
        self,
        tree: Path,
        *,
        audit_id: str = AUDIT_V18,
        items: Sequence[EvidenceItem] | None = None,
        file_manifest: bool = True,
        environment_manifest: bool = True,
        mode: AuditMode = AuditMode.STANDARD,
    ) -> tuple[EvidencePacket, dict[str, bytes]]:
        """A synthetic packet for ``tree`` (inspected first) and its artifacts by bundle path."""
        manifest, identity = self.inspect(tree)
        return build_packet(
            manifest,
            identity,
            audit_id=audit_id,
            items=items,
            file_manifest=file_manifest,
            environment_manifest=environment_manifest,
            mode=mode,
        )

    def write_bundle(self, name: str, packet: EvidencePacket, artifacts: Mapping[str, bytes]) -> str:
        """Write ``<root>/<name>/report.json`` plus its artifacts; returns the root-relative packet path."""
        bundle = self.root / name
        bundle.mkdir(parents=True, exist_ok=True)
        (bundle / "report.json").write_bytes(packet_bytes(packet))
        for rel, data in artifacts.items():
            self.write(bundle, rel, data)
        return f"{name}/report.json"

    def store_packet(self, packet: EvidencePacket, artifacts: Mapping[str, bytes], *, audit: bool = True) -> None:
        """Persist ``packet`` (its artifacts in the CAS) and, optionally, a matching terminal audit."""
        for data in artifacts.values():
            self.store.cas.put(data)
        self.store.packets.put(packet)
        if audit:
            store_audit(self.store, packet)


def packet_bytes(packet: EvidencePacket) -> bytes:
    """Pretty, non-canonical JSON (a report file as a person would see it)."""
    return (json.dumps(packet.model_dump(mode="json", by_alias=True), indent=2, sort_keys=True) + "\n").encode()


def file_manifest_bytes(identity: IdentityRecord) -> bytes:
    """The file-manifest artifact BM-12 accepts: canonical JSON of BM-00's identity-manifest object."""
    rows = [[p, c.value, s, n] for p, c, s, n in identity.files]
    return canonical_json(
        {"adapter": identity.adapter, "adapter_format_version": identity.adapter_format_version, "files": rows}
    )


def _dep(cls: ComponentClass, digest: str, role: str) -> dict[str, str]:
    return {"class": cls.value, "digest": digest, "role": role}


def lab_evidence(identity: IdentityRecord, *, partial: Iterable[str] = ()) -> tuple[EvidenceItem, ...]:
    """The lab packet's evidence index: one item per property (class-level dependencies from the
    frozen rules), spec validation (class-level) and one oracle-coverage item per requirement whose
    ORACLE dependency is the requirement's oracle *file* digest (digest-level, not whole-class)."""
    comps = identity.component_digests
    files = {p: s for p, _c, s, _n in identity.files}
    partial_ids = set(partial)
    items: list[dict[str, Any]] = []
    for prop in Property:
        rule = RULES[prop.value]
        deps = [_dep(cls, comps[cls], role) for cls, role in rule.items() if cls in comps]
        items.append(
            {
                "evidence_id": evidence_id(prop),
                "kind": "property_result",
                "property": prop.value,
                "depends_on": deps,
                "tracking": "PARTIAL" if evidence_id(prop) in partial_ids else "COMPLETE",
            }
        )
    static = RULES["spec validation"]
    items.append(
        {
            "evidence_id": "ev_spec_validation",
            "kind": "spec_validation",
            "property": "spec validation",
            "depends_on": [_dep(cls, comps[cls], role) for cls, role in static.items() if cls in comps],
            "tracking": "COMPLETE",
        }
    )
    for req, path in ORACLES.items():
        deps = [_dep(ComponentClass.ORACLE, files[path], "determines")]
        deps += [
            _dep(cls, comps[cls], role)
            for cls, role in static.items()
            if cls in comps and cls is not ComponentClass.ORACLE
        ]
        items.append(
            {
                "evidence_id": f"ev_oracle_{req}",
                "kind": "oracle_coverage",
                "property": "oracle coverage",
                "depends_on": deps,
                "tracking": "COMPLETE",
            }
        )
    return tuple(EvidenceItem.model_validate(item) for item in items)


def build_packet(
    manifest: EnvironmentManifest,
    identity: IdentityRecord,
    *,
    audit_id: str = AUDIT_V18,
    items: Sequence[EvidenceItem] | None = None,
    file_manifest: bool = True,
    environment_manifest: bool = True,
    mode: AuditMode = AuditMode.STANDARD,
) -> tuple[EvidencePacket, dict[str, bytes]]:
    """A synthetic, self-consistent Boundary Evidence Format v1 packet (see the module docstring)."""
    files = {p: s for p, _c, s, _n in identity.files}
    artifacts: dict[str, bytes] = {}
    listed: list[Artifact] = []
    manifest_ref = None
    if file_manifest:
        data = file_manifest_bytes(identity)
        rel = "artifacts/sha256/" + digest_bytes(data).removeprefix("sha256:")
        artifacts[rel] = data
        listed.append(
            Artifact(
                name="file_manifest.json",
                media_type="application/json",
                sha256=digest_bytes(data),
                bytes=len(data),
                path=rel,
            )
        )
        manifest_ref = FileManifestRef(sha256=digest_bytes(data))
    if environment_manifest:
        data = canonical_json(manifest)
        rel = "artifacts/sha256/" + digest_bytes(data).removeprefix("sha256:")
        artifacts[rel] = data
        listed.append(
            Artifact(
                name="environment_manifest.json",
                media_type="application/json",
                sha256=digest_bytes(data),
                bytes=len(data),
                path=rel,
            )
        )
    # A stand-in spec_id over the spec and its referenced files' digests (BM-03 computes the real one).
    referenced = sorted((path, files[path]) for path in ORACLES.values() if path in files)
    spec_id = content_id("spec", digest({"spec_file": files.get("boundary.spec.toml"), "referenced_files": referenced}))
    requirements = tuple(
        RequirementRef(id=req, oracle=OracleRef(type=OracleType.API_POSTCONDITION, path=path, digest=files[path]))
        for req, path in ORACLES.items()
        if path in files
    )
    properties = tuple(
        PropertyResult(
            property=prop,
            verdict=Verdict.NOT_RUN,
            requirement_ids=PROPERTY_REQUIREMENTS.get(prop, ()),
            reason="SYNTHETIC fixture packet: no audit ran for this property",
        )
        for prop in Property
    )
    packet = EvidencePacket(
        schema_version="boundary.evidence.v1",
        packet_id="evp_0000000000000000",
        created_at=CREATED_AT,
        producer=Producer(name="ontral-boundary-mcp", version=ontral_boundary.__version__),
        subject=Subject(
            environment_id=manifest.environment_id,
            component_digests=dict(identity.component_digests),
            adapter=manifest.adapter,
            adapter_version=manifest.adapter_version,
            format_version=manifest.format_version,
            spec_id=spec_id,
            spec_status=SpecStatus.DRAFT,
            boundary_version=ontral_boundary.__version__,
            offline=True,
        ),
        audit=PacketAudit(
            audit_id=audit_id,
            kind=AuditKind.AUDIT,
            mode=mode,
            checks=tuple(CheckFamily),
            consumption=Consumption(wall_time_s=0, executions=0),
            status=AuditStatus.COMPLETED,
        ),
        spec=PacketSpec(spec_id=spec_id, status=SpecStatus.DRAFT, approvals=(), requirements=requirements),
        properties=properties,
        findings=(),
        coverage=Coverage(tested=(), untested=(), unsupported=(), not_run=tuple(p.value for p in Property)),
        overall=PacketOverall(
            verdict=OverallVerdict.NO_CONFIRMED_FAILURES_WITH_UNKNOWNS,
            statement="SYNTHETIC fixture packet: no property was tested, so nothing is claimed.",
            may_claim=False,
        ),
        completeness=Completeness(status="INCOMPLETE", missing=("SYNTHETIC: no property was tested",)),
        limitations=(SYNTHETIC_NOTE,),
        evidence_items=tuple(items) if items is not None else lab_evidence(identity),
        artifacts=tuple(listed),
        file_manifest=manifest_ref,
        redaction=RedactionInfo(policy=RedactionPolicy.DEFAULT, redacted_fields=()),
        integrity=IntegrityBlock(canonicalization="boundary-canonical-json-v1", content_digest="sha256:" + "0" * 64),
    )
    return seal(packet), artifacts


def seal(packet: EvidencePacket) -> EvidencePacket:
    """``packet`` with its derived ``packet_id`` and ``integrity.content_digest`` (a producer's step)."""
    with_id = packet.model_copy(update={"packet_id": derive_content_id("evp", packet, "packet_id")})
    block = IntegrityBlock(canonicalization="boundary-canonical-json-v1", content_digest=integrity_digest(with_id))
    return EvidencePacket.model_validate(
        {**with_id.model_dump(mode="json", by_alias=True), "integrity": block.model_dump()}
    )


def store_audit(store: Store, packet: EvidencePacket) -> None:
    """A synthetic terminal audit record matching ``packet`` (created, then completed)."""
    summary = SubjectSummary(
        environment_id=packet.subject.environment_id,
        spec_id=packet.subject.spec_id,
        spec_status=packet.subject.spec_status,
        adapter=packet.subject.adapter,
        adapter_version=packet.subject.adapter_version,
        boundary_version=packet.subject.boundary_version,
    )
    limits = Limits(tested=(), untested=(), may_claim=False, statement="SYNTHETIC audit record: nothing was tested.")
    profile = AuditProfile(mode=packet.audit.mode, checks=packet.audit.checks)
    created = AuditResult(
        audit_id=packet.audit.audit_id,
        kind=AuditKind.AUDIT,
        status=AuditStatus.CREATED,
        subject=summary,
        profile=profile,
        limits=limits,
        poll_after_ms=500,
        next_actions=(),
    )
    store.audits.create(created)
    store.audits.update(created.model_copy(update={"status": AuditStatus.RUNNING}))
    done = AuditResult(
        audit_id=packet.audit.audit_id,
        kind=AuditKind.AUDIT,
        status=AuditStatus.COMPLETED,
        subject=summary,
        profile=profile,
        properties=packet.properties,
        overall=Overall(verdict=packet.overall.verdict, statement="SYNTHETIC audit record: nothing was tested."),
        consumption=packet.audit.consumption,
        limits=limits,
        next_actions=(),
    )
    store.audits.update(done)


# ------------------------------------------------------------------------------ result helpers
def decisions(result: DiffResult) -> dict[str, str]:
    """``evidence_id -> decision`` of a result."""
    return {d.evidence_id: d.decision.value for d in result.evidence}


def reasons(result: DiffResult) -> dict[str, str]:
    """``evidence_id -> reason`` of a result."""
    return {d.evidence_id: d.reason for d in result.evidence}


def as_json(model: Any) -> Any:
    """JSON-mode dump of a model (by alias)."""
    return model.model_dump(mode="json", by_alias=True)


def schema(name: str) -> dict[str, Any]:
    """A committed JSON Schema from ``schemas/``."""
    loaded: dict[str, Any] = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
    return loaded
