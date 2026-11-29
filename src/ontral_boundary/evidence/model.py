"""Boundary Evidence Format v1: records, bundle constants and the inputs a packet is built from.

The packet record itself is BM-00's :class:`~ontral_boundary.contracts.records.EvidencePacket`
(``schemas/evidence_packet.schema.json``); this module re-exports it rather than redefining it,
so the schema, the store and every consumer validate against exactly one model.

What this module adds:

* bundle layout constants (``packet.json``, ``report.md``, ``report.html``,
  ``artifacts/sha256/<hex>``, ``witnesses/<witness_id>/witness.json``, ``packet.sig.json``);
* :class:`SignatureEnvelope`, the detached signature file (``packet.sig.json``);
* :class:`EvidenceInputs` and its parts: everything a packet is assembled from, already read and
  verified by an :class:`~.source.EvidenceSource`. Inputs are plain frozen data, so assembly
  (:mod:`.build`) is a pure function of them and of :class:`BuildOptions`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Annotated, Final, Literal

from pydantic import ConfigDict, StringConstraints

from ontral_boundary.contracts._base import Digest, FrozenModel
from ontral_boundary.contracts.enums import AuditStatus, Property, RedactionPolicy
from ontral_boundary.contracts.records import (
    ApprovalRef,
    AuditResult,
    BoundarySpec,
    Budget,
    ConfirmationRef,
    Consumption,
    EvidencePacket,
    Finding,
    Subject,
    Witness,
)

SCHEMA_VERSION: Final = "boundary.evidence.v1"
CANONICALIZATION: Final = "boundary-canonical-json-v1"
PRODUCER_NAME: Final = "ontral-boundary-mcp"

PACKET_FILE: Final = "packet.json"
REPORT_MD_FILE: Final = "report.md"
REPORT_HTML_FILE: Final = "report.html"
SIGNATURE_FILE: Final = "packet.sig.json"
ARTIFACTS_DIR: Final = "artifacts/sha256"
WITNESSES_DIR: Final = "witnesses"
WITNESS_FILE: Final = "witness.json"

FORMAT_FILES: Final[Mapping[str, str]] = {"json": PACKET_FILE, "markdown": REPORT_MD_FILE, "html": REPORT_HTML_FILE}

MAX_INLINE_BYTES: Final = 4096
"""Largest text Boundary inlines into a packet; anything larger travels as an artifact."""
MAX_PACKET_BYTES: Final = 32 * 1024 * 1024
MAX_ARTIFACT_BYTES: Final = 128 * 1024 * 1024
MAX_SIGNATURE_BYTES: Final = 4096
MAX_ARTIFACTS: Final = 5000
MAX_HISTORY_EVENTS: Final = 20
"""Finding histories are summarized to at most this many events (first, level changes, last)."""
MAX_RESULT_BYTES: Final = 4096
"""The ``boundary_evidence`` result stays under 4 KB (MCP-TOOL-EVIDENCE-001)."""

KEY_ID_PATTERN: Final = r"^ed25519:[0-9a-f]{32}$"
PUBLIC_KEY_PATTERN: Final = r"^ed25519:[0-9a-f]{64}$"

KeyId = Annotated[str, StringConstraints(pattern=KEY_ID_PATTERN, max_length=40)]
SignatureB64 = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9+/]{86}==$", max_length=88)]

SignatureStatus = Literal["VALID", "INVALID", "ABSENT", "UNTRUSTED_KEY"]

PROVENANCE_NOTE: Final = (
    "A signature, when present, proves who produced this packet and that it is intact; it does not "
    "prove that the findings are correct or that the environment has no other defects."
)
NOT_A_PROOF_NOTE: Final = (
    "This packet is a scoped claim by its producer about one audit run of one environment version; "
    "it is not a proof of correctness."
)


class SignatureEnvelope(FrozenModel):
    """``packet.sig.json``: an Ed25519 signature over the packet's ``integrity.content_digest``.

    ``signed_digest`` is the ``sha256:<hex>`` string that was signed (its UTF-8 bytes);
    ``keyid`` names the signing key (``ed25519:`` + the first 32 hex of the SHA-256 of the raw
    public key). The envelope carries no public key: a verifier trusts only keys listed in its own
    user configuration.
    """

    model_config = ConfigDict(title="Boundary evidence signature v1")

    algorithm: Literal["ed25519"]
    keyid: KeyId
    signed_digest: Digest
    signature: SignatureB64


@dataclass(frozen=True, slots=True)
class ArtifactInput:
    """One artifact to export: bytes when present, ``None`` when it is missing from the store.

    ``digest`` and ``size`` are what the store recorded; ``text`` marks content redaction may
    rewrite (logs, transcripts, JSON). Binary artifacts are never rewritten: under any policy a
    binary artifact that cannot be checked is referenced by digest only and not shipped.
    """

    name: str
    media_type: str
    digest: str
    size: int
    data: bytes | None
    text: bool = True
    failed_verification: bool = False
    """True when the store holds the object but it does not match its recorded digest or size."""


@dataclass(frozen=True, slots=True)
class WitnessInput:
    """A witness referenced by a finding: the verified record and bundle files, or ``None`` if missing."""

    witness_id: str
    witness: Witness | None = None
    json_bytes: bytes | None = None
    artifacts: Mapping[str, bytes] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class HiddenMaterial:
    """Hidden evaluation material (grader, oracle and hidden fixture content) for redaction.

    ``texts`` are matched in every string Boundary exports; ``digests`` are ``sha256:`` digests of
    hidden files (content with such a digest is never shipped or inlined). ``complete`` is false
    when some hidden file could not be read as text: redaction then fails closed (every free-text
    field becomes a digest marker and no text artifact is shipped).
    """

    texts: tuple[str, ...] = ()
    digests: frozenset[str] = frozenset()
    complete: bool = True


@dataclass(frozen=True, slots=True)
class EvidenceInputs:
    """Everything a packet is assembled from, read and verified by an ``EvidenceSource``.

    ``audit_record_status`` / ``subject`` / ``budget`` / ``consumption`` come from BM-08's full
    audit record when it exists; ``subject`` is ``None`` only when neither the record nor the
    environment manifest could be read (the build then refuses: a packet must bind its subject).
    ``finished_at`` is the audit row's last update, the packet's ``created_at``.
    """

    audit: AuditResult
    finished_at: datetime
    subject: Subject | None
    budget: Budget | None = None
    consumption: Consumption | None = None
    terminal_reason: str | None = None
    spec: BoundarySpec | None = None
    approvals: tuple[ApprovalRef, ...] = ()
    findings: tuple[Finding, ...] = ()
    confirmations: tuple[ConfirmationRef, ...] = ()
    witnesses: tuple[WitnessInput, ...] = ()
    artifacts: tuple[ArtifactInput, ...] = ()
    file_manifest: ArtifactInput | None = None
    oracle_digests: Mapping[str, str] = field(default_factory=dict)
    hidden: HiddenMaterial = field(default_factory=HiddenMaterial)
    unfinished: frozenset[Property] = frozenset()
    missing: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def status(self) -> AuditStatus:
        """The audit's status as stored."""
        return self.audit.status


@dataclass(frozen=True, slots=True)
class BuildOptions:
    """Packet build options. ``allow_incomplete`` permits an interim packet of a running audit."""

    redaction: RedactionPolicy = RedactionPolicy.DEFAULT
    producer_version: str = "0.0.0"
    protocol_version: str | None = None
    allow_incomplete: bool = False


__all__ = [
    "ARTIFACTS_DIR",
    "CANONICALIZATION",
    "FORMAT_FILES",
    "KEY_ID_PATTERN",
    "MAX_ARTIFACTS",
    "MAX_ARTIFACT_BYTES",
    "MAX_HISTORY_EVENTS",
    "MAX_INLINE_BYTES",
    "MAX_PACKET_BYTES",
    "MAX_RESULT_BYTES",
    "MAX_SIGNATURE_BYTES",
    "NOT_A_PROOF_NOTE",
    "PACKET_FILE",
    "PRODUCER_NAME",
    "PROVENANCE_NOTE",
    "PUBLIC_KEY_PATTERN",
    "REPORT_HTML_FILE",
    "REPORT_MD_FILE",
    "SCHEMA_VERSION",
    "SIGNATURE_FILE",
    "WITNESSES_DIR",
    "WITNESS_FILE",
    "ArtifactInput",
    "BuildOptions",
    "EvidenceInputs",
    "EvidencePacket",
    "HiddenMaterial",
    "KeyId",
    "SignatureEnvelope",
    "SignatureStatus",
    "WitnessInput",
]
