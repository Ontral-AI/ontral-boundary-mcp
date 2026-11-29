"""Store-internal records (BM-02). Public formats come from ``contracts.records``.

These models describe bookkeeping the shared contracts do not cover: run registrations used
by crash recovery, artifact registrations used by retention, the environment identity
manifest, handle bindings, idempotency reservations and stat-cache entries. Every one is
frozen, rejects unknown fields and holds no floats, so its canonical JSON is stable.
"""

from __future__ import annotations

import posixpath
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from ontral_boundary.contracts.canonical import DIGEST_PATTERN
from ontral_boundary.contracts.enums import ComponentClass
from ontral_boundary.contracts.ids import AUDIT_ID_PATTERN
from ontral_boundary.contracts.records import Artifact

DigestStr = Annotated[str, StringConstraints(pattern=DIGEST_PATTERN)]
AuditIdStr = Annotated[str, StringConstraints(pattern=AUDIT_ID_PATTERN, max_length=32)]
RunIdStr = Annotated[str, StringConstraints(pattern=r"^run_[A-Za-z0-9_.-]{1,96}$", max_length=100)]
ArtifactIdStr = Annotated[str, StringConstraints(pattern=r"^art_[0-9a-f]{32}$", max_length=36)]
Label = Annotated[str, StringConstraints(min_length=1, max_length=256)]
NonNegative = Annotated[int, Field(ge=0, le=2**53 - 1)]


class StoreModel(BaseModel):
    """Base for store records: immutable, unknown fields rejected, inputs hidden in errors."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


def _relative_posix(value: str) -> str:
    if not value or value.startswith("/") or "\\" in value or "\x00" in value or ":" in value:
        raise ValueError("expected a relative POSIX path")
    if posixpath.normpath(value) != value or any(part in ("", ".", "..") for part in value.split("/")):
        raise ValueError("expected a normalized relative path without '.' or '..'")
    return value


class RunRecord(StoreModel):
    """A run registered by its audit's owner, so crash recovery can list what it left behind.

    ``snapshot_rel`` is the run's snapshot directory relative to the state directory (below
    ``tmp/``); ``container_labels`` are the labels the execution backend put on its
    containers. The store only *reports* them; it never contacts Docker.
    """

    run_id: RunIdStr
    audit_id: AuditIdStr
    snapshot_rel: Annotated[str, StringConstraints(max_length=512)] | None = None
    container_labels: tuple[Label, ...] = Field(default=(), max_length=32)
    started_ms: NonNegative

    @field_validator("snapshot_rel")
    @classmethod
    def _snapshot_below_tmp(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = _relative_posix(value)
        if not value.startswith("tmp/"):
            raise ValueError("snapshots live below tmp/ in the state directory")
        return value


ArtifactKind = Literal["evidence", "witness", "manifest", "run_artifact", "log", "other"]
RETAINED_KINDS: frozenset[str] = frozenset({"evidence", "witness", "manifest"})


class ArtifactRecord(StoreModel):
    """A content-addressed object registered with its kind, size and owning audit or run.

    Retention keeps ``evidence``, ``witness`` and ``manifest`` artifacts forever and expires
    ``run_artifact``, ``log`` and ``other`` ones after the retention window unless an evidence
    packet or witness references their digest.
    """

    artifact_id: ArtifactIdStr
    kind: ArtifactKind
    artifact: Artifact
    audit_id: AuditIdStr | None = None
    run_id: RunIdStr | None = None
    created_ms: NonNegative


IdentityRow = tuple[
    Annotated[str, StringConstraints(min_length=1, max_length=1024)], ComponentClass, DigestStr, NonNegative
]


class IdentityRecord(StoreModel):
    """The environment identity manifest: every hashed file and the derived digests.

    ``files`` rows are ``[rel_path, class, sha256, size]`` sorted by UTF-8 path bytes, exactly
    the rows ``environment_id`` is derived from. ``exclusions`` are the user-configured
    exclusions in force (built-in ones always apply).
    """

    environment_id: Annotated[str, StringConstraints(pattern=r"^env_[0-9a-f]{16}$")]
    adapter: Annotated[str, StringConstraints(max_length=64)]
    adapter_format_version: Annotated[str, StringConstraints(max_length=64)]
    files: tuple[IdentityRow, ...] = Field(max_length=1_000_000)
    component_digests: dict[ComponentClass, DigestStr]
    exclusions: tuple[Annotated[str, StringConstraints(max_length=1024)], ...] = Field(default=(), max_length=256)


HandleStateName = Literal["ACTIVE", "EXPIRED", "PURGED"]


class HandleRecord(StoreModel):
    """A handle bound to one principal (``principal_key`` is a digest of kind, issuer and subject)."""

    handle: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    principal_key: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    state: HandleStateName
    state_ms: NonNegative


class IdempotencyRecord(StoreModel):
    """An idempotency key reserved by one principal for one request digest and audit."""

    principal_key: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    key: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")]
    request_digest: DigestStr
    audit_id: AuditIdStr


class StatRecord(StoreModel):
    """A stat-cache entry: the file's stat key and the digest computed when it was hashed.

    ``mtime_ns`` is a decimal string because nanosecond timestamps exceed the integer range
    canonical JSON allows.
    """

    rel_path: Annotated[str, StringConstraints(min_length=1, max_length=1024)]
    size: NonNegative
    mtime_ns: Annotated[str, StringConstraints(pattern=r"^-?[0-9]{1,20}$")]
    file_id: Annotated[str, StringConstraints(max_length=128)]
    sha256: DigestStr
