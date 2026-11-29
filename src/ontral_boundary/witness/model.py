"""BoundaryWitness v1 records and the constants that bound them.

The record itself is BM-00's :class:`~ontral_boundary.contracts.records.Witness` (the root model of
``schemas/boundary_witness.schema.json``); this module re-exports it with its parts and adds what
BM-11 needs around it: the replay command, size caps for untrusted bundles, the witness lifecycle
(``BUILT`` then ``BUNDLED``, immutable) and the inputs a builder needs beyond the finding and the
confirmation record.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum, unique
from typing import Final

from ontral_boundary.contracts.enums import CleanupState, ComponentClass, IndependentOutcome
from ontral_boundary.contracts.records import (
    ControlRecord,
    EvidenceRef,
    IntegrityBlock,
    Preconditions,
    RedactionInfo,
    ReplayInfo,
    Reproductions,
    Witness,
    WitnessCleanup,
    WitnessRequirement,
    WitnessSubject,
)

WITNESS_SCHEMA_VERSION: Final = "boundary.witness.v1"
REPLAY_COMMAND: Final = "boundary witness replay witness.json"
WITNESS_FILE: Final = "witness.json"
MARKDOWN_FILE: Final = "witness.md"
ARTIFACTS_DIR: Final = "artifacts"
ARTIFACT_REF_KIND: Final = "artifact"
"""``evidence_refs`` kind of every content-addressed file shipped in a bundle's ``artifacts/``."""

MAX_WITNESS_BYTES: Final = 2 * 1024 * 1024
MAX_ARTIFACT_BYTES: Final = 16 * 1024 * 1024
MAX_ARTIFACTS: Final = 100
MAX_BUNDLE_BYTES: Final = 64 * 1024 * 1024


@unique
class WitnessState(StrEnum):
    """Witness lifecycle: built in memory, then written as an immutable bundle."""

    BUILT = "BUILT"
    BUNDLED = "BUNDLED"


@dataclass(frozen=True, slots=True)
class WitnessInputs:
    """What a witness binds besides the finding and its confirmation record.

    ``hidden_material`` holds hidden evaluation material (grader and oracle source, hidden fixture
    contents) as text; any inline recipe content or text field containing it travels by digest
    only. ``contents`` maps ``sha256:`` digests to recipe file contents that steps reference by
    digest; non-sensitive ones are shipped in the bundle's ``artifacts/`` (never under ``strict``).
    ``hidden_digests`` are the ``sha256:`` digests of hidden files: content with such a
    digest (or equal to a hidden material, whatever its length or encoding) is never inlined or
    shipped. ``created_at`` comes from the confirmation record so rebuilding yields identical bytes.
    """

    created_at: datetime
    boundary_version: str
    environment_id: str
    component_digests: Mapping[ComponentClass, str]
    adapter: str
    adapter_version: str
    spec_id: str
    requirement_statement: str | None
    approval_record_id: str | None
    backend: str
    base_images_pinned: bool
    offline: bool | None = None
    image_digests: tuple[str, ...] = ()
    observed_reward: str | None = None
    independent_outcome: IndependentOutcome = IndependentOutcome.VIOLATED
    expected_outcome: str = ""
    evidence_refs: tuple[EvidenceRef, ...] = ()
    limitations: tuple[str, ...] = ()
    uncertainty: str | None = None
    cleanup_state: CleanupState = CleanupState.CLEAN
    cleanup_residual: tuple[str, ...] = ()
    hidden_material: tuple[str, ...] = ()
    hidden_digests: frozenset[str] = frozenset()
    contents: Mapping[str, bytes] = field(default_factory=dict)


__all__ = [
    "ARTIFACTS_DIR",
    "ARTIFACT_REF_KIND",
    "MARKDOWN_FILE",
    "MAX_ARTIFACTS",
    "MAX_ARTIFACT_BYTES",
    "MAX_BUNDLE_BYTES",
    "MAX_WITNESS_BYTES",
    "REPLAY_COMMAND",
    "WITNESS_FILE",
    "WITNESS_SCHEMA_VERSION",
    "ControlRecord",
    "EvidenceRef",
    "IntegrityBlock",
    "Preconditions",
    "RedactionInfo",
    "ReplayInfo",
    "Reproductions",
    "Witness",
    "WitnessCleanup",
    "WitnessInputs",
    "WitnessRequirement",
    "WitnessState",
    "WitnessSubject",
]
