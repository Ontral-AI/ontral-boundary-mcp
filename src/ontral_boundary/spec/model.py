"""BM-03 result records. The BoundarySpec v1 model itself is BM-00's ``contracts.records.BoundarySpec``.

These dataclasses carry what the public BM-00 result models (``SpecValidateResult``,
``ApprovalRequest``, ``SpecApproveResult``, ``SpecDraftResult``) do not: the loaded spec with
its referenced-file digests, approval records as stored, and the per-requirement approval state
the audit engine (BM-08) consumes to cap evidence levels and claims.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Final, Literal

from ontral_boundary.contracts.engine import (
    ApprovalSummary,
    ClientInfo,
    Principal,
    SpecApproveResult,
    SpecDraftResult,
)
from ontral_boundary.contracts.enums import ApprovalChannel, EvidenceLevel, SpecStatus
from ontral_boundary.contracts.records import BoundarySpec, NextAction

from ._safe import listable, masked, withheld_note
from .identity import ReferencedFile

FRESHNESS_UNVERIFIED: Final = "UNVERIFIED"
"""Approval records are authentic (BM-02 MAC) but not proven to be the latest (C-01)."""

FRESHNESS_NOTE: Final = (
    "Approval records are authentic but not proven current; a store rollback could restore a revoked "
    "approval (freshness UNVERIFIED)."
)
"""The plain qualification BM-03 attaches wherever a result presents an approval as current (Phase D S2)."""

RecordKind = Literal["approval", "decline", "revocation"]
ItemState = Literal["APPROVED", "STALE", "UNAPPROVED"]


@dataclass(frozen=True, slots=True)
class LoadedSpec:
    """A spec read and parsed from the environment, with its identity inputs."""

    spec: BoundarySpec
    spec_id: str
    path: str
    file_digest: str
    referenced: tuple[ReferencedFile, ...]

    @property
    def missing_references(self) -> tuple[ReferencedFile, ...]:
        return tuple(item for item in self.referenced if item.missing)


@dataclass(frozen=True, slots=True, repr=False)
class ApprovalRecord:
    """One append-only approval, decline or revocation record (MAC-protected by BM-02).

    Fields are exact (stored identity); ``repr`` masks credential-like IDs (Phase D A3).
    """

    record_id: str
    kind: RecordKind
    spec_id: str
    binding_digest: str
    requirement_ids: tuple[str, ...]
    channel: ApprovalChannel
    principal: Principal
    client: ClientInfo | None
    decided_at: datetime
    revokes: str | None = None
    """For a revocation, the ``apr_`` record it revokes (named in its MAC-bound record ID)."""

    def __repr__(self) -> str:
        ids = tuple(masked(i) for i in self.requirement_ids)
        return (
            f"ApprovalRecord(record_id={self.record_id!r}, kind={self.kind!r}, spec_id={self.spec_id!r}, "
            f"requirement_ids={ids!r}, channel={self.channel.value!r}, decided_at={self.decided_at!r}, "
            f"revokes={self.revokes!r})"
        )


@dataclass(frozen=True, slots=True)
class ApprovalOutcome:
    """What ``record_approval`` stored and the public result for the request.

    ``freshness`` is always UNVERIFIED: the replay checks behind the recording saw only the
    persisted records, so after a store rollback that lost a decline or revocation an old
    decision could be recorded again (C-01). ``result`` is BM-00's ``SpecApproveResult``, which
    has no freshness field; its next action carries the same qualification in words.
    """

    record: ApprovalRecord
    result: SpecApproveResult
    freshness: str = FRESHNESS_UNVERIFIED


@dataclass(frozen=True, slots=True, repr=False)
class ItemApproval:
    """Approval state of one approvable item (requirement, clause or fixed isolation/network clause).

    ``item_id`` is exact (lookups use it); ``repr`` masks a credential-like ID (Phase D A3).
    """

    item_id: str
    state: ItemState
    record_ids: tuple[str, ...] = ()

    def __repr__(self) -> str:
        return f"ItemApproval(item_id={masked(self.item_id)!r}, state={self.state!r}, record_ids={self.record_ids!r})"


@dataclass(frozen=True, slots=True)
class SpecStatusReport:
    """Status recomputed from current content, with what an audit may claim per requirement.

    ``freshness`` is always UNVERIFIED: the records are authentic, but a rollback of the store
    to an older genuine state (for example one from before a revocation) cannot be detected
    (architect decision C-01). Callers needing a freshness guarantee must fail closed.
    """

    spec_id: str
    status: SpecStatus
    items: tuple[ItemApproval, ...]
    next_actions: tuple[NextAction, ...]
    approval: ApprovalSummary | None = None
    reason: str = ""
    freshness: str = FRESHNESS_UNVERIFIED
    display_discounted: int = 0
    """How many items had an ``mcp_elicitation`` approval that does not count because their text is
    display-unsafe (Phase D A7). A count only: the IDs are not listed."""

    @property
    def approved_ids(self) -> tuple[str, ...]:
        return tuple(i.item_id for i in self.items if i.state == "APPROVED")

    @property
    def unapproved_ids(self) -> tuple[str, ...]:
        return tuple(i.item_id for i in self.items if i.state != "APPROVED")

    @property
    def stale_ids(self) -> tuple[str, ...]:
        return tuple(i.item_id for i in self.items if i.state == "STALE")

    @property
    def may_claim(self) -> bool:
        """Only a fully APPROVED spec can support a claim (BM-08 still applies its other rules).

        This is not a freshness statement: ``freshness`` is UNVERIFIED, so a claim whose
        correctness needs the current revocation state (for example a release-grade claim)
        must also require :attr:`freshness_verified`, which is never true today (C-01).
        """
        return self.status is SpecStatus.APPROVED

    @property
    def freshness_verified(self) -> bool:
        """True only when the records are proven to be the latest; never true until FRESH-1 exists."""
        return self.freshness == "VERIFIED"

    def is_approved(self, item_id: str) -> bool:
        return item_id in self.approved_ids

    def max_evidence_level(self, item_id: str) -> EvidenceLevel:
        """CONFIRMED for an approved requirement or clause; REPRODUCED otherwise (findings cap there)."""
        return EvidenceLevel.CONFIRMED if self.is_approved(item_id) else EvidenceLevel.REPRODUCED

    def scoped_statement(self) -> str:
        """Plain statement of what is and is not approved, for scoped audit statements."""
        note = "" if self.freshness_verified else f" {FRESHNESS_NOTE}"
        if self.status is SpecStatus.APPROVED:
            return (
                f"Every requirement and clause of {self.spec_id} is human-approved for the current task "
                f"definition.{note}"
            )
        shown, withheld = listable(self.unapproved_ids)
        unapproved = (", ".join(shown) or "none") + withheld_note(withheld)
        statement = (
            f"Spec {self.spec_id} is {self.status.value}: not approved for the current task definition: "
            f"{unapproved}. Findings against them cannot exceed REPRODUCED and nothing can be claimed."
        )
        return statement + (note if self.approved_ids else "")


@dataclass(frozen=True, slots=True)
class DraftSpec:
    """A deterministic, non-authoritative draft: TOML text (never written into the repository)."""

    toml: str
    result: SpecDraftResult
    stored_digest: str
