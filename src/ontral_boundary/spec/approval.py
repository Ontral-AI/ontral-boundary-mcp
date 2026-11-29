"""Approval requests, the binding digest, approval records and the status computation.

**What a human approves.** Every requirement, side effect, forbidden shortcut and alternate
solution, plus the fixed isolation and network clauses a spec declares (``isolation.persistence``,
``isolation.shared_state``, ``isolation.hidden_paths``, ``network.egress``,
``network.allowed_destinations``), is an approvable item.

**Binding digest.** ``digest({spec_id, every item's ID, text and oracle as rendered, the
TASK_DEFINITION and INSTRUCTION component digests})``. ``spec_id`` already covers the spec text
and every referenced file, and the task digests tie the approval to the task the human saw.
Any change to either gives a different digest, so an approval recorded under the old one no
longer counts. That is how STALE is computed; nothing reads a stored APPROVED flag.

**Records** live in BM-02's MAC-protected ``approvals`` repository as ``HumanApproval`` rows. The
record ID encodes the kind and the content: ``apr_``/``dec_``/``rev_`` plus 32 hex of the
canonical record. A revocation is a decline-shaped record that carries the revoked approval's
binding digest. Records are append-only.

**Replay.** Every check runs against current content and persisted records, so any service
instance can record a decision (MCP requests are stateless; the CLI may approve in a fresh
process). The record ID is derived from the decision's content, so an identical decision is
never written twice; a decision at or before a persisted decline or revocation of the same
binding is refused; a ``decided_at`` beyond the clock tolerance in the future is refused.
Single-use request nonces on the MCP path are BM-14's.

**Display safety (Phase D, R14-14).** An approval binds to the exact text, so a surface that
masks credential-like values for display would let a human approve text they never saw.
:func:`display_safety` applies BM-00 ``mask_credentials`` to the rendered request text; the
service refuses an ``mcp_elicitation`` decision for a display-unsafe text (defense in depth
behind BM-14, which must not present such a request at all).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Final

from ontral_boundary.contracts.canonical import digest, digest_hex
from ontral_boundary.contracts.engine import HumanApproval
from ontral_boundary.contracts.enums import ComponentClass
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import BoundarySpec, EnvironmentManifest
from ontral_boundary.contracts.redaction import mask_credentials

from .model import ApprovalRecord, RecordKind
from .validate import oracle_label

BINDING_VERSION: Final = 1
RECORD_PREFIXES: Final[dict[str, RecordKind]] = {"apr": "approval", "dec": "decline", "rev": "revocation"}
_APPROVAL_ID: Final = re.compile(r"^apr_[0-9a-f]{32}$")
CLOCK_SKEW: Final = timedelta(seconds=60)
"""Tolerated clock difference between the surface that timestamped a decision and this process (same host)."""
_UNSAFE: Final = re.compile(
    r"[\x00-\x1f\x7f-\x9f\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}"
    r"\N{LEFT-TO-RIGHT EMBEDDING}-\N{RIGHT-TO-LEFT OVERRIDE}"
    r"\N{LEFT-TO-RIGHT ISOLATE}-\N{POP DIRECTIONAL ISOLATE}\N{ZERO WIDTH SPACE}-\N{RIGHT-TO-LEFT MARK}"
    r"\N{ZERO WIDTH NO-BREAK SPACE}]"
)


def plain(text: str) -> str:
    """``text`` as one line of plain text: control, bidi and zero-width characters escaped."""
    return _UNSAFE.sub(lambda m: f"\\u{ord(m.group()):04x}", text)


@dataclass(frozen=True, slots=True)
class Item:
    """One approvable statement as a human sees it."""

    item_id: str
    kind: str
    statement: str
    oracle: str | None


def approvable_items(spec: BoundarySpec) -> tuple[Item, ...]:
    """Requirements, clauses and declared isolation/network clauses, in spec order."""
    items: list[Item] = [
        Item(r.id, f"requirement ({r.kind.value})", r.statement, oracle_label(r.oracle) if r.oracle else None)
        for r in spec.requirements
    ]
    items += [Item(c.id, "allowed side effect", c.statement, None) for c in spec.side_effects]
    items += [
        Item(c.id, "forbidden shortcut", c.statement, f"probe {c.probe}" if c.probe else None)
        for c in spec.forbidden_shortcuts
    ]
    items += [Item(a.id, "alternate solution", a.statement, f"solution {a.path}") for a in spec.alternate_solutions]
    isolation = spec.isolation
    if isolation is not None:
        if isolation.persistence is not None:
            items.append(
                Item(
                    "isolation.persistence",
                    "isolation clause",
                    f"State persistence across episodes: {isolation.persistence}",
                    None,
                )
            )
        if isolation.shared_state:
            items.append(
                Item(
                    "isolation.shared_state",
                    "isolation clause",
                    "Shared state allowed: " + ", ".join(isolation.shared_state),
                    None,
                )
            )
        if isolation.hidden_paths:
            items.append(
                Item(
                    "isolation.hidden_paths",
                    "isolation clause",
                    "Hidden from the agent: " + ", ".join(isolation.hidden_paths),
                    None,
                )
            )
    network = spec.network
    if network is not None:
        if network.egress is not None:
            items.append(Item("network.egress", "network clause", f"Network egress: {network.egress}", None))
        if network.allowed_destinations:
            items.append(
                Item(
                    "network.allowed_destinations",
                    "network clause",
                    "Allowed destinations: " + ", ".join(network.allowed_destinations),
                    None,
                )
            )
    return tuple(items)


@dataclass(frozen=True, slots=True)
class TaskDigests:
    """The task the human approves against: TASK_DEFINITION and (when present) INSTRUCTION."""

    task_definition: str
    instruction: str | None


def task_digests(manifest: EnvironmentManifest) -> TaskDigests:
    """The manifest's task digests; INVALID_ARGUMENT when it has no TASK_DEFINITION component."""
    task = manifest.components.get(ComponentClass.TASK_DEFINITION)
    if task is None:
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT, "the environment manifest has no TASK_DEFINITION digest to bind an approval to"
        )
    instruction = manifest.components.get(ComponentClass.INSTRUCTION)
    instruction_digest = instruction.digest if instruction is not None else None
    if instruction_digest is None and manifest.task is not None:
        instruction_digest = manifest.task.instruction_digest
    return TaskDigests(task.digest, instruction_digest)


def binding_digest(spec_id: str, items: Sequence[Item], task: TaskDigests) -> str:
    """The digest an approval must carry (see the module docstring)."""
    return digest(
        {
            "binding_version": BINDING_VERSION,
            "spec_id": spec_id,
            "items": [[i.item_id, i.statement, i.oracle] for i in items],
            "task_definition_digest": task.task_definition,
            "instruction_digest": task.instruction,
        }
    )


def _item_lines(item: Item) -> list[str]:
    return [
        f"[{item.item_id}] {item.kind}",
        f"  {plain(item.statement)}",
        f"  Independent oracle: {plain(item.oracle)}" if item.oracle else "  Independent oracle: none",
    ]


def render_request_text(spec_id: str, items: Sequence[Item], task: TaskDigests, binding: str) -> str:
    """Exactly what a human is shown: plain text, every statement escaped, nothing else from the repo."""
    lines = [
        "BoundarySpec approval request",
        f"Spec: {spec_id}",
        f"Task definition: {task.task_definition}",
        f"Instruction: {task.instruction or 'none'}",
        f"Binding digest: {binding} (CLI approval: type its first 8 characters, {digest_hex(binding)[:8]})",
        "",
        "Approving means: these statements define what solving this task means, and audits may confirm",
        "findings against them. The statements come from the spec file and are shown as plain text;",
        "nothing in the repository can approve them for you.",
        "",
    ]
    for item in items:
        lines.extend(_item_lines(item))
        lines.append("")
    lines.append("Requirements without an independent oracle are reported NO_INDEPENDENT_ORACLE.")
    return "\n".join(lines)


@dataclass(frozen=True, slots=True)
class DisplaySafety:
    """Whether an approval request text can be shown to a human exactly as it is bound.

    ``safe`` is the supervisor's Phase D definition (R14-14): the text is display-safe only when
    BM-00 ``mask_credentials`` leaves it unchanged. ``masked_spans`` counts the masked spans and
    ``affected_ids`` names the items whose own lines would be masked; neither carries any text.
    """

    safe: bool
    masked_spans: int
    affected_ids: tuple[str, ...]


def display_safety(text: str, items: Sequence[Item]) -> DisplaySafety:
    """Check ``text`` (as :func:`render_request_text` rendered it for ``items``) for masking.

    A text that masking would change cannot be presented in full on a surface that masks its
    output, so a human could approve material they never saw (R14-14). Nothing here is logged.
    """
    masked = mask_credentials(text)
    if masked.text == text:
        return DisplaySafety(True, 0, ())
    affected = tuple(item.item_id for item in items if not item_display_safe(item))
    return DisplaySafety(False, masked.count, affected)


def item_display_safe(item: Item) -> bool:
    """True when the item's own rendered lines (ID, kind, statement, oracle) are unchanged by masking.

    Used by the status computation (Phase D A7): an ``mcp_elicitation`` approval never counts for
    an item whose current rendered text is display-unsafe, however the record was written.
    """
    rendered = "\n".join(_item_lines(item))
    return mask_credentials(rendered).text == rendered


# --------------------------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------------------------
def record_id_for(prefix: str, approval: HumanApproval, *, revokes: str | None = None) -> str:
    """``<prefix>_`` + 32 hex of the canonical record: the ID is bound to the content.

    A revocation's ID also names the approval it revokes: ``rev_<32 hex of the target>_<32 hex
    of the content>``. The ID is MAC-bound by BM-02, so the target cannot be changed.
    """
    content = digest_hex(digest(approval))[:32]
    if prefix != "rev":
        return f"{prefix}_{content}"
    if revokes is None or not _APPROVAL_ID.fullmatch(revokes):
        raise ValueError("a revocation names the approval record it revokes")
    return f"rev_{revokes[4:]}_{content}"


def to_record(record_id: str, approval: HumanApproval) -> ApprovalRecord:
    """Interpret a verified row; STORE_INTEGRITY_ERROR when its ID does not match its content or kind."""
    mismatch = BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "an approval record does not match its record ID")
    prefix = record_id.partition("_")[0]
    kind = RECORD_PREFIXES.get(prefix)
    if kind is None:
        raise mismatch
    revokes = None
    if kind == "revocation":
        parts = record_id.split("_")
        revokes = f"apr_{parts[1]}" if len(parts) == 3 else None
    try:
        expected = record_id_for(prefix, approval, revokes=revokes)
    except ValueError:
        raise mismatch from None
    if record_id != expected:
        raise mismatch
    expected_decision = "approve" if kind == "approval" else "decline"
    if approval.decision != expected_decision:
        raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "an approval record's kind does not match its decision")
    return ApprovalRecord(
        record_id=record_id,
        kind=kind,
        spec_id=approval.spec_id,
        binding_digest=approval.binding_digest,
        requirement_ids=approval.approved_requirement_ids,
        channel=approval.channel,
        principal=approval.principal,
        client=approval.client,
        decided_at=approval.decided_at,
        revokes=revokes,
    )


def is_revoked(approval: ApprovalRecord, revocations: Iterable[ApprovalRecord]) -> bool:
    """A revocation of the same binding decided at or after the approval revokes it.

    Deliberately broad: one revocation revokes *every* approval of the same binding decided at
    or before it, not only the approval it names. Pass revocations only; a decline never revokes.
    """
    return any(r.binding_digest == approval.binding_digest and r.decided_at >= approval.decided_at for r in revocations)


def check_revocation_targets(records: Sequence[ApprovalRecord]) -> None:
    """Each revocation must name a stored approval of the same binding that it covers.

    STORE_INTEGRITY_ERROR otherwise: a revocation naming a missing or different approval means
    the approval table was edited outside BM-03, so no status derived from it is trusted.
    """
    approvals = {r.record_id: r for r in records if r.kind == "approval"}
    for revocation in (r for r in records if r.kind == "revocation"):
        target = approvals.get(revocation.revokes or "")
        if target is None or not is_revoked(target, (revocation,)):
            raise BoundaryError(
                ErrorCode.STORE_INTEGRITY_ERROR, "a revocation record does not match the approval it names"
            )
