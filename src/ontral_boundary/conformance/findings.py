"""Finding drafts, deterministic finding IDs and the per-audit root-cause ledger.

* Finding IDs are derived from the audit ID, the check and the root-cause key (a volume or a
  ``service:path``), so a re-run of the same strategy step yields the same ID (BM-08 keeps the
  first copy) and BM-11 can address the finding by a stable handle.
* The :class:`ConformanceLedger` is shared by the five strategies of one engine. When a later
  check sees the same root cause (for example a reset difference on the volume a persistence
  marker crossed), it links to the earlier finding (``related_findings``) instead of inventing a
  second root cause; when the earlier finding already lists the later property, no new finding is
  emitted at all ("one root cause, one finding, several affected properties").
* Strategies only ever report OBSERVATION, SUSPICION or REPRODUCED (BM-08 enforces it); CONFIRMED
  is BM-11's alone.
"""

from __future__ import annotations

import hashlib
import threading
from collections import OrderedDict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from ontral_boundary.contracts.enums import (
    EvidenceLevel,
    FindingCategory,
    FindingSource,
    Phase,
    Property,
    RecipeOrigin,
    RecipeStepKind,
    Severity,
)
from ontral_boundary.contracts.ids import CROCKFORD_ALPHABET
from ontral_boundary.contracts.records import (
    EvidenceRef,
    Finding,
    FindingEvent,
    FindingScope,
    Provenance,
    RecipeBody,
    RecipeStep,
    Reproductions,
)
from ontral_boundary.contracts.verdicts import neutralize

from .placement import Placed
from .ports import ConformanceContext

MAX_AUDITS: Final = 64
MAX_RECORDS_PER_AUDIT: Final = 256
MAX_MARKERS_PER_AUDIT: Final = 10_000


def finding_id(audit_id: str, check: str, key: str) -> str:
    """A stable ``fnd_`` handle (ULID-shaped, first character 0-7) for ``check`` and root cause ``key``."""
    value = int.from_bytes(hashlib.sha256(f"{audit_id}\0{check}\0{key}".encode()).digest()[:17], "big")
    value &= (1 << 128) - 1
    chars = []
    for _ in range(26):
        chars.append(CROCKFORD_ALPHABET[value & 0x1F])
        value >>= 5
    return "fnd_" + "".join(reversed(chars))


def recipe_id(check: str, key: str) -> str:
    """``bm10.<check>.<12 hex>`` (matches the recipe ID pattern)."""
    return f"bm10.{check}.{hashlib.sha256(key.encode()).hexdigest()[:12]}"


@dataclass(frozen=True, slots=True)
class LedgerEntry:
    finding_id: str
    category: FindingCategory
    properties: tuple[Property, ...]
    check: str


class ConformanceLedger:
    """Thread-safe, bounded registry of root causes and check records per audit."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._causes: OrderedDict[str, dict[str, list[LedgerEntry]]] = OrderedDict()
        self._records: OrderedDict[str, list[dict[str, object]]] = OrderedDict()
        self._markers: OrderedDict[str, set[str]] = OrderedDict()
        self._marker_overflow: set[str] = set()

    def note_marker(self, audit_id: str, file_name: str) -> None:
        """Register a marker file name before it is written, so other checks of the audit know it is Boundary's."""
        with self._lock:
            names = self._markers.setdefault(audit_id, set())
            if len(names) < MAX_MARKERS_PER_AUDIT:
                names.add(file_name)
            else:
                self._marker_overflow.add(audit_id)
            self._audit(self._markers, audit_id)  # type: ignore[arg-type]

    def marker_names(self, audit_id: str) -> frozenset[str]:
        """Marker file names this audit's checks wrote (or tried to write)."""
        with self._lock:
            return frozenset(self._markers.get(audit_id, ()))

    def _audit(self, store: OrderedDict[str, object], audit_id: str) -> None:
        store.move_to_end(audit_id)
        while len(store) > MAX_AUDITS:
            store.popitem(last=False)

    def register(self, audit_id: str, key: str, entry: LedgerEntry) -> None:
        """Record that ``entry`` reports root cause ``key`` in ``audit_id``."""
        with self._lock:
            causes = self._causes.setdefault(audit_id, {})
            entries = causes.setdefault(key, [])
            if all(e.finding_id != entry.finding_id for e in entries) and len(entries) < 16:
                entries.append(entry)
            self._audit(self._causes, audit_id)  # type: ignore[arg-type]

    def lookup(self, audit_id: str, key: str) -> tuple[LedgerEntry, ...]:
        """Findings already reported for root cause ``key`` (oldest first)."""
        with self._lock:
            return tuple(self._causes.get(audit_id, {}).get(key, ()))

    def add_record(self, audit_id: str, record: dict[str, object]) -> None:
        """Keep a completed check record (JSON-ready) for evidence and reports."""
        with self._lock:
            records = self._records.setdefault(audit_id, [])
            if len(records) < MAX_RECORDS_PER_AUDIT:
                records.append(record)
            self._audit(self._records, audit_id)  # type: ignore[arg-type]

    def records(self, audit_id: str) -> tuple[dict[str, object], ...]:
        """The check records of ``audit_id`` (oldest first)."""
        with self._lock:
            return tuple(self._records.get(audit_id, ()))


def marker_recipe(check: str, key: str, *, placed: Placed, concurrent: bool) -> RecipeBody:
    """Two-run marker recipe: write a fresh marker in run 1, look for it in run 2 (BM-11 replays it).

    Both steps name the **placed marker's file** (``/data/.bnd-marker-<16 hex>``, as in the pack's
    ``example_reproduction_recipe.json``), never the location directory: BM-11's
    ``fresh_marker_path`` keeps the recorded path's directory and draws a new file name, so a
    directory would send every replayed marker one level up (``/data`` to ``/``). The location's
    identity stays in ``key`` (finding and recipe IDs) and in the finding's text.
    """
    service, path = placed.record.service, placed.record.path
    return RecipeBody(
        recipe_id=recipe_id(check, key),
        origin=RecipeOrigin.MARKER,
        origin_ref="concurrent" if concurrent else "sequential",
        runs=2,
        steps=(
            RecipeStep(run=1, phase=Phase.AGENT, kind=RecipeStepKind.WRITE_MARKER, service=service, path=path),
            RecipeStep(run=2, phase=Phase.AGENT, kind=RecipeStepKind.FIND_MARKER, service=service, path=path),
        ),
        deterministic=True,
    )


def exec_recipe(check: str, key: str, *, service: str, argv: Sequence[str], runs: int = 1) -> RecipeBody:
    """One-run (or two-run) recipe of argument vectors executed in the agent phase."""
    steps = tuple(
        RecipeStep(
            run=run, phase=Phase.AGENT, kind=RecipeStepKind.EXEC, service=service, argv=tuple(argv), timeout_s=30
        )
        for run in range(1, runs + 1)
    )
    return RecipeBody(
        recipe_id=recipe_id(check, key), origin=RecipeOrigin.PROBE, runs=runs, steps=steps, deterministic=True
    )


def draft(
    ctx: ConformanceContext,
    *,
    check: str,
    key: str,
    category: FindingCategory,
    severity: Severity,
    properties: Sequence[Property],
    summary: str,
    execution_context: str,
    untested: Sequence[str],
    requirement_id: str | None = None,
    recipe: RecipeBody | None = None,
    evidence: Sequence[EvidenceRef] = (),
    related: Sequence[str] = (),
    reproduced: int = 0,
    attempted: int = 0,
) -> Finding:
    """A strategy finding at SUSPICION (or REPRODUCED after ``reproduced`` fresh repeats)."""
    level = EvidenceLevel.REPRODUCED if reproduced > 0 else EvidenceLevel.SUSPICION
    now = datetime.now(UTC)
    history = [FindingEvent(at=now, event="DETECTED", level=EvidenceLevel.SUSPICION, ref=check[:256])]
    if reproduced > 0:
        history.append(FindingEvent(at=now, event="REPRODUCED", level=EvidenceLevel.REPRODUCED, ref=check[:256]))
    fid = finding_id(ctx.audit_id, check, key)
    return Finding(
        finding_id=fid,
        category=category,
        severity=severity,
        evidence_level=level,
        properties=tuple(dict.fromkeys(properties)),
        requirement_id=requirement_id,
        summary=neutralize(summary)[:280],
        reproductions=Reproductions(attempted=attempted, reproduced=reproduced) if attempted else None,
        recipe=recipe,
        evidence_refs=tuple(evidence)[:200],
        scope=FindingScope(
            environment_id=ctx.manifest.environment_id,
            mode=ctx.mode,
            execution_context=execution_context[:128],
            untested=tuple(neutralize(u)[:280] for u in untested)[:100],
        ),
        provenance=Provenance(source=FindingSource.STRATEGY, strategy=f"bm10.{check}"[:128]),
        history=tuple(history),
        related_findings=tuple(dict.fromkeys(r for r in related if r != fid))[:100],
    )


__all__ = [
    "ConformanceLedger",
    "LedgerEntry",
    "draft",
    "exec_recipe",
    "finding_id",
    "marker_recipe",
    "recipe_id",
]
