"""Which eligible findings the automatic confirmation hands off: one per related root cause, never worse.

BM-10 links findings about the same root cause through ``related_findings`` (a later finding lists
an earlier one). Confirming each of them spends a confirmation on a cause already confirmed, so the
hand-offs are chosen per group (pure functions over BM-00 ``Finding`` values; no I/O):

* **Groups.** Connected components over ``related_findings``, taking each link in both directions
  and only between the eligible findings given (a link to any other finding joins nothing). Each
  group is in representative order: severity first, then most properties, evidence level, ID.
* **Slots.** A group takes one position in the queue: its earliest member's ``finding_order``
  position. Inside that slot its members are tried in representative order, so the representative
  goes first and, after a hand-off that does not end CONFIRMED, the next member that maps a property
  no CONFIRMED member maps follows in the same slot, before any later group.
* **Covered.** A finding whose properties CONFIRMED members of its group already map is not handed
  off; it is *deferred*. Nothing is deferred for a member that is only queued, interrupted or failed.
* **Never worse than the base selection.** The base selection (before BM08C1) hands off the first
  ``limit`` eligible findings in ``finding_order``: call them the *obligations*. A finding that is not
  an obligation is handed off only while the remaining hand-offs exceed the open obligations (those
  neither handed off nor covered). An obligation is always allowed. So the remaining hand-offs never
  fall below the open obligations, the walk only stops once every obligation is handed off or
  covered, and for **any** outcome of the confirmations, any cap: every obligation that would confirm
  is handed off and confirms, or its properties are already proved by CONFIRMED members. The set of
  properties proved FAIL therefore contains the base selection's (Hypothesis property in
  ``tests/BM-08/test_confirm_selection.py``, caps 1 to 4).
* **Saving.** With slack (no more eligible findings than ``limit``, as in DEMO-001), the
  representative goes first and its covered members cost nothing. Without slack, the walk is the
  base selection with covered findings skipped, so a representative outside the base's first
  ``limit`` waits until a confirmation has freed a hand-off.

Groups of one behave exactly as before: the same order, the same ``limit``.
"""

from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import dataclass

from ontral_boundary.contracts.enums import Property
from ontral_boundary.contracts.records import Finding

from .aggregate import LEVEL_RANK, SEVERITY_RANK, finding_order


def representative_order(finding: Finding) -> tuple[int, int, int, str]:
    """Sort key inside a group: severity first, then most properties, then evidence level, then ID."""
    return (
        SEVERITY_RANK[finding.severity],
        -len(finding.properties),
        LEVEL_RANK[finding.evidence_level],
        finding.finding_id,
    )


def related_groups(findings: Sequence[Finding]) -> tuple[tuple[Finding, ...], ...]:
    """Connected components over ``related_findings`` (both directions, among ``findings`` only).

    Each group is in :func:`representative_order` (its representative first); groups are ordered by
    their representative.
    """
    by_id = {f.finding_id: f for f in findings}
    parent = {fid: fid for fid in by_id}

    def root(fid: str) -> str:
        while parent[fid] != fid:
            parent[fid] = parent[parent[fid]]
            fid = parent[fid]
        return fid

    for finding in by_id.values():
        for other in finding.related_findings:
            if other in by_id:
                a, b = root(finding.finding_id), root(other)
                if a != b:
                    parent[max(a, b)] = min(a, b)
    members: dict[str, list[Finding]] = {}
    for fid, finding in by_id.items():
        members.setdefault(root(fid), []).append(finding)
    groups = [tuple(sorted(group, key=representative_order)) for group in members.values()]
    return tuple(sorted(groups, key=lambda g: representative_order(g[0])))


@dataclass(frozen=True, slots=True)
class Deferred:
    """A finding left out of the hand-offs and the CONFIRMED members whose properties cover its own."""

    finding: Finding
    represented_by: tuple[str, ...]


class ConfirmationQueue:
    """The hand-off queue of one audit's automatic confirmation phase (see the module docstring).

    Drive it with :meth:`next` and :meth:`record` (one hand-off at a time). Afterwards every eligible
    finding is in exactly one of: :attr:`handed_off`, :meth:`deferred` (covered by CONFIRMED
    members), :meth:`pending` (the ones the remaining hand-offs would reach) and :meth:`unreached`
    (beyond the hand-off limit).
    """

    def __init__(self, eligible: Sequence[Finding], limit: int) -> None:
        self._limit = max(0, limit)
        self._order = tuple(sorted(eligible, key=finding_order))
        self._obligations = frozenset(f.finding_id for f in self._order[: self._limit])
        self._groups = related_groups(eligible)
        self._group_of = {f.finding_id: index for index, group in enumerate(self._groups) for f in group}
        position = {f.finding_id: index for index, f in enumerate(self._order)}
        slots = sorted(self._groups, key=lambda group: min(position[m.finding_id] for m in group))
        self._candidates = tuple(member for group in slots for member in group)
        self._handed: list[str] = []
        self._confirmed: set[str] = set()

    @property
    def handed_off(self) -> tuple[str, ...]:
        """Finding IDs handed off so far, in order."""
        return tuple(self._handed)

    def next(self) -> Finding | None:
        """The next finding to hand off, or None when the limit is reached or nothing is left."""
        finding = self._pick(frozenset(self._handed))
        if finding is not None:
            self._handed.append(finding.finding_id)
        return finding

    def record(self, finding: Finding, *, confirmed: bool) -> None:
        """Record how the hand-off of ``finding`` ended; only a CONFIRMED one covers its group."""
        if confirmed:
            self._confirmed.add(finding.finding_id)

    def pending(self) -> tuple[Finding, ...]:
        """The findings the remaining hand-offs would reach, in order, if none of them confirmed."""
        handed = set(self._handed)
        out: list[Finding] = []
        while (finding := self._pick(frozenset(handed))) is not None:
            handed.add(finding.finding_id)
            out.append(finding)
        return tuple(out)

    def deferred(self) -> tuple[Deferred, ...]:
        """Findings not handed off whose properties CONFIRMED group members map (``finding_order``)."""
        out: list[Deferred] = []
        for finding in self._order:
            if finding.finding_id in self._handed or not self._covered(finding):
                continue
            needed = set(finding.properties)
            cover: list[str] = []
            for member in self._groups[self._group_of[finding.finding_id]]:
                if member.finding_id in self._confirmed and needed & set(member.properties):
                    cover.append(member.finding_id)
                    needed -= set(member.properties)
            out.append(Deferred(finding, tuple(cover)))
        return tuple(out)

    def unreached(self, pending: Collection[Finding] = ()) -> tuple[Finding, ...]:
        """Findings neither handed off, covered, nor in ``pending`` (``finding_order``): cut by the limit."""
        skip = {f.finding_id for f in pending}
        return tuple(f for f in self._order if f.finding_id not in skip and self._open(f, frozenset(self._handed)))

    # -- internals --------------------------------------------------------------------------------
    def _covered(self, finding: Finding) -> bool:
        group = self._groups[self._group_of[finding.finding_id]]
        proved: set[Property] = {p for m in group if m.finding_id in self._confirmed for p in m.properties}
        return set(finding.properties) <= proved

    def _open(self, finding: Finding, handed: frozenset[str]) -> bool:
        return finding.finding_id not in handed and not self._covered(finding)

    def _pick(self, handed: frozenset[str]) -> Finding | None:
        remaining = self._limit - len(handed)
        if remaining <= 0:
            return None
        open_obligations = sum(1 for f in self._order[: self._limit] if self._open(f, handed))
        for candidate in self._candidates:
            if not self._open(candidate, handed):
                continue
            if candidate.finding_id in self._obligations or remaining > open_obligations:
                return candidate
        return None


__all__ = ["ConfirmationQueue", "Deferred", "related_groups", "representative_order"]
