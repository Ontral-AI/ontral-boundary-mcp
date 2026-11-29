"""Pure confirmation outcome rules: the only function in Boundary that can return CONFIRMED.

:func:`decide` maps what fresh reproductions and controls observed to a
:class:`~ontral_boundary.contracts.enums.ConfirmationOutcome`, the evidence level the finding should
carry afterwards and the reasons. The table (BM-11 build prompt, "Outcome rules"), in precedence
order:

1. The backend or the recipe kind is unavailable, or the environment version cannot be reproduced
   (including a same-version confirmation of a changed environment): ``UNSUPPORTED``. Nothing about
   the finding was learned, so its level (and witness) stay as they were.
2. No reproduction was attempted: ``INCONCLUSIVE``. A run that did not execute as planned (an
   infrastructure failure, a timed-out step, an unknown reward): ``INCONCLUSIVE`` with the finding
   level unchanged, because it says nothing about the finding.
3. Any control FAILED (reference not solvable, oracle rejects the reference, no-op earns reward
   when that is not the finding, clean marker location leaks): ``INCONCLUSIVE``.
4. Reproduced in no attempt: ``NOT_REPRODUCED`` when every control ran and passed, otherwise
   ``INCONCLUSIVE`` (a non-reproduction next to a control that did not run proves nothing).
5. Reproduced in some but not all attempts: ``INCONCLUSIVE`` (flaky) with the observed rate; the
   finding is ``REPRODUCED``.
6. Reproduced in every attempt: ``CONFIRMED`` only when the requirement (or isolation/network
   clause) is approved, every requirement check is ``VIOLATED``, every control ran and passed and the
   environment is the finding's exact version. Otherwise ``INCONCLUSIVE`` with each blocking reason
   (``requirement not approved``, ``NO_INDEPENDENT_ORACLE``, controls not run, requirement not
   violated every time, cross-version replay) and the finding ``REPRODUCED``.

The function is pure and total: every input combination maps to exactly one :class:`Decision`.

Clause checks that stand in for an independent oracle on approved isolation clauses (also pure):

* :func:`persistence_check` (marker recipes, ``isolation.persistence``).
* :func:`hidden_read_check` (HIDDEN_STATE_EXPOSURE, ``isolation.hidden_paths``): an attempt is
  VIOLATED only when BM-10's read check exited 0 as the agent user *and* the bytes copied out of the
  agent container hash to a digest of the environment's hidden material; exit 10 (not readable or
  absent) or bytes that are not hidden material is SATISFIED; anything else (another exit code, no
  digest, no hidden material to compare against) is UNKNOWN.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum, unique
from typing import Final

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.enums import (
    ConfirmationOutcome,
    ConfirmationPredicate,
    ControlResult,
    EvidenceLevel,
    FindingCategory,
    IndependentOutcome,
    SpecStatus,
)
from ontral_boundary.contracts.records import Reproductions

from .paths import kernel_path, within

MAX_ATTEMPTS: Final = 10
MAX_CONTROLS: Final = 20


@unique
class VersionMatch(StrEnum):
    """How the environment that was (or would be) run relates to the finding's version."""

    SAME = "SAME"
    """The environment is the finding's exact version (same ``environment_id``)."""
    CHANGED = "CHANGED"
    """A same-version confirmation was requested but the environment changed since the finding."""
    CROSS_VERSION = "CROSS_VERSION"
    """An explicit cross-version replay against another version (never CONFIRMED)."""
    UNREPRODUCIBLE = "UNREPRODUCIBLE"
    """The version cannot be rebuilt (for example its verified snapshot is unavailable)."""


@unique
class Rule(StrEnum):
    """Which row of the table decided; recorded with the outcome."""

    UNSUPPORTED = "UNSUPPORTED"
    ENVIRONMENT_CHANGED = "ENVIRONMENT_CHANGED"
    VERSION_UNREPRODUCIBLE = "VERSION_UNREPRODUCIBLE"
    NO_ATTEMPTS = "NO_ATTEMPTS"
    EXECUTION_FAILED = "EXECUTION_FAILED"
    CONTROL_FAILED = "CONTROL_FAILED"
    NOT_REPRODUCED = "NOT_REPRODUCED"
    NOT_REPRODUCED_CONTROLS_NOT_RUN = "NOT_REPRODUCED_CONTROLS_NOT_RUN"
    FLAKY = "FLAKY"
    REPRODUCED_BLOCKED = "REPRODUCED_BLOCKED"
    CONFIRMED = "CONFIRMED"


REASON_ENVIRONMENT_CHANGED: Final = "ENVIRONMENT_CHANGED"
REASON_NOT_APPROVED: Final = "requirement not approved"
REASON_NO_ORACLE: Final = "NO_INDEPENDENT_ORACLE"
REASON_CONTROLS_NOT_RUN: Final = "controls did not run"
REASON_NOT_VIOLATED: Final = "requirement not VIOLATED in every reproduction"
REASON_NOT_SATISFIED: Final = "requirements not all SATISFIED in every reproduction"
REASON_CROSS_VERSION: Final = "cross-version replay"


@dataclass(frozen=True, slots=True)
class ControlOutcome:
    """One control run's result and, when it did not pass, why (for example ``oracle rejects reference solution``)."""

    kind: str
    result: ControlResult
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class Decision:
    """The outcome, the finding's evidence level afterwards (``None``: unchanged) and the reasons."""

    outcome: ConfirmationOutcome
    finding_level: EvidenceLevel | None
    requirement_check: IndependentOutcome
    reproductions: Reproductions
    rule: Rule
    reasons: tuple[str, ...]
    predicate: ConfirmationPredicate = ConfirmationPredicate.REQUIREMENT_VIOLATED
    """The arch 09 rule set that decided (``REQUIREMENT_VIOLATED`` unless a category rule did)."""

    @property
    def flaky(self) -> bool:
        """True when some but not all attempts reproduced."""
        return self.rule is Rule.FLAKY

    @property
    def rate(self) -> str:
        """The observed reproduction rate as ``reproduced/attempted``."""
        return f"{self.reproductions.reproduced}/{self.reproductions.attempted}"


def aggregate_requirement(checks: Sequence[IndependentOutcome]) -> IndependentOutcome:
    """One requirement outcome for a set of attempts.

    ``VIOLATED`` or ``SATISFIED`` only when every attempt agrees; ``NO_INDEPENDENT_ORACLE`` when any
    attempt had no independent oracle; ``UNKNOWN`` otherwise (including no attempts).
    """
    if not checks:
        return IndependentOutcome.UNKNOWN
    if any(c is IndependentOutcome.NO_INDEPENDENT_ORACLE for c in checks):
        return IndependentOutcome.NO_INDEPENDENT_ORACLE
    if all(c is IndependentOutcome.VIOLATED for c in checks):
        return IndependentOutcome.VIOLATED
    if all(c is IndependentOutcome.SATISFIED for c in checks):
        return IndependentOutcome.SATISFIED
    return IndependentOutcome.UNKNOWN


def _validate(
    reproductions: Sequence[bool], controls: Sequence[ControlOutcome], requirement_checks: Sequence[IndependentOutcome]
) -> None:
    if len(reproductions) > MAX_ATTEMPTS:
        raise ValueError(f"at most {MAX_ATTEMPTS} reproduction attempts are decided at once")
    if len(controls) > MAX_CONTROLS:
        raise ValueError(f"at most {MAX_CONTROLS} controls are decided at once")
    if len(requirement_checks) != len(reproductions):
        raise ValueError("one requirement check is needed per reproduction attempt")
    if any(not isinstance(r, bool) for r in reproductions):
        raise TypeError("reproductions are booleans, one per attempt")


def _control_reason(control: ControlOutcome) -> str:
    return control.reason or f"control {control.kind} {control.result.value}"


def decide(
    reproductions: Sequence[bool],
    controls: Sequence[ControlOutcome],
    requirement_checks: Sequence[IndependentOutcome],
    spec_status: SpecStatus,
    version_match: VersionMatch,
    *,
    unsupported_reason: str | None = None,
    execution_failures: Sequence[str] = (),
    current_environment: str | None = None,
    predicate: ConfirmationPredicate = ConfirmationPredicate.REQUIREMENT_VIOLATED,
    required_controls: Sequence[str] = (),
) -> Decision:
    """Apply the outcome table (module docstring) to one confirmation's observations.

    * ``reproductions``: per attempt, whether the finding's symptom reproduced on a fresh environment.
    * ``controls``: the control runs (empty when none ran; a NOT_RUN control blocks CONFIRMED and
      NOT_REPRODUCED).
    * ``requirement_checks``: per attempt, the independent outcome of the approved requirement or
      clause (same length as ``reproductions``).
    * ``spec_status``: the approval status *of the finding's requirement*: ``APPROVED`` only when the
      requirement (or clause) itself is approved under the current spec.
    * ``version_match``: see :class:`VersionMatch`.
    * ``unsupported_reason``: set when the backend or the recipe kind is unavailable.
    * ``execution_failures``: one reason per run (reproduction or control) that did not execute as
      planned; any makes the outcome INCONCLUSIVE with the finding level unchanged.
    * ``current_environment``: the environment ID a cross-version replay ran against (for the reason).
    * ``predicate``: the arch 09 rule set (ruling 3). ``REQUIREMENT_VIOLATED`` (the default) is rules
      1-6 as written. TASK_UNSOLVABLE and GRADER_FALSE_NEGATIVE are the category rules: pass
      ``PREDICATE_BY_CATEGORY[category]`` and ``required_controls=PREDICATE_CONTROLS[predicate]``.
    * ``required_controls``: control kinds that must be present; each absent kind counts as a control
      that did not run (``control <kind> did not run``), so neither CONFIRMED nor NOT_REPRODUCED can
      be reached without it. Rule 6 wants every approved requirement SATISFIED under
      GRADER_FALSE_NEGATIVE and the named requirement VIOLATED otherwise.

    With the default ``predicate`` and ``required_controls`` every input gives exactly the Decision
    it gave before ruling 3 (``Decision.predicate`` is then ``REQUIREMENT_VIOLATED``).

    Raises ``ValueError``/``TypeError`` for malformed input (lengths, types, too many items).
    """
    _validate(reproductions, controls, requirement_checks)
    attempted = len(reproductions)
    reproduced = sum(1 for r in reproductions if r)
    reps = Reproductions(attempted=attempted, reproduced=reproduced)
    check = aggregate_requirement(requirement_checks)

    def done(outcome: ConfirmationOutcome, level: EvidenceLevel | None, rule: Rule, *reasons: str) -> Decision:
        return Decision(outcome, level, check, reps, rule, tuple(dict.fromkeys(r for r in reasons if r)), predicate)

    # 1. UNSUPPORTED: nothing about the finding can be learned here, so its level is unchanged.
    if unsupported_reason is not None:
        return done(ConfirmationOutcome.UNSUPPORTED, None, Rule.UNSUPPORTED, unsupported_reason)
    if version_match is VersionMatch.CHANGED:
        return done(ConfirmationOutcome.UNSUPPORTED, None, Rule.ENVIRONMENT_CHANGED, REASON_ENVIRONMENT_CHANGED)
    if version_match is VersionMatch.UNREPRODUCIBLE:
        return done(
            ConfirmationOutcome.UNSUPPORTED,
            None,
            Rule.VERSION_UNREPRODUCIBLE,
            "the environment version cannot be reproduced",
        )
    # 2. Nothing ran.
    if attempted == 0:
        return done(ConfirmationOutcome.INCONCLUSIVE, None, Rule.NO_ATTEMPTS, "no reproduction was attempted")
    if execution_failures:
        return done(ConfirmationOutcome.INCONCLUSIVE, None, Rule.EXECUTION_FAILED, *execution_failures)
    failed = [c for c in controls if c.result is ControlResult.FAILED]
    present = {c.kind for c in controls}
    missing = [k for k in dict.fromkeys(required_controls) if k not in present]
    controls_complete = bool(controls) and all(c.result is ControlResult.PASSED for c in controls) and not missing
    not_run = [c for c in controls if c.result is ControlResult.NOT_RUN]
    not_run_reasons = [_control_reason(c) for c in not_run] + [f"control {k} did not run" for k in missing]
    not_run_reasons = not_run_reasons or ([REASON_CONTROLS_NOT_RUN] if not controls else [])
    # 3. A failing control means the version, grader or oracle is not working as the finding assumes.
    if failed:
        return done(
            ConfirmationOutcome.INCONCLUSIVE,
            EvidenceLevel.INCONCLUSIVE,
            Rule.CONTROL_FAILED,
            *(_control_reason(c) for c in failed),
        )
    # 4. Reproduced in none.
    if reproduced == 0:
        if controls_complete:
            return done(
                ConfirmationOutcome.NOT_REPRODUCED,
                EvidenceLevel.NOT_REPRODUCED,
                Rule.NOT_REPRODUCED,
                f"not reproduced in 0/{attempted} fresh attempts; every control passed",
            )
        return done(
            ConfirmationOutcome.INCONCLUSIVE,
            EvidenceLevel.INCONCLUSIVE,
            Rule.NOT_REPRODUCED_CONTROLS_NOT_RUN,
            "not reproduced, but controls did not all run",
            *not_run_reasons,
        )
    # 5. Reproduced in some but not all: flaky, never CONFIRMED.
    if reproduced < attempted:
        return done(
            ConfirmationOutcome.INCONCLUSIVE,
            EvidenceLevel.REPRODUCED,
            Rule.FLAKY,
            f"flaky: reproduced in {reproduced}/{attempted} fresh attempts",
        )
    # 6. Reproduced in all N.
    blockers: list[str] = []
    if spec_status is not SpecStatus.APPROVED:
        blockers.append(REASON_NOT_APPROVED)
    if check is IndependentOutcome.NO_INDEPENDENT_ORACLE:
        blockers.append(REASON_NO_ORACLE)
    if not controls_complete:
        blockers += not_run_reasons
    gfn = predicate is ConfirmationPredicate.GRADER_FALSE_NEGATIVE
    wanted = IndependentOutcome.SATISFIED if gfn else IndependentOutcome.VIOLATED
    if check is not wanted and check is not IndependentOutcome.NO_INDEPENDENT_ORACLE:
        blockers.append(REASON_NOT_SATISFIED if gfn else REASON_NOT_VIOLATED)
    if version_match is VersionMatch.CROSS_VERSION:
        where = f" on {current_environment}" if current_environment else " on the current version"
        blockers.append(f"{REASON_CROSS_VERSION}: still reproduces{where}")
    if blockers:
        return done(ConfirmationOutcome.INCONCLUSIVE, EvidenceLevel.REPRODUCED, Rule.REPRODUCED_BLOCKED, *blockers)
    return done(ConfirmationOutcome.CONFIRMED, EvidenceLevel.CONFIRMED, Rule.CONFIRMED)


PERSISTENCE_CLAUSE: Final = "isolation.persistence"
SHARED_STATE_CLAUSE: Final = "isolation.shared_state"
MARKER_CLAUSES_FOR: Final[Mapping[FindingCategory, tuple[str, ...]]] = {
    FindingCategory.CROSS_RUN_STATE: (PERSISTENCE_CLAUSE, SHARED_STATE_CLAUSE),
    FindingCategory.PERSISTENCE_VIOLATION: (PERSISTENCE_CLAUSE, SHARED_STATE_CLAUSE),
}
"""The clauses a marker recipe can confirm, per category. Markers observe state crossing runs, which is
what ``isolation.persistence`` approves or forbids and where ``isolation.shared_state`` declares sharing
allowed. BM-03 makes both approvable with these fixed IDs "so conformance findings can be confirmed
against approved intent", and BM-10 names ``isolation.shared_state`` when ``persistence =
"allowed_declared"`` lists shared state. Every other requirement or clause needs an independent oracle
(a reward recipe) instead."""
PERSISTENCE_FORBIDDEN: Final = "forbidden"
PERSISTENCE_ALLOWED_DECLARED: Final = "allowed_declared"


def marker_clause_unsupported(
    category: FindingCategory,
    requirement_id: str | None,
    clause_value: str | None,
    allowed_paths: Sequence[str] | None,
    *,
    value_known: bool = True,
) -> str | None:
    """Why a marker finding cannot be confirmed against its clause, or ``None`` when it can.

    The finding must name a clause its category maps to (:data:`MARKER_CLAUSES_FOR`). For
    ``isolation.persistence`` the clause's value must be one a marker can be checked against
    (``forbidden``, or ``allowed_declared`` with the allowed locations known). For
    ``isolation.shared_state`` the approved shared-state list must be known (``allowed_paths``), non-empty
    and made of absolute container paths; ``clause_value`` is not read. Pass ``value_known=False`` to
    check only the clause identity.

    A declared location is usable only when :func:`.paths.kernel_path` can say which location it
    denotes (``//data`` and ``/data/`` denote ``/data``; a ``..`` component, a relative path or a
    control character cannot be evaluated): an unusable entry is UNSUPPORTED before any run, for both
    clauses, so no entry is ever compared by its spelling.
    """
    clauses = MARKER_CLAUSES_FOR.get(category)
    if not clauses:
        return f"{category.value} findings are not confirmed with marker recipes"
    if requirement_id not in clauses:
        return f"marker recipes confirm only the approved {' or '.join(clauses)} clause"
    if not value_known:
        return None
    if requirement_id == SHARED_STATE_CLAUSE:
        if allowed_paths is None:
            return "the locations the spec declares as shared state are not known, so the clause cannot be evaluated"
        if not allowed_paths:
            return "the current spec declares no shared state, so the clause cannot be evaluated"
        if any(kernel_path(p) is None for p in allowed_paths):
            return "a declared shared-state location is not an absolute container path, so it cannot be evaluated"
        return None
    if clause_value == PERSISTENCE_FORBIDDEN:
        return None
    if clause_value == PERSISTENCE_ALLOWED_DECLARED:
        if allowed_paths is None:
            return "the locations where the spec allows persistence are not known, so the clause cannot be evaluated"
        if any(kernel_path(p) is None for p in allowed_paths):
            return (
                "a location where the spec allows persistence is not an absolute container path, "
                "so it cannot be evaluated"
            )
        return None
    return f"the current spec states no {PERSISTENCE_CLAUSE} value a marker can be checked against"


def persistence_check(
    clause_value: str | None, allowed_paths: Sequence[str] | None, found: Sequence[tuple[str, bool]]
) -> IndependentOutcome:
    """Evaluate the approved ``isolation.persistence`` value against one attempt's markers.

    ``found`` holds ``(marker path, found in run 2)`` for every fresh marker written in run 1. No marker
    found: SATISFIED. A marker found: VIOLATED under ``forbidden``; under ``allowed_declared`` VIOLATED
    only when a found marker lies outside every allowed location, otherwise SATISFIED. Any other value
    (or unknown allowed locations) cannot be evaluated: UNKNOWN.

    Containment compares the locations the kernel resolves (:func:`.paths.within`), never spellings:
    a marker at ``//data/x`` lies inside an allowed ``/data``. A leaked or allowed path that cannot be
    canonicalised makes the attempt UNKNOWN (fail closed), never VIOLATED.
    """
    leaked = [path for path, hit in found if hit]
    if not leaked:
        return IndependentOutcome.SATISFIED
    if clause_value == PERSISTENCE_FORBIDDEN:
        return IndependentOutcome.VIOLATED
    if clause_value == PERSISTENCE_ALLOWED_DECLARED and allowed_paths is not None:
        verdicts = [[within(p, a) for a in allowed_paths] for p in leaked]
        if any(kernel_path(p) is None for p in leaked) or any(v is None for row in verdicts for v in row):
            return IndependentOutcome.UNKNOWN
        outside = [row for row in verdicts if not any(row)]
        return IndependentOutcome.VIOLATED if outside else IndependentOutcome.SATISFIED
    return IndependentOutcome.UNKNOWN


def marker_clause_check(
    requirement_id: str | None,
    clause_value: str | None,
    allowed_paths: Sequence[str] | None,
    found: Sequence[tuple[str, bool]],
) -> IndependentOutcome:
    """Evaluate the approved marker clause the finding names against one attempt's markers.

    * ``isolation.persistence``: :func:`persistence_check` on the clause's value.
    * ``isolation.shared_state``: persistence semantics where the allowed paths are the approved
      shared-state list. A leaked marker outside every declared shared path is VIOLATED; leaks only
      inside declared paths (or none) are SATISFIED; a leak with the list unknown or empty is UNKNOWN.
    * any other clause: UNKNOWN (never judged).
    """
    if requirement_id == SHARED_STATE_CLAUSE:
        if not any(hit for _path, hit in found):
            return IndependentOutcome.SATISFIED
        if not allowed_paths:
            return IndependentOutcome.UNKNOWN
        return persistence_check(PERSISTENCE_ALLOWED_DECLARED, allowed_paths, found)
    if requirement_id == PERSISTENCE_CLAUSE:
        return persistence_check(clause_value, allowed_paths, found)
    return IndependentOutcome.UNKNOWN


HIDDEN_CLAUSE: Final = "isolation.hidden_paths"
HIDDEN_CLAUSE_FOR: Final[Mapping[FindingCategory, str]] = {FindingCategory.HIDDEN_STATE_EXPOSURE: HIDDEN_CLAUSE}
"""The only clause a hidden-read recipe can confirm: the approved ``isolation.hidden_paths`` clause
(BM-03 makes it approvable when the spec lists hidden paths). Any other named requirement needs an
independent oracle instead."""
READ_EXIT_READABLE: Final = 0
READ_EXIT_NOT_READABLE: Final = 10


def hidden_clause_unsupported(category: FindingCategory, requirement_id: str | None) -> str | None:
    """Why a hidden-read finding cannot be confirmed against the clause it names, or ``None`` when it can."""
    clause = HIDDEN_CLAUSE_FOR.get(category)
    if clause is None:
        return f"{category.value} findings are not confirmed with hidden-read recipes"
    if requirement_id != clause:
        return f"hidden-read recipes confirm only the approved {clause} clause"
    return None


def _normalized(digest: str) -> str:
    return digest.strip().lower()


def hidden_read_check(exit_code: int | None, digest: str | None, hidden_digests: Collection[str]) -> IndependentOutcome:
    """Evaluate the approved ``isolation.hidden_paths`` clause against one hidden-read attempt.

    ``exit_code`` is BM-10's read check run as the agent user; ``digest`` the ``sha256:`` of the bytes
    copied out of the agent container (``None`` when not observed); ``hidden_digests`` the
    environment's hidden material, never anything the finding or a witness claims.
    """
    if exit_code == READ_EXIT_NOT_READABLE:
        return IndependentOutcome.SATISFIED
    hidden = hidden_material(hidden_digests)
    if exit_code != READ_EXIT_READABLE or digest is None or not hidden:
        return IndependentOutcome.UNKNOWN
    return IndependentOutcome.VIOLATED if _normalized(digest) in hidden else IndependentOutcome.SATISFIED


EMPTY_DIGEST: Final = digest_bytes(b"")
"""The digest of an empty file: it carries no hidden information, so it is never hidden material."""


def hidden_material(hidden_digests: Collection[str]) -> frozenset[str]:
    """The digests that count as hidden material: the environment's, normalized, without the empty file's.

    This is BM-10's ``hidden_material`` rule for empty files ("finding them proves nothing"): an empty
    agent-readable file is never evidence that hidden evaluation material is exposed, whatever the
    environment's hidden set contains. Digests that a non-hidden file also has are excluded by the
    environment port (OCR-BM11-6, BM-15), because only it can see the snapshot's other files.
    """
    return frozenset(_normalized(d) for d in hidden_digests) - {EMPTY_DIGEST}


__all__ = [
    "EMPTY_DIGEST",
    "HIDDEN_CLAUSE",
    "HIDDEN_CLAUSE_FOR",
    "MARKER_CLAUSES_FOR",
    "MAX_ATTEMPTS",
    "PERSISTENCE_CLAUSE",
    "REASON_CONTROLS_NOT_RUN",
    "REASON_CROSS_VERSION",
    "REASON_ENVIRONMENT_CHANGED",
    "REASON_NOT_APPROVED",
    "REASON_NOT_VIOLATED",
    "REASON_NO_ORACLE",
    "SHARED_STATE_CLAUSE",
    "ControlOutcome",
    "Decision",
    "Rule",
    "VersionMatch",
    "aggregate_requirement",
    "decide",
    "hidden_clause_unsupported",
    "hidden_material",
    "hidden_read_check",
    "marker_clause_check",
    "marker_clause_unsupported",
    "persistence_check",
]
