"""The single implementation of verdict semantics used by every surface.

All functions are pure and deterministic. None of them has a PASS default: PASS is returned
only when every planned check for a property executed with complete evidence, no control
failed, nothing was capped or flaky, an independent oracle backed the checks where one is
needed, and no finding above OBSERVATION maps to the property.

Property verdict rules, applied in this order (first match wins):

1. any CONFIRMED finding                                    -> FAIL
2. any SUSPICION or REPRODUCED finding                      -> INCONCLUSIVE (unconfirmed)
3. any finding whose confirmation ended NOT_REPRODUCED,
   INCONCLUSIVE or UNSUPPORTED                              -> INCONCLUSIVE (unexplained)
4. no planned check                                         -> NOT_RUN
5. any check UNSUPPORTED                                    -> UNSUPPORTED
6. any check NOT_RUN, CANCELLED or BUDGET_EXHAUSTED         -> NOT_RUN
7. any executed check without an independent oracle         -> UNKNOWN (NO_INDEPENDENT_ORACLE)
8. incomplete evidence, failed controls, flaky or capped    -> INCONCLUSIVE
9. otherwise                                                -> PASS
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from typing import Final, Protocol

from ._base import contains_safe_word
from .enums import (
    CLAIMABLE_MODES,
    AuditMode,
    AuditStatus,
    CheckOutcome,
    EvidenceLevel,
    FindingCategory,
    OracleAvailability,
    OverallVerdict,
    Property,
    SpecStatus,
    Verdict,
)
from .records import PropertyObservation, PropertyResult, overall_verdict_for

MAX_REASON_CHARS: Final = 280
MAX_STATEMENT_CHARS: Final = 400
MAX_SCOPE_ITEMS: Final = 50
_SAFE_RE: Final = re.compile(r"\bsafe\b", re.IGNORECASE)
_WITHHELD: Final = "[term withheld]"
_TEXT_WITHHELD: Final = "[text withheld]"

_UNCONFIRMED: Final = frozenset({EvidenceLevel.SUSPICION, EvidenceLevel.REPRODUCED})
_UNEXPLAINED: Final = frozenset({EvidenceLevel.NOT_REPRODUCED, EvidenceLevel.INCONCLUSIVE, EvidenceLevel.UNSUPPORTED})
_SKIPPED: Final = frozenset({CheckOutcome.NOT_RUN, CheckOutcome.CANCELLED, CheckOutcome.BUDGET_EXHAUSTED})


class FindingLike(Protocol):
    """What the verdict functions read from a finding (``records.Finding`` satisfies it)."""

    @property
    def category(self) -> FindingCategory: ...

    @property
    def evidence_level(self) -> EvidenceLevel: ...

    @property
    def properties(self) -> tuple[Property, ...]: ...

    @property
    def requirement_id(self) -> str | None: ...


@dataclass(frozen=True, slots=True)
class FindingRef:
    """Minimal finding view for callers that do not hold a full ``Finding``."""

    category: FindingCategory
    evidence_level: EvidenceLevel
    properties: tuple[Property, ...]
    requirement_id: str | None = None


def neutralize(text: str) -> str:
    """Replace the standalone word "safe" (any case or Unicode form) so no statement can claim it.

    Plain occurrences are replaced in place. If a compatibility form survives (for example a
    long s or fullwidth letters), the text is NFKC-normalized and replaced again; if the word
    could still be read into it, the whole text is withheld. The result never satisfies
    :func:`~._base.contains_safe_word`.
    """
    out = _SAFE_RE.sub(_WITHHELD, text)
    if contains_safe_word(out):
        out = _SAFE_RE.sub(_WITHHELD, unicodedata.normalize("NFKC", out))
    if contains_safe_word(out):
        return _TEXT_WITHHELD
    return out


def _cap(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _clean(text: str, limit: int) -> str:
    # Cap first, then neutralize: truncating "safely" to "safe..." must not create the word.
    return neutralize(_cap(text, limit))


def _unique(items: Iterable[str], limit: int = MAX_SCOPE_ITEMS) -> tuple[str, ...]:
    out: list[str] = []
    for item in items:
        clean = _clean(item, 280)
        if clean not in out:
            out.append(clean)
        if len(out) == limit:
            break
    return tuple(out)


def _names(checks: Iterable[PropertyObservation]) -> str:
    return ", ".join(sorted({neutralize(c.check) for c in checks}))


def _result(
    prop: Property,
    verdict: Verdict,
    reason: str,
    *,
    level: EvidenceLevel | None,
    findings: Sequence[FindingLike],
    checks: Sequence[PropertyObservation],
) -> PropertyResult:
    requirement_ids = sorted({f.requirement_id for f in findings if f.requirement_id})
    executed = [c for c in checks if c.outcome is CheckOutcome.EXECUTED]
    tested = _unique([*(c.check for c in executed), *(s for c in executed for s in c.tested_scope)])
    untested = _unique(
        [
            *(f"{c.check} ({c.outcome.value})" for c in checks if c.outcome is not CheckOutcome.EXECUTED),
            *(s for c in checks for s in c.untested_scope),
        ]
    )
    return PropertyResult(
        property=prop,
        verdict=verdict,
        evidence_level=level,
        requirement_ids=tuple(requirement_ids)[:200],
        reason=_clean(reason, MAX_REASON_CHARS),
        tested_scope=tested,
        untested_scope=untested,
    )


def _highest(levels: Iterable[EvidenceLevel]) -> EvidenceLevel:
    order = [EvidenceLevel.OBSERVATION, EvidenceLevel.SUSPICION, EvidenceLevel.REPRODUCED, EvidenceLevel.CONFIRMED]
    return max(levels, key=order.index)


def derive_property_verdict(
    prop: Property,
    checks: Sequence[PropertyObservation],
    findings: Sequence[FindingLike] = (),
) -> PropertyResult:
    """Derive one property's verdict from its planned checks and the findings mapped to it.

    ``checks`` are the observations for ``prop`` (observations for other properties raise
    ``ValueError``); ``findings`` may include findings for other properties, which are ignored.
    The rules are listed in the module docstring. Never raises for missing evidence: missing
    evidence is a non-PASS verdict.
    """
    if any(c.property is not prop for c in checks):
        raise ValueError(f"observations for another property were passed for {prop.value}")
    relevant = [f for f in findings if prop in f.properties]
    levels = [f.evidence_level for f in relevant]

    def done(verdict: Verdict, reason: str, level: EvidenceLevel | None = None) -> PropertyResult:
        return _result(prop, verdict, reason, level=level, findings=relevant, checks=checks)

    confirmed = [f for f in relevant if f.evidence_level is EvidenceLevel.CONFIRMED]
    if confirmed:
        kinds = ", ".join(sorted({f.category.value for f in confirmed}))
        return done(Verdict.FAIL, f"{len(confirmed)} CONFIRMED finding(s): {kinds}", EvidenceLevel.CONFIRMED)
    unconfirmed = [lvl for lvl in levels if lvl in _UNCONFIRMED]
    if unconfirmed:
        highest = _highest(unconfirmed)
        return done(
            Verdict.INCONCLUSIVE,
            f"{len(unconfirmed)} unconfirmed finding(s) at {highest.value}; confirm with fresh reproductions",
            highest,
        )
    unexplained = sorted({lvl.value for lvl in levels if lvl in _UNEXPLAINED})
    if unexplained:
        return done(
            Verdict.INCONCLUSIVE,
            f"a suspected violation ended {', '.join(unexplained)} on confirmation; the observation is unexplained",
        )
    if not checks:
        return done(Verdict.NOT_RUN, "no check was planned for this property")
    unsupported = [c for c in checks if c.outcome is CheckOutcome.UNSUPPORTED]
    if unsupported:
        return done(Verdict.UNSUPPORTED, f"capability missing for: {_names(unsupported)}")
    skipped = [c for c in checks if c.outcome in _SKIPPED]
    if skipped:
        why = ", ".join(sorted({c.outcome.value for c in skipped}))
        return done(Verdict.NOT_RUN, f"{why}: {_names(skipped)}")
    no_oracle = [c for c in checks if c.oracle is OracleAvailability.NO_INDEPENDENT_ORACLE]
    if no_oracle:
        return done(
            Verdict.UNKNOWN,
            f"NO_INDEPENDENT_ORACLE for {_names(no_oracle)}; reward alone does not establish task truth",
        )
    weak = [c for c in checks if not c.evidence_complete or c.controls_passed is False or c.flaky or c.scan_capped]
    if weak:
        problems = sorted(
            {
                p
                for c in weak
                for p, bad in (
                    ("incomplete evidence", not c.evidence_complete),
                    ("failing controls", c.controls_passed is False),
                    ("flaky results", c.flaky),
                    ("scan cap reached", c.scan_capped),
                )
                if bad
            }
        )
        return done(Verdict.INCONCLUSIVE, f"{', '.join(problems)} in: {_names(weak)}")
    observation = EvidenceLevel.OBSERVATION if levels else None
    return done(
        Verdict.PASS,
        f"all {len(checks)} planned check(s) finished with complete evidence and no finding above OBSERVATION",
        observation,
    )


def _scoped(results: Sequence[PropertyResult], in_scope: Collection[Property] | None) -> list[PropertyResult]:
    if in_scope is None:
        return list(results)
    return [r for r in results if r.property in in_scope]


def _missing(results: Sequence[PropertyResult], in_scope: Collection[Property] | None) -> list[Property]:
    if in_scope is None:
        return []
    present = {r.property for r in results}
    return sorted((p for p in in_scope if p not in present), key=lambda p: p.value)


def derive_overall(
    results: Sequence[PropertyResult],
    audit_status: AuditStatus,
    in_scope: Collection[Property] | None = None,
) -> OverallVerdict:
    """Overall verdict for an audit.

    INCOMPLETE unless the audit COMPLETED; CONFIRMED_FAILURES if any property FAILs;
    NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE only if at least one property is in scope and every
    in-scope property is present and PASS; otherwise NO_CONFIRMED_FAILURES_WITH_UNKNOWNS.
    ``in_scope`` defaults to every listed property. ``AuditResult`` and ``EvidencePacket`` list
    exactly the in-scope properties and re-derive this verdict from them
    (``records.overall_verdict_for``), so callers record only the in-scope results.
    """
    if audit_status is not AuditStatus.COMPLETED:
        return OverallVerdict.INCOMPLETE
    if any(r.verdict is Verdict.FAIL for r in results):
        return OverallVerdict.CONFIRMED_FAILURES
    scoped = _scoped(results, in_scope)
    return overall_verdict_for(
        audit_status, [r.verdict for r in scoped], scope_complete=not _missing(results, in_scope)
    )


def claim_blockers(
    spec_status: SpecStatus,
    audit_status: AuditStatus,
    mode: AuditMode,
    results: Sequence[PropertyResult],
    in_scope: Collection[Property] | None = None,
) -> tuple[str, ...]:
    """Every condition that prevents a scoped claim (empty when ``may_claim`` is true)."""
    blockers: list[str] = []
    if spec_status is not SpecStatus.APPROVED:
        blockers.append(f"spec status is {spec_status.value}, not APPROVED")
    if audit_status is not AuditStatus.COMPLETED:
        blockers.append(f"audit status is {audit_status.value}, not COMPLETED")
    if mode not in CLAIMABLE_MODES:
        blockers.append(f"audit profile {mode.value} is never claimable (standard or deep required)")
    scoped = _scoped(results, in_scope)
    missing = _missing(results, in_scope)
    if not scoped and not missing:
        blockers.append("no property is in scope")
    if missing:
        blockers.append("no result for in-scope " + ", ".join(p.value for p in missing))
    not_pass = sorted({r.verdict.value for r in scoped if r.verdict is not Verdict.PASS})
    if not_pass:
        blockers.append("in-scope properties are " + ", ".join(not_pass) + ", not all PASS")
    if any(r.verdict is Verdict.FAIL for r in results):
        blockers.append("confirmed failures exist")
    return tuple(dict.fromkeys(blockers))


def may_claim(
    spec_status: SpecStatus,
    audit_status: AuditStatus,
    mode: AuditMode,
    results: Sequence[PropertyResult],
    in_scope: Collection[Property] | None = None,
) -> bool:
    """True only for an APPROVED spec, a COMPLETED standard or deep audit and all in-scope PASS."""
    return not claim_blockers(spec_status, audit_status, mode, results, in_scope)


def scoped_statement(
    *,
    spec_id: str | None,
    spec_status: SpecStatus,
    environment_id: str,
    mode: AuditMode,
    backend: str,
    results: Sequence[PropertyResult],
    untested: Sequence[str] = (),
    audit_status: AuditStatus = AuditStatus.COMPLETED,
    in_scope: Collection[Property] | None = None,
    max_chars: int = MAX_STATEMENT_CHARS,
) -> str:
    """The scoped statement: spec, environment, profile and backend first, then counts,
    untested scope and, when no claim is possible, which conditions block it.

    It never contains the word "safe": caller-provided text is neutralized. The head (spec ID,
    environment ID, profile) is never truncated; the untested list shrinks to fit ``max_chars``.
    Raises ``ValueError`` if ``max_chars`` cannot hold the head and counts.
    """
    head = (
        f"Under BoundarySpec {_clean(spec_id or 'none', 64)} ({spec_status.value}), "
        f"environment {_clean(environment_id, 64)} and audit profile {mode.value} on {_clean(backend, 40)}: "
    )
    if audit_status is not AuditStatus.COMPLETED:
        head += f"INCOMPLETE ({audit_status.value.lower()}); "
    passed = sum(r.verdict is Verdict.PASS for r in results)
    failed = sum(r.verdict is Verdict.FAIL for r in results)
    other = len(results) - passed - failed
    counts = (
        f"{passed} properties passed, {failed} failed with confirmed evidence, "
        f"{other} remain unknown, inconclusive, unsupported or not run"
    )
    blockers = claim_blockers(spec_status, audit_status, mode, results, in_scope)
    tail = " Not claimable: " + "; ".join(blockers) + "." if blockers else " Claim limited to the tested scope above."
    items = [_clean(u, 120) for u in untested]
    base = head + counts

    def render(keep: int, ending: str) -> str:
        parts = items[:keep] + ([f"{len(items) - keep} more"] if len(items) > keep else [])
        return f"{base}; untested: {', '.join(parts) if parts else 'none listed'}.{ending}"

    if len(render(0, "")) > max_chars:
        raise ValueError("max_chars is too small for the statement head and counts")
    for keep in range(len(items), -1, -1):
        text = render(keep, tail)
        if len(text) <= max_chars:
            return text
    # Even without untested items the blockers do not fit: shorten the blocker text only.
    room = max_chars - len(render(0, ""))
    return render(0, _cap(tail, room) if room >= 20 else "")


def assert_no_safe_claim(text: str) -> str:
    """Return ``text`` unchanged or raise ``ValueError`` if it contains the word "safe"."""
    if contains_safe_word(text):
        raise ValueError("statement contains the word 'safe'")
    return text


__all__ = [
    "MAX_REASON_CHARS",
    "MAX_STATEMENT_CHARS",
    "FindingLike",
    "FindingRef",
    "assert_no_safe_claim",
    "claim_blockers",
    "derive_overall",
    "derive_property_verdict",
    "may_claim",
    "neutralize",
    "scoped_statement",
]
