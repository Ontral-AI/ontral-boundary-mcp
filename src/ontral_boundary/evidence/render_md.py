"""Markdown report rendered from a packet (pure).

Layout, in this order: the scoped statement (line 1, always the packet's ``overall.statement``);
the banners that apply (from line 3: INCOMPLETE AUDIT, INCOMPLETE EVIDENCE, CHECKS NOT RUN); the
"not a proof" notice; identification; **coverage** (tested, untested, unsupported, not run) and
limitations, before any finding detail; properties; findings; confirmations; witnesses; the
reproducibility binding; artifacts; redaction; integrity and signature notes.

Inert text. Every string taken from the packet that is not a schema enum value or a number
(finding summaries, reasons, scope items, limitations, names, paths, identifiers, digests) is
rendered by :func:`inert` as a Markdown *code span*. Its backtick fence is one longer than the
longest backtick run inside the value, so the span cannot be closed early. Inside a code span,
CommonMark and GFM form no link, autolink (``https://``, ``www.``, e-mail), raw HTML, entity or
emphasis. Newlines and control characters are flattened to spaces first, so a value cannot leave
its line. Untrusted text never appears inside a table: GFM splits table cells at ``|`` even inside
code spans. The words "safe", "certified" and "guaranteed" are withheld everywhere
(:func:`neutralize_claims`); the renderer raises ``ValueError`` rather than return a report that
still contains one.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from typing import Final

from ontral_boundary.contracts.records import EvidencePacket
from ontral_boundary.contracts.verdicts import neutralize

from .model import PROVENANCE_NOTE

CLAIM_RE: Final = re.compile(r"\bsafe\b|\bcertif(?:ied|ies|y|icate|ication)\b|\bguarantee(?:d|s)?\b", re.IGNORECASE)
_CLAIM_WORDS_RE: Final = re.compile(r"\bcertif(?:ied|ies|y|icate|ication)\b|\bguarantee(?:d|s)?\b", re.IGNORECASE)
_WS_RE: Final = re.compile(r"\s+")
_CONTROL_RE: Final = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u2028\u2029]")
_BACKTICKS_RE: Final = re.compile(r"`+")
_STATEMENT_TEMPLATE_RE: Final = re.compile(
    r"(?:INCOMPLETE \(audit [A-Z]+\): |EVIDENCE INCOMPLETE \([0-9]+ item\(s\) missing\): )?"
    r"Under (?:BoundarySpec spec_[0-9a-f]{16}|no BoundarySpec) \([A-Z_]+\), environment env_[0-9a-f]{16} "
    r"and audit profile (?:quick|standard|deep)(?: \(offline\))?: "
    r"[0-9]+ passed, [0-9]+ failed, [0-9]+ unknown, [0-9]+ inconclusive, [0-9]+ unsupported, [0-9]+ not run "
    r"properties; overall [A-Z_]+\. This is a scoped result for the tested scope only, not a proof of "
    r"correctness\."
)
"""Exactly the statements ``build.scoped_statement`` produces; anything else renders inert."""
_LINKISH_RE: Final = re.compile(r"(?i)://|www\.|@|mailto:|xmpp:")
AUDIT_PREFIX: Final = "audit: "
NOT_A_PROOF_LINE: Final = (
    "This report is a scoped claim about one audit run of one environment version; it is not a proof of "
    "correctness. Untested and unsupported scope is listed below and was not checked."
)
INCOMPLETE_BANNER: Final = (
    "INCOMPLETE AUDIT: the audit did not complete (it ended {status}). Results cover only what finished; nothing "
    "here is a PASS for checks that did not run."
)
EVIDENCE_INCOMPLETE_BANNER: Final = (
    "INCOMPLETE EVIDENCE: {count} evidence item(s) referenced by this packet were missing or failed verification "
    "when it was built (see Missing evidence). Results that depend on them cannot be re-checked from this bundle, "
    "and no scoped claim is made."
)
NOT_RUN_BANNER: Final = (
    "CHECKS NOT RUN: {count} in-scope propert{plural} did not run or {verb} unsupported ({names}); they are not PASS."
)


def neutralize_claims(text: str) -> str:
    """Withhold the words "safe", "certified" and "guaranteed" (any case or Unicode form)."""
    out = _CLAIM_WORDS_RE.sub("[term withheld]", neutralize(text))
    return out if not CLAIM_RE.search(out) else "[text withheld]"


def _flat(text: str, limit: int) -> str:
    flat = _WS_RE.sub(" ", _CONTROL_RE.sub(" ", text)).strip()
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


def inert(text: str | None, limit: int = 500) -> str:
    """``text`` as an inert Markdown code span: one line, claim-neutralized, no link, HTML or emphasis possible.

    The fence is one backtick longer than the longest backtick run in the value, and a space pads
    each side (CommonMark strips exactly one from each end), so the rendered content is exactly
    the flattened value.
    """
    value = "(none)" if text is None else (neutralize_claims(_flat(text, limit)) or "(empty)")
    longest = max((len(m) for m in _BACKTICKS_RE.findall(value)), default=0)
    fence = "`" * (longest + 1)
    return f"{fence} {value} {fence}"


untrusted = inert
"""Alias kept for callers of the first release: untrusted text renders inert."""


def code(text: str) -> str:
    """An identifier or digest, rendered inert like every packet-derived string."""
    return inert(text, 300)


def plain(text: str, limit: int = 2000) -> str:
    """The scoped statement: as plain text only when it is exactly one of Boundary's templates.

    A genuine statement (prefix, structure, identifiers and counts of ``build.scoped_statement``)
    can form no link, list, thematic break, heading or emphasis; anything else (a forged packet
    whose statement is ``- item``, ``1. item``, ``---`` or ``_em_``) renders as an inert code span.
    """
    flat = neutralize_claims(_flat(text, limit))
    if _STATEMENT_TEMPLATE_RE.fullmatch(flat) and not _LINKISH_RE.search(flat):
        return flat
    return inert(flat, limit)


def _list(items: Sequence[str], empty: str = "none") -> list[str]:
    if not items:
        return [f"- {empty}"]
    return [f"- {inert(i, 280)}" for i in items]


def evidence_missing(packet: EvidencePacket) -> list[str]:
    """Missing-evidence entries of the packet (everything but the audit's own status)."""
    return [m for m in packet.completeness.missing if not m.startswith(AUDIT_PREFIX)]


def banners(packet: EvidencePacket) -> list[str]:
    """The banners a packet must carry, in order: audit incomplete, evidence incomplete, checks not run."""
    out: list[str] = []
    if packet.audit.status.value != "COMPLETED":
        out.append(INCOMPLETE_BANNER.format(status=packet.audit.status.value))
    missing = evidence_missing(packet)
    if packet.completeness.status == "INCOMPLETE" and missing:
        out.append(EVIDENCE_INCOMPLETE_BANNER.format(count=len(missing)))
    not_run = [p.property.value for p in packet.properties if p.verdict.value in ("NOT_RUN", "UNSUPPORTED")]
    if not_run:
        many = len(not_run) != 1
        out.append(
            NOT_RUN_BANNER.format(
                count=len(not_run),
                plural="ies" if many else "y",
                verb="are" if many else "is",
                names=", ".join(not_run),
            )
        )
    return out


def incomplete(packet: EvidencePacket) -> bool:
    """True when the packet carries an INCOMPLETE banner (audit or evidence)."""
    return packet.audit.status.value != "COMPLETED" or packet.completeness.status == "INCOMPLETE"


def _properties(packet: EvidencePacket) -> list[str]:
    lines = ["| Property | Verdict | Evidence level | Requirements |", "| --- | --- | --- | --- |"]
    for p in packet.properties:
        level = p.evidence_level.value if p.evidence_level is not None else "-"
        reqs = ", ".join(inert(r, 64) for r in p.requirement_ids) or "-"
        lines.append(f"| {p.property.value} | {p.verdict.value} | {level} | {reqs} |")
    if not packet.properties:
        lines.append("| (no property in scope) | - | - | - |")
    lines += ["", "Reasons:", ""]
    lines += [f"- {p.property.value}: {inert(p.reason)}" for p in packet.properties] or ["- none"]
    return lines


def _findings(packet: EvidencePacket) -> list[str]:
    if not packet.findings:
        return ["No findings were recorded."]
    lines: list[str] = []
    for f in packet.findings:
        lines.append(f"### {code(f.finding_id)} {f.category.value} ({f.severity.value}, {f.evidence_level.value})")
        lines.append("")
        lines.append(f"- Summary (environment-derived, untrusted): {inert(f.summary, 280)}")
        lines.append(f"- Properties: {', '.join(p.value for p in f.properties)}")
        if f.requirement_id is not None:
            approved = "approved" if f.requirement_approved else "not approved"
            lines.append(f"- Requirement: {inert(f.requirement_id, 64)} ({approved})")
        if f.reproductions is not None:
            lines.append(f"- Fresh reproductions: {f.reproductions.reproduced}/{f.reproductions.attempted}")
        if f.observed_reward is not None:
            lines.append(f"- Observed target reward: {inert(f.observed_reward, 64)} (reward is not task truth)")
        if f.independent_outcome is not None:
            lines.append(f"- Independent outcome: {f.independent_outcome.value}")
        if f.witness_id is not None:
            lines.append(f"- Witness: {code(f.witness_id)}")
        if f.evidence_level.value != "CONFIRMED":
            lines.append("- Not a confirmed defect: only CONFIRMED findings are defects.")
        lines.append("")
    return lines


def _binding(packet: EvidencePacket) -> list[str]:
    s = packet.subject
    a = packet.audit
    lines = [
        f"- Environment: {code(s.environment_id)} via adapter {inert(s.adapter, 64)} {inert(s.adapter_version, 64)}"
        + (f", format {inert(s.format_version, 64)}" if s.format_version else ""),
    ]
    for cls, value in sorted(s.component_digests.items(), key=lambda kv: kv[0].value):
        lines.append(f"  - {cls.value}: {code(value)}")
    lines.append(f"- Spec: {code(s.spec_id) if s.spec_id else 'none'} ({s.spec_status.value})")
    lines.append(f"- Boundary version: {inert(s.boundary_version, 64)}")
    producer = packet.producer
    proto = f", protocol {inert(producer.protocol_version, 64)}" if producer.protocol_version else ""
    lines.append(f"- Producer: {producer.name} {inert(producer.version, 64)}{proto}")
    if s.backend is not None:
        b = s.backend
        extras = ", ".join(
            f"{k} {inert(v, 128)}" for k, v in (("version", b.version), ("runtime", b.runtime)) if v is not None
        )
        lines.append(f"- Execution backend: {inert(b.name, 128)}" + (f" ({extras})" if extras else ""))
    else:
        lines.append("- Execution backend: not recorded")
    lines.extend(f"- Image {inert(image.service, 128)}: {code(image.digest)}" for image in s.image_digests)
    if s.model is not None:
        prompt = f", prompt {code(s.model.prompt_digest)}" if s.model.prompt_digest else ""
        lines.append(f"- Model: {inert(s.model.provider, 128)} {inert(s.model.model_id, 128)}{prompt}")
    lines.append(f"- Seeds: {', '.join(str(x) for x in s.seeds) or 'none'}")
    c = a.consumption
    cost = inert(c.cost_usd, 64) if c.cost_usd else "none"
    lines.append(
        f"- Consumption: {c.executions} executions, {c.wall_time_s} s wall time, {c.model_calls} model calls, "
        f"{c.tokens} tokens, cost {cost} ({c.cost_status.value})"
    )
    lines.append(f"- Offline: {'yes' if s.offline else 'no'}")
    return lines


def render_markdown(packet: EvidencePacket) -> str:
    """The Markdown report of ``packet``; line 1 is the scoped statement. Pure and deterministic.

    Raises ``ValueError`` if, despite neutralization, the report would contain "safe",
    "certified" or "guaranteed".
    """
    lines: list[str] = [plain(packet.overall.statement), ""]
    for banner in banners(packet):
        lines += [f"> **{banner}**", ""]
    lines += [f"> {NOT_A_PROOF_LINE}", "", "# Boundary evidence report", ""]
    a = packet.audit
    lines += [
        f"- Packet: {code(packet.packet_id)} (Boundary Evidence Format v1, {inert(packet.schema_version, 64)})",
        f"- Content digest: {code(packet.integrity.content_digest)}",
        f"- Audit: {code(a.audit_id)} ({a.kind.value}, mode {a.mode.value}, status {a.status.value})",
        f"- Overall: {packet.overall.verdict.value}; "
        f"scoped claim permitted: {'yes' if packet.overall.may_claim else 'no'}",
        f"- Completeness: {packet.completeness.status}",
        f"- Built from the audit record of {packet.created_at.isoformat().replace('+00:00', 'Z')}",
        "",
    ]
    if packet.completeness.missing:
        lines += ["Missing evidence:", "", *_list(packet.completeness.missing), ""]
    lines += ["## Coverage", "", "Tested:", "", *_list(packet.coverage.tested)]
    lines += ["", "Untested:", "", *_list(packet.coverage.untested)]
    lines += ["", "Unsupported:", "", *_list(packet.coverage.unsupported)]
    lines += ["", "Not run:", "", *_list(packet.coverage.not_run), ""]
    lines += ["## Limitations", "", *_list(packet.limitations), ""]
    lines += ["## Properties", "", *_properties(packet), ""]
    lines += ["## Findings", "", *_findings(packet)]
    lines += ["## Confirmations", ""]
    if packet.confirmations:
        for c in packet.confirmations:
            reps = f" ({c.reproduced}/{c.attempted} reproduced)" if c.attempted is not None else ""
            cross = " cross-version" if c.cross_version else ""
            lines.append(f"- {code(c.confirmation_id)} for {code(c.finding_id)}: {c.outcome.value}{reps}{cross}")
    else:
        lines.append("- none")
    lines += ["", "## Witnesses", ""]
    if packet.witnesses:
        for w in packet.witnesses:
            where = f" at {code(w.path)}" if w.path else " (referenced by digest only)"
            lines.append(f"- {code(w.witness_id)} {code(w.digest)}{where}")
    else:
        lines.append("- none")
    lines += ["", "## Reproducibility binding", "", *_binding(packet), ""]
    lines += ["## Artifacts", ""]
    if packet.artifacts:
        for art in packet.artifacts:
            where = code(art.path) if art.path else "not included (digest only)"
            lines.append(f"- {inert(art.name, 128)}: {code(art.sha256)}, {art.bytes} bytes, {where}")
    else:
        lines.append("- none")
    lines += ["", "## Redaction", "", f"- Policy: {packet.redaction.policy.value}"]
    lines.append(f"- Redacted fields: {len(packet.redaction.redacted_fields)}")
    lines += _redacted(packet.redaction.redacted_fields)
    lines += [
        "",
        "## Integrity and signatures",
        "",
        "- Verify offline: `python -m ontral_boundary.evidence verify packet.json` (or the CLI's "
        "`boundary evidence verify packet.json`) checks the schema, the canonical content "
        "digest, the packet ID, every artifact digest and that this report regenerates byte-for-byte from the "
        "packet. A passing verification means the bundle is intact, not that its findings are correct.",
        f"- {PROVENANCE_NOTE}",
        "",
    ]
    report = "\n".join(lines)
    if CLAIM_RE.search(report):
        raise ValueError("the rendered report would contain a forbidden claim word")
    return report


def _redacted(fields: Iterable[str]) -> list[str]:
    return [f"  - {inert(f, 256)}" for f in list(fields)[:50]]


__all__ = [
    "AUDIT_PREFIX",
    "CLAIM_RE",
    "EVIDENCE_INCOMPLETE_BANNER",
    "INCOMPLETE_BANNER",
    "NOT_A_PROOF_LINE",
    "NOT_RUN_BANNER",
    "banners",
    "code",
    "evidence_missing",
    "incomplete",
    "inert",
    "neutralize_claims",
    "plain",
    "render_markdown",
    "untrusted",
]
