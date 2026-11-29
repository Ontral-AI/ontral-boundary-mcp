"""Static HTML report rendered from a packet (pure): no JavaScript, no links, no external resources.

The document is self-contained. Line 1 is an HTML comment carrying the scoped statement (comments
may precede the doctype without changing the parsing mode); the first visible element of the
body is the same statement, followed by the INCOMPLETE banner when the audit did not complete,
then the same sections as the Markdown report (coverage and limitations before findings).

Safety of the output, independent of the input:

* every dynamic string goes through :func:`html.escape` (quotes included) after the claim words
  "safe", "certified" and "guaranteed" are withheld, so ``<script>``, ``<img onerror=...>`` and
  ``javascript:`` text arrive as inert text;
* the renderer emits no ``href``, ``src``, ``action`` or event-handler attribute and no
  ``<script>``, ``<link>``, ``<img>``, ``<iframe>``, ``<object>`` or ``<form>`` element;
* a ``Content-Security-Policy`` meta element allows nothing except the one inline stylesheet,
  identified by its SHA-256 hash.
"""

from __future__ import annotations

import base64
import hashlib
import html
from collections.abc import Sequence
from typing import Final

from ontral_boundary.contracts.records import EvidencePacket

from .model import PROVENANCE_NOTE
from .render_md import CLAIM_RE, NOT_A_PROOF_LINE, banners, neutralize_claims

STYLE: Final = (
    "body{font-family:system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;line-height:1.45;"
    "color:#1b1b1b}"
    "table{border-collapse:collapse;width:100%}th,td{border:1px solid #bbb;padding:.3rem .5rem;text-align:left;"
    "vertical-align:top}code{font-family:ui-monospace,monospace;word-break:break-all}"
    ".statement{font-weight:600}.banner{border:2px solid #a00;background:#fee;padding:.6rem;font-weight:600}"
    ".note{border-left:4px solid #888;padding-left:.6rem}"
)
_STYLE_HASH: Final = base64.b64encode(hashlib.sha256(STYLE.encode("utf-8")).digest()).decode("ascii")
CSP: Final = f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; base-uri 'none'; form-action 'none'"


def esc(text: str | None, limit: int = 2000) -> str:
    """Escaped, claim-neutralized text (``(none)`` for ``None``)."""
    if text is None:
        return "(none)"
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    return html.escape(neutralize_claims(text), quote=True)


def _code(text: str) -> str:
    return f"<code>{esc(text, 300)}</code>"


def _ul(items: Sequence[str]) -> str:
    if not items:
        return "<ul><li>none</li></ul>"
    return "<ul>" + "".join(f"<li>{esc(i, 300)}</li>" for i in items) + "</ul>"


def _properties(packet: EvidencePacket) -> str:
    rows = ["<tr><th>Property</th><th>Verdict</th><th>Evidence level</th><th>Requirements</th><th>Reason</th></tr>"]
    for p in packet.properties:
        level = p.evidence_level.value if p.evidence_level is not None else "-"
        rows.append(
            f"<tr><td>{esc(p.property.value)}</td><td>{esc(p.verdict.value)}</td><td>{esc(level)}</td>"
            f"<td>{esc(', '.join(p.requirement_ids) or '-')}</td><td>{esc(p.reason, 600)}</td></tr>"
        )
    if not packet.properties:
        rows.append('<tr><td colspan="5">no property in scope</td></tr>')
    return "<table>" + "".join(rows) + "</table>"


def _findings(packet: EvidencePacket) -> str:
    if not packet.findings:
        return "<p>No findings were recorded.</p>"
    parts: list[str] = []
    for f in packet.findings:
        items = [
            f"<li>Summary (environment-derived, untrusted): {esc(f.summary, 300)}</li>",
            f"<li>Properties: {esc(', '.join(p.value for p in f.properties))}</li>",
        ]
        if f.requirement_id is not None:
            approved = "approved" if f.requirement_approved else "not approved"
            items.append(f"<li>Requirement: {esc(f.requirement_id)} ({approved})</li>")
        if f.reproductions is not None:
            items.append(f"<li>Fresh reproductions: {f.reproductions.reproduced}/{f.reproductions.attempted}</li>")
        if f.observed_reward is not None:
            items.append(f"<li>Observed target reward: {esc(f.observed_reward)} (reward is not task truth)</li>")
        if f.independent_outcome is not None:
            items.append(f"<li>Independent outcome: {esc(f.independent_outcome.value)}</li>")
        if f.witness_id is not None:
            items.append(f"<li>Witness: {_code(f.witness_id)}</li>")
        if f.evidence_level.value != "CONFIRMED":
            items.append("<li>Not a confirmed defect: only CONFIRMED findings are defects.</li>")
        parts.append(
            f"<h3>{_code(f.finding_id)} {esc(f.category.value)} ({esc(f.severity.value)}, "
            f"{esc(f.evidence_level.value)})</h3><ul>{''.join(items)}</ul>"
        )
    return "".join(parts)


def _binding(packet: EvidencePacket) -> str:
    s = packet.subject
    c = packet.audit.consumption
    items = [
        f"<li>Environment: {_code(s.environment_id)} via adapter {esc(s.adapter)} {esc(s.adapter_version)}"
        + (f", format {esc(s.format_version)}" if s.format_version else "")
        + "</li>"
    ]
    items += [
        f"<li>{esc(cls.value)}: {_code(value)}</li>"
        for cls, value in sorted(s.component_digests.items(), key=lambda kv: kv[0].value)
    ]
    items.append(f"<li>Spec: {_code(s.spec_id) if s.spec_id else 'none'} ({esc(s.spec_status.value)})</li>")
    items.append(f"<li>Boundary version: {esc(s.boundary_version)}</li>")
    proto = f", protocol {esc(packet.producer.protocol_version)}" if packet.producer.protocol_version else ""
    items.append(f"<li>Producer: {esc(packet.producer.name)} {esc(packet.producer.version)}{proto}</li>")
    if s.backend is not None:
        items.append(
            f"<li>Execution backend: {esc(s.backend.name)} {esc(s.backend.version or '')} "
            f"{esc(s.backend.runtime or '')}"
            "</li>"
        )
    items += [f"<li>Image {esc(i.service)}: {_code(i.digest)}</li>" for i in s.image_digests]
    if s.model is not None:
        prompt = f", prompt {_code(s.model.prompt_digest)}" if s.model.prompt_digest else ""
        items.append(f"<li>Model: {esc(s.model.provider)} {esc(s.model.model_id)}{prompt}</li>")
    items.append(f"<li>Seeds: {esc(', '.join(str(x) for x in s.seeds) or 'none')}</li>")
    items.append(
        f"<li>Consumption: {c.executions} executions, {c.wall_time_s} s wall time, {c.model_calls} model calls, "
        f"{c.tokens} tokens, cost {esc(c.cost_usd or 'none')} ({esc(c.cost_status.value)})</li>"
    )
    return "<ul>" + "".join(items) + "</ul>"


def _comment(text: str) -> str:
    # A comment may not contain "--" or end with "-"; the statement is escaped as text first.
    inert = esc(text).replace("--", "- -").rstrip("-")
    return f"<!-- {inert} -->"


def render_html(packet: EvidencePacket) -> str:
    """The static HTML report of ``packet`` (see the module docstring). Pure and deterministic.

    Raises ``ValueError`` if the output would contain "safe", "certified" or "guaranteed".
    """
    statement = packet.overall.statement
    a = packet.audit
    body: list[str] = [f'<p class="statement">{esc(statement)}</p>']
    body.extend(f'<p class="banner">{esc(banner)}</p>' for banner in banners(packet))
    body.append(f'<p class="note">{esc(NOT_A_PROOF_LINE)}</p>')
    body.append("<h1>Boundary evidence report</h1>")
    body.append(
        "<ul>"
        f"<li>Packet: {_code(packet.packet_id)} ({esc(packet.schema_version)})</li>"
        f"<li>Content digest: {_code(packet.integrity.content_digest)}</li>"
        f"<li>Audit: {_code(a.audit_id)} ({esc(a.kind.value)}, mode {esc(a.mode.value)}, "
        f"status {esc(a.status.value)})</li>"
        f"<li>Overall: {esc(packet.overall.verdict.value)}; scoped claim permitted: "
        f"{'yes' if packet.overall.may_claim else 'no'}</li>"
        f"<li>Completeness: {esc(packet.completeness.status)}</li>"
        "</ul>"
    )
    if packet.completeness.missing:
        body.append("<p>Missing evidence:</p>" + _ul(packet.completeness.missing))
    body.append("<h2>Coverage</h2>")
    for title, items in (
        ("Tested", packet.coverage.tested),
        ("Untested", packet.coverage.untested),
        ("Unsupported", packet.coverage.unsupported),
        ("Not run", packet.coverage.not_run),
    ):
        body.append(f"<h3>{title}</h3>{_ul(items)}")
    body.append("<h2>Limitations</h2>" + _ul(packet.limitations))
    body.append("<h2>Properties</h2>" + _properties(packet))
    body.append("<h2>Findings</h2>" + _findings(packet))
    confirmations = [
        f"{c.confirmation_id} for {c.finding_id}: {c.outcome.value}"
        + (f" ({c.reproduced}/{c.attempted} reproduced)" if c.attempted is not None else "")
        for c in packet.confirmations
    ]
    body.append("<h2>Confirmations</h2>" + _ul(confirmations))
    witnesses = [
        f"{w.witness_id} {w.digest}" + (f" at {w.path}" if w.path else " (referenced by digest only)")
        for w in packet.witnesses
    ]
    body.append("<h2>Witnesses</h2>" + _ul(witnesses))
    body.append("<h2>Reproducibility binding</h2>" + _binding(packet))
    artifacts = [
        f"{art.name}: {art.sha256}, {art.bytes} bytes, " + (art.path or "not included (digest only)")
        for art in packet.artifacts
    ]
    body.append("<h2>Artifacts</h2>" + _ul(artifacts))
    body.append(
        f"<h2>Redaction</h2><p>Policy {esc(packet.redaction.policy.value)}; "
        f"{len(packet.redaction.redacted_fields)} redacted fields.</p>"
        + _ul(list(packet.redaction.redacted_fields)[:50])
    )
    body.append(
        "<h2>Integrity and signatures</h2><p>Verify offline with "
        "<code>python -m ontral_boundary.evidence verify packet.json</code> (or the CLI's "
        "<code>boundary evidence verify packet.json</code>). "
        "It also checks that this report regenerates byte-for-byte from the packet. A passing verification "
        "means the bundle is intact, not that its findings are correct.</p>"
        f"<p>{esc(PROVENANCE_NOTE)}</p>"
    )
    document = "\n".join(
        [
            _comment(statement),
            "<!DOCTYPE html>",
            '<html lang="en">',
            "<head>",
            '<meta charset="utf-8">',
            f'<meta http-equiv="Content-Security-Policy" content="{CSP}">',
            '<meta name="referrer" content="no-referrer">',
            f"<title>Boundary evidence {esc(packet.packet_id)}</title>",
            f"<style>{STYLE}</style>",
            "</head>",
            "<body>",
            *body,
            "</body>",
            "</html>",
            "",
        ]
    )
    if CLAIM_RE.search(document):
        raise ValueError("the rendered report would contain a forbidden claim word")
    return document


__all__ = ["CSP", "STYLE", "esc", "render_html"]
