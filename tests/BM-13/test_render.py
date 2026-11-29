"""Reports: the scoped statement first, never "safe"/"certified"/"guaranteed", static escaped HTML.

Cases: EVIDENCE-MD-001, EVIDENCE-HTML-001.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser

import pytest
from bm13_lab import HOSTILE, SYN_ENV, SYN_SPEC, prop, synthetic_inputs

from ontral_boundary.contracts._base import contains_safe_word
from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.enums import AuditMode, AuditStatus, OverallVerdict, Property, Verdict
from ontral_boundary.contracts.records import EvidencePacket, PropertyResult
from ontral_boundary.evidence.build import assemble
from ontral_boundary.evidence.model import ArtifactInput, BuildOptions
from ontral_boundary.evidence.render_html import CSP, render_html
from ontral_boundary.evidence.render_md import render_markdown

OPTIONS = BuildOptions(producer_version="0.1.0")
SAFE_RE = re.compile(r"\bsafe\b", re.IGNORECASE)
CLAIMS_RE = re.compile(r"certified|guaranteed", re.IGNORECASE)
LONG_S_SAFE = chr(0x17F) + "afe"
FULLWIDTH_SAFE = "".join(chr(c) for c in (0xFF53, 0xFF41, 0xFF46, 0xFF45))
TRICKY = f"SAFE, {LONG_S_SAFE}, {FULLWIDTH_SAFE} and Safe."  # upper case, long s, fullwidth letters


def _all_pass() -> list[PropertyResult]:
    return [prop(p, Verdict.PASS) for p in Property]


def corpus() -> dict[str, EvidencePacket]:
    """One packet per overall verdict (plus a no-spec packet), each with hostile finding text."""
    hostile = HOSTILE + " " + TRICKY
    cases = {
        "confirmed_failures": synthetic_inputs(summary_extra=hostile),
        "no_confirmed_failures_in_tested_scope": synthetic_inputs(
            properties=_all_pass(), with_findings=False, may_claim=True
        ),
        "with_unknowns": synthetic_inputs(
            properties=[prop(Property.TASK_SOLVABILITY, Verdict.PASS), prop(Property.DETERMINISM, Verdict.UNKNOWN)],
            with_findings=False,
        ),
        "incomplete": synthetic_inputs(status=AuditStatus.CANCELLED, summary_extra=hostile),
        "quick_no_spec": synthetic_inputs(
            mode=AuditMode.QUICK,
            properties=[prop(Property.HIDDEN_STATE_SEPARATION, Verdict.NOT_RUN)],
            with_findings=False,
            spec=False,
        ),
    }
    return {name: assemble(case.inputs, OPTIONS).packet for name, case in cases.items()}


@pytest.mark.case("EVIDENCE-MD-001")
def test_corpus_covers_every_overall_verdict() -> None:
    verdicts = {p.overall.verdict for p in corpus().values()}
    assert verdicts == set(OverallVerdict)


@pytest.mark.case("EVIDENCE-MD-001")
@pytest.mark.parametrize("name", list(corpus()))
def test_markdown_leads_with_the_scoped_statement_and_never_claims(name: str) -> None:
    packet = corpus()[name]
    md = render_markdown(packet)
    first = md.split("\n")[0]
    assert first.endswith("not a proof of correctness.")
    assert SYN_ENV in first
    assert (SYN_SPEC in first) if packet.spec.spec_id else ("no BoundarySpec" in first)
    assert f"audit profile {packet.audit.mode.value}" in first
    assert first == packet.overall.statement  # the statement template needs no escaping
    for report in (md, render_html(packet)):
        assert not SAFE_RE.search(report)
        assert not CLAIMS_RE.search(report)
        assert not contains_safe_word(report)
    assert "## Limitations" in md
    assert "Untested:" in md
    assert "Unsupported:" in md
    assert "Not run:" in md


@pytest.mark.case("EVIDENCE-MD-001")
def test_hostile_text_cannot_inject_markdown() -> None:
    md = render_markdown(corpus()["confirmed_failures"])
    summaries = [line for line in md.split("\n") if line.startswith("- Summary (environment-derived, untrusted): ")]
    assert summaries
    hostile = next(s for s in summaries if "script" in s)
    body = hostile.removeprefix("- Summary (environment-derived, untrusted): ")
    # The whole untrusted value is one code span: fence, a space, the value, a space, the same fence.
    fence = body[: len(body) - len(body.lstrip("`"))]
    assert fence
    assert body.endswith(" " + fence)
    inner = body[len(fence) + 1 : -(len(fence) + 1)]
    assert "`" * len(fence) not in inner
    assert "<script>" in inner  # shown as text inside the span
    assert "[term withheld]" in inner


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, list[tuple[str, str | None]]]] = []
        self.text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, attrs))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, attrs))

    def handle_data(self, data: str) -> None:
        self.text.append(data)


def _hostile_packet() -> EvidencePacket:
    log = b"x\n"
    names = [
        "<script>alert(1)</script>.log",
        "<img src=x onerror=alert(1)>.txt",
        "javascript:alert(1)",
        "https://evil.example/x.js",
    ]
    artifacts = [
        ArtifactInput(n, "text/plain", digest_bytes(log + n.encode()), len(log) + len(n), log + n.encode())
        for n in names
    ]
    case = synthetic_inputs(summary_extra=HOSTILE + " https://evil.example/track.png", artifacts=artifacts)
    return assemble(case.inputs, OPTIONS).packet


@pytest.mark.case("EVIDENCE-HTML-001")
def test_html_is_static_and_escapes_untrusted_strings() -> None:
    html = render_html(_hostile_packet())
    parser = _Collector()
    parser.feed(html)
    parser.close()
    tags = {t for t, _ in parser.tags}
    assert not tags & {"script", "img", "iframe", "object", "embed", "link", "form", "a", "base", "svg"}
    allowed = {"lang", "charset", "http-equiv", "content", "name", "class", "colspan"}
    for tag, attrs in parser.tags:
        for key, value in attrs:
            assert key in allowed, (tag, key)
            assert not key.startswith("on")
            if value is not None and key != "content":
                assert "javascript:" not in value.lower()
                assert "//" not in value
    meta = [dict(a) for t, a in parser.tags if t == "meta" and dict(a).get("http-equiv") == "Content-Security-Policy"]
    assert meta
    assert meta[0]["content"] == CSP
    assert "default-src 'none'" in CSP
    assert "http" not in CSP
    assert "&lt;script&gt;alert(1)&lt;/script&gt;.log" in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    text = "".join(parser.text)
    assert "<script>alert(1)</script>.log" in text  # shown as text, not markup
    assert not re.search(r"url\(", html)


@pytest.mark.case("EVIDENCE-HTML-001")
def test_html_first_line_and_first_element_carry_the_statement() -> None:
    packet = _hostile_packet()
    lines = render_html(packet).split("\n")
    assert lines[0].startswith("<!-- Under BoundarySpec")
    assert lines[0].endswith("-->")
    assert lines[1] == "<!DOCTYPE html>"
    body = lines.index("<body>")
    assert lines[body + 1] == f'<p class="statement">{packet.overall.statement}</p>'
    assert not SAFE_RE.search("\n".join(lines))
