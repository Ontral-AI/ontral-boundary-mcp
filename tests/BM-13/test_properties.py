"""Property tests: assembly is deterministic and reports never carry a claim word, for arbitrary finding text.

Cases: EVIDENCE-CANON-001 (determinism), EVIDENCE-MD-001 and EVIDENCE-HTML-001 (renderings).
"""

from __future__ import annotations

import json
import re

import pytest
from bm13_lab import synthetic_inputs
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from ontral_boundary.contracts._base import contains_safe_word
from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.evidence.build import assemble
from ontral_boundary.evidence.model import BuildOptions
from ontral_boundary.evidence.render_html import render_html
from ontral_boundary.evidence.render_md import CLAIM_RE, render_markdown

OPTIONS = BuildOptions(producer_version="0.1.0")
TEXT = st.text(alphabet=st.characters(codec="utf-8"), max_size=120) | st.sampled_from(
    ["safe", "SAFE now", "certified!", "guaranteed.", "<script>x</script>", "[a](javascript:b)", "`code`", "a|b"]
)
PROFILE = settings(max_examples=30, deadline=None, suppress_health_check=[HealthCheck.too_slow])


@pytest.mark.case("EVIDENCE-CANON-001")
@PROFILE
@given(extra=TEXT)
def test_assembly_is_deterministic_and_canonical_for_any_finding_text(extra: str) -> None:
    first = assemble(synthetic_inputs(summary_extra=extra).inputs, OPTIONS)
    second = assemble(synthetic_inputs(summary_extra=extra).inputs, OPTIONS)
    assert first.packet_bytes == second.packet_bytes
    assert canonical_json(json.loads(first.packet_bytes)) == first.packet_bytes


@pytest.mark.case("EVIDENCE-MD-001")
@PROFILE
@given(extra=TEXT)
def test_reports_never_contain_a_claim_word(extra: str) -> None:
    packet = assemble(synthetic_inputs(summary_extra=extra).inputs, OPTIONS).packet
    md = render_markdown(packet)
    html = render_html(packet)
    for report in (md, html):
        assert not CLAIM_RE.search(report)
        assert not contains_safe_word(report)
    assert md.split("\n")[0] == packet.overall.statement


@pytest.mark.case("EVIDENCE-HTML-001")
@PROFILE
@given(extra=TEXT)
def test_html_never_contains_markup_from_finding_text(extra: str) -> None:
    html = render_html(assemble(synthetic_inputs(summary_extra=extra).inputs, OPTIONS).packet)
    assert "<script" not in html.lower()
    assert not re.search(r"\s(href|src|on[a-z]+)\s*=", html, re.IGNORECASE)
