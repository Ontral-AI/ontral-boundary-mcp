"""REL-SECURITY-001: SECURITY.md and THREAT_MODEL.md cover every threat; the SDK advisory assessment holds.

This test checks the traceability table (every threat has a mitigation, a residual risk and at
least one UNIT or FIXTURE case that exists in the DAG and has tests). Running the cited cases is
part of the release run recorded in docs/modules/BM-18.md; this file does not re-run them.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest
from bm18_advisories import ASSESSMENT, blockers, in_range, locked_version

REPO = Path(__file__).resolve().parents[2]
THREATS = (
    "Malicious environment files",
    "Injection",
    "Path escape",
    "Poisoned config",
    "Malicious grader",
    "Untrusted code",
    "Huge inputs",
    "Resource exhaustion",
    "Command injection",
    "Stale evidence",
    "Tampering",
    "Confused deputy",
    "Malicious host",
    "Remote multi-user",
)
CASE_ID = re.compile(r"\b[A-Z]+(?:-[A-Z]+)*-\d{3}\b")


def dag_cases() -> set[str]:
    dag = json.loads((REPO / "orchestration" / "dag.json").read_text(encoding="utf-8"))
    return {c for m in dag["modules"] for c in m["case_ids"]}


def catalog_profiles() -> dict[str, str]:
    catalog = json.loads((REPO / "docs" / "pack" / "validation" / "gate_catalog.json").read_text(encoding="utf-8"))
    return {case: str(entry.get("profile")) for case, entry in catalog["cases"].items()}


def bound_cases() -> set[str]:
    found: set[str] = set()
    for path in (REPO / "tests").rglob("test_*.py"):
        found.update(re.findall(r'case\("([A-Z0-9-]+)"\)', path.read_text(encoding="utf-8")))
    return found


def threat_rows(text: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 5 and cells[0].isdigit():
            rows.append(dict(zip(("n", "threat", "mitigation", "residual", "cases"), cells, strict=True)))
    return rows


def traceability_problems(text: str) -> list[str]:
    rows = threat_rows(text)
    problems: list[str] = []
    names = tuple(r["threat"] for r in rows)
    if names != THREATS:
        problems.append(f"threat rows are {list(names)}, expected {list(THREATS)}")
    known, profiles, bound = dag_cases(), catalog_profiles(), bound_cases()
    for row in rows:
        if len(row["mitigation"]) < 20 or len(row["residual"]) < 10:
            problems.append(f"{row['threat']}: mitigation or residual risk missing")
        cited = CASE_ID.findall(row["cases"])
        runnable = [c for c in cited if profiles.get(c) in ("UNIT", "FIXTURE")]
        problems += [f"{row['threat']}: {c} is not a DAG case" for c in cited if c not in known]
        problems += [f"{row['threat']}: {c} has no tests" for c in cited if c not in bound]
        if not runnable:
            problems.append(f"{row['threat']}: no UNIT or FIXTURE case cited")
    return problems


@pytest.mark.case("REL-SECURITY-001")
def test_threat_model_traces_every_threat_to_a_case() -> None:
    text = (REPO / "docs" / "THREAT_MODEL.md").read_text(encoding="utf-8")
    assert traceability_problems(text) == []


@pytest.mark.case("REL-SECURITY-001")
def test_a_threat_without_a_case_is_reported() -> None:
    text = (REPO / "docs" / "THREAT_MODEL.md").read_text(encoding="utf-8")
    broken = re.sub(r"(\| 9 \| Command injection \|.*\|) [^|]+ \|$", r"\1 none |", text, flags=re.MULTILINE)
    assert broken != text
    assert any("Command injection: no UNIT or FIXTURE case" in p for p in traceability_problems(broken))


@pytest.mark.case("REL-SECURITY-001")
def test_security_policy_states_scope_and_the_1x_support_line() -> None:
    text = (REPO / "SECURITY.md").read_text(encoding="utf-8")
    for heading in ("## Reporting a vulnerability", "## Supported versions", "## In scope", "## Out of scope"):
        assert heading in text
    assert "1.x" in text
    assert "during 0.x" not in text
    assert "Defects Boundary finds in someone's environment" in text


@pytest.mark.case("REL-SECURITY-001")
def test_the_assessment_covers_the_locked_mcp_version_with_no_applicable_advisory() -> None:
    assessment: dict[str, Any] = json.loads(ASSESSMENT.read_text(encoding="utf-8"))
    resolved = locked_version(REPO / "uv.lock")
    assert blockers(assessment, resolved) == []
    assert assessment["enabled_features"]["streamable_http_server"] is True  # remote mode ships: applicable
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    for advisory in assessment["advisories"]:
        assert advisory["id"] in changelog, f"{advisory['id']} missing from the release notes"
    assert f"mcp {resolved}" in changelog


@pytest.mark.case("REL-SECURITY-001")
def test_every_published_advisory_is_assessed_with_reasons_and_cases() -> None:
    assessment: dict[str, Any] = json.loads(ASSESSMENT.read_text(encoding="utf-8"))
    by_id = {a["id"]: a for a in assessment["advisories"]}
    missing = sorted(set(assessment["published_ids"]) - set(by_id))
    assert missing == [], f"published advisories without an assessment: {missing}"
    assert len(assessment["published_ids"]) >= 11
    known, bound = dag_cases(), bound_cases()
    for advisory in assessment["advisories"]:
        assert advisory["severity"], advisory["id"]
        assert advisory["affected"], advisory["id"]
        assert not in_range(assessment["resolved_version"], advisory["affected"]), advisory["id"]
        assert len(advisory["assessment"]) >= 40, f"{advisory['id']}: the exposure reason is missing"
        assert advisory["feature"] in assessment["enabled_features"], advisory["id"]
        for case in advisory["covering_cases"]:
            assert case in known, f"{advisory['id']}: {case} is not a DAG case"
            assert case in bound, f"{advisory['id']}: {case} has no tests"
        assert set(advisory["surfaces"]) == {"local_stdio", "remote_http"}, advisory["id"]
        assert advisory["remediation"], advisory["id"]
        if advisory["id"] in assessment["published_ids"]:
            assert str(advisory["cve"]).startswith("CVE-"), advisory["id"]
    locked = locked_version(REPO / "uv.lock")
    assert assessment["locked_version"]["version"] == locked
    assert assessment["installed_version"]["version"] == locked
    assert assessment["package_identity"]["name"] == "mcp"
    enabled = assessment["enabled_features"]
    for feature in ("streamable_http_server", "server_bearer_auth", "http_session_principal"):
        assert enabled[feature] is True, f"remote mode ships: {feature} must be assessed as enabled"


@pytest.mark.case("REL-SECURITY-001")
def test_an_applicable_advisory_blocks_the_release() -> None:
    assessment: dict[str, Any] = json.loads(ASSESSMENT.read_text(encoding="utf-8"))
    widened = copy.deepcopy(assessment)
    by_id = {a["id"]: a for a in widened["advisories"]}
    by_id["GHSA-w4fh-qvv9-3v23"]["affected"].append({"introduced": "2.3.0", "fixed": "2.3.1"})
    assert any("GHSA-w4fh-qvv9-3v23" in p for p in blockers(widened, "2.3.0"))
    # control: an in-range advisory for a feature Boundary does not have is assessed, not blocking
    by_id["GHSA-qx49-fqc8-xw99"]["affected"].append({"introduced": "2.3.0", "fixed": "2.3.1"})
    assert not any("GHSA-qx49-fqc8-xw99" in p for p in blockers(widened, "2.3.0"))
    assert blockers(assessment, "2.2.9") != []  # a different lock version is not covered
    assert any("not assessed" in p for p in blockers(assessment, "2.3.0", {"GHSA-xxxx-yyyy-zzzz"}))


def test_in_range_is_half_open() -> None:
    ranges = [{"introduced": "2.0.0", "fixed": "2.2.0"}]
    assert in_range("2.1.1", ranges)
    assert not in_range("2.2.0", ranges)
    assert not in_range("1.9.9", ranges)
    assert in_range("2.0.0", [{"introduced": "2.0.0a1", "fixed": "2.2.0"}])
    assert in_range("2.0.0b2", [{"introduced": "2.0.0a1", "fixed": "2.2.0"}])
    assert not in_range("2.0.0", [{"introduced": "2.0.0a1", "fixed": "2.0.0b1"}])
    assert in_range("1.27.1", [{"introduced": "0", "last_affected": "1.27.1"}])
    assert not in_range("1.27.2", [{"introduced": "0", "last_affected": "1.27.1"}])
