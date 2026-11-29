"""SPEC-VALIDATE-001, SPEC-INVALID-001 (references and topology) and SPEC-ORACLE-001."""

from __future__ import annotations

import json
from typing import Any

import pytest

from ontral_boundary.contracts.enums import SpecStatus


def _codes(result: Any) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for issue in result.issues:
        found.setdefault(issue.code, []).append(issue.location)
    return found


@pytest.mark.case("SPEC-VALIDATE-001")
def test_lab_spec_validates_as_draft_with_full_coverage(lab: Any, write_evidence: Any) -> None:
    manifest = lab.manifest()
    loaded = lab.service.load()
    result = lab.service.validate(loaded, manifest)
    assert result.status is SpecStatus.DRAFT
    assert [i for i in result.issues if i.severity == "ERROR"] == []
    coverage = {c.requirement_id: c.status for c in result.oracle_coverage}
    assert coverage == {"R1": "AVAILABLE", "R3": "AVAILABLE", "R2": "AVAILABLE"}
    assert result.approval is None
    assert result.next_actions[0].tool == "boundary_spec_approve"
    again = lab.service.validate(lab.service.load(), manifest)
    assert again.spec_id == result.spec_id
    assert again.model_dump(mode="json") == result.model_dump(mode="json")
    write_evidence("spec_validate_001.json", result.model_dump(mode="json"))


@pytest.mark.case("SPEC-VALIDATE-001")
def test_spec_id_is_stable_across_service_instances(lab: Any) -> None:
    from ontral_boundary.spec.service import SpecService

    first = lab.service.load().spec_id
    other = SpecService(lab.store, lab.service._files, clock=lab.clock)
    assert other.load().spec_id == first


@pytest.mark.case("SPEC-INVALID-001")
def test_missing_oracle_file_is_an_error_at_its_location(lab: Any, write_evidence: Any) -> None:
    (lab.root / "boundary" / "oracles" / "check_inventory.py").unlink()
    result = lab.service.validate(lab.service.load(), lab.manifest())
    assert result.status is SpecStatus.INVALID
    assert _codes(result)["REF-MISSING"] == ["requirements[1].oracle.path"]
    coverage = {c.requirement_id: c.status for c in result.oracle_coverage}
    assert coverage["R3"] == "UNSUPPORTED"
    assert lab.service.status(result.spec_id, lab.manifest()) is SpecStatus.INVALID
    write_evidence("spec_invalid_001_missing_oracle.json", result.model_dump(mode="json"))


@pytest.mark.case("SPEC-INVALID-001")
def test_destination_naming_an_absent_service_is_an_error(lab: Any, write_evidence: Any) -> None:
    text = lab.spec_text().replace(
        'egress = "deny"\nallowed_destinations = []',
        'egress = "declared"\nallowed_destinations = ["service:payments:8080"]',
    )
    lab.write("boundary.spec.toml", text)
    result = lab.service.validate(lab.service.load(), lab.manifest())
    assert result.status is SpecStatus.INVALID
    assert _codes(result)["NET-DEST-UNKNOWN"] == ["network.allowed_destinations[0]"]
    ok = text.replace("service:payments:8080", "service:main:8080")
    lab.write("boundary.spec.toml", ok)
    assert lab.service.validate(lab.service.load(), lab.manifest()).status is SpecStatus.DRAFT
    write_evidence("spec_invalid_001_network.json", result.model_dump(mode="json"))


def test_deny_with_destinations_and_unknown_topology(lab: Any) -> None:
    text = lab.spec_text().replace("allowed_destinations = []", 'allowed_destinations = ["service:main:8080"]')
    lab.write("boundary.spec.toml", text)
    result = lab.service.validate(lab.service.load(), lab.manifest())
    assert "NET-DENY-WITH-DESTINATIONS" in _codes(result)
    declared = text.replace('egress = "deny"', 'egress = "declared"')
    lab.write("boundary.spec.toml", declared)
    unknown = lab.service.validate(lab.service.load(), lab.manifest(services=()))
    assert unknown.status is SpecStatus.DRAFT
    assert _codes(unknown)["NET-TOPOLOGY-UNKNOWN"] == ["network.allowed_destinations[0]"]


def test_missing_hidden_path_is_a_warning(lab: Any) -> None:
    (lab.root / "environment" / "fixtures" / "expected_inventory.json").unlink()
    result = lab.service.validate(lab.service.load(), lab.manifest())
    assert result.status is SpecStatus.DRAFT
    assert _codes(result)["HIDDEN-PATH-MISSING"] == ["isolation.hidden_paths[0]"]


@pytest.mark.case("SPEC-ORACLE-001")
def test_requirement_without_oracle_is_no_independent_oracle(lab: Any, write_evidence: Any) -> None:
    text = lab.spec_text().replace(
        'oracle = { type = "state_invariant", path = "boundary/oracles/check_inventory.py", timeout_s = 60 }\n', ""
    )
    lab.write("boundary.spec.toml", text)
    loaded = lab.service.load()
    assert loaded.spec.requirements[1].id == "R3"
    assert loaded.spec.requirements[1].oracle is None
    result = lab.service.validate(loaded, lab.manifest())
    coverage = {c.requirement_id: (c.status, c.oracle) for c in result.oracle_coverage}
    assert coverage["R3"] == ("NO_INDEPENDENT_ORACLE", None), "nothing synthesizes an oracle"
    assert coverage["R1"][0] == "AVAILABLE"
    warning = [i for i in result.issues if i.code == "ORACLE-MISSING"]
    assert [(i.severity, i.location) for i in warning] == [("WARNING", "requirements[1]")]
    assert [i for i in result.issues if i.severity == "ERROR"] == []
    assert result.status is SpecStatus.DRAFT
    assert "check_inventory" not in json.dumps(result.model_dump(mode="json"))
    write_evidence(
        "spec_oracle_001.json",
        {
            "coverage": [c.model_dump(mode="json") for c in result.oracle_coverage],
            "issues": [i.model_dump(mode="json") for i in result.issues],
        },
    )


def test_unusable_oracles_are_errors(lab: Any) -> None:
    text = lab.spec_text().replace(', path = "boundary/oracles/check_reservation.py"', "")
    lab.write("boundary.spec.toml", text)
    result = lab.service.validate(lab.service.load(), lab.manifest())
    assert _codes(result)["ORACLE-PATH-REQUIRED"] == ["requirements[0].oracle"]
    reference = text.replace('type = "state_invariant"', 'type = "reference_output"')
    lab.write("boundary.spec.toml", reference)
    second = lab.service.validate(lab.service.load(), lab.manifest())
    assert "ORACLE-EXPECTS-REQUIRED" in _codes(second)
