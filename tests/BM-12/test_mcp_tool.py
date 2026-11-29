"""MCP-TOOL-DIFF-001: the ``boundary_diff`` result validates against the served output schema and stays concise.

The served, generated ``schemas/tools/boundary_diff.output.schema.json`` is the wire authority (P4 §6).
The full diff is served at the pack's resource template ``boundary://diff/{diff_id}``
(docs/pack/mcp/resources.json), which BM-14 serves from the store; this test reads it back through
BM-02's public ``Store.lookup`` (BM-14 itself is not imported).

The 5,000-file target is a *stored* environment version: the inspected v18 identity plus 5,000
data-file rows (``environment/data/rows_NNNNN.csv``, digests of their stated contents), written
through BM-02's public repositories, which re-derive ``environment_id`` from the rows. Inspecting
5,000 freshly written files costs about 40 s on this machine (BM-01 opens each file; the time is
in ``nt.open``), so a second test proves the same caps on a genuinely inspected 250-file tree.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

import pytest
from bm12_lab import AUDIT_V18, REPO, Lab, decisions, reasons, schema
from jsonschema import Draft202012Validator

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.engine import DiffBaseRef, DiffRequest, to_tool_payload
from ontral_boundary.contracts.enums import CheckFamily, ComponentClass
from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.contracts.ids import DIFF_ID_PATTERN, IdentityFile, derive_component_digests, derive_environment_id
from ontral_boundary.contracts.records import BoundaryDiff, ComponentDigest, DiffResult
from ontral_boundary.diff.service import MAX_INLINE_PATHS, RESOURCE_PREFIX
from ontral_boundary.store.models import IdentityRecord

EvidenceWriter = Callable[[str, Any], None]
OUTPUT = Draft202012Validator(schema("tools/boundary_diff.output.schema.json"))
DATA_FILES = 5_000
RESULT_SIZE_LIMIT = 128 * 1024
"""A concise result: the 200-entry caps keep it far below this, whatever the change count."""


def _diff_template() -> str:
    catalog = json.loads((REPO / "docs" / "pack" / "mcp" / "resources.json").read_text(encoding="utf-8"))
    template: str = next(t["uriTemplate"] for t in catalog["resourceTemplates"] if t["name"] == "diff")
    return template


def _stored_target_with_data_rows(lab: Lab, count: int) -> str:
    """Store the v18 identity plus ``count`` data rows as a new environment version; return its ID."""
    manifest, identity = lab.inspect(lab.copy("lab-v18", "v18-for-target"))
    files = [IdentityFile(p, c, s, n) for p, c, s, n in identity.files]
    for i in range(count):
        content = f"id,value\n{i},{i * 7}\n".encode()
        files.append(
            IdentityFile(
                f"environment/data/rows_{i:05d}.csv", ComponentClass.RUNTIME_IMAGE, digest_bytes(content), len(content)
            )
        )
    env_id = derive_environment_id(files, identity.adapter, identity.adapter_format_version)
    digests = derive_component_digests(files)
    rows = sorted(((f.rel_path, f.component_class, f.sha256, f.size) for f in files), key=lambda r: r[0].encode())
    lab.store.identities.put(
        IdentityRecord(
            environment_id=env_id,
            adapter=identity.adapter,
            adapter_format_version=identity.adapter_format_version,
            files=tuple(rows),
            component_digests=digests,
        )
    )
    counts: dict[ComponentClass, int] = {}
    for f in files:
        counts[f.component_class] = counts.get(f.component_class, 0) + 1
    components = {cls: ComponentDigest(digest=d, files=counts[cls]) for cls, d in digests.items()}
    lab.store.environments.put(manifest.model_copy(update={"environment_id": env_id, "components": components}))
    return env_id


def _check(result: DiffResult, record: BoundaryDiff, expected_changed: int, evidence_items: int) -> dict[str, Any]:
    payload = to_tool_payload(result)
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    errors = sorted(e.message for e in OUTPUT.iter_errors(payload))
    assert errors == []
    assert len(record.changed) == expected_changed
    assert len(result.changed) == MAX_INLINE_PATHS == 200
    assert len(result.unclassified_changes) == MAX_INLINE_PATHS
    assert result.truncated is True
    assert result.changed == record.changed[:MAX_INLINE_PATHS]
    # Counts travel with the full record and the result's next action (DiffResult has no counts field).
    counts = f"changed paths: {expected_changed} (ADDED {expected_changed}); by class: RUNTIME_IMAGE {expected_changed}"
    assert counts in record.limitations
    get = next(a for a in result.next_actions if a.tool == "boundary_get")
    assert get.arguments == {"id": result.diff_id}
    assert f"{expected_changed} changed paths" in get.why
    template = _diff_template()
    assert template == RESOURCE_PREFIX + "{diff_id}"
    assert result.resources == (template.replace("{diff_id}", result.diff_id),)
    assert re.fullmatch(DIFF_ID_PATTERN, result.diff_id)
    # Evidence decisions are complete: every base item is decided, none is dropped by the caps.
    assert len(result.evidence) == evidence_items
    assert len(raw) < RESULT_SIZE_LIMIT
    return {
        "changed_in_full_record": len(record.changed),
        "changed_in_result": len(result.changed),
        "unclassified_in_result": len(result.unclassified_changes),
        "truncated": result.truncated,
        "result_json_bytes": len(raw),
        "full_record_json_bytes": len(json.dumps(record.model_dump(mode="json", by_alias=True)).encode()),
        "evidence_decisions": len(result.evidence),
        "schema_errors": errors,
        "resources": list(result.resources),
        "next_actions": [a.model_dump(mode="json") for a in result.next_actions],
        "counts_limitation": counts,
    }


@pytest.mark.case("MCP-TOOL-DIFF-001")
def test_diff_result_conforms_to_the_output_schema_and_caps_changed_paths(lab: Lab, evidence: EvidenceWriter) -> None:
    base = lab.copy("lab-v18", "v18")
    packet, artifacts = lab.packet(base)
    lab.store_packet(packet, artifacts)
    target = _stored_target_with_data_rows(lab, DATA_FILES)
    request = DiffRequest(base=DiffBaseRef(audit_id=AUDIT_V18), target_environment_id=target)
    result = lab.service().diff_request(request, lab.ctx())
    record = lab.store.lookup(result.diff_id).record
    assert isinstance(record, BoundaryDiff)
    measured = _check(result, record, DATA_FILES, len(packet.evidence_items))
    assert {d.evidence_id for d in result.evidence} == {i.evidence_id for i in packet.evidence_items}
    # Decisions are correct, not only complete: the data files are build-context files no rule
    # classifies, so runtime evidence is UNKNOWN for them; a stored environment-ID target supports no
    # reuse at all (A8), so the static items are UNKNOWN as well. Nothing is REUSE.
    got = decisions(result)
    for eid, decision in got.items():
        assert decision == "UNKNOWN", eid
        if not eid.startswith(("ev_oracle", "ev_spec")):
            assert "unclassified runtime input changed" in reasons(result)[eid]
    assert set(result.rerun_plan.checks) == set(CheckFamily)
    evidence("MCP-TOOL-DIFF-001.measurement.json", measured)


@pytest.mark.case("MCP-TOOL-DIFF-001")
def test_caps_hold_on_a_genuinely_inspected_tree(lab: Lab, evidence: EvidenceWriter) -> None:
    base = lab.copy("lab-v18", "v18")
    packet, artifacts = lab.packet(base)
    lab.store_packet(packet, artifacts)
    target = lab.copy("lab-v18", "v18-data")
    for i in range(250):
        lab.write(target, f"environment/data/rows_{i:05d}.csv", f"id,value\n{i},{i * 7}\n")
    request = DiffRequest(base=DiffBaseRef(audit_id=AUDIT_V18), target_path=lab.rel(target))
    result = lab.service().diff_request(request, lab.ctx())
    record = lab.store.lookup(result.diff_id).record
    assert isinstance(record, BoundaryDiff)
    evidence("MCP-TOOL-DIFF-001.inspected_250.json", _check(result, record, 250, len(packet.evidence_items)))
    got = decisions(result)  # a content-verified target: static evidence is reusable, runtime is not
    assert {got[e] for e in got if e.startswith(("ev_oracle", "ev_spec"))} == {"REUSE"}
    assert {got[e] for e in got if not e.startswith(("ev_oracle", "ev_spec"))} == {"UNKNOWN"}


@pytest.mark.case("MCP-TOOL-DIFF-001")
def test_error_payload_also_conforms_to_the_output_schema(lab: Lab) -> None:
    request = DiffRequest(base=DiffBaseRef(audit_id=AUDIT_V18), target_path="missing-dir")
    with pytest.raises(BoundaryError) as caught:
        lab.service().diff_request(request, lab.ctx())
    payload = to_tool_payload(caught.value)
    assert not list(OUTPUT.iter_errors(payload))


@pytest.mark.case("MCP-TOOL-DIFF-001")
def test_a_small_diff_is_not_truncated_and_lists_everything(lab: Lab) -> None:
    base = lab.copy("lab-v18", "v18")
    packet, artifacts = lab.packet(base)
    lab.store_packet(packet, artifacts)
    target = lab.copy("lab-v19", "v19")
    request = DiffRequest(base=DiffBaseRef(audit_id=AUDIT_V18), target_path=lab.rel(target))
    result = lab.service().diff_request(request, lab.ctx())
    assert result.truncated is False
    assert not [a for a in result.next_actions if a.tool == "boundary_get"]
    assert not list(OUTPUT.iter_errors(to_tool_payload(result)))
