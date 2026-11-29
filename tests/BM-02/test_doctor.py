"""``doctor``, quarantine and the remaining repositories (specs, approvals, receipts)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.engine import HumanApproval
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.fakes import fake_approval
from ontral_boundary.contracts.records import BoundarySpec

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_doctor_reports_health_counts_and_usage(kit: Any, store: Any, write_evidence: Any) -> None:
    audit_id = kit.completed_audit(store)
    store.register_artifact(
        b"x" * 100, name="x.bin", media_type="application/octet-stream", kind="log", audit_id=audit_id
    )
    (store.layout.tmp_dir / "snap_orphan").mkdir()
    report = store.doctor()
    data = report.to_json()
    assert data["healthy"] is True
    assert data["schema_version"] == 1
    assert data["record_counts"]["audits"] == 1
    assert data["object_count"] == 1
    assert data["object_bytes"] == 100
    assert data["orphaned_snapshots"] == ["tmp/snap_orphan"]
    assert data["disk_usage"]["database"] > 0
    assert data["key_id"] == store.key_id
    json.dumps(data)
    write_evidence("doctor_healthy.json", data)


def test_quarantined_rows_are_never_returned(kit: Any, store: Any) -> None:
    audit_id = kit.completed_audit(store)
    kit.close_all()
    connection = sqlite3.connect(str(kit.dirs.state / "boundary.db"), isolation_level=None)
    sql = connection.execute("SELECT sql FROM sqlite_master WHERE name = 'audits_terminal_immutable'").fetchone()[0]
    connection.execute("DROP TRIGGER audits_terminal_immutable")
    connection.execute("UPDATE audits SET owner_pid = owner_pid + 1 WHERE id = ?", (audit_id,))
    connection.execute(sql)
    connection.close()
    store = kit.open()
    failures = store.doctor().integrity_failures
    assert [(f.table, f.reason) for f in failures] == [("audits", "MAC_MISMATCH")]
    assert store.quarantine(failures) == 1
    with pytest.raises(BoundaryError) as caught:
        store.audits.get(audit_id)
    assert "QUARANTINED" in caught.value.message
    assert [f.reason for f in store.doctor().integrity_failures] == ["QUARANTINED"]


def test_specs_and_approvals_round_trip(store: Any) -> None:
    spec = BoundarySpec.model_validate(json.loads((FIXTURES / "boundary_spec.json").read_text("utf-8")))
    spec_id = "spec_0123456789abcdef"
    store.specs.put(spec, record_id=spec_id)
    assert store.lookup(spec_id).record == spec
    with pytest.raises(BoundaryError) as bad_id:
        store.specs.put(spec, record_id="not-a-spec-id")
    assert bad_id.value.code is ErrorCode.INVALID_ARGUMENT
    approval = fake_approval().model_copy(update={"spec_id": spec_id})
    store.approvals.put(approval, record_id="apr_1")
    assert store.approvals.query(spec_id=spec_id) == [approval]
    assert isinstance(store.approvals.get("apr_1"), HumanApproval)
    with pytest.raises(BoundaryError) as missing:
        store.approvals.get("apr_2")
    assert missing.value.code is ErrorCode.NOT_FOUND
    with pytest.raises(ValueError, match="explicit record_id"):
        store.approvals.put(approval)


def test_findings_lookup_and_query_by_audit(kit: Any, store: Any) -> None:
    audit_id = kit.completed_audit(store)
    finding = kit.finding()
    store.findings.record(finding, audit_id=audit_id)
    assert store.lookup(finding.finding_id).kind == "finding"
    assert store.findings.query(audit_id=audit_id) == [finding]
    with pytest.raises(BoundaryError) as moved:
        store.findings.record(finding, audit_id=kit.completed_audit(store))
    assert moved.value.code is ErrorCode.CONFLICT
