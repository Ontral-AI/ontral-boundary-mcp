"""Stored receipt rows across BM-00's receipt schema revision 1.1 (OCR-BM05-2, RV-01 R11.1).

The receipts table keeps the family row tag ``boundary.receipt.v1``. A receipt written before
revision 1.1 (no ``collection_partial``) must read back byte for byte as "collection outcome
unknown"; a revision 1.1 receipt must round-trip its explicit marker; and an edit of the stored
body or of the row tag, including adding, flipping or removing the marker, must be refused by
the row MAC.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.canonical import canonical_json, digest
from ontral_boundary.contracts.records import ExecutionReceipt
from ontral_boundary.store.db import RecordIntegrityError

FIXTURES = Path(__file__).resolve().parent / "fixtures"
LEGACY: dict[str, Any] = json.loads((FIXTURES / "execution_receipt.json").read_text(encoding="utf-8"))
# canonical digest of this fixture, computed with the pre-revision model at a17dcc7
LEGACY_DIGEST = "sha256:af2040031668aa0cdb0a48116bf4901e60e62330d5fbcd28ed30b7b4e034c004"
FAMILY_TAG = "boundary.receipt.v1"


def _raw(state: Path) -> sqlite3.Connection:
    return sqlite3.connect(str(state / "boundary.db"), isolation_level=None)


def _row(state: Path, run_id: str) -> tuple[str, str]:
    connection = _raw(state)
    try:
        tag, body = connection.execute(
            "SELECT schema_version, record_json FROM receipts WHERE id = ?", (run_id,)
        ).fetchone()
    finally:
        connection.close()
    return str(tag), str(body)


def _edit(state: Path, run_id: str, *, body: str | None = None, tag: str | None = None) -> None:
    """What an attacker with file access does (the receipts table has no immutability trigger)."""
    connection = _raw(state)
    try:
        if body is not None:
            connection.execute("UPDATE receipts SET record_json = ? WHERE id = ?", (body, run_id))
        if tag is not None:
            connection.execute("UPDATE receipts SET schema_version = ? WHERE id = ?", (tag, run_id))
    finally:
        connection.close()


def _receipt(partial: bool | None, suffix: str = "") -> ExecutionReceipt:
    doc = dict(LEGACY, run_id=LEGACY["run_id"] + suffix)
    if partial is not None:
        doc["collection_partial"] = partial
    return ExecutionReceipt.model_validate(doc)


def test_a_receipt_written_before_revision_1_1_reads_back_unchanged(kit: Any, store: Any) -> None:
    assert "collection_partial" not in LEGACY
    receipt = _receipt(None)
    store.receipts.put(receipt)
    tag, body = _row(kit.dirs.state, receipt.run_id)
    assert tag == FAMILY_TAG
    assert body.encode("utf-8") == canonical_json(LEGACY), "the stored bytes are the pre-revision bytes"
    assert digest(json.loads(body)) == LEGACY_DIGEST
    back = store.receipts.get(receipt.run_id)
    assert back == receipt
    assert back.collection_partial is None, "absent means unknown, never complete"


@pytest.mark.parametrize("partial", [True, False])
def test_a_revision_1_1_receipt_round_trips_its_marker(kit: Any, store: Any, partial: bool) -> None:
    receipt = _receipt(partial, "_r")
    store.receipts.put(receipt)
    store.receipts.put(receipt)  # identical bytes: no-op
    tag, body = _row(kit.dirs.state, receipt.run_id)
    assert tag == FAMILY_TAG, "revision 1.1 bodies are stored under the family tag"
    assert json.loads(body)["collection_partial"] is partial
    back = store.receipts.get(receipt.run_id)
    assert back == receipt
    assert back.collection_partial is partial


@pytest.mark.parametrize(
    ("start", "edit"),
    [
        (True, "flip"),
        (False, "flip"),
        (True, "remove"),
        (None, "add"),
        (True, "tag"),
        (None, "tag"),
    ],
    ids=["true-to-false", "false-to-true", "remove-marker", "add-marker-to-legacy", "retag", "retag-legacy"],
)
def test_an_edited_receipt_row_is_refused(kit: Any, store: Any, start: bool | None, edit: str) -> None:
    receipt = _receipt(start, "_t")
    store.receipts.put(receipt)
    _, body = _row(kit.dirs.state, receipt.run_id)
    data = json.loads(body)
    if edit == "flip":
        data["collection_partial"] = not data["collection_partial"]
        _edit(kit.dirs.state, receipt.run_id, body=canonical_json(data).decode("utf-8"))
    elif edit == "remove":
        del data["collection_partial"]
        _edit(kit.dirs.state, receipt.run_id, body=canonical_json(data).decode("utf-8"))
    elif edit == "add":
        data["collection_partial"] = False
        _edit(kit.dirs.state, receipt.run_id, body=canonical_json(data).decode("utf-8"))
    else:
        _edit(kit.dirs.state, receipt.run_id, tag="boundary.receipt.v1.1")
    with pytest.raises(RecordIntegrityError):
        store.receipts.get(receipt.run_id)
