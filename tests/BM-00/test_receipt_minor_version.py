"""OCR-BM05-2: schema revision 1.1 of ``boundary.receipt.v1`` adds ``collection_partial``.

The additive-version rule (docs/modules/BM-00.md) allows an optional field under a minor
revision of the schema document; the wire version stays ``boundary.receipt.v1`` (as for
evidence packets). These tests pin what that must mean: a receipt without the field keeps its
canonical bytes and digest and reads as "collection outcome unknown"; when present the field is
a strict boolean; the model and the committed JSON Schema accept and refuse the same documents.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from ontral_boundary.contracts.canonical import canonical_json, digest
from ontral_boundary.contracts.records import RECEIPT_SCHEMA_REVISION, ExecutionReceipt

REPO = Path(__file__).resolve().parents[2]
# The two committed pre-revision receipts in the repository (today byte-identical; both are pinned
# so a change to either is caught). Stored-row compatibility is tested by BM-02 (tests/BM-02/test_receipt_rows.py).
LEGACY_FILES = (
    Path(__file__).resolve().parent / "examples" / "records" / "execution_receipt.json",
    REPO / "tests" / "BM-02" / "fixtures" / "execution_receipt.json",
)
# Fixed ids: an id containing "examples/" would trip BM-17's root-collection guard.
LEGACY_IDS = ("bm00-record-example", "bm02-fixture")
# canonical digest of the example receipt, computed with the pre-revision model at a17dcc7; a
# receipt without collection_partial must keep it exactly.
LEGACY_DIGEST = "sha256:af2040031668aa0cdb0a48116bf4901e60e62330d5fbcd28ed30b7b4e034c004"
SCHEMA = json.loads((REPO / "schemas" / "execution_receipt.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
ABSENT = object()


def _legacy() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(LEGACY_FILES[0].read_text(encoding="utf-8"))
    return data


def _variant(value: Any = ABSENT, version: str = "boundary.receipt.v1") -> dict[str, Any]:
    doc = copy.deepcopy(_legacy())
    doc["schema_version"] = version
    if value is not ABSENT:
        doc["collection_partial"] = value
    return doc


def _model_accepts(doc: dict[str, Any]) -> bool:
    try:
        ExecutionReceipt.model_validate(doc)
    except ValidationError:
        return False
    return True


@pytest.mark.parametrize("path", LEGACY_FILES, ids=LEGACY_IDS)
def test_a_receipt_without_the_field_keeps_its_bytes_and_digest(path: Path) -> None:
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["schema_version"] == "boundary.receipt.v1"
    assert "collection_partial" not in raw
    receipt = ExecutionReceipt.model_validate(raw)
    assert canonical_json(receipt) == canonical_json(raw), "re-serializing a legacy receipt changes nothing"
    assert digest(receipt) == digest(raw) == LEGACY_DIGEST
    assert "collection_partial" not in receipt.model_dump(mode="json")
    assert "collection_partial" not in receipt.model_dump_json()
    assert ExecutionReceipt.model_validate_json(canonical_json(receipt)) == receipt
    assert VALIDATOR.is_valid(raw)


def test_an_absent_field_reads_as_collection_outcome_unknown() -> None:
    receipt = ExecutionReceipt.model_validate(_legacy())
    assert receipt.collection_partial is None, "missing legacy value means unknown, never complete"


@pytest.mark.parametrize("partial", [True, False])
def test_a_present_field_is_kept_in_the_canonical_bytes(partial: bool) -> None:
    receipt = ExecutionReceipt.model_validate(_variant(partial))
    assert receipt.schema_version == "boundary.receipt.v1", "the wire version does not move"
    assert receipt.collection_partial is partial
    body = canonical_json(receipt)
    assert json.loads(body)["collection_partial"] is partial
    assert ExecutionReceipt.model_validate_json(body).collection_partial is partial
    assert digest(receipt) != LEGACY_DIGEST
    assert VALIDATOR.is_valid(_variant(partial))


@pytest.mark.parametrize(
    ("value", "version", "why"),
    [
        (None, "boundary.receipt.v1", "present means a boolean: null is refused (omit the field for unknown)"),
        ("true", "boundary.receipt.v1", "a string is not a boolean"),
        ("false", "boundary.receipt.v1", "a string is not a boolean"),
        (1, "boundary.receipt.v1", "a number is not a boolean"),
        (0, "boundary.receipt.v1", "a number is not a boolean"),
        (True, "boundary.receipt.v1.1", "there is no boundary.receipt.v1.1 wire version"),
        (ABSENT, "boundary.receipt.v1.1", "there is no boundary.receipt.v1.1 wire version"),
        (True, "boundary.receipt.v2", "unknown major versions are refused"),
    ],
)
def test_the_model_and_the_schema_refuse_the_same_documents(value: Any, version: str, why: str) -> None:
    doc = _variant(value, version)
    assert not _model_accepts(doc), why
    assert not VALIDATOR.is_valid(doc), why


def test_the_model_and_the_schema_agree_on_every_version_and_value() -> None:
    for version in ("boundary.receipt.v1", "boundary.receipt.v1.1", "boundary.receipt.v2"):
        for value in (ABSENT, None, True, False, "true", 1):
            doc = _variant(value, version)
            assert _model_accepts(doc) == VALIDATOR.is_valid(doc), (version, value)


def test_the_schema_document_carries_the_minor_revision() -> None:
    assert RECEIPT_SCHEMA_REVISION == "1.1"
    assert SCHEMA["title"] == "ExecutionReceipt v1 (schema revision 1.1)"
    assert SCHEMA["properties"]["schema_version"] == {"const": "boundary.receipt.v1", "type": "string"}
    assert SCHEMA["properties"]["collection_partial"] == {"type": "boolean"}
    assert "collection_partial" not in SCHEMA["required"], "optional: absent means unknown"
    assert SCHEMA["additionalProperties"] is False
