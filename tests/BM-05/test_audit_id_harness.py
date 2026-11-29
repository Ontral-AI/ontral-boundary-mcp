"""RV-01 finding B2-F1: the DOCKER harness mints audit IDs that BM-00's frozen ``AuditId`` accepts.

``bm05_engine.new_audit_id`` gives every DOCKER-profile engine its audit ID (``open_engine``). A receipt
validates it as ``ExecutionReceipt.audit_id``, a BM-00 ``AuditId``, whose ``AUDIT_ID_PATTERN`` requires the
first body character to be in ``[0-7]`` (a 128-bit ULID written as 26 Crockford characters). A generator that
draws all 26 characters uniformly from the 32-symbol alphabet is rejected 24 times in 32; over 4,096 draws it
passes this test with probability 0.25**4096.

A plain unit test: no ``docker`` and no ``case`` marker. It needs no engine and binds no acceptance case.
"""

from __future__ import annotations

import re

from bm05_engine import new_audit_id
from pydantic import TypeAdapter, ValidationError

from ontral_boundary.contracts.ids import AUDIT_ID_PATTERN, AuditId

DRAWS = 4096
PREFIX = "aud_"
ULID_FIRST_CHARACTERS = frozenset("01234567")


def _accepted_as_audit_id(adapter: TypeAdapter[str], value: str) -> bool:
    try:
        adapter.validate_python(value)
    except ValidationError:
        return False
    return True


def _first_body_character_in_ulid_range(value: str) -> bool:
    body = value[len(PREFIX) :] if value.startswith(PREFIX) else ""
    return body[:1] in ULID_FIRST_CHARACTERS


def test_harness_audit_ids_are_frozen_bm00_audit_ids_and_all_distinct() -> None:
    adapter: TypeAdapter[str] = TypeAdapter(AuditId)
    values = [new_audit_id() for _ in range(DRAWS)]

    off_pattern = [value for value in values if re.fullmatch(AUDIT_ID_PATTERN, value) is None]
    refused = [value for value in values if not _accepted_as_audit_id(adapter, value)]
    bad_first = [value for value in values if not _first_body_character_in_ulid_range(value)]
    assert (len(off_pattern), len(refused), len(bad_first)) == (0, 0, 0), (
        f"of {DRAWS} harness audit IDs, {len(off_pattern)} fail re.fullmatch(AUDIT_ID_PATTERN), "
        f"{len(refused)} fail TypeAdapter(AuditId) and {len(bad_first)} have a first body character "
        f"outside [0-7]; first rejected: {(off_pattern or refused or bad_first)[:1]}"
    )

    distinct = set(values)
    assert len(distinct) > 1, "the harness must not reuse one audit ID for every run"
    assert len(distinct) == DRAWS, f"{DRAWS - len(distinct)} repeated audit IDs in {DRAWS} draws"
