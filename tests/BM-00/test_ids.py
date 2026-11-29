"""CONTRACT-IDS-001: handle IDs are unguessable and content IDs are deterministic."""

from __future__ import annotations

import itertools
import re
import secrets
import time
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import TypeAdapter, ValidationError

from ontral_boundary.contracts import ids
from ontral_boundary.contracts.canonical import digest
from ontral_boundary.contracts.enums import ComponentClass
from ontral_boundary.contracts.ids import (
    AUDIT_ID_PATTERN,
    AuditId,
    EnvironmentId,
    FindingId,
    IdentityFile,
    content_id,
    derive_component_digests,
    derive_content_id,
    derive_environment_id,
    derive_spec_id,
    is_valid_id,
    mint_handle,
    parse_handle,
    validate_id,
)

N_HANDLES = 100_000
SHA_A = "sha256:" + "a" * 64
SHA_B = "sha256:" + "b" * 64
SHA_C = "sha256:" + "c" * 64


def _manifest(order: list[int] | None = None, nfd: bool = False) -> list[IdentityFile]:
    files = [
        IdentityFile("task.toml", ComponentClass.TASK_DEFINITION, SHA_A, 120),
        IdentityFile("instruction.md", ComponentClass.INSTRUCTION, SHA_B, 2048),
        IdentityFile("tests/test.sh", ComponentClass.TESTS, SHA_C, 77),
        IdentityFile("environment/Dockerfile", ComponentClass.RUNTIME_IMAGE, SHA_A, 310),
        IdentityFile("data/cafe\u0301.json" if nfd else "data/caf\u00e9.json", ComponentClass.DATA, SHA_B, 5),
    ]
    if order is not None:
        files = [files[i] for i in order]
    return files


@pytest.mark.case("CONTRACT-IDS-001")
def test_100k_audit_ids_are_unique_and_carry_80_random_bits(write_evidence: Any) -> None:
    pattern = re.compile(AUDIT_ID_PATTERN)
    start_ms = time.time_ns() // 1_000_000
    minted = [mint_handle("aud") for _ in range(N_HANDLES)]
    end_ms = time.time_ns() // 1_000_000

    assert len(set(minted)) == N_HANDLES, "collision among minted audit IDs"
    assert all(pattern.fullmatch(h) for h in minted)

    parsed = [parse_handle(h) for h in minted]
    randoms = [p.random_bits for p in parsed]
    assert len(set(randoms)) == N_HANDLES, "random parts collide"
    assert all(0 <= r < 2**80 for r in randoms)
    assert all(start_ms - 1 <= p.timestamp_ms <= end_ms + 1 for p in parsed)

    # Every one of the 80 random bit positions must vary like a fair coin: a constant or
    # time-derived bit would sit near 0 or N. sigma = sqrt(N/4) ~ 158; the band is > 6 sigma.
    ones = [sum((r >> bit) & 1 for r in randoms) for bit in range(80)]
    low, high = int(N_HANDLES * 0.49), int(N_HANDLES * 0.51)
    assert all(low <= c <= high for c in ones), ones

    same_ms = sum(1 for a, b in itertools.pairwise(parsed) if a.timestamp_ms == b.timestamp_ms)
    write_evidence(
        "ids_statistics.json",
        {
            "minted": N_HANDLES,
            "unique": len(set(minted)),
            "unique_random_parts": len(set(randoms)),
            "random_bits_per_id": ids.ULID_RANDOM_BITS,
            "bit_one_counts_min": min(ones),
            "bit_one_counts_max": max(ones),
            "accepted_band": [low, high],
            "consecutive_pairs_in_same_millisecond": same_ms,
        },
    )


@pytest.mark.case("CONTRACT-IDS-001")
def test_random_part_comes_from_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    def fake_token_bytes(n: int) -> bytes:
        calls.append(n)
        return b"\x00" * n

    monkeypatch.setattr(secrets, "token_bytes", fake_token_bytes)
    handle = mint_handle("fnd")
    assert calls == [10]
    assert parse_handle(handle).random_bits == 0


@pytest.mark.case("CONTRACT-IDS-001")
def test_identical_manifests_produce_the_same_environment_id(write_evidence: Any) -> None:
    first = derive_environment_id(_manifest(), "harbor", "1")
    second = derive_environment_id(_manifest(order=[4, 2, 0, 3, 1]), "harbor", "1")
    nfd = derive_environment_id(_manifest(nfd=True), "harbor", "1")
    assert first == second == nfd
    assert is_valid_id("env", first)

    changed_digest = _manifest()
    changed_digest[2] = IdentityFile("tests/test.sh", ComponentClass.TESTS, SHA_A, 77)
    changed_class = _manifest()
    changed_class[1] = IdentityFile("instruction.md", ComponentClass.OTHER, SHA_B, 2048)
    variants = {
        "digest": derive_environment_id(changed_digest, "harbor", "1"),
        "class": derive_environment_id(changed_class, "harbor", "1"),
        "adapter_version": derive_environment_id(_manifest(), "harbor", "2"),
        "adapter": derive_environment_id(_manifest(), "other", "1"),
        "missing_file": derive_environment_id(_manifest()[:-1], "harbor", "1"),
    }
    assert first not in variants.values()
    assert len(set(variants.values())) == len(variants)
    write_evidence("environment_ids.json", {"identical": [first, second, nfd], "variants": variants})


@pytest.mark.case("CONTRACT-IDS-001")
def test_component_digests_are_per_class_and_order_independent() -> None:
    a = derive_component_digests(_manifest())
    b = derive_component_digests(_manifest(order=[3, 1, 4, 0, 2]))
    assert a == b
    assert set(a) == {
        ComponentClass.TASK_DEFINITION,
        ComponentClass.INSTRUCTION,
        ComponentClass.TESTS,
        ComponentClass.RUNTIME_IMAGE,
        ComponentClass.DATA,
    }
    assert a[ComponentClass.TESTS] == digest([["tests/test.sh", "TESTS", SHA_C, 77]])


def test_identity_rejects_bad_paths_and_duplicates() -> None:
    for bad in ["", "/abs", "a/../b", "./a", "a//b", "a/", "a\x00b"]:
        with pytest.raises(ValueError, match="path"):
            IdentityFile(bad, ComponentClass.OTHER, SHA_A, 1)
    with pytest.raises(ValueError, match="digest"):
        IdentityFile("a", ComponentClass.OTHER, "sha256:XYZ", 1)
    with pytest.raises(ValueError, match="duplicate"):
        derive_environment_id([*_manifest(), IdentityFile("task.toml", ComponentClass.OTHER, SHA_B, 1)], "harbor", "1")
    with pytest.raises(ValueError, match="duplicate"):
        derive_environment_id(
            [
                IdentityFile("caf\u00e9", ComponentClass.OTHER, SHA_A, 1),
                IdentityFile("cafe\u0301", ComponentClass.OTHER, SHA_B, 1),
            ],
            "harbor",
            "1",
        )


@pytest.mark.case("CONTRACT-IDS-001")
def test_spec_and_evidence_content_ids_are_deterministic() -> None:
    spec = {"schema_version": "boundary.spec.v1", "requirements": [{"id": "R1", "statement": "x", "kind": "invariant"}]}
    refs = [("oracles/r1.sh", SHA_A), ("probes/f1.sh", SHA_B)]
    first = derive_spec_id(spec, refs)
    assert first == derive_spec_id(dict(reversed(list(spec.items()))), list(reversed(refs)))
    assert first != derive_spec_id(spec, [("oracles/r1.sh", SHA_C), ("probes/f1.sh", SHA_B)])
    assert is_valid_id("spec", first)

    witness = {"schema_version": "boundary.witness.v1", "severity": "HIGH", "integrity": {"content_digest": SHA_A}}
    wid = derive_content_id("wit", witness, "witness_id")
    # The ID ignores its own field and the integrity block, so it can be embedded afterwards.
    embedded = {**witness, "witness_id": wid, "integrity": {"content_digest": SHA_B}}
    assert derive_content_id("wit", embedded, "witness_id") == wid
    assert derive_content_id("wit", {**witness, "severity": "LOW"}, "witness_id") != wid


_BAD_IDS = [
    "aud_",
    "aud_01JABCDEFGHJKMNPQRSTVWXYZ",  # 25 characters
    "aud_01JABCDEFGHJKMNPQRSTVWXYZ00",  # 27 characters
    "aud_01jabcdefghjkmnpqrstvwxyz0",  # lowercase
    "aud_01JABCDEFGHIKMNPQRSTVWXYZ0",  # I is not Crockford
    "aud_01JABCDEFGHJKLNPQRSTVWXYZ0",  # L is not Crockford
    "aud_01JABCDEFGHJKMNOQRSTVWXYZ0",  # O is not Crockford
    "aud_01JABCDEFGHJKMNPQRSTUWXYZ0",  # U is not Crockford
    "aud_81JABCDEFGHJKMNPQRSTVWXYZ0",  # exceeds 128 bits
    "fnd_01JABCDEFGHJKMNPQRSTVWXYZ0",  # wrong prefix
    "AUD_01JABCDEFGHJKMNPQRSTVWXYZ0",
    "aud_01JABCDEFGHJKMNPQRSTVWXYZ0\n",  # trailing newline
    " aud_01JABCDEFGHJKMNPQRSTVWXYZ0",
]


@pytest.mark.case("CONTRACT-IDS-001")
@pytest.mark.parametrize("value", _BAD_IDS)
def test_malformed_audit_ids_are_rejected_by_validators(value: str) -> None:
    assert not is_valid_id("aud", value)
    with pytest.raises(ValueError, match="malformed aud_"):
        validate_id("aud", value)
    with pytest.raises(ValidationError):
        TypeAdapter(AuditId).validate_python(value)


@pytest.mark.case("CONTRACT-IDS-001")
@pytest.mark.parametrize(
    "value",
    [
        "env_3f9c0a11b2c4d5e",
        "env_3f9c0a11b2c4d5e6a",
        "env_3F9C0A11B2C4D5E6",
        "spec_3f9c0a11b2c4d5e6",
        "env_3f9c0a11b2c4d5e6\n",
    ],
)
def test_malformed_environment_ids_are_rejected(value: str) -> None:
    assert not is_valid_id("env", value)
    with pytest.raises(ValidationError):
        TypeAdapter(EnvironmentId).validate_python(value)


def test_valid_ids_are_accepted() -> None:
    assert TypeAdapter(AuditId).validate_python("aud_01JABCDEFGHJKMNPQRSTVWXYZ0")
    assert TypeAdapter(FindingId).validate_python("fnd_01JABCDEFGHJKMNPQRSTVWXYZ1")
    assert TypeAdapter(EnvironmentId).validate_python("env_3f9c0a11b2c4d5e6")
    assert content_id("dif", SHA_A) == "dif_aaaaaaaaaaaaaaaa"
    with pytest.raises(ValueError, match="content-ID prefix"):
        content_id("aud", SHA_A)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="handle prefix"):
        mint_handle("env")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="content IDs"):
        parse_handle("env_3f9c0a11b2c4d5e6")
    with pytest.raises(ValueError, match="unknown ID prefix"):
        validate_id("xyz", "xyz_1")


@settings(max_examples=300, deadline=None)
@given(st.integers(min_value=0, max_value=2**128 - 1))
def test_ulid_encoding_round_trips(value: int) -> None:
    text = ids._encode_ulid(value)
    assert len(text) == 26
    assert ids._decode_ulid(text) == value
    assert is_valid_id("aud", "aud_" + text)


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=40))
def test_arbitrary_text_never_passes_as_an_id_unless_well_formed(text: str) -> None:
    accepted = is_valid_id("aud", text)
    assert accepted == bool(re.fullmatch(r"aud_[0-7][0-9A-HJKMNP-TV-Z]{25}", text))
