"""HANDLE-BIND-001 (principal-bound handles) and IDEM-001 (idempotency keys)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from ontral_boundary.contracts.canonical import digest
from ontral_boundary.contracts.engine import Principal
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.store.handles import HandleState, local_principal, principal_key
from ontral_boundary.store.retention import DAY_MS

ALICE = Principal(kind="local", subject="S-1-5-21-1000")
BOB = Principal(kind="local", subject="S-1-5-21-1001")
REMOTE_ALICE = Principal(kind="remote", subject="S-1-5-21-1000", issuer="https://issuer.invalid")


@pytest.mark.case("HANDLE-BIND-001")
def test_foreign_principal_gets_the_same_not_found_as_a_random_id(store: Any, write_evidence: Any) -> None:
    audit_id = mint_handle("aud")
    store.handles.bind(audit_id, ALICE)
    assert store.handles.check_access(ALICE, audit_id) is HandleState.ACTIVE
    with pytest.raises(BoundaryError) as foreign:
        store.handles.check_access(BOB, audit_id)
    with pytest.raises(BoundaryError) as random_id:
        store.handles.check_access(BOB, mint_handle("aud"))
    with pytest.raises(BoundaryError) as malformed:
        store.handles.check_access(BOB, "aud_not-a-handle")
    assert foreign.value.code is ErrorCode.NOT_FOUND
    assert foreign.value.to_payload() == random_id.value.to_payload() == malformed.value.to_payload()
    assert audit_id not in json.dumps(foreign.value.to_payload())
    with pytest.raises(BoundaryError) as remote:
        store.handles.check_access(REMOTE_ALICE, audit_id)
    assert remote.value.to_payload() == random_id.value.to_payload(), "issuer is part of the principal"
    write_evidence(
        "handle_bind_001.json",
        {
            "principal_a": "ACTIVE",
            "principal_b": foreign.value.to_payload(),
            "random_id": random_id.value.to_payload(),
            "identical": True,
        },
    )


@pytest.mark.case("HANDLE-BIND-001")
def test_expired_and_purged_handles(store: Any) -> None:
    audit_id = mint_handle("aud")
    store.handles.bind(audit_id, ALICE)
    store.handles.bind(audit_id, ALICE)  # idempotent
    future = 10**13
    assert store.handles.expire(future) == [audit_id]
    with pytest.raises(BoundaryError) as owner:
        store.handles.check_access(ALICE, audit_id)
    assert owner.value.code is ErrorCode.HANDLE_EXPIRED
    with pytest.raises(BoundaryError) as other:
        store.handles.check_access(BOB, audit_id)
    assert other.value.code is ErrorCode.NOT_FOUND
    assert store.handles.purge(future + DAY_MS) == [audit_id]
    with pytest.raises(BoundaryError) as purged:
        store.handles.check_access(ALICE, audit_id)
    assert purged.value.code is ErrorCode.NOT_FOUND


def test_content_handles_never_expire_and_can_be_shared(kit: Any, store: Any) -> None:
    packet_id = kit.packet(mint_handle("aud")).packet_id
    store.handles.bind(packet_id, ALICE)
    store.handles.bind(packet_id, BOB)
    assert store.handles.expire(10**13) == []
    assert store.handles.check_access(BOB, packet_id) is HandleState.ACTIVE
    with pytest.raises(BoundaryError) as bad:
        store.handles.bind("cor_" + "0" * 26, ALICE)
    assert bad.value.code is ErrorCode.INVALID_ARGUMENT


def test_local_principal_is_the_os_user() -> None:
    principal = local_principal()
    assert principal.kind == "local"
    assert principal.subject
    assert principal_key(principal) == principal_key(Principal(kind="local", subject=principal.subject))
    assert principal_key(ALICE) != principal_key(REMOTE_ALICE)


@pytest.mark.case("IDEM-001")
def test_same_key_and_digest_returns_existing_audit_other_digest_conflicts(store: Any, write_evidence: Any) -> None:
    d1 = digest({"tool": "boundary_audit", "path": "env", "mode": "standard"})
    d2 = digest({"tool": "boundary_audit", "path": "env", "mode": "deep"})
    first_audit = mint_handle("aud")
    first = store.idempotency.reserve("K", ALICE, d1, audit_id=first_audit)
    second = store.idempotency.reserve("K", ALICE, d1, audit_id=mint_handle("aud"))
    with pytest.raises(BoundaryError) as third:
        store.idempotency.reserve("K", ALICE, d2, audit_id=mint_handle("aud"))
    assert first is None
    assert second == first_audit
    assert third.value.code is ErrorCode.CONFLICT
    assert third.value.retryable is True
    other_principal = store.idempotency.reserve("K", BOB, d2, audit_id=mint_handle("aud"))
    assert other_principal is None, "keys are scoped to the principal"
    write_evidence(
        "idem_001.json",
        {"first": first, "second": second, "second_equals_first_audit": second == first_audit,
         "third": third.value.to_payload()},
    )  # fmt: skip


@pytest.mark.case("IDEM-001")
def test_idempotency_inputs_are_validated(store: Any) -> None:
    good = digest({"a": 1})
    for key, request_digest, audit_id in (
        ("bad key!", good, mint_handle("aud")),
        ("K", "sha256:short", mint_handle("aud")),
        ("K", good, "fnd_" + "0" * 26),
    ):
        with pytest.raises(BoundaryError) as caught:
            store.idempotency.reserve(key, ALICE, request_digest, audit_id=audit_id)
        assert caught.value.code is ErrorCode.INVALID_ARGUMENT
