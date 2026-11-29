"""STORE-CAS-001: corrupted content-addressed objects are rejected; atomic writes."""

from __future__ import annotations

import errno
import io
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import mint_handle


def _flip_one_byte(path: str, offset: int = 3) -> None:
    with open(path, "r+b") as handle:
        handle.seek(offset)
        byte = handle.read(1)
        handle.seek(offset)
        handle.write(bytes([byte[0] ^ 0x01]))


@pytest.mark.case("STORE-CAS-001")
def test_flipped_byte_is_rejected_and_reported(kit: Any, store: Any, write_evidence: Any) -> None:
    audit_id = kit.completed_audit(store)
    log = store.register_artifact(
        b"line one\nline two\n", name="timeline.jsonl", media_type="text/plain", kind="evidence", audit_id=audit_id
    )
    other = store.register_artifact(
        b"stdout of run 1\n", name="stdout.txt", media_type="text/plain", kind="run_artifact", audit_id=audit_id
    )
    packet = kit.packet(audit_id, [log.artifact, other.artifact])
    store.packets.put(packet)
    assert store.verify_packet(packet.packet_id).ok
    digest = log.artifact.sha256
    assert store.cas.read(digest) == b"line one\nline two\n"

    _flip_one_byte(store.cas.path_for(digest))
    with pytest.raises(BoundaryError) as caught:
        store.cas.open(digest)
    error = caught.value
    assert error.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert digest in error.message
    with pytest.raises(BoundaryError):
        store.cas.read(digest)
    verification = store.verify_packet(packet.packet_id)
    assert not verification.ok
    statuses = {c.name: c.status for c in verification.artifacts}
    assert statuses == {"timeline.jsonl": "CORRUPT", "stdout.txt": "OK"}
    report = store.doctor()
    assert report.corrupt_objects == (digest,)
    write_evidence(
        "store_cas_001.json",
        {
            "digest": digest,
            "error": error.to_payload(),
            "verification": verification.to_json(),
            "doctor_corrupt_objects": list(report.corrupt_objects),
        },
    )


@pytest.mark.case("STORE-CAS-001")
def test_truncated_or_swapped_object_is_rejected(store: Any) -> None:
    first = store.cas.put(b"A" * 100)
    second = store.cas.put(b"B" * 100)
    with open(store.cas.path_for(first), "r+b") as handle:
        handle.truncate(50)
    assert store.cas.verify(first) == "CORRUPT"
    assert store.cas.verify(second, expected_size=99) == "CORRUPT"
    os.replace(store.cas.path_for(second), store.cas.path_for(first))
    with pytest.raises(BoundaryError) as caught:
        store.cas.open(first)
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert store.cas.verify(second) == "MISSING"
    with pytest.raises(BoundaryError) as missing:
        store.cas.open(second)
    assert missing.value.code is ErrorCode.NOT_FOUND


def test_put_is_content_addressed_and_idempotent(store: Any) -> None:
    data = b"hello boundary\n"
    digest = store.cas.put(data)
    assert digest == digest_bytes(data)
    assert store.cas.put(io.BytesIO(data)) == digest
    hexdigest = digest.split(":", 1)[1]
    assert Path(store.cas.path_for(digest)) == store.layout.objects_dir / hexdigest[:2] / hexdigest
    assert os.listdir(store.layout.objects_tmp) == []
    with store.cas.open(digest) as handle:
        assert handle.read() == data


def test_corrupt_object_is_replaced_by_verified_bytes_on_put(store: Any) -> None:
    digest = store.cas.put(b"payload")
    _flip_one_byte(store.cas.path_for(digest), 0)
    assert store.cas.put(b"payload") == digest
    assert store.cas.verify(digest) == "OK"


class _FailingStream:
    """A stream that fails like a full disk halfway through."""

    def __init__(self) -> None:
        self.calls = 0

    def read(self, size: int = -1, /) -> bytes:
        self.calls += 1
        if self.calls == 1:
            return b"x" * 1024
        raise OSError(errno.ENOSPC, "No space left on device")


def test_failed_write_leaves_no_partial_object(store: Any, events: Any) -> None:
    with pytest.raises(BoundaryError) as caught:
        store.cas.put(_FailingStream())
    assert caught.value.code is ErrorCode.INTERNAL_ERROR
    assert caught.value.retryable is True
    assert os.listdir(store.layout.objects_tmp) == []
    assert list(store.cas.iter_objects()) == []
    logged = events.named("store.write_failed")
    assert logged
    assert logged[0]["reason"] == "disk full"


def test_oversized_put_is_refused_without_residue(store: Any) -> None:
    with pytest.raises(BoundaryError) as caught:
        store.cas.put(b"z" * 2048, max_bytes=1024)
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE
    assert os.listdir(store.layout.objects_tmp) == []


@pytest.mark.skipif(sys.platform != "win32", reason="NOT_RUN: junctions exist only on Windows")
def test_linked_object_shard_is_refused(store: Any, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    data = b"planted content"
    digest = digest_bytes(data)
    hexdigest = digest.split(":", 1)[1]
    (outside / hexdigest).write_bytes(data)
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(outside), str(store.layout.objects_dir / hexdigest[:2]))
    with pytest.raises(BoundaryError) as caught:
        store.cas.open(digest)
    assert caught.value.code is ErrorCode.STORE_INTEGRITY_ERROR
    assert [o.digest for o in store.cas.iter_objects()] == []
    with pytest.raises(BoundaryError):
        store.cas.put(data)


def test_register_artifact_records_size_and_kind(store: Any) -> None:
    audit_id = mint_handle("aud")
    record = store.register_artifact(
        io.BytesIO(b"12345"), name="a.txt", media_type="text/plain", kind="log", audit_id=audit_id
    )
    assert record.artifact.bytes == 5
    assert store.artifacts.get(record.artifact_id) == record
    assert store.artifacts.query(kind="log") == [record]
