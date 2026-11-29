"""``WitnessService``: witness resources served only from verified bundles (FIXTURE seam test)."""

from __future__ import annotations

from pathlib import Path

import pytest
from bm11_fakes import (
    FakeBackend,
    FakeContext,
    FakeEnvironment,
    FakeResolver,
    FakeStore,
    Scenario,
    make_finding,
    service,
)

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import ConfirmPolicy
from ontral_boundary.witness.service import WitnessService


def _stored(tmp_path: Path) -> tuple[WitnessService, str, Path]:
    backend = FakeBackend(Scenario())
    env = FakeEnvironment(backend)
    store = FakeStore(tmp_path / "state")
    result = service(backend, FakeResolver({env.environment_id: env}), store).run(
        make_finding(), ConfirmPolicy(), FakeContext()
    )
    assert result.record.witness_id is not None
    return WitnessService(store.witness_dir()), result.record.witness_id, store.witness_dir()


def test_resources_serve_json_and_markdown_of_a_verified_bundle(tmp_path: Path) -> None:
    witnesses, witness_id, _ = _stored(tmp_path)
    mime, text = witnesses.resource(f"boundary://witness/{witness_id}")
    assert mime == "application/json"
    assert f'"witness_id":"{witness_id}"' in text
    mime, markdown = witnesses.resource(f"boundary://witness/{witness_id}/markdown")
    assert mime == "text/markdown"
    assert "boundary witness replay witness.json" in markdown


def test_a_modified_bundle_is_never_served(tmp_path: Path) -> None:
    witnesses, witness_id, root = _stored(tmp_path)
    path = root / witness_id / "witness.json"
    path.write_bytes(path.read_bytes().replace(b"strip_idempotency", b"strip_idempotenc_", 1))
    with pytest.raises(BoundaryError) as caught:
        witnesses.resource(f"boundary://witness/{witness_id}")
    assert caught.value.code is ErrorCode.EVIDENCE_INCOMPLETE


def test_unknown_and_malformed_ids(tmp_path: Path) -> None:
    witnesses, _, _ = _stored(tmp_path)
    with pytest.raises(BoundaryError) as missing:
        witnesses.resource("boundary://witness/wit_0123456789abcdef")
    assert missing.value.code is ErrorCode.NOT_FOUND
    with pytest.raises(BoundaryError) as malformed:
        witnesses.load("../escape")
    assert malformed.value.code is ErrorCode.INVALID_ARGUMENT
    with pytest.raises(BoundaryError) as other:
        witnesses.resource("boundary://finding/fnd_01JABCDEFGHJKMNPQRSTVWXYZ1")
    assert other.value.code is ErrorCode.NOT_FOUND
