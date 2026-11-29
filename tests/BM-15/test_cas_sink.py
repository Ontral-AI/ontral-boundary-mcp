"""Copy-out tar streams never reach the CAS (review round 2, finding 1). No Docker.

BM-05's ``_collect`` hands the output sink every ``docker cp <container>:<path> -`` tar stream, which
can hold hidden evaluation material. ``CasOutputSink`` keeps only their digests (kinds
``collect.stdout``/``collect.stderr``), like an oversize object. Exec output, which ``read_output``
consumers read back, is still stored.

A quick offline audit of Reservation Lab runs through BM-05's real ``DockerBackend`` over its
in-process fake engine (read, never edited).
"""

from __future__ import annotations

import hashlib
import importlib
import sys
from pathlib import Path
from typing import Any

import pytest
from bm15_env import Layout, approve_all

from ontral_boundary.app.compose import compose
from ontral_boundary.app.wiring import UNKEPT_KINDS, CasOutputSink
from ontral_boundary.contracts.engine import AuditRequest, InspectRequest
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, AuditMode, AuditStatus

BM05 = Path(__file__).resolve().parents[1] / "BM-05"
if str(BM05) not in sys.path:
    sys.path.append(str(BM05))


def _factory(config: Any, sink: Any) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    return DockerBackend(config, cli=fakes.backend_cli(), resolution=fakes.recorded_resolution(), sink=sink)


def test_collect_streams_keep_only_their_digest(layout: Layout, monkeypatch: pytest.MonkeyPatch) -> None:
    handed: list[tuple[str, str, int]] = []
    original = CasOutputSink.put

    def observed(self: CasOutputSink, data: bytes, *, kind: str) -> str:
        digest = original(self, data, kind=kind)
        assert digest == "sha256:" + hashlib.sha256(bytes(data)).hexdigest(), "the digest is the bytes' digest"
        handed.append((kind, digest, len(data)))
        return digest

    monkeypatch.setattr(CasOutputSink, "put", observed)
    composition = compose(layout.settings(docker_search_path=None, offline=True), backend_factory=_factory)
    engine, ctx = composition.engine, composition.context()
    try:
        inspected = engine.inspect(InspectRequest(path=str(layout.env_dir())), ctx)
        assert inspected.spec.spec_id is not None
        approve_all(engine, ctx, inspected.spec.spec_id)
        handle = engine.audit_start(
            AuditRequest(environment_id=inspected.environment_id, mode=AuditMode.QUICK, offline=True, wait_s=0), ctx
        )
        result = engine.audit_wait(handle.audit_id, 100, ctx)
        while result.status not in TERMINAL_AUDIT_STATUSES:
            result = engine.audit_wait(handle.audit_id, 100, ctx)
        assert result.status is AuditStatus.COMPLETED, result.status
        with engine.sessions.open() as store:
            receipts = list(store.receipts.query(audit_id=handle.audit_id))
            collect = [p for r in receipts for p in r.phases if p.name == "collect"]
            others = [p for r in receipts for p in r.phases if p.name not in ("collect", "build")]
            collect_in_cas = [p.stdout_digest for p in collect if p.stdout_digest and store.cas.exists(p.stdout_digest)]
            kept = [p.stdout_digest for p in others if p.stdout_digest and store.cas.exists(p.stdout_digest)]
    finally:
        engine.close()
    tar_streams = [(k, d, n) for k, d, n in handed if k == "collect.stdout" and n > 0]
    assert tar_streams, "the audit copied files out (non-empty tar streams reached the sink)"
    assert collect, "receipts record the collect phases"
    handed_digests = {d for k, d, _ in handed if k in UNKEPT_KINDS}
    assert {p.stdout_digest for p in collect} <= handed_digests, "the receipts carry the streams' unchanged digests"
    nonempty = {d for _, d, n in tar_streams}
    assert [d for d in collect_in_cas if d in nonempty] == [], "no CAS object holds a collect tar stream"
    assert kept, "exec output that read_output consumers read back is still stored"
