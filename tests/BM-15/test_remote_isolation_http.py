"""Byte-identical content and payload-carried IDs over BM-16's real HTTP stack (BM15C7, review 7).

The server is BM-15's real ``boundary mcp serve --http`` over the real composition, run by BM-16's
composed harness (``tests/BM-16/bm16_composed.py``, read and never edited): BM-05's real
``DockerBackend`` over BM-05's fake docker CLI, BM-16's installed transport, BM-14's server, and
TestIssuer tokens. The principals are alice (``a/``), bob (``b/``, his own content) and carol
(``c/``, a byte-identical copy of alice's lab, so the same environment and spec IDs).

This is where review 7 reproduced BLOCKING 1: ``boundary_confirm`` with a ``witness_path`` bundle
naming alice's environment ran on alice's directory under alice's spec.
"""

from __future__ import annotations

import importlib
import json
import re
import secrets
import shutil
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import anyio
import pytest

TESTS: Final = Path(__file__).resolve().parents[1]
for _helper in ("BM-16", "BM-13", "BM-05"):
    if str(TESTS / _helper) not in sys.path:
        sys.path.append(str(TESTS / _helper))
RW: Final = "boundary.read boundary.audit"
NOT_FOUND_TEXT: Final = "no record with this ID is visible to the caller"
TERMINAL: Final = frozenset({"COMPLETED", "INCOMPLETE", "FAILED", "CANCELLED"})
_CORRELATION: Final = re.compile(r"cor_[0-9A-Z]{26}")


def _composed() -> Any:
    return importlib.import_module("bm16_composed")


def _call(server: Any, token: str, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    remote = importlib.import_module("bm16_remote")

    async def run() -> dict[str, Any]:
        async with remote.mcp_client(server.url, token) as client:
            result = await client.call_tool(tool, arguments)
            return {
                "is_error": bool(result.is_error),
                "structured": result.structured_content,
                "text": [getattr(item, "text", None) for item in result.content],
            }

    answer: dict[str, Any] = anyio.run(run)
    return answer


def _read(server: Any, token: str, uri: str) -> dict[str, Any]:
    remote = importlib.import_module("bm16_remote")
    from mcp.shared.exceptions import MCPError

    async def run() -> dict[str, Any]:
        async with remote.mcp_client(server.url, token) as client:
            try:
                result = await client.read_resource(uri)
            except MCPError as exc:
                return {"error": {"code": exc.error.code, "message": exc.error.message}}
            return {"ok": "".join(getattr(item, "text", "") or "" for item in result.contents)}

    answer: dict[str, Any] = anyio.run(run)
    return answer


def _code(answer: dict[str, Any]) -> str | None:
    structured = answer.get("structured") or {}
    error = structured.get("error") if isinstance(structured, dict) else None
    return str(error.get("code")) if isinstance(error, dict) else None


def _payload(answer: dict[str, Any]) -> dict[str, Any]:
    assert not answer["is_error"], answer
    structured = answer["structured"]
    assert isinstance(structured, dict)
    return structured


def _norm(answer: Any, *handles: str) -> str:
    text = json.dumps(answer, sort_keys=True, default=str)
    for handle in handles:
        text = text.replace(handle, "<ID>")
    return _CORRELATION.sub("cor_<local log entry>", text)


def _terminal(server: Any, token: str, audit_id: str, timeout_s: float = 300.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    while True:
        status = _payload(_call(server, token, "boundary_status", {"audit_id": audit_id}))
        if str(status.get("status")) in TERMINAL or time.monotonic() > deadline:
            return status
        time.sleep(0.2)


def _bundle(parent: Path, environment_id: str, spec_id: str, *, extra: str = "") -> Path:
    """A real BM-11 witness bundle (BM-13's lab helper) whose subject names ``environment_id`` and ``spec_id``."""
    bm13 = importlib.import_module("bm13_lab")
    from ontral_boundary.witness.bundle import write_bundle

    subject = bm13.synthetic_subject().model_copy(update={"environment_id": environment_id, "spec_id": spec_id})
    finding = bm13.synthetic_findings(subject, summary_extra=extra)[0]
    path: Path = write_bundle(bm13._built_witness(finding, "cnf_F1", subject), parent)
    return path


def _sources(server: Any) -> dict[tuple[str, str], Path]:
    return {key: Path(ws.source).resolve() for key, ws in list(server.engine.workspaces._cache.items())}


@dataclass
class World:
    server: Any
    env: str
    spec: str
    bob_env: str
    bob_spec: str
    audit: str
    packet: str

    def token(self, sub: str) -> str:
        token: str = self.server.token(sub, RW)
        return token


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> Iterator[World]:
    composed, http = _composed(), importlib.import_module("bm16_http")
    base = tmp_path_factory.mktemp("isolation-http")
    layout = composed.make_layout(base / "served", ("a", "b"))
    shutil.copytree(composed.LAB_V18, layout.lab("c"))  # carol: byte-identical to alice's copy
    principals = (
        composed.Principal("alice", ("a",), 2),
        composed.Principal("bob", ("b",), 2),
        composed.Principal("carol", ("c",), 2),
    )
    issuer = http.TestIssuer()
    try:
        with composed.composed_server(base / "served", issuer, principals=principals, layout=layout) as server:
            alice = server.token("alice", RW)
            mine = _payload(_call(server, alice, "boundary_inspect", {"path": str(layout.lab("a"))}))
            audit = _payload(
                _call(
                    server,
                    alice,
                    "boundary_audit",
                    {"environment_id": mine["environment_id"], "mode": "quick", "wait_s": 0},
                )
            )["audit_id"]
            assert _terminal(server, alice, audit)["status"] == "COMPLETED"
            packet = _payload(_call(server, alice, "boundary_evidence", {"audit_id": audit}))["packet_id"]
            bob = server.token("bob", RW)
            theirs = _payload(_call(server, bob, "boundary_inspect", {"path": str(layout.lab("b"))}))
            assert theirs["environment_id"] != mine["environment_id"]
            yield World(
                server=server,
                env=mine["environment_id"],
                spec=mine["spec"]["spec_id"],
                bob_env=theirs["environment_id"],
                bob_spec=theirs["spec"]["spec_id"],
                audit=audit,
                packet=packet,
            )
    finally:
        issuer.stop()


def test_a_witness_path_naming_another_principals_subject_is_an_unknown_id_over_http(world: World) -> None:
    """Review 7 BLOCKING 1, end to end: the foreign bundle and the random bundle get one identical answer."""
    server, bob = world.server, world.token("bob")
    wits = server.layout.lab("b") / "wits"
    foreign = _bundle(wits, world.env, world.spec)
    random_env, random_spec = f"env_{secrets.token_hex(8)}", f"spec_{secrets.token_hex(8)}"
    random_ = _bundle(wits, random_env, random_spec)
    before = (sorted(server.engine._owned), set(server.engine.workspaces._cache))
    answers = []
    for path, handles in ((foreign, (world.env, world.spec)), (random_, (random_env, random_spec))):
        answer = _call(server, bob, "boundary_confirm", {"witness_path": str(path), "reproductions": 1, "wait_s": 0})
        assert answer["is_error"], answer
        assert _code(answer) == "NOT_FOUND", answer
        assert NOT_FOUND_TEXT in json.dumps(answer), answer
        answers.append(_norm(answer, path.name, *handles))
    assert answers[0] == answers[1]
    assert (sorted(server.engine._owned), set(server.engine.workspaces._cache)) == before, "nothing ran"


def test_a_remote_confirmations_finding_is_readable_by_its_caller_only_over_http(world: World) -> None:
    """Review 7 NON_BLOCKING 4: bob reads the finding boundary_confirm lists; alice gets the unknown answer."""
    server, bob, alice = world.server, world.token("bob"), world.token("alice")
    own = _bundle(server.layout.lab("b") / "wits", world.bob_env, world.bob_spec, extra="bob over http")
    started = _payload(
        _call(server, bob, "boundary_confirm", {"witness_path": str(own), "reproductions": 1, "wait_s": 0})
    )
    run = _terminal(server, bob, started["audit_id"])
    findings = sorted({f["finding_id"] for f in run.get("findings") or ()})
    assert findings, run
    unknown_id = "fnd_" + "0" * 26
    for finding in findings:
        assert "ok" in _read(server, bob, f"boundary://finding/{finding}"), "bob reads his own confirmation's finding"
        foreign = _read(server, alice, f"boundary://finding/{finding}")
        unknown = _read(server, alice, f"boundary://finding/{unknown_id}")
        assert "error" in foreign
        assert _norm(foreign, finding) == _norm(unknown, unknown_id)


def test_identical_content_over_http_runs_on_the_callers_own_copy_and_never_merges_evidence(world: World) -> None:
    """Review 7 BLOCKING 2 and residual 4, end to end.

    Carol's copy is byte-identical to alice's (same env_ and spec_ IDs). Her diff by base environment
    is refused and names none of alice's findings or packets; her audit snapshots her own copy; and
    no remote call ever wrote the location index the local operator resolves.
    """
    server, carol = world.server, world.token("carol")
    seen = _payload(_call(server, carol, "boundary_inspect", {"path": str(server.layout.lab("c"))}))
    assert (seen["environment_id"], seen["spec"]["spec_id"]) == (world.env, world.spec)
    diffed = _call(
        server,
        carol,
        "boundary_diff",
        {"base": {"environment_id": world.env}, "target_path": str(server.layout.lab("c"))},
    )
    assert diffed["is_error"], diffed
    assert _code(diffed) == "INVALID_ARGUMENT", diffed
    assert "base.audit_id" in json.dumps(diffed)
    assert "fnd_" not in json.dumps(diffed), diffed
    assert "evp_" not in json.dumps(diffed), diffed
    _payload(_call(server, carol, "boundary_get", {"id": world.env}))
    assert "ok" in _read(server, carol, f"boundary://spec/{world.spec}")
    _payload(_call(server, world.token("alice"), "boundary_inspect", {"path": str(server.layout.lab("a"))}))
    before = set(_sources(server))
    audit = _payload(
        _call(server, carol, "boundary_audit", {"environment_id": world.env, "mode": "quick", "wait_s": 0})
    )["audit_id"]
    _terminal(server, carol, audit)
    built = {key: path for key, path in _sources(server).items() if key not in before}
    assert built == {(audit, world.env): server.layout.lab("c").resolve()}, built
    assert server.engine.locations.path_of(world.env) is None, "a remote call wrote the operator's location index"


def test_boundary_get_pages_an_evidence_packet_within_max_bytes_over_http(world: World) -> None:
    """OCR-BM16-6: BM-14's real boundary_get (which refuses an oversized page) pages alice's packet to the end."""
    server, alice = world.server, world.token("alice")
    resource = _read(server, alice, f"boundary://evidence/{world.packet}")
    assert "ok" in resource, resource
    pages: list[str] = []
    cursor: str | None = None
    while True:
        arguments: dict[str, Any] = {"id": world.packet, "max_bytes": 4096}
        if cursor is not None:
            arguments["cursor"] = cursor
        page = _payload(_call(server, alice, "boundary_get", arguments))
        assert isinstance(page["content"], str), page
        pages.append(page["content"])
        cursor = page.get("next_cursor")
        if cursor is None:
            break
        assert len(pages) < 10_000
    assert len(pages) > 1, "the packet is larger than one page"
    assert "".join(pages) == resource["ok"], "the pages concatenate to the resource content"
