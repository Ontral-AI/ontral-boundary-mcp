"""The composition-dependent FIXTURE cases through BM-15's real ``compose()`` and ``boundary mcp serve --http``.

One server per module (:mod:`bm16_composed`): the real CLI, the real composed ``Engine`` with BM-15's
remote choke point, BM-16's installed transport, uvicorn and the SDK, over real HTTP on 127.0.0.1.
FIXTURE substitutes only BM-05's fake docker CLI (behind BM-05's real ``DockerBackend``) and the
loopback issuer. These tests are the PASS evidence of their cases on the composition; the
lab-facade tests in ``test_principals_http.py`` and ``test_scopes_http.py`` remain seam tests.

Principals (server config only): alice and carol are rooted at ``a/`` (alice ``max_concurrency =
1``), bob at ``b/`` (a different instruction text, so his IDs differ). Alice owns, all through
HTTP: an environment, its spec, a draft, a quick audit and its findings, an evidence packet, a
diff and a confirmation run; plus a real BM-11 witness (BM-13's lab helper) bound to her.
"""

from __future__ import annotations

import contextlib
import importlib
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import anyio
import httpx2
import mcp_types as types
import pytest
from bm16_composed import ComposedServer, Principal, composed_server
from bm16_http import TestIssuer, Transcript, http_client, post_rpc
from bm16_remote import mcp_client
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

from ontral_boundary.contracts.engine import Principal as EnginePrincipal
from ontral_boundary.contracts.ids import mint_handle

ALL: Final = "boundary.read boundary.audit boundary.approve"
RW: Final = "boundary.read boundary.audit"
READ: Final = "boundary.read"
APPROVE: Final = "boundary.read boundary.approve"
NOT_FOUND_TEXT: Final = "no record with this ID is visible to the caller"
TERMINAL: Final = frozenset({"COMPLETED", "INCOMPLETE", "FAILED", "CANCELLED"})
TESTS: Final = Path(__file__).resolve().parents[1]
PRINCIPALS: Final = (Principal("alice", ("a",), 1), Principal("bob", ("b",), 2), Principal("carol", ("a",), 2))


# --------------------------------------------------------------------------------------------- calls
def _shape(result: Any) -> dict[str, Any]:
    return {
        "is_error": bool(result.is_error),
        "structured": result.structured_content,
        "text": [getattr(item, "text", None) for item in result.content],
    }


def call(server: ComposedServer, token: str, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    async def run() -> dict[str, Any]:
        async with mcp_client(server.url, token) as client:
            return _shape(await client.call_tool(tool, arguments))

    return anyio.run(run)


def read(server: ComposedServer, token: str, uri: str) -> dict[str, Any]:
    async def run() -> dict[str, Any]:
        async with mcp_client(server.url, token) as client:
            try:
                result = await client.read_resource(uri)
            except MCPError as exc:
                return {"error": {"code": exc.error.code, "message": exc.error.message}}
            return {"ok": "".join(getattr(item, "text", "") or "" for item in result.contents)}

    return anyio.run(run)


def code_of(answer: dict[str, Any]) -> str | None:
    structured = answer.get("structured") or {}
    error = structured.get("error") if isinstance(structured, dict) else None
    return str(error.get("code")) if isinstance(error, dict) else None


def payload(answer: dict[str, Any]) -> dict[str, Any]:
    assert not answer["is_error"], answer
    structured = answer["structured"]
    assert isinstance(structured, dict)
    return structured


def wait_terminal(server: ComposedServer, token: str, audit_id: str, timeout_s: float = 300.0) -> str:
    deadline = time.monotonic() + timeout_s
    while True:
        status = str(payload(call(server, token, "boundary_status", {"audit_id": audit_id})).get("status"))
        if status in TERMINAL or time.monotonic() > deadline:
            return status
        time.sleep(0.2)


def db_rows(server: ComposedServer) -> dict[str, list[tuple[Any, ...]]]:
    """Every row of the served store's SQLite database (read-only connection)."""
    path = server.layout.state / "boundary.db"
    with contextlib.closing(sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)) as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        return {t: sorted(conn.execute(f'SELECT * FROM "{t}"').fetchall(), key=repr) for t in tables}  # noqa: S608


# --------------------------------------------------------------------------------------------- the gate
class CliGate:
    """Holds every docker command of BM-05's fake CLI while closed (observed state, no timing)."""

    def __init__(self, cli: Any) -> None:
        self.open = threading.Event()
        self.open.set()
        self.cli = cli
        self.real = cli.run
        self.held = 0

    def run(self, args: Any, **kwargs: Any) -> Any:
        if not self.open.is_set():
            self.held += 1
            self.open.wait(300)
        return self.real(args, **kwargs)

    @contextlib.contextmanager
    def closed(self) -> Iterator[CliGate]:
        self.open.clear()
        try:
            yield self
        finally:
            self.open.set()


# --------------------------------------------------------------------------------------------- the world
@dataclass
class World:
    server: ComposedServer
    issuer: TestIssuer
    gate: CliGate
    transcript: Transcript
    ids: dict[str, str]
    bob_env: str
    tokens: dict[str, str] = field(default_factory=dict)

    def token(self, sub: str, scope: str = ALL) -> str:
        return self.server.token(sub, scope)


def _witness(state: Path) -> str:
    """A real BM-11 witness bundle where the composition keeps witnesses (BM-13's lab helper)."""
    if str(TESTS / "BM-13") not in sys.path:
        sys.path.append(str(TESTS / "BM-13"))
    bm13 = importlib.import_module("bm13_lab")
    from ontral_boundary.witness.bundle import write_bundle

    subject = bm13.synthetic_subject()
    finding = bm13.synthetic_findings(subject)[0]
    built = bm13._built_witness(finding, "cnf_F1", subject)
    write_bundle(built, state / "witnesses")
    return str(built.witness_id)


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory, evidence_dir: Path | None) -> Iterator[World]:
    """One composed server for the module; its transcript goes where every BM-16 transcript goes."""
    base = tmp_path_factory.mktemp("composed")
    issuer = TestIssuer()
    evidence_root = os.environ.get("BM16_EVIDENCE_DIR")
    folder = evidence_dir / "BM-16" if evidence_dir is not None else Path(evidence_root) if evidence_root else base
    transcript = Transcript(folder / "test_composed_http_world.json")
    try:
        with composed_server(base / "served", issuer, principals=PRINCIPALS) as server:
            gate = CliGate(server.cli)
            server.cli.run = gate.run
            alice = server.token("alice", ALL)
            inspected = payload(call(server, alice, "boundary_inspect", {"path": str(server.layout.lab("a"))}))
            env, spec = inspected["environment_id"], inspected["spec"]["spec_id"]
            draft = payload(call(server, alice, "boundary_spec_draft", {"environment_id": env}))
            audit = payload(
                call(server, alice, "boundary_audit", {"environment_id": env, "mode": "quick", "wait_s": 60})
            )
            audit_id = audit["audit_id"]
            assert wait_terminal(server, alice, audit_id) == "COMPLETED"
            findings = [
                f["finding_id"]
                for f in payload(call(server, alice, "boundary_get", {"id": audit_id}))["content"]["findings"]
            ]
            assert findings, "the fake backend's audit produced findings"
            packet = payload(call(server, alice, "boundary_evidence", {"audit_id": audit_id}))["packet_id"]
            diffed = payload(
                call(
                    server,
                    alice,
                    "boundary_diff",
                    {"base": {"audit_id": audit_id}, "target_path": str(server.layout.lab("a"))},
                )
            )["diff_id"]
            confirming = payload(
                call(server, alice, "boundary_confirm", {"finding_id": findings[-1], "reproductions": 1, "wait_s": 0})
            )["audit_id"]
            call(server, alice, "boundary_cancel", {"audit_id": confirming, "reason": "composed world"})
            assert wait_terminal(server, alice, confirming) in TERMINAL
            witness = _witness(server.layout.state)
            with server.engine.sessions.open() as store:  # as BM-15 binds a witness of alice's finding
                store.handles.bind(witness, EnginePrincipal(kind="remote", issuer=issuer.issuer, subject="alice"))
            bob = server.token("bob", ALL)
            theirs = payload(call(server, bob, "boundary_inspect", {"path": str(server.layout.lab("b"))}))
            assert theirs["environment_id"] != env
            ids = {
                "env": env,
                "spec": spec,
                "draft": str(draft.get("draft_spec_id") or draft.get("spec_id") or ""),
                "aud": audit_id,
                "fnd": findings[-1],
                "evp": packet,
                "dif": diffed,
                "cnf": confirming,
                "wit": witness,
            }
            transcript.note("alice's world", ids)
            yield World(server, issuer, gate, transcript, ids, theirs["environment_id"])
            transcript.flush()
    finally:
        issuer.stop()


def _unknown(kind: str) -> str:
    if kind in ("env", "spec", "evp", "dif", "wit", "draft"):
        prefix = "spec" if kind == "draft" else kind
        return f"{prefix}_{secrets.token_hex(8)}"
    return mint_handle("fnd" if kind == "fnd" else "aud")


# --------------------------------------------------------------------------------------------- REMOTE-HANDLE-001
TOOL_CASES: Final[list[tuple[str, str, str, Callable[[str, World], dict[str, Any]]]]] = [
    ("spec_draft", "env", "boundary_spec_draft", lambda i, w: {"environment_id": i}),
    ("spec_validate", "env", "boundary_spec_validate", lambda i, w: {"environment_id": i}),
    ("audit env", "env", "boundary_audit", lambda i, w: {"environment_id": i, "mode": "quick", "wait_s": 0}),
    (
        "audit spec",
        "spec",
        "boundary_audit",
        lambda i, w: {"environment_id": w.bob_env, "spec_id": i, "mode": "quick", "wait_s": 0},
    ),
    ("spec_approve", "spec", "boundary_spec_approve", lambda i, w: {"spec_id": i}),
    ("status", "aud", "boundary_status", lambda i, w: {"audit_id": i}),
    ("status cnf", "cnf", "boundary_status", lambda i, w: {"audit_id": i}),
    ("cancel", "aud", "boundary_cancel", lambda i, w: {"audit_id": i}),
    ("cancel cnf", "cnf", "boundary_cancel", lambda i, w: {"audit_id": i}),
    ("evidence", "aud", "boundary_evidence", lambda i, w: {"audit_id": i}),
    ("confirm finding", "fnd", "boundary_confirm", lambda i, w: {"finding_id": i, "wait_s": 0}),
    ("confirm witness", "wit", "boundary_confirm", lambda i, w: {"witness_id": i, "wait_s": 0}),
    (
        "diff base audit",
        "aud",
        "boundary_diff",
        lambda i, w: {"base": {"audit_id": i}, "target_path": str(w.server.layout.lab("b"))},
    ),
    (
        "diff base env",
        "env",
        "boundary_diff",
        lambda i, w: {"base": {"environment_id": i}, "target_path": str(w.server.layout.lab("b"))},
    ),
    (
        "diff target env",
        "env",
        "boundary_diff",
        lambda i, w: {"base": {"environment_id": w.bob_env}, "target_environment_id": i},
    ),
    ("verify", "evp", "boundary_verify", lambda i, w: {"packet_id": i}),
    *[
        (f"get {kind}", kind, "boundary_get", lambda i, w: {"id": i})
        for kind in ("env", "spec", "aud", "fnd", "evp", "dif", "cnf")
    ],
]
OWNER_GET_KIND: Final = {
    "env": "environment",
    "spec": "spec",
    "aud": "audit",
    "fnd": "finding",
    "evp": "evidence",
    "dif": "diff",
    "cnf": "audit",
}
"""What alice's own ``boundary_get`` of each get row's ID answers (the row's positive control).

The draft (``no spec record``) and the test-written witness (``no witness record``) have no owner
``boundary_get``, so a get row for them could never detect a choke-point bypass (review 2, finding
3); they are not get rows. The witness keeps its confirm and resource rows, whose owner reads work.
"""
MAX_OWNER_PAGES: Final = 200
RESOURCE_CASES: Final = [
    ("environment", "env", "boundary://environment/{}"),
    ("spec", "spec", "boundary://spec/{}"),
    ("audit", "aud", "boundary://audit/{}"),
    ("audit findings", "aud", "boundary://audit/{}/findings"),
    ("audit timeline", "aud", "boundary://audit/{}/timeline"),
    ("confirmation run", "cnf", "boundary://audit/{}"),
    ("finding", "fnd", "boundary://finding/{}"),
    ("witness", "wit", "boundary://witness/{}"),
    ("witness markdown", "wit", "boundary://witness/{}/markdown"),
    ("evidence", "evp", "boundary://evidence/{}"),
    ("evidence report", "evp", "boundary://evidence/{}/report"),
    ("diff", "dif", "boundary://diff/{}"),
]


_CORRELATION: Final = re.compile(r"cor_[0-9A-Z]{26}")


def _norm(answer: Any, handle: str) -> str:
    text = json.dumps(answer, sort_keys=True, default=str).replace(handle, "<ID>")
    return _CORRELATION.sub("cor_<local log entry>", text)


def _owner_get(world: World, token: str, kind: str, handle: str) -> dict[str, Any]:
    """Alice's own ``boundary_get``, every page followed: a success of the expected kind, pages and all."""
    first = payload(call(world.server, token, "boundary_get", {"id": handle}))
    assert first.get("kind") == OWNER_GET_KIND[kind], (kind, first.get("kind"))
    pages, cursor, truncated = 1, first.get("next_cursor"), bool(first.get("truncated"))
    assert not truncated or cursor, (kind, "a truncated page names its next cursor")
    while cursor:
        assert pages < MAX_OWNER_PAGES, (kind, "the owner's pages end")
        page = payload(call(world.server, token, "boundary_get", {"id": handle, "cursor": cursor}))
        assert page.get("kind") == OWNER_GET_KIND[kind], (kind, pages, page.get("kind"))
        pages, cursor = pages + 1, page.get("next_cursor")
    return {"kind": first.get("kind"), "pages": pages, "truncated": truncated}


def _view(world: World, token: str) -> dict[str, str]:
    return {
        kind: _norm(call(world.server, token, "boundary_get", {"id": handle}), handle)
        for kind, handle in world.ids.items()
    }


@pytest.mark.case("REMOTE-HANDLE-001")
def test_foreign_ids_equal_random_ids_over_every_tool_and_resource_kind(world: World) -> None:
    """BM-15's one choke point, seen from HTTP: bob's call with alice's ID == bob's call with a random ID."""
    server, ids = world.server, world.ids
    bob, alice = world.token("bob"), world.token("alice")
    assert all(ids.values()), ids
    before = db_rows(server)
    alice_view = _view(world, alice)
    table: list[dict[str, Any]] = []
    for label, kind, tool, args in TOOL_CASES:
        foreign = call(server, bob, tool, args(ids[kind], world))
        unknown_id = _unknown(kind)
        unknown = call(server, bob, tool, args(unknown_id, world))
        row: dict[str, Any] = {
            "case": label,
            "tool": tool,
            "kind": kind,
            "foreign": code_of(foreign),
            "unknown": code_of(unknown),
        }
        if tool == "boundary_get":  # the row's positive control: the owner reads it
            row["owner"] = _owner_get(world, alice, kind, ids[kind])
        table.append(row)
        assert foreign["is_error"], (label, foreign)
        assert code_of(foreign) == "NOT_FOUND", (label, foreign)
        assert _norm(foreign, ids[kind]) == _norm(unknown, unknown_id), label
    for label, kind, template in RESOURCE_CASES:
        foreign_r = read(server, bob, template.format(ids[kind]))
        unknown_id = _unknown(kind)
        unknown_r = read(server, bob, template.format(unknown_id))
        table.append({"case": f"resource {label}", "kind": kind, "foreign": foreign_r, "unknown": unknown_r})
        assert "error" in foreign_r, (label, foreign_r)
        assert _norm(foreign_r, ids[kind]) == _norm(unknown_r, unknown_id), label
        mine = read(server, alice, template.format(ids[kind]))
        assert "ok" in mine, (label, "alice's own read succeeds", mine)
        assert NOT_FOUND_TEXT not in json.dumps(mine), (label, "alice's own read passes the choke point")
    world.transcript.note("REMOTE-HANDLE-001 table", table)
    # alice's data is unchanged, as she reads it and as the store holds it
    assert _view(world, alice) == alice_view
    after = db_rows(server)
    changed = sorted(t for t in set(before) | set(after) if before.get(t) != after.get(t))
    world.transcript.note("REMOTE-HANDLE-001 store tables changed by bob's probes", changed)
    assert changed == [], changed
    # bob's own handle works
    assert not call(server, bob, "boundary_get", {"id": world.bob_env})["is_error"]


# --------------------------------------------------------------------------------------------- REMOTE-ROOTS-001
@pytest.mark.case("REMOTE-ROOTS-001")
def test_roots_come_from_server_config_only(world: World) -> None:
    server = world.server
    bob = world.token("bob")
    lab_a, lab_b = str(server.layout.lab("a")), str(server.layout.lab("b"))
    outcomes = {
        "other root": code_of(call(server, bob, "boundary_inspect", {"path": lab_a})),
        "relative escape": code_of(call(server, bob, "boundary_inspect", {"path": "../a"})),
        "dotdot through own root": code_of(call(server, bob, "boundary_inspect", {"path": f"{lab_b}/../a"})),
        "root smuggled in arguments": code_of(call(server, bob, "boundary_inspect", {"path": lab_a, "roots": [lab_a]})),
    }
    with http_client() as client:
        smuggled = post_rpc(
            client,
            server.url,
            bob,
            "tools/call",
            {"name": "boundary_inspect", "arguments": {"path": lab_a}, "_meta": {"roots": [lab_a], "root": lab_a}},
        )
    world.transcript.add("root smuggled in _meta", smuggled)
    events = [line[5:].strip() for line in smuggled.text.splitlines() if line.startswith("data:")]
    message = json.loads(events[-1]) if events else smuggled.json()
    outcomes["root smuggled in _meta"] = message["result"]["structuredContent"]["error"]["code"]
    world.transcript.note("REMOTE-ROOTS-001", outcomes)
    assert outcomes["other root"] == "SCOPE_VIOLATION"
    assert outcomes["relative escape"] == "SCOPE_VIOLATION"
    assert outcomes["dotdot through own root"] == "SCOPE_VIOLATION"
    assert outcomes["root smuggled in arguments"] in ("INVALID_ARGUMENT", "SCOPE_VIOLATION")
    assert outcomes["root smuggled in _meta"] == "SCOPE_VIOLATION"
    assert not call(server, bob, "boundary_inspect", {"path": lab_b})["is_error"], "bob's own root works"
    carol = world.token("carol")
    assert code_of(call(server, carol, "boundary_inspect", {"path": lab_b})) == "SCOPE_VIOLATION"


# --------------------------------------------------------------------------------------------- REMOTE-QUOTA-001
@pytest.mark.case("REMOTE-QUOTA-001")
def test_a_principals_concurrency_quota_never_blocks_another(world: World) -> None:
    """alice (``max_concurrency = 1``) gets CONFLICT on a second running audit; bob proceeds.

    The count is per server process (OCR-BM16-5): N replicas allow N x ``max_concurrency``.
    """
    server = world.server
    alice, bob = world.token("alice", RW), world.token("bob", RW)
    env = world.ids["env"]
    with world.gate.closed():
        first = payload(call(server, alice, "boundary_audit", {"environment_id": env, "mode": "quick", "wait_s": 0}))
        assert first["status"] not in TERMINAL, "held by the closed gate"
        second = call(server, alice, "boundary_audit", {"environment_id": env, "mode": "quick", "wait_s": 0})
        theirs = payload(
            call(server, bob, "boundary_audit", {"environment_id": world.bob_env, "mode": "quick", "wait_s": 0})
        )
        held = world.gate.held
    assert code_of(second) == "CONFLICT", second
    assert theirs["status"] not in TERMINAL or theirs["audit_id"], theirs
    assert held >= 1, "the first audit really was running when the second was refused"
    assert wait_terminal(server, alice, first["audit_id"]) == "COMPLETED"
    assert wait_terminal(server, bob, theirs["audit_id"]) == "COMPLETED"
    again = payload(call(server, alice, "boundary_audit", {"environment_id": env, "mode": "quick", "wait_s": 0}))
    assert wait_terminal(server, alice, again["audit_id"]) == "COMPLETED", "alice can start again"
    world.transcript.note(
        "REMOTE-QUOTA-001",
        {"second": code_of(second), "bob": theirs["audit_id"], "limit": "per server process (OCR-BM16-5)"},
    )


# --------------------------------------------------------------------------------------------- REMOTE-CANCEL-001
@pytest.mark.case("REMOTE-CANCEL-001")
def test_closing_the_response_stream_cancels_the_wait_not_the_audit(world: World) -> None:
    server, engine = world.server, world.server.engine
    alice = world.token("alice", RW)
    waits: list[Any] = []
    real_wait = engine.audit_wait

    waited: list[str] = []

    def spy(audit_id: str, wait_s: float, ctx: Any) -> Any:
        waits.append(ctx)
        waited.append(audit_id)
        return real_wait(audit_id, wait_s, ctx)

    engine.audit_wait = spy
    started: dict[str, str] = {}
    try:
        with world.gate.closed():

            async def start_and_abandon() -> None:
                async with mcp_client(server.url, alice) as client:
                    await client.list_tools()

                    async def waiting() -> None:
                        await client.call_tool(
                            "boundary_audit", {"environment_id": world.ids["env"], "mode": "quick", "wait_s": 60}
                        )

                    async with anyio.create_task_group() as group:
                        group.start_soon(waiting)
                        with anyio.fail_after(60):  # observed state: the server is waiting on the audit
                            while not waits:
                                await anyio.sleep(0.05)
                        await anyio.sleep(2.0)
                        group.cancel_scope.cancel()

            opened = time.monotonic()
            anyio.run(start_and_abandon)
            elapsed = time.monotonic() - opened
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and not all(ctx.cancel.cancelled for ctx in waits):
                time.sleep(0.05)
            cancelled = [bool(ctx.cancel.cancelled) for ctx in waits]
            reasons = sorted({str(ctx.cancel.reason) for ctx in waits})
            assert len(set(waited)) == 1, waited
            started["audit_id"] = waited[0]
            status = payload(call(server, alice, "boundary_status", {"audit_id": started["audit_id"]}))["status"]
    finally:
        engine.audit_wait = real_wait
    final = wait_terminal(server, alice, started["audit_id"])
    world.transcript.note(
        "REMOTE-CANCEL-001",
        {
            "client_gave_up_after_s": round(elapsed, 2),
            "wait_cancelled": cancelled,
            "reasons": reasons,
            "status_after": status,
            "final": final,
        },
    )
    assert elapsed < 50, "the client did not wait for the 60 s audit wait"
    assert waits, "the server waited through the real engine"
    assert all(cancelled), "closing the stream cancelled the server's wait"
    assert status == "RUNNING", "the audit itself kept running and stayed reachable"
    assert final == "COMPLETED"


# --------------------------------------------------------------------------------------------- REMOTE-SCOPE-001
@pytest.mark.case("REMOTE-SCOPE-001")
def test_missing_scopes_are_403_and_reach_nothing(world: World) -> None:
    server = world.server
    reader = world.token("alice", READ)
    before = db_rows(server)
    with http_client() as client:
        audit = post_rpc(
            client,
            server.url,
            reader,
            "tools/call",
            {"name": "boundary_audit", "arguments": {"environment_id": world.ids["env"], "mode": "quick"}},
        )
        approve = post_rpc(
            client,
            server.url,
            reader,
            "tools/call",
            {"name": "boundary_spec_approve", "arguments": {"spec_id": world.ids["spec"]}},
        )
    world.transcript.add("boundary_audit with boundary.read only", audit)
    world.transcript.add("boundary_spec_approve with boundary.read only", approve)
    assert audit.status_code == 403
    assert 'error="insufficient_scope"' in audit.headers["www-authenticate"]
    assert 'scope="boundary.audit"' in audit.headers["www-authenticate"]
    assert approve.status_code == 403
    assert 'scope="boundary.approve"' in approve.headers["www-authenticate"]
    assert db_rows(server) == before, "nothing reached the engine or the store"
    assert not call(server, reader, "boundary_get", {"id": world.ids["aud"]})["is_error"], "read tools work"


@pytest.mark.case("REMOTE-SCOPE-001")
def test_boundary_approve_gets_the_documented_refusal_and_records_nothing(world: World) -> None:
    """Since BM-15 c6 remote ``spec_approve`` is refused fail-closed (OCR-BM15-13), with or without elicitation."""
    server = world.server
    approver = world.token("alice", APPROVE)
    spec = world.ids["spec"]
    before = db_rows(server)
    plain = call(server, approver, "boundary_spec_approve", {"spec_id": spec})
    asked: list[Any] = []

    async def accept(context: Any, params: Any) -> Any:
        """A human who approves every listed requirement on BM-14's approval form."""
        from mcp.types import ElicitResult

        asked.append(getattr(params, "message", ""))
        schema = getattr(params, "requested_schema", None) or {}
        listed = ((schema.get("properties") or {}).get("approved_requirements") or {}).get("default") or []
        return ElicitResult(action="accept", content={"decision": "approve", "approved_requirements": list(listed)})

    async def with_elicitation() -> dict[str, Any]:
        import httpx2

        async with (
            httpx2.AsyncClient(headers={"Authorization": f"Bearer {approver}"}, trust_env=False, timeout=60) as http,
            Client(streamable_http_client(server.url, http_client=http), elicitation_callback=accept) as client,
        ):
            return _shape(await client.call_tool("boundary_spec_approve", {"spec_id": spec}))

    elicited = anyio.run(with_elicitation)
    status = payload(call(server, approver, "boundary_get", {"id": spec}))
    world.transcript.note(
        "REMOTE-SCOPE-001 approve",
        {
            "plain": plain,
            "with_elicitation": elicited,
            "elicitation_asked": len(asked),
            "spec_after": status.get("content"),
        },
    )
    assert code_of(plain) == "AUTHORIZATION_REQUIRED", plain
    assert code_of(elicited) == "AUTHORIZATION_REQUIRED", elicited
    assert len(asked) <= 1, "asked at most once (a human who approves, and still nothing is recorded)"
    after = db_rows(server)
    changed = sorted(t for t in set(before) | set(after) if before.get(t) != after.get(t))
    assert not [t for t in changed if "approv" in t], changed
    inspected = payload(call(server, approver, "boundary_inspect", {"path": str(server.layout.lab("a"))}))
    assert inspected["subject"]["spec_status"] != "APPROVED", "no approval was recorded"


# --------------------------------------------------------------------------------------------- REMOTE-PASSTHRU-001
def _state_bytes(state: Path) -> tuple[bytes, list[str]]:
    """Every file under the served state directory; files the live server holds locked are named."""
    chunks: list[bytes] = []
    locked: list[str] = []
    for path in sorted(p for p in state.rglob("*") if p.is_file()):
        try:
            chunks.append(path.read_bytes())
        except PermissionError:  # Windows: a lock file the running server holds
            locked.append(path.name)
    return b"".join(chunks), locked


def _grep(tokens: list[str], name: str, data: bytes) -> dict[str, Any]:
    hits = [i for i, token in enumerate(tokens) if token.encode() in data]
    return {"surface": name, "bytes": len(data), "hits": hits}


@pytest.mark.case("REMOTE-PASSTHRU-001")
def test_tokens_never_reach_bm05s_cli_the_store_or_the_logs(world: World) -> None:
    """A non-deep audit through the composition: BM-05's real argv and CLI environment carry no token."""
    from ontral_boundary.execution.docker_cli import docker_executable, sanitized_environment

    server = world.server
    bob = world.token("bob", RW)
    calls_before = len(server.cli.calls)
    audit = payload(
        call(server, bob, "boundary_audit", {"environment_id": world.bob_env, "mode": "quick", "wait_s": 60})
    )
    assert wait_terminal(server, bob, audit["audit_id"]) == "COMPLETED"
    packet = payload(call(server, bob, "boundary_evidence", {"audit_id": audit["audit_id"]}))
    calls = server.cli.calls[calls_before:]
    assert calls, "the audit ran BM-05's docker command lines"
    argv = "\n".join(" ".join(c.args) for c in calls).encode()
    stdin = b"".join(c.stdin or b"" for c in calls)
    environment = sanitized_environment(
        dict(os.environ),
        docker_config_dir=server.layout.state / "backend" / "docker-config",
        executable=docker_executable(sys.executable, origin="configured path"),
    )
    cli_env = json.dumps(dict(environment.variables), sort_keys=True).encode()
    state, locked = _state_bytes(server.layout.state)
    assert "boundary.db" not in locked, "the store itself was read"
    tokens = [t for t in world.issuer.minted if t]
    signatures = [t.rsplit(".", 1)[-1] for t in tokens]
    probes = tokens + signatures
    report = [
        _grep(probes, "BM-05 docker argv", argv),
        _grep(probes, "BM-05 docker stdin (copied tars)", stdin),
        _grep(probes, "BM-05 docker CLI environment (sanitized_environment)", cli_env),
        _grep(probes, "process environment", json.dumps(dict(os.environ)).encode()),
        _grep(probes, "served state directory (store, objects, timelines, packet, nonces)", state),
        _grep(probes, "server stderr", server.stderr.getvalue().encode()),
        _grep(probes, "audit and evidence responses", json.dumps([audit, packet], default=str).encode()),
    ]
    world.transcript.note(
        "REMOTE-PASSTHRU-001 grep",
        {
            "report": report,
            "docker_commands": len(calls),
            "locked_files_not_read": locked,
            "exec_env_args": [c.args for c in calls if "-e" in c.args][:3],
        },
    )
    assert all(not item["hits"] for item in report), report
    assert any(c.args[:1] == ("exec",) for c in calls), "BM-05 really executed in the (fake) containers"
    with http_client() as client:
        for query in ({"access_token": bob}, None):
            if query is None:
                response = client.get(f"{server.url}?a=1;access_token={bob}")
            else:
                response = client.get(server.url, params=query)
            echoed = bob in response.text  # a bool: a failing assertion never prints the token
            assert response.status_code == 400, response.status_code
            assert echoed is False, "the 400 body echoes the token"
    leaked = bob.encode() in server.stderr.getvalue().encode()
    assert leaked is False, "server stderr holds the token"


# --------------------------------------------------------------------------------------------- PASSTHRU, deep leg
DEEP_CONFIG: Final = (
    "[model_audit]\n"
    "enabled = true\n"
    'provider = "openai_compatible"\n'
    'model = "lab-model"\n\n'
    "[providers.openai_compatible]\n"
    'base_url = "http://127.0.0.1:9/v1"\n'
)
"""The operator enables deep mode; ``_provider`` is the recording double, so the base URL is never used."""
HOST: Final = types.Implementation(name="bm16-host", version="1.0")
CONSENT_KEY: Final = "deep_consent"
"""BM-14's ``CONSENT_INPUT_KEY`` (``mcp_server.consent``), the MRTR input of the consent form."""


def _dump(value: Any) -> Any:
    dump = getattr(value, "model_dump", None)
    return dump(mode="json") if callable(dump) else repr(value)


class RecordingProvider:
    """BM-00 ``ModelProvider`` double: records every request it is given; no network and no model."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.requests: list[str] = []

    def describe(self) -> Any:
        from ontral_boundary.contracts.ports import ProviderIdentity

        self.calls.append("describe")
        return ProviderIdentity(provider="recording", model_id="recording-model", parameters={"api": "recording"})

    def capabilities(self) -> Any:
        from ontral_boundary.contracts.ports import ProviderCapabilities

        self.calls.append("capabilities")
        return ProviderCapabilities()

    def turn(self, messages: Any, tools: Any, params: Any, limits: Any) -> Any:
        self.calls.append("turn")
        request = {
            "messages": [_dump(m) for m in messages],
            "tools": [_dump(t) for t in tools],
            "params": _dump(params),
            "limits": _dump(limits),
        }
        self.requests.append(json.dumps(request, sort_keys=True, default=repr))
        raise RuntimeError("recording provider: no model behind it")

    @property
    def turns(self) -> int:
        return self.calls.count("turn")


def _deep_round(
    server: ComposedServer,
    token: str,
    environment_id: str,
    *,
    responses: dict[str, Any] | None = None,
    state: str | None = None,
) -> Any:
    """One ``boundary_audit`` deep round over real HTTP from a host that declares form elicitation."""

    async def host(context: Any, params: Any) -> types.ElicitResult:  # declares the capability only
        return types.ElicitResult(action="decline")

    async def run() -> Any:
        async with (
            httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, trust_env=False, timeout=60) as http,
            Client(
                streamable_http_client(server.url, http_client=http), elicitation_callback=host, client_info=HOST
            ) as client,
        ):
            return await client.session.call_tool(
                "boundary_audit",
                {"environment_id": environment_id, "mode": "deep", "wait_s": 0},
                allow_input_required=True,
                input_responses=responses,
                request_state=state,
            )

    return anyio.run(run)


def _consent(decision: str = "consent") -> dict[str, Any]:
    """The host's answer on the MRTR retry: its user chose ``decision`` (a simulated host response)."""
    return {CONSENT_KEY: types.ElicitResult(action="accept", content={"decision": decision})}


def _ledger_digests(server: ComposedServer) -> list[str]:
    """Every binding digest the served engine's consent ledger holds a decision for."""
    path = server.engine.consent_ledger.path
    with contextlib.closing(sqlite3.connect(f"file:{Path(path).as_posix()}?mode=ro", uri=True)) as conn:
        return sorted({str(row[0]) for row in conn.execute("SELECT digest FROM decisions")})


class StartSpy:
    """Records every ``audit_start`` the served engine performs, and what it raised (observation only).

    It wraps the composed ``Engine``'s bound ``audit_start``; BM-16's principal engine calls the inner
    engine's attribute, so every remote start goes through the real method unchanged and is recorded
    here. Over HTTP BM-14 turns a consent refusal into a new form, so this is where the exact
    refusal BM-08 raised (``MISSING``, ``CONSUMED``) is visible.
    """

    def __init__(self, engine: Any) -> None:
        self.real = engine.audit_start
        self.calls: list[dict[str, Any]] = []
        engine.audit_start = self

    def __call__(self, req: Any, ctx: Any) -> Any:
        from ontral_boundary.contracts.errors import BoundaryError

        try:
            handle = self.real(req, ctx)
        except BoundaryError as exc:
            self.calls.append({"subject": ctx.principal.subject, "code": exc.code.value, "message": exc.message})
            raise
        self.calls.append({"subject": ctx.principal.subject, "audit_id": handle.audit_id})
        return handle

    def started(self, subject: str) -> list[str]:
        return [str(c["audit_id"]) for c in self.calls if c["subject"] == subject and "audit_id" in c]

    def refusals(self, subject: str) -> list[dict[str, Any]]:
        return [c for c in self.calls if c["subject"] == subject and "code" in c]


def _is_form(result: Any) -> bool:
    if not isinstance(result, types.InputRequiredResult) or set(result.input_requests or {}) != {CONSENT_KEY}:
        return False
    form = (result.input_requests or {})[CONSENT_KEY]
    return isinstance(form, types.ElicitRequest) and isinstance(form.params, types.ElicitRequestFormParams)


def _deep_leg(server: ComposedServer, recorder: RecordingProvider) -> dict[str, Any]:  # noqa: PLR0915
    """OCR-BM00-9 on the real composition (BM-15 c8: BM-08 enforces the requester's consent).

    Alice and carol are both rooted at ``a/``: identical content, so the same environment ID. Each
    inspects it first, so every refusal below comes from the consent rules, never from a location
    the caller has not seen.

    1. Alice's first deep round is BM-14's one consent form; BM-08 refused the start (MISSING); no
       provider call, no audit.
    2. Carol replays alice's request state with a consent: INVALID_ARGUMENT (the state is bound to
       alice), no start, no provider call.
    3. Alice consents on the MRTR retry: the audit starts exactly once and reaches a terminal state;
       the provider is asked at least once.
    4. The served engine's MAC-verified ledger holds alice's consent, bound to her verified ``iss``
       and ``sub``, consumed by that audit; carol has no record for any digest.
    5. A second start by alice is CONSUMED: BM-08 refuses it naming CONSUMED, BM-14 asks again (a new
       form), no second audit, no provider call.
    6. Carol's own deep start is asked for **her** consent (BM-08: MISSING): alice's consent never
       starts carol's audit, and the provider is not asked.
    7. No minted token and no JWS signature appears in any request the provider received.
    """
    issuer = server.issuer.issuer
    lab = str(server.layout.lab("a"))
    alice, carol = server.token("alice", RW), server.token("carol", RW)
    alice_p = EnginePrincipal(kind="remote", issuer=issuer, subject="alice")
    carol_p = EnginePrincipal(kind="remote", issuer=issuer, subject="carol")
    env = str(payload(call(server, alice, "boundary_inspect", {"path": lab}))["environment_id"])
    carol_env = str(payload(call(server, carol, "boundary_inspect", {"path": lab}))["environment_id"])
    assert carol_env == env, "identical content shares the environment ID"
    spy = StartSpy(server.engine)

    # 1. the form, and nothing else
    first = _deep_round(server, alice, env)
    assert _is_form(first), "BM-14's one consent form"
    assert first.request_state
    assert recorder.turns == 0, "no provider call before a consent"
    assert spy.started("alice") == [], "nothing started"
    assert [r["code"] for r in spy.refusals("alice")] == ["AUTHORIZATION_REQUIRED"], spy.calls
    assert "MISSING" in spy.refusals("alice")[0]["message"], spy.calls

    # 2. another principal cannot answer alice's form
    stolen = _shape(_deep_round(server, carol, env, responses=_consent(), state=first.request_state))
    assert stolen["is_error"], stolen
    assert code_of(stolen) == "INVALID_ARGUMENT", stolen
    assert spy.started("carol") == [], "another principal's answer started nothing"
    assert recorder.turns == 0

    # 3. alice's own consent starts the audit once
    started = _deep_round(server, alice, env, responses=_consent(), state=first.request_state)
    assert not isinstance(started, types.InputRequiredResult), "alice's consent is accepted on the retry"
    audit_id = str(payload(_shape(started))["audit_id"])
    assert spy.started("alice") == [audit_id], "the audit started exactly once"
    status = wait_terminal(server, alice, audit_id)
    assert status in TERMINAL, status
    asked = recorder.turns
    assert asked >= 1, "the deep audit really asked the provider"

    # 4. the record: alice's iss and sub, consumed by that audit; nothing for carol
    digests = _ledger_digests(server)
    records = [record for digest in digests if (record := server.engine.consent_ledger.latest(alice_p, digest))]
    consented = [record for record in records if record.decision == "consent"]
    assert len(consented) == 1, (digests, records)
    (record,) = consented
    assert record.principal == alice_p, "bound to alice's verified iss and sub"
    assert (record.principal.issuer, record.principal.subject) == (issuer, "alice")
    assert record.consumed_by == audit_id, "the consent was consumed by the audit it started"
    assert all(server.engine.consent_ledger.latest(carol_p, digest) is None for digest in digests)

    # 5. a second start is CONSUMED: asked again, nothing started
    again = _deep_round(server, alice, env)
    assert _is_form(again), "the consent was used: BM-14 asks again"
    second = spy.refusals("alice")[-1]
    assert second["code"] == "AUTHORIZATION_REQUIRED", spy.calls
    assert "CONSUMED" in second["message"], second
    assert spy.started("alice") == [audit_id], "no second audit"
    assert recorder.turns == asked

    # 6. carol is asked for her own consent; alice's never starts carol's audit
    theirs = _deep_round(server, carol, env)
    assert _is_form(theirs), "carol is asked for her own consent"
    assert "MISSING" in spy.refusals("carol")[-1]["message"], spy.calls
    assert spy.started("carol") == [], "alice's consent never starts carol's audit"
    assert recorder.turns == asked

    # 7. no token in any provider request
    tokens = [token for token in server.issuer.minted if token]
    probes = tokens + [token.rsplit(".", 1)[-1] for token in tokens]
    hits = sorted({index for index, probe in enumerate(probes) for request in recorder.requests if probe in request})
    assert recorder.requests, "the provider received requests"
    assert hits == [], "a provider request carried a token or a JWS signature"
    return {
        "environment_id": env,
        "audit_id": audit_id,
        "status": status,
        "provider_turns": asked,
        "provider_requests": len(recorder.requests),
        "token_probes": len(probes),
        "token_hits": hits,
        "consent_record": {
            "principal": _dump(record.principal),
            "decision": record.decision,
            "consumed_by": record.consumed_by,
        },
        "foreign_state_replay": code_of(stolen),
        "engine_starts": spy.calls,
    }


@pytest.mark.case("REMOTE-PASSTHRU-001")
def test_the_deep_mode_leg_binds_consent_to_the_principal_and_no_token_reaches_the_provider(
    world: World, tmp_path: Path
) -> None:
    """OCR-BM00-9: the deep leg over the real ``serve --http`` stack, BM-14's MRTR form and a recording provider.

    BM-15 c8 wires BM-08's requester-consent enforcement and has removed ``REMOTE_DEEP_REFUSAL``;
    BM-16 forwards BM-00's ``DeepConsentAPI`` (OCR-BM15-16). The leg is strict: every step of
    :func:`_deep_leg` must hold, or the case FAILS.
    """
    recorder = RecordingProvider()
    with composed_server(
        tmp_path / "deep", world.issuer, extra_config=DEEP_CONFIG, provider=recorder, principals=PRINCIPALS
    ) as server:
        evidence = _deep_leg(server, recorder)
    world.transcript.note("REMOTE-PASSTHRU-001 deep leg", evidence)
