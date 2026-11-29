"""No session affinity, restarts, the 2025-11-25 compatibility path and host cancellation.

Cases: MCP-STATELESS-001, MCP-STATELESS-002, MCP-LEGACY-001, MCP-TOOL-CANCEL-001 (NEGATIVE). Each
runs over separate server instances: real stdio subprocesses (each ``client()`` is a new process)
and in-process servers sharing the same store directory. The store is a test double, not BM-02.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any

import anyio
import mcp_types as types
import pytest
from bm14_checks import ENV_ID, SPEC_ID, check_bounded, error_of, structured, transcript
from bm14_doubles import approval_request, model_spec, read_json
from bm14_harness import HERE, wait_gone
from bm14_python import child_argv
from mcp.shared.exceptions import MCPError

from ontral_boundary.contracts import fakes
from ontral_boundary.contracts.engine import SpecApproveResult
from ontral_boundary.contracts.ids import mint_handle

OWNER = HERE / "audit_owner.py"
OWNER_DURATION_S = 12.0
"""Long enough that both server restarts happen while the audit is RUNNING, on every interpreter."""


def store_scenario(store: Path, duration_s: float = 3.0) -> dict[str, Any]:
    return {"engine": "store", "store": {"directory": str(store), "duration_s": duration_s, "phases": 20}}


def timeline_events(result: types.ReadResourceResult) -> int:
    content = result.contents[0]
    assert isinstance(content, types.TextResourceContents)
    return len(json.loads(content.text)["events"])


def shared(make_harness: Any, transport: str, store: Path, first: Any = None, **extra: Any) -> Any:
    """A new server instance on the same store (and, after the first, the same request-state key)."""
    scenario: dict[str, Any] = {**store_scenario(store), **extra}
    if first is not None:
        scenario["state_key_file"] = first.scenario["state_key_file"]
        scenario["nonce_dir"] = first.scenario["nonce_dir"]
    return make_harness(transport, **scenario)


# --------------------------------------------------------------------------------------------
# MCP-STATELESS-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-STATELESS-001")
def test_explicit_audit_id_works_without_session_affinity(
    transport: str, make_harness: Any, tmp_path: Path, write_evidence: Any
) -> None:
    store = tmp_path / "store"
    server_a = shared(make_harness, transport, store)
    server_b = shared(make_harness, transport, store, first=server_a)

    async def run() -> dict[str, Any]:
        out: dict[str, Any] = {}
        async with server_a.client() as client:
            started = await client.call_tool("boundary_audit", {"environment_id": ENV_ID, "wait_s": 0})
            out["a_start"] = started
        audit_id = structured(started)["audit_id"]
        async with server_b.client() as client:
            out["b_status"] = await client.call_tool("boundary_status", {"audit_id": audit_id})
            out["b_timeline"] = await client.read_resource(f"boundary://audit/{audit_id}/timeline", cache_mode="bypass")
        return out

    out = anyio.run(run)
    audit_id = structured(out["a_start"])["audit_id"]
    record = read_json(store / "audits" / f"{audit_id}.json")
    write_evidence(
        f"stateless_001_{transport}.json",
        {
            "a_start": transcript(out["a_start"]),
            "b_status": transcript(out["b_status"]),
            "store_record": record,
            "server_a_log": server_a.server_log().splitlines()[-20:],
            "server_b_log": server_b.server_log().splitlines()[-20:],
            "pids": {"a": server_a.pids, "b": server_b.pids},
        },
    )
    assert structured(out["a_start"])["status"] == "RUNNING"
    b = check_bounded("boundary_status", out["b_status"])
    assert b["audit_id"] == audit_id
    assert b["status"] == record["status"], "B returns the audit's current state from the shared store"
    assert timeline_events(out["b_timeline"]) >= 0
    assert "audit_start" in server_a.methods()
    assert "audit_start" not in server_b.methods(), "B never started anything: the ID alone was enough"
    if transport == "stdio":
        assert server_a.pids
        assert server_b.pids
        assert set(server_a.pids).isdisjoint(server_b.pids), "two different server processes"
        assert all(wait_gone(pid, 0.5) for pid in server_a.pids + server_b.pids)
        assert re.search(r"tool boundary_status finished in \d+ ms: (RUNNING|COMPLETED)", server_b.server_log())


@pytest.mark.case("MCP-STATELESS-001")
def test_approval_state_from_one_instance_completes_on_another(
    transport: str, make_harness: Any, tmp_path: Path
) -> None:
    script = {
        "spec_approval_request": [{"builder": "approval_request", "kwargs": {"ids": ["R1"]}}],
        "spec_approve": [
            model_spec(
                SpecApproveResult(spec_id=SPEC_ID, status="APPROVED", approved_requirements=("R1",), next_actions=())
            )
        ],
    }
    server_a = make_harness(transport, script=script)
    server_b = make_harness(
        transport,
        script=script,
        state_key_file=server_a.scenario["state_key_file"],
        nonce_dir=server_a.scenario["nonce_dir"],
    )

    async def accept(context: Any, params: Any) -> types.ElicitResult:
        return types.ElicitResult(action="accept", content={"decision": "approve"})

    async def run() -> tuple[Any, Any]:
        async with server_a.client(elicitation_callback=accept) as client:
            first = await client.session.call_tool(
                "boundary_spec_approve", {"spec_id": SPEC_ID}, allow_input_required=True
            )
        assert isinstance(first, types.InputRequiredResult)
        responses = {"approval": types.ElicitResult(action="accept", content={"decision": "approve"})}
        async with server_b.client(elicitation_callback=accept) as client:
            done = await client.session.call_tool(
                "boundary_spec_approve",
                {"spec_id": SPEC_ID},
                input_responses=responses,
                request_state=first.request_state,
                allow_input_required=True,
            )
        async with server_a.client(elicitation_callback=accept) as client:
            replay = await client.session.call_tool(
                "boundary_spec_approve",
                {"spec_id": SPEC_ID},
                input_responses=responses,
                request_state=first.request_state,
                allow_input_required=True,
            )
        return done, replay

    done, replay = anyio.run(run)
    assert check_bounded("boundary_spec_approve", done)["status"] == "APPROVED"
    assert error_of(replay)["code"] == "INVALID_ARGUMENT", "the shared nonce store rejects a replay on any instance"
    assert "spec_approve" not in server_a.methods()
    assert server_b.methods().count("spec_approve") == 1


# --------------------------------------------------------------------------------------------
# MCP-STATELESS-002
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-STATELESS-002")
def test_server_restarts_mid_audit_do_not_lose_state(
    transport: str, make_harness: Any, tmp_path: Path, write_evidence: Any
) -> None:
    store = tmp_path / "store"
    audit_id = mint_handle("aud")
    ready = tmp_path / "owner.ready"
    owner = subprocess.Popen(
        child_argv(str(OWNER), str(store), audit_id, "tester", str(OWNER_DURATION_S), str(ready)),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    polls: list[dict[str, Any]] = []
    try:
        deadline = time.monotonic() + 20
        while not ready.exists():
            assert time.monotonic() < deadline, "the owner process did not start"
            assert owner.poll() is None, "the owner process exited early"
            time.sleep(0.05)

        async def session(index: int, until_terminal: bool) -> None:
            server = shared(make_harness, transport, store)
            async with server.client() as client:
                for _ in range(200):
                    status = await client.call_tool("boundary_status", {"audit_id": audit_id})
                    timeline = await client.read_resource(f"boundary://audit/{audit_id}/timeline", cache_mode="bypass")
                    data = check_bounded("boundary_status", status)
                    polls.append({"server": index, "status": data["status"], "events": timeline_events(timeline)})
                    if data["status"] != "RUNNING" or (not until_terminal and len(polls) >= 3 * (index + 1)):
                        break
                    await anyio.sleep(0.2)
            assert "audit_start" not in server.methods()

        async def run() -> None:
            await session(0, until_terminal=False)
            await session(1, until_terminal=False)
            await session(2, until_terminal=True)

        anyio.run(run)
        owner.wait(timeout=30)
    finally:
        if owner.poll() is None:
            owner.kill()
            owner.wait(timeout=10)
    write_evidence(f"stateless_002_{transport}.json", {"audit_id": audit_id, "poll_log": polls})
    assert owner.returncode == 0
    assert {p["server"] for p in polls} == {0, 1, 2}, "three server instances (two restarts) answered"
    statuses = [p["status"] for p in polls]
    assert statuses[-1] == "COMPLETED", "polling eventually reaches the terminal result"
    first_done = statuses.index("COMPLETED")
    assert set(statuses[:first_done]) == {"RUNNING"}
    assert set(statuses[first_done:]) == {"COMPLETED"}, "a terminal result never goes back to RUNNING"
    for index in (0, 1):
        assert any(p["server"] == index and p["status"] == "RUNNING" for p in polls), "restarted mid-audit"
    events = [p["events"] for p in polls]
    assert events == sorted(events), "progress is consistent (never goes backwards) across restarts"


# --------------------------------------------------------------------------------------------
# MCP-LEGACY-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-LEGACY-001")
def test_legacy_display_unsafe_text_is_refused_without_elicitation(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """R14-14 ruling (a) on the 2025-11-25 path: no ``elicitation/create`` for display-unsafe text.

    Replaces the Phase C R14-11 test that asserted a masked ``elicitation/create``; its non-leak
    assertions are kept (now because nothing is sent). The answer is a simulated host response.
    """
    from bm14_doubles import FAKE_AWS_KEY, FAKE_GITHUB_TOKEN, model_spec
    from test_approval import LEAKY_STATEMENT, REQUIREMENTS, approved_result, assert_display_unsafe_refusal

    assert FAKE_AWS_KEY in LEAKY_STATEMENT, "precondition: the planted statement holds the key"
    assert FAKE_GITHUB_TOKEN in LEAKY_STATEMENT
    request = {"builder": "approval_request", "kwargs": {"ids": list(REQUIREMENTS), "extra": LEAKY_STATEMENT}}
    harness = make_harness(
        transport, script={"spec_approval_request": [request], "spec_approve": [model_spec(approved_result())]}
    )
    asked: list[str] = []

    async def remember(context: Any, params: Any) -> types.ElicitResult:
        """Simulated host response that records what would have been shown."""
        asked.append(params.message)
        return types.ElicitResult(action="accept", content={"decision": "approve"})

    async def run() -> types.CallToolResult:
        async with harness.client(mode="legacy", elicitation_callback=remember) as client:
            assert client.protocol_version == "2025-11-25"
            answer = await client.call_tool("boundary_spec_approve", {"spec_id": SPEC_ID})
        assert isinstance(answer, types.CallToolResult)
        return answer

    result = anyio.run(run)
    write_evidence(f"legacy_approval_display_unsafe_{transport}.json", {"asked": asked, "result": transcript(result)})
    assert asked == [], "no elicitation/create was sent"
    assert_display_unsafe_refusal(result)
    assert "spec_approve" not in harness.methods(), "nothing recorded"


@pytest.mark.case("MCP-LEGACY-001")
def test_legacy_changes_while_the_form_is_shown_are_refused(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """Ruling (c) on the 2025-11-25 path: the request is recomputed after the human's answer.

    The second ``spec_approval_request`` answer is the recomputation after the (simulated host)
    answer; a changed binding digest, shown text or a newly display-unsafe text refuses.
    """
    from bm14_doubles import model_spec
    from test_approval import REQUIREMENTS, _changed, approved_result, assert_display_unsafe_refusal

    outcomes: dict[str, Any] = {}
    asked: dict[str, int] = {}
    recorded: dict[str, int] = {}
    for kind in ("unchanged", "binding", "text", "became_unsafe"):
        original = {"builder": "approval_request", "kwargs": {"ids": list(REQUIREMENTS)}}
        script = {"spec_approval_request": [original, _changed(kind)], "spec_approve": [model_spec(approved_result())]}
        harness = make_harness(transport, script=script)
        shown: list[str] = []

        async def remember(context: Any, params: Any, shown: list[str] = shown) -> types.ElicitResult:
            """Simulated host response."""
            shown.append(params.message)
            return types.ElicitResult(action="accept", content={"decision": "approve"})

        async def run(harness: Any = harness, remember: Any = remember) -> Any:
            async with harness.client(mode="legacy", elicitation_callback=remember) as client:
                return await client.call_tool("boundary_spec_approve", {"spec_id": SPEC_ID})

        outcomes[kind] = anyio.run(run)
        asked[kind] = len(shown)
        recorded[kind] = harness.methods().count("spec_approve")
    write_evidence(
        f"legacy_changes_{transport}.json",
        {"responses": {k: transcript(v) for k, v in outcomes.items()}, "asked": asked, "recorded": recorded},
    )
    assert check_bounded("boundary_spec_approve", outcomes["unchanged"])["status"] == "APPROVED", "control"
    assert recorded["unchanged"] == 1
    for kind in ("binding", "text"):
        error = error_of(outcomes[kind])
        assert error["code"] == "INVALID_ARGUMENT", kind
        assert "approval request expired or invalid" in error["message"], kind
    assert_display_unsafe_refusal(outcomes["became_unsafe"])
    for kind in ("binding", "text", "became_unsafe"):
        assert asked[kind] == 1, f"{kind}: the (safe) original form was shown once"
        assert recorded[kind] == 0, f"{kind}: nothing recorded"


@pytest.mark.case("MCP-LEGACY-001")
def test_legacy_revision_is_served_by_the_sdk_compatibility_path(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    script = {
        "audit_result": [model_spec(fakes.canned_audit_completed())],
        "spec_approval_request": [{"builder": "approval_request", "kwargs": {"ids": ["R1", "R2"]}}],
        "spec_approve": [
            model_spec(
                SpecApproveResult(
                    spec_id=SPEC_ID, status="APPROVED", approved_requirements=("R1", "R2"), next_actions=()
                )
            )
        ],
        "read_resource": [
            {
                "builder": "resource",
                "kwargs": {
                    "uri": f"boundary://audit/{fakes.FAKE_AUDIT_ID}",
                    "mime": "application/json",
                    "text": '{"status":"COMPLETED"}',
                },
            },
            {"error": "NOT_FOUND", "detail": "unknown audit"},
        ],
    }
    harness = make_harness(transport, script=script)
    asked: list[str] = []

    async def accept(context: Any, params: Any) -> types.ElicitResult:
        asked.append(params.message)
        return types.ElicitResult(action="accept", content={"decision": "approve"})

    async def run() -> dict[str, Any]:
        out: dict[str, Any] = {}
        async with harness.client(mode="legacy", elicitation_callback=accept) as client:
            out["version"] = client.protocol_version
            out["tools"] = await client.list_tools()
            out["audit"] = await client.call_tool("boundary_audit", {"environment_id": ENV_ID, "wait_s": 1})
            out["templates"] = await client.list_resource_templates()
            out["guide"] = await client.read_resource("boundary://guide/evidence-levels")
            out["audit_resource"] = await client.read_resource(f"boundary://audit/{fakes.FAKE_AUDIT_ID}")
            try:
                await client.read_resource("boundary://audit/" + "aud_" + "0" * 25 + "9")
            except MCPError as exc:
                out["unknown"] = exc.error
            out["prompt"] = await client.get_prompt("review_boundary_findings", {"audit_id": fakes.FAKE_AUDIT_ID})
            out["approve_elicited"] = await client.call_tool("boundary_spec_approve", {"spec_id": SPEC_ID})
        async with harness.client(mode="legacy") as client:
            out["approve_no_elicitation"] = await client.call_tool("boundary_spec_approve", {"spec_id": SPEC_ID})
        return out

    out = anyio.run(run)
    write_evidence(
        f"legacy_001_{transport}.json",
        {
            k: (v.model_dump(by_alias=True, mode="json", exclude_none=True) if hasattr(v, "model_dump") else v)
            for k, v in out.items()
        },
    )
    assert out["version"] == "2025-11-25"
    assert len(out["tools"].tools) == 12
    assert check_bounded("boundary_audit", out["audit"])["status"] == "COMPLETED"
    assert len(out["templates"].resource_templates) == 12
    guide = out["guide"].contents[0]
    assert isinstance(guide, types.TextResourceContents)
    assert guide.mime_type == "text/markdown"
    assert out["unknown"].code == -32002, "2025-11-25 resource-not-found code"
    assert out["prompt"].messages
    approved = check_bounded("boundary_spec_approve", out["approve_elicited"])
    assert approved["status"] == "APPROVED"
    assert approved["channel"] == "mcp_elicitation"
    assert len(asked) == 1, "legacy elicitation asked the human once, during the call"
    assert "R1: Requirement R1 text, verbatim." in asked[0]
    assert error_of(out["approve_no_elicitation"])["code"] == "AUTHORIZATION_REQUIRED"
    recorded = [c["request"] for c in harness.calls() if c["method"] == "spec_approve"]
    assert len(recorded) == 1
    assert recorded[0]["channel"] == "mcp_elicitation"
    assert recorded[0]["binding_digest"] == approval_request().binding_digest


# --------------------------------------------------------------------------------------------
# MCP-TOOL-CANCEL-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-TOOL-CANCEL-001")
def test_host_cancellation_stops_the_wait_only_and_cancel_is_idempotent(
    transport: str, make_harness: Any, tmp_path: Path, write_evidence: Any, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("INFO", logger="ontral_boundary.mcp_server")
    store = tmp_path / "store"
    harness = make_harness(transport, **store_scenario(store, duration_s=120.0))

    async def run() -> dict[str, Any]:
        out: dict[str, Any] = {}
        async with harness.client() as client:
            started = time.monotonic()
            with anyio.move_on_after(1.5) as scope:
                await client.call_tool("boundary_audit", {"environment_id": ENV_ID, "wait_s": 60})
            out["host_cancelled"] = scope.cancelled_caught
            out["cancel_seconds"] = round(time.monotonic() - started, 3)
            audits = sorted((store / "audits").glob("*.json"))
            assert len(audits) == 1
            audit_id = audits[0].stem
            out["audit_id"] = audit_id
            await anyio.sleep(0.5)
            out["after_host_cancel"] = await client.call_tool("boundary_status", {"audit_id": audit_id})
            out["cancel_1"] = await client.call_tool("boundary_cancel", {"audit_id": audit_id, "reason": "user asked"})
            out["cancel_2"] = await client.call_tool("boundary_cancel", {"audit_id": audit_id})
            out["final"] = await client.call_tool("boundary_status", {"audit_id": audit_id})
        return out

    out = anyio.run(run)
    log = harness.server_log() if transport == "stdio" else caplog.text
    write_evidence(
        f"cancel_001_{transport}.json",
        {
            **{k: (transcript(v) if isinstance(v, types.CallToolResult) else v) for k, v in out.items()},
            "engine_calls": harness.methods(),
            "server_log_tool_lines": [line for line in log.splitlines() if "tool boundary_" in line],
        },
    )
    assert out["host_cancelled"] is True
    assert out["cancel_seconds"] < 10, "the host cancellation ended the wait promptly"
    assert structured(out["after_host_cancel"])["status"] == "RUNNING", "the audit keeps running"
    methods = harness.methods()
    assert methods.index("cancel") > methods.index("audit_start")
    assert methods.count("cancel") == 2, "only the two explicit boundary_cancel calls cancel"
    assert structured(out["cancel_1"])["status"] in ("CANCEL_REQUESTED", "CANCELLED")
    assert structured(out["cancel_2"])["status"] == "ALREADY_TERMINAL"
    final = check_bounded("boundary_status", out["final"])
    assert final["status"] == "CANCELLED"
    assert final["overall"]["verdict"] == "INCOMPLETE", "a cancelled audit never reports PASS"
    assert "tool boundary_audit finished" in log
    assert "CANCELLED_BY_HOST" in log
