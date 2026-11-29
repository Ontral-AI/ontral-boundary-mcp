"""The long-audit lifecycle on every host: structured results, bounded waits, polling, progress.

Cases: MCP-TOOL-001, MCP-DEGRADE-001, MCP-DEGRADE-002, MCP-TOOL-STATUS-001, MCP-PROGRESS-001,
MCP-TOOL-CONFIRM-001, MCP-RESULT-SIZE-001. Engines are BM-00 ``FakeEngine`` scripts or the
store-backed double; nothing here exercises a real audit engine.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

import anyio
import mcp_types as types
import pytest
from bm14_checks import (
    AUDIT_ID,
    ENV_ID,
    FINDING_ID,
    UNKNOWN_AUDIT_ID,
    check_bounded,
    error_of,
    json_size,
    links,
    schema_errors,
    structured,
    texts,
    transcript,
)
from bm14_doubles import create_audit, model_spec, write_json
from mcp.client import advertise

from ontral_boundary.contracts import fakes
from ontral_boundary.contracts.engine import DraftRequirement, SpecDraftResult, VerifyCheck, VerifyResult
from ontral_boundary.contracts.enums import DiffDecision, Property, SpecStatus
from ontral_boundary.contracts.records import DiffResult, EvidenceDecision, Limits, NextAction, RerunPlan
from ontral_boundary.contracts.redaction import mask_credentials
from ontral_boundary.mcp_server import summaries
from ontral_boundary.mcp_server.catalog import load_tool_catalog
from ontral_boundary.mcp_server.results import shape_payload

TASKS_EXTENSION = "io.modelcontextprotocol/tasks"


def completed_spec() -> dict[str, Any]:
    return model_spec(fakes.canned_audit_completed())


# --------------------------------------------------------------------------------------------
# MCP-TOOL-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-TOOL-001")
def test_audit_advertises_frozen_schema_and_returns_structured_result(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    harness = make_harness(transport, script={"audit_result": [completed_spec()]})
    frozen_in = json.loads(Path(harness_schema("boundary_audit", "input")).read_text(encoding="utf-8"))
    frozen_out = json.loads(Path(harness_schema("boundary_audit", "output")).read_text(encoding="utf-8"))

    async def run() -> tuple[types.Tool, types.CallToolResult]:
        async with harness.client() as client:
            listing = await client.list_tools()
            tool = next(t for t in listing.tools if t.name == "boundary_audit")
            result = await client.call_tool("boundary_audit", {"environment_id": ENV_ID, "wait_s": 5})
            return tool, result

    tool, result = anyio.run(run)
    assert tool.input_schema == frozen_in
    assert tool.output_schema == frozen_out
    assert tool.annotations is not None
    assert tool.annotations.model_dump(by_alias=True, exclude_none=True) == {
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": True,
    }
    data = check_bounded("boundary_audit", result)
    assert data["status"] == "COMPLETED"
    assert data["audit_id"] == AUDIT_ID
    uris = links(result)
    assert f"boundary://audit/{AUDIT_ID}" in uris
    assert f"boundary://audit/{AUDIT_ID}/findings" in uris
    assert f"boundary://finding/{FINDING_ID}" in uris
    assert harness.methods() == ["audit_start", "audit_status"]
    write_evidence(
        f"tool_001_{transport}.json",
        {
            "tools_list_entry": tool.model_dump(by_alias=True, mode="json", exclude_none=True),
            "result": transcript(result),
        },
    )


def harness_schema(tool: str, kind: str) -> str:
    from bm14_checks import SCHEMAS

    return str(SCHEMAS / f"{tool}.{kind}.schema.json")


# --------------------------------------------------------------------------------------------
# MCP-DEGRADE-001 / MCP-DEGRADE-002
# --------------------------------------------------------------------------------------------
def _fallback_lifecycle(harness: Any, client_kwargs: dict[str, Any]) -> dict[str, Any]:
    async def run() -> dict[str, Any]:
        log: dict[str, Any] = {"polls": []}
        async with harness.client(**client_kwargs) as client:
            started = time.monotonic()
            first = await client.call_tool("boundary_audit", {"environment_id": ENV_ID, "wait_s": 2})
            log["first_elapsed_s"] = round(time.monotonic() - started, 3)
            log["first"] = transcript(first)
            data = structured(first)
            audit_id = data["audit_id"]
            for _ in range(60):
                polled = await client.call_tool("boundary_status", {"audit_id": audit_id})
                status = structured(polled)["status"]
                log["polls"].append(status)
                if status != "RUNNING":
                    log["last"] = transcript(polled)
                    break
                await anyio.sleep(structured(polled)["poll_after_ms"] / 1000 / 10)
            read = await client.read_resource(f"boundary://audit/{audit_id}")
            log["resource"] = read.model_dump(by_alias=True, mode="json", exclude_none=True)
            log["first_type"] = type(first).__name__
        return log

    return anyio.run(run)


def _check_fallback(log: dict[str, Any]) -> None:
    first = log["first"]
    data = first["structuredContent"]
    assert log["first_type"] == "CallToolResult"
    assert first["resultType"] == "complete"
    assert "taskId" not in json.dumps(first)
    assert data["status"] == "RUNNING"
    assert data["audit_id"].startswith("aud_")
    assert 500 <= data["poll_after_ms"] <= 60000
    assert data["next_actions"][0]["tool"] == "boundary_status"
    assert data["next_actions"][0]["arguments"]["audit_id"] == data["audit_id"]
    assert log["first_elapsed_s"] < 2 + 2.5, "the bounded wait must return within about wait_s"
    assert log["polls"][-1] == "COMPLETED"
    assert set(log["polls"][:-1]) <= {"RUNNING"}
    contents = log["resource"]["contents"]
    full = json.loads(contents[0]["text"])
    assert full["status"] == "COMPLETED"
    assert full["audit_id"] == data["audit_id"]
    assert contents[0]["mimeType"] == "application/json"


@pytest.mark.case("MCP-DEGRADE-001")
def test_host_without_tasks_runs_a_bounded_audit_through_the_fallback(
    transport: str, make_harness: Any, tmp_path: Path, write_evidence: Any
) -> None:
    harness = make_harness(transport, engine="store", store={"directory": str(tmp_path / "store"), "duration_s": 4.0})
    log = _fallback_lifecycle(harness, {})
    write_evidence(f"degrade_001_{transport}.json", log)
    _check_fallback(log)


@pytest.mark.case("MCP-DEGRADE-002")
def test_client_declaring_tasks_still_gets_ordinary_results(
    transport: str, make_harness: Any, tmp_path: Path, write_evidence: Any
) -> None:
    harness = make_harness(transport, engine="store", store={"directory": str(tmp_path / "store"), "duration_s": 4.0})
    log = _fallback_lifecycle(harness, {"extensions": [advertise(TASKS_EXTENSION)]})
    write_evidence(f"degrade_002_{transport}.json", {"client_extensions": [TASKS_EXTENSION], **log})
    _check_fallback(log)


# --------------------------------------------------------------------------------------------
# MCP-TOOL-STATUS-001
# --------------------------------------------------------------------------------------------
def _store_digest(store: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(store.rglob("*")):
        if path.is_file():
            digest.update(path.relative_to(store).as_posix().encode())
            digest.update(path.read_bytes())
    return digest.hexdigest()


@pytest.mark.case("MCP-TOOL-STATUS-001")
def test_status_reports_running_and_finished_audits_without_side_effects(
    transport: str, make_harness: Any, tmp_path: Path, write_evidence: Any
) -> None:
    store = tmp_path / "store"
    running_id, done_id = "aud_0" + "1" * 25, "aud_0" + "2" * 25
    for audit_id, status in ((running_id, "RUNNING"), (done_id, "COMPLETED")):
        create_audit(store, audit_id, kind="audit", principal="tester", driver="none")
        record = json.loads((store / "audits" / f"{audit_id}.json").read_text(encoding="utf-8"))
        record["status"] = status
        record["events"] = [{"phase": "reference_runs", "step": 3, "steps": 10}]
        write_json(store / "audits" / f"{audit_id}.json", record)
    harness = make_harness(transport, engine="store", store={"directory": str(store)})
    stranger = make_harness(transport, engine="store", store={"directory": str(store)}, principal="mallory")
    before = _store_digest(store)
    progress: list[tuple[float, float | None, str | None]] = []

    async def on_progress(value: float, total: float | None, message: str | None) -> None:
        progress.append((value, total, message))

    async def run() -> dict[str, Any]:
        out: dict[str, Any] = {}
        async with harness.client() as client:
            out["running"] = await client.call_tool("boundary_status", {"audit_id": running_id})
            out["running_wait"] = await client.call_tool(
                "boundary_status", {"audit_id": running_id, "wait_s": 1}, progress_callback=on_progress
            )
            out["completed"] = await client.call_tool("boundary_status", {"audit_id": done_id})
            out["unknown"] = await client.call_tool("boundary_status", {"audit_id": UNKNOWN_AUDIT_ID})
        async with stranger.client() as client:
            out["foreign"] = await client.call_tool("boundary_status", {"audit_id": done_id})
        return out

    out = anyio.run(run)
    after = _store_digest(store)
    write_evidence(
        f"status_001_{transport}.json",
        {
            **{k: transcript(v) for k, v in out.items()},
            "progress": progress,
            "store_digest_before": before,
            "store_digest_after": after,
        },
    )
    running = check_bounded("boundary_status", out["running"])
    assert running["status"] == "RUNNING"
    assert running["poll_after_ms"] >= 500
    assert any(a["tool"] == "boundary_status" for a in running["next_actions"])
    assert "boundary_status" in texts(out["running"])[0]
    assert progress, "a waiting status call with a progress token reports progress"
    assert "reference_runs" in (progress[0][2] or "")
    completed = check_bounded("boundary_status", out["completed"])
    assert completed["status"] == "COMPLETED"
    assert completed["overall"]["verdict"] == "CONFIRMED_FAILURES"
    assert len(texts(out["completed"])[0]) <= 4000
    assert error_of(out["unknown"])["code"] == "NOT_FOUND"
    assert error_of(out["foreign"])["code"] == "NOT_FOUND"
    assert before == after, "polling must not change the store"
    mutating = {"audit_start", "confirm_start", "cancel", "spec_approve", "evidence_build", "inspect", "spec_draft"}
    assert not mutating & set(harness.methods() + stranger.methods())


# --------------------------------------------------------------------------------------------
# MCP-PROGRESS-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-PROGRESS-001")
def test_progress_notifications_flow_only_when_requested(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    running = model_spec(fakes.canned_audit_running())
    timelines = [{"builder": "timeline", "kwargs": {"events": n}} for n in (2, 4, 6, 8, 10)]
    script = {"audit_result": [running, running, running, running, completed_spec()], "read_resource": timelines}
    with_token = make_harness(transport, script=script)
    without_token = make_harness(transport, script=script)
    progress: list[tuple[float, float | None, str | None]] = []
    logs: list[Any] = []
    seen: dict[str, list[dict[str, Any]]] = {"with_token": [], "without_token": []}

    async def on_progress(value: float, total: float | None, message: str | None) -> None:
        progress.append((value, total, message))

    async def on_log(params: Any) -> None:
        logs.append(params)

    def recorder(bucket: str) -> Any:
        async def on_message(message: Any) -> None:
            if isinstance(message, types.ServerNotification):
                seen[bucket].append(message.model_dump(by_alias=True, mode="json", exclude_none=True))

        return on_message

    async def run() -> tuple[types.CallToolResult, types.CallToolResult]:
        async with with_token.client(logging_callback=on_log, message_handler=recorder("with_token")) as client:
            first = await client.call_tool(
                "boundary_audit", {"environment_id": ENV_ID, "wait_s": 5}, progress_callback=on_progress
            )
        async with without_token.client(logging_callback=on_log, message_handler=recorder("without_token")) as client:
            second = await client.call_tool("boundary_audit", {"environment_id": ENV_ID, "wait_s": 5})
        return first, second

    first, second = anyio.run(run)
    write_evidence(
        f"progress_001_{transport}.json",
        {"callback": progress, "logging_notifications": len(logs), "server_notifications": seen},
    )
    wire = [n for n in seen["with_token"] if n.get("method") == "notifications/progress"]
    if transport != "direct":
        tokens = {n["params"]["progressToken"] for n in wire}
        assert len(tokens) == 1, "every notification carries the one token of the request"
        assert len(wire) == len(progress)
    assert structured(first)["status"] == "COMPLETED"
    assert structured(second)["status"] == "COMPLETED"
    assert len(progress) >= 2
    values = [p[0] for p in progress]
    assert values == sorted(set(values)), "progress must strictly increase"
    messages = " ".join(p[2] or "" for p in progress)
    assert "phase build" in messages
    assert "phase reference_runs" in messages or "phase noop_control" in messages
    assert "step " in messages
    assert not logs, "no logging notifications without a requested log level"
    assert not [n for n in seen["without_token"] if n.get("method") == "notifications/progress"]
    assert not [n for bucket in seen.values() for n in bucket if n.get("method") == "notifications/message"]
    assert "read_resource" not in without_token.methods(), "no timeline reads (and no progress) without a token"
    assert "read_resource" in with_token.methods()


# --------------------------------------------------------------------------------------------
# MCP-TOOL-CONFIRM-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-TOOL-CONFIRM-001")
def test_confirm_requires_exactly_one_subject_and_returns_a_handle(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    script = {
        "audit_result": [
            {"builder": "confirmation_result", "kwargs": {"audit_id": AUDIT_ID, "status": "RUNNING"}},
            {"builder": "confirmation_result", "kwargs": {"audit_id": AUDIT_ID, "status": "COMPLETED"}},
        ]
    }
    harness = make_harness(transport, script=script)
    (harness.root / "witness.json").write_text("{}", encoding="utf-8")

    async def run() -> list[types.CallToolResult]:
        async with harness.client() as client:
            return [
                await client.call_tool("boundary_confirm", {}),
                await client.call_tool("boundary_confirm", {"finding_id": FINDING_ID, "witness_path": "witness.json"}),
                await client.call_tool("boundary_confirm", {"finding_id": FINDING_ID, "wait_s": 3}),
            ]

    none, both, valid = anyio.run(run)
    write_evidence(f"confirm_001_{transport}.json", [transcript(r) for r in (none, both, valid)])
    assert error_of(none)["code"] == "INVALID_ARGUMENT"
    assert error_of(both)["code"] == "INVALID_ARGUMENT"
    assert "exactly one" in error_of(both)["message"]
    data = check_bounded("boundary_confirm", valid)
    assert data["audit_id"] == AUDIT_ID
    assert data["status"] in ("RUNNING", "COMPLETED")
    assert data["outcome"] == "CONFIRMED"
    assert harness.methods().count("confirm_start") == 1, "invalid calls never reach the engine"


@pytest.mark.case("MCP-TOOL-CONFIRM-001")
def test_running_confirmation_returns_its_handle_and_poll_hint(make_harness: Any) -> None:
    running = {"builder": "confirmation_result", "kwargs": {"audit_id": AUDIT_ID, "status": "RUNNING"}}
    harness = make_harness("memory", script={"audit_result": [running]})

    async def run() -> types.CallToolResult:
        async with harness.client() as client:
            result: types.CallToolResult = await client.call_tool(
                "boundary_confirm", {"finding_id": FINDING_ID, "wait_s": 0}
            )
            return result

    data = check_bounded("boundary_confirm", anyio.run(run))
    assert data["status"] == "RUNNING"
    assert data["audit_id"] == AUDIT_ID
    assert data["poll_after_ms"] >= 500
    assert "outcome" not in data


# --------------------------------------------------------------------------------------------
# Public status mapping (decision D-B-06): CREATED and QUEUED never reach a host
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("internal", ["CREATED", "QUEUED"])
def test_lifecycle_states_map_to_running(internal: str, make_harness: Any) -> None:
    spec = {"builder": "audit_with_status", "kwargs": {"status": internal}}
    harness = make_harness("memory", script={"audit_result": [spec]})

    async def run() -> types.CallToolResult:
        async with harness.client() as client:
            result: types.CallToolResult = await client.call_tool("boundary_status", {"audit_id": AUDIT_ID})
            return result

    result = anyio.run(run)
    data = check_bounded("boundary_status", result)
    assert data["status"] == "RUNNING"
    assert internal not in json.dumps(data)
    assert internal not in texts(result)[0]


# --------------------------------------------------------------------------------------------
# MCP-RESULT-SIZE-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-RESULT-SIZE-001")
def test_results_stay_within_host_friendly_size_limits(transport: str, make_harness: Any, write_evidence: Any) -> None:
    huge = {"builder": "audit_many_findings", "kwargs": {"count": 200, "summary_chars": 5000}}
    harness = make_harness(transport, script={"audit_result": [huge]})

    async def run() -> list[types.CallToolResult]:
        async with harness.client() as client:
            return [
                await client.call_tool("boundary_audit", {"environment_id": ENV_ID, "wait_s": 0}),
                await client.call_tool("boundary_status", {"audit_id": AUDIT_ID}),
            ]

    results = anyio.run(run)
    sizes = []
    for tool, result in zip(("boundary_audit", "boundary_status"), results, strict=True):
        data = check_bounded(tool, result)
        text = texts(result)[0]
        sizes.append({"tool": tool, "text_chars": len(text), "structured_bytes": json_size(data)})
        assert len(data["findings"]) == 20
        assert data["counts"] == {"confirmed": 2, "suspected": 198, "unknown_properties": 0}
        levels = [f["evidence_level"] for f in data["findings"]]
        assert levels.count("CONFIRMED") == 2, "the most severe findings are kept inline"
        assert all(len(f["summary"]) <= 280 for f in data["findings"])
        assert f"boundary://audit/{AUDIT_ID}/findings" in links(result)
        assert "20 shown of 200" in text
        shown = text.count("untrusted: ")
        assert 1 <= shown <= 20
        assert "Overall: CONFIRMED_FAILURES." in text, "the scoped statement survives the text budget"
        assert "Limits: may_claim=no." in text
        assert "Next: boundary_evidence" in text
        if shown < 20:
            assert "lines left out" in text
        excerpts = [line.split('untrusted: "', 1)[1] for line in text.splitlines() if 'untrusted: "' in line]
        assert all(len(e) <= 200 + 2 for e in excerpts), "untrusted excerpts are capped in text"
    write_evidence(f"result_size_001_{transport}.json", sizes)


def _big_draft() -> SpecDraftResult:
    requirements = tuple(
        DraftRequirement(id=f"R{i}", statement=("x" * 1990) + f" {i}", needs_human_decision=True) for i in range(200)
    )
    action = NextAction(tool="boundary_spec_approve", arguments={"spec_id": fakes.FAKE_SPEC_ID}, why="a human approves")
    return SpecDraftResult(
        draft_spec_id=fakes.FAKE_SPEC_ID, status=SpecStatus.DRAFT, requirements=requirements, next_actions=(action,)
    )


def _big_diff() -> DiffResult:
    evidence = tuple(
        EvidenceDecision(
            evidence_id=f"ev_{i}",
            property=Property.REWARD_SOUNDNESS.value,
            decision=DiffDecision.REUSE,
            reason="r" * 400,
        )
        for i in range(2000)
    )
    return DiffResult(
        diff_id=fakes.FAKE_DIFF_ID,
        changed=(),
        evidence=evidence,
        rerun_plan=RerunPlan(checks=(), estimated_executions=0),
        next_actions=(),
    )


@pytest.mark.case("MCP-RESULT-SIZE-001")
def test_other_large_results_are_shortened_to_the_limits(make_harness: Any, write_evidence: Any) -> None:
    harness = make_harness(
        "memory", script={"spec_draft": [model_spec(_big_draft())], "diff": [model_spec(_big_diff())]}
    )

    async def run() -> list[types.CallToolResult]:
        async with harness.client() as client:
            return [
                await client.call_tool("boundary_spec_draft", {"environment_id": ENV_ID}),
                await client.call_tool("boundary_diff", {"base": {"audit_id": AUDIT_ID}}),
            ]

    draft, diff = anyio.run(run)
    draft_data = check_bounded("boundary_spec_draft", draft)
    diff_data = check_bounded("boundary_diff", diff)
    assert 0 < len(draft_data["requirements"]) < 200
    assert all(len(r["statement"]) <= 600 for r in draft_data["requirements"])
    assert diff_data["truncated"] is True
    assert 0 < len(diff_data["evidence"]) < 2000
    assert schema_errors("boundary_diff", diff_data) == []
    write_evidence(
        "result_size_001_other_tools.json",
        {
            "spec_draft": {"requirements_inline": len(draft_data["requirements"]), "bytes": json_size(draft_data)},
            "diff": {"evidence_inline": len(diff_data["evidence"]), "bytes": json_size(diff_data)},
        },
    )


def _lengthening_verify() -> VerifyResult:
    """20 failing checks named ``client_secret``: the text line ``client_secret: FAIL`` masks to a longer one."""
    checks = tuple(VerifyCheck(check="client_secret", result="FAIL", detail="d" * 200) for _ in range(20))
    return VerifyResult(
        verified=False,
        checks=checks,
        signature="ABSENT",
        limits=Limits(tested=(), untested=("u" * 200,), may_claim=False, statement="Not claimable: " + "s" * 600),
        next_actions=(
            NextAction(tool="boundary_verify", arguments={"packet_id": fakes.FAKE_PACKET_ID}, why="w" * 230),
        ),
    )


@pytest.mark.case("MCP-RESULT-SIZE-001")
def test_text_cap_holds_when_masking_lengthens_the_summary(make_harness: Any) -> None:
    """Review finding R14-4 (T1): the final cap applies after credential masking, which can lengthen text."""
    model = _lengthening_verify()
    entry = load_tool_catalog().get("boundary_verify")
    assert entry is not None
    shaped, _, _ = shape_payload(entry, model)
    assert isinstance(shaped, VerifyResult)
    rendered = summaries.verify_text(shaped)
    assert len(rendered) <= 4000
    assert len(mask_credentials(rendered).text) > 4000, "the fixture must exercise the post-masking cap"
    harness = make_harness("memory", script={"verify": [model_spec(model)]})

    async def run() -> types.CallToolResult:
        async with harness.client() as client:
            result: types.CallToolResult = await client.call_tool(
                "boundary_verify", {"packet_id": fakes.FAKE_PACKET_ID}
            )
            return result

    result = anyio.run(run)
    data = check_bounded("boundary_verify", result)
    text = texts(result)[0]
    assert len(text) <= 4000
    assert "client_secret: [REDACTED]" in text
    assert data["verified"] is False
