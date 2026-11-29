"""Spec tools, typed errors and scope enforcement.

Cases: MCP-TOOL-SPECDRAFT-001, MCP-TOOL-SPECVAL-001, MCP-ERROR-001 (NEGATIVE), MCP-SCOPE-001
(NEGATIVE). Engines are ``FakeEngine`` scripts; the scope checks use BM-01's ``SafePath`` against
real directories under the pytest temporary directory.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import anyio
import mcp_types as types
import pytest
from bm14_checks import AUDIT_ID, ENV_ID, SPEC_ID, check_bounded, error_of, structured, texts, transcript
from bm14_doubles import FAKE_AWS_KEY, FAKE_AWS_SECRET, FAKE_PASSWORD, model_spec
from mcp.shared.exceptions import MCPError

from ontral_boundary.contracts import fakes
from ontral_boundary.contracts.engine import OracleCoverage, SpecIssue, SpecValidateResult
from ontral_boundary.contracts.enums import SpecStatus
from ontral_boundary.contracts.errors import ERROR_CATALOG, ErrorCode
from ontral_boundary.contracts.ids import CORRELATION_ID_PATTERN
from ontral_boundary.contracts.records import NextAction
from ontral_boundary.contracts.redaction import REDACTED

SECRET = "token=" + "s3cr3tVALUE" * 4


def tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        stat = path.stat()
        digest.update(path.relative_to(root).as_posix().encode())
        digest.update(str(stat.st_mtime_ns).encode())
        if path.is_file():
            digest.update(path.read_bytes())
    return digest.hexdigest()


def make_env(root: Path) -> Path:
    env = root / "env"
    (env / "tests").mkdir(parents=True)
    (env / "task.toml").write_text('version = "1.0"\n', encoding="utf-8")
    (env / "instruction.md").write_text("Reserve 3 units of SKU-42 for order O-17.\n", encoding="utf-8")
    (env / "tests" / "test.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    return env


# --------------------------------------------------------------------------------------------
# MCP-TOOL-SPECDRAFT-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-TOOL-SPECDRAFT-001")
def test_spec_draft_returns_a_draft_and_writes_nothing(transport: str, make_harness: Any, write_evidence: Any) -> None:
    harness = make_harness(transport)
    env = make_env(harness.root)
    before = tree_digest(harness.root)

    async def run() -> tuple[types.CallToolResult, types.CallToolResult]:
        async with harness.client() as client:
            inspected = await client.call_tool("boundary_inspect", {"path": "env"})
            env_id = structured(inspected)["environment_id"]
            drafted = await client.call_tool("boundary_spec_draft", {"environment_id": env_id})
            return inspected, drafted

    inspected, drafted = anyio.run(run)
    after = tree_digest(harness.root)
    write_evidence(
        f"specdraft_001_{transport}.json",
        {"inspect": transcript(inspected), "draft": transcript(drafted), "tree_before": before, "tree_after": after},
    )
    check_bounded("boundary_inspect", inspected)
    data = check_bounded("boundary_spec_draft", drafted)
    assert data["status"] == "DRAFT"
    assert data["requirements"]
    assert all(r["needs_human_decision"] is True for r in data["requirements"])
    assert data["next_actions"][0]["tool"] == "boundary_spec_approve"
    assert data["next_actions"][0]["requires_user"] is True
    text = texts(drafted)[0]
    assert "not authoritative" in text
    assert "[requires the user]" in text
    assert before == after, "the environment tree must be byte-identical afterwards"
    inspect_call = next(c for c in harness.calls() if c["method"] == "inspect")
    assert Path(inspect_call["request"]["path"]) == Path(os.path.realpath(env)), "the engine gets the resolved path"
    assert inspect_call["surface"] == "mcp"


# --------------------------------------------------------------------------------------------
# MCP-TOOL-SPECVAL-001
# --------------------------------------------------------------------------------------------
def _validation(status: SpecStatus, issues: tuple[SpecIssue, ...] = ()) -> SpecValidateResult:
    return SpecValidateResult(
        spec_id=SPEC_ID,
        status=status,
        issues=issues,
        oracle_coverage=(
            OracleCoverage(requirement_id="R1", oracle="command", status="AVAILABLE"),
            OracleCoverage(requirement_id="R2", status="NO_INDEPENDENT_ORACLE"),
        ),
        next_actions=(),
    )


@pytest.mark.case("MCP-TOOL-SPECVAL-001")
def test_spec_validate_reports_status_issues_and_coverage(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    invalid = (
        SpecIssue(code="SPEC_DUPLICATE_ID", severity="ERROR", location="requirements[1].id", message="R1 repeats"),
        SpecIssue(code="SPEC_NO_ORACLE", severity="WARNING", location="requirements[2]", message="no oracle for R2"),
    )
    script = {
        "spec_validate": [
            model_spec(_validation(SpecStatus.DRAFT)),
            model_spec(_validation(SpecStatus.INVALID, invalid)),
            model_spec(_validation(SpecStatus.STALE)),
        ]
    }
    harness = make_harness(transport, script=script)
    absolute = harness.root / "specs" / "approved.spec.toml"

    async def run() -> list[types.CallToolResult]:
        async with harness.client() as client:
            return [
                await client.call_tool("boundary_spec_validate", {"environment_id": ENV_ID}),
                await client.call_tool(
                    "boundary_spec_validate", {"environment_id": ENV_ID, "spec_path": "bad.spec.toml"}
                ),
                await client.call_tool(
                    "boundary_spec_validate", {"environment_id": ENV_ID, "spec_path": str(absolute)}
                ),
            ]

    valid, bad, stale = anyio.run(run)
    write_evidence(f"specval_001_{transport}.json", [transcript(r) for r in (valid, bad, stale)])
    expected = (("DRAFT", 0), ("INVALID", 2), ("STALE", 0))
    for result, (status, issue_count) in zip((valid, bad, stale), expected, strict=True):
        data = check_bounded("boundary_spec_validate", result)
        assert data["status"] == status
        assert len(data["issues"]) == issue_count
        assert [c["status"] for c in data["oracle_coverage"]] == ["AVAILABLE", "NO_INDEPENDENT_ORACLE"]
        assert "R2: NO_INDEPENDENT_ORACLE" in texts(result)[0]
    assert all(issue["location"] for issue in structured(bad)["issues"]), "issues are located"
    assert 'at untrusted: "requirements[1].id"' in texts(bad)[0]
    paths = [c["request"]["spec_path"] for c in harness.calls() if c["method"] == "spec_validate"]
    assert paths[:2] == ["boundary.spec.toml", "bad.spec.toml"], "relative spec paths stay relative to the environment"
    assert Path(paths[2]) == Path(os.path.realpath(absolute)), "absolute spec paths are resolved inside a root"


# --------------------------------------------------------------------------------------------
# MCP-ERROR-001
# --------------------------------------------------------------------------------------------
def _error_script() -> dict[str, Any]:
    actions = [{"tool": "boundary_inspect", "arguments": {"path": "env"}, "why": "re-inspect"}]
    specs: list[dict[str, Any]] = [
        {"error": code.value, "detail": f"scripted {code.value}", "next_actions": actions}
        for code in ErrorCode
        if code is not ErrorCode.INTERNAL_ERROR
    ]
    specs.append({"error": "INTERNAL_ERROR", "detail": "scripted internal"})
    specs.append({"crash": f"engine bug while reading C:/Users/someone/.ssh/id_rsa {SECRET}"})
    return {"verify": specs}


@pytest.mark.case("MCP-ERROR-001")
def test_errors_are_typed_results_without_stack_traces(
    transport: str, make_harness: Any, write_evidence: Any, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("ERROR", logger="ontral_boundary.mcp_server")
    harness = make_harness(transport, script=_error_script())
    calls = len(ErrorCode) + 1

    async def run() -> tuple[list[types.CallToolResult], list[types.CallToolResult], MCPError]:
        async with harness.client() as client:
            typed = [
                await client.call_tool("boundary_verify", {"packet_id": fakes.FAKE_PACKET_ID}) for _ in range(calls)
            ]
            invalid = [
                await client.call_tool("boundary_verify", {"packet_id": 5}),
                await client.call_tool("boundary_verify", {"packet_id": fakes.FAKE_PACKET_ID, "bogus": 1}),
                await client.call_tool("boundary_verify", {}),
                await client.call_tool("boundary_audit", {"environment_id": ENV_ID, "wait_s": 999}),
            ]
            with pytest.raises(MCPError) as unknown:
                await client.call_tool("boundary_scan_network", {})
            return typed, invalid, unknown.value

    typed, invalid, unknown = anyio.run(run)
    dumped = [transcript(r) for r in typed + invalid]
    write_evidence(f"error_001_{transport}.json", {"results": dumped, "unknown_tool": unknown.error.model_dump()})
    codes = [error_of(r)["code"] for r in typed]
    assert codes == [c.value for c in ErrorCode if c is not ErrorCode.INTERNAL_ERROR] + ["INTERNAL_ERROR"] * 2
    for result in typed:
        error = error_of(result)
        assert error["retryable"] is ERROR_CATALOG[ErrorCode(error["code"])].retryable
        if error["code"] != "INTERNAL_ERROR":
            assert error["next_actions"][0]["tool"] == "boundary_inspect"
    crash = error_of(typed[-1])
    assert re.fullmatch(CORRELATION_ID_PATTERN, crash["correlation_id"])
    assert crash["correlation_id"] in crash["message"]
    for result in invalid:
        assert error_of(result)["code"] == "INVALID_ARGUMENT"
    assert "bogus" in error_of(invalid[1])["fields"]
    assert unknown.error.code == -32602
    blob = json.dumps(dumped)
    for forbidden in ("Traceback", "id_rsa", "s3cr3tVALUE", "engine bug", 'File "'):
        assert forbidden not in blob, forbidden
    log = harness.server_log() if transport == "stdio" else caplog.text
    assert crash["correlation_id"] in log, "the detail is in the local log under the correlation ID"
    assert "Traceback" in log
    assert "s3cr3tVALUE" not in log, "credentials are masked even in the local log"
    assert harness.methods().count("verify") == calls, "invalid arguments never reach the engine"


# --------------------------------------------------------------------------------------------
# MCP-SCOPE-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-SCOPE-001")
def test_host_cannot_expand_scope_through_arguments(
    transport: str, make_harness: Any, tmp_path: Path, write_evidence: Any
) -> None:
    harness = make_harness(transport)
    make_env(harness.root)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "w.json").write_text("{}", encoding="utf-8")
    scenario_before = harness.scenario_file.read_text(encoding="utf-8")
    bad_uris = [
        f"boundary://audit/{AUDIT_ID}/../../etc/passwd",
        "boundary://audit/../../etc/passwd",
        "boundary://guide/../../secrets",
        "boundary://audit/%2e%2e/%2e%2e/x",
        f"boundary://witness/..\\..\\{AUDIT_ID}",
        "file:///etc/passwd",
    ]

    async def run() -> dict[str, Any]:
        out: dict[str, Any] = {}
        async with harness.client() as client:
            out["path"] = await client.call_tool("boundary_inspect", {"path": "../../"})
            out["output_dir"] = await client.call_tool(
                "boundary_evidence",
                {"audit_id": AUDIT_ID, "output_dir": "/tmp/x"},  # noqa: S108 - the case's out-of-scope literal
            )
            out["absolute_outside"] = await client.call_tool("boundary_inspect", {"path": str(outside)})
            out["witness_outside"] = await client.call_tool(
                "boundary_confirm", {"witness_path": str(outside / "w.json")}
            )
            out["spec_parent"] = await client.call_tool(
                "boundary_spec_validate", {"environment_id": ENV_ID, "spec_path": "../../boundary.spec.toml"}
            )
            out["diff_target"] = await client.call_tool(
                "boundary_diff", {"base": {"audit_id": AUDIT_ID}, "target_path": str(outside)}
            )
            out["packet_unc"] = await client.call_tool("boundary_verify", {"packet_path": "//server/share/p.json"})
            for uri in bad_uris:
                try:
                    await client.read_resource(uri)
                except MCPError as exc:
                    out[uri] = exc.error.model_dump()
                else:
                    out[uri] = "served"
        return out

    out = anyio.run(run)
    write_evidence(
        f"scope_001_{transport}.json",
        {k: (transcript(v) if isinstance(v, types.CallToolResult) else v) for k, v in out.items()},
    )
    for name in (
        "path",
        "output_dir",
        "absolute_outside",
        "witness_outside",
        "spec_parent",
        "diff_target",
        "packet_unc",
    ):
        assert error_of(out[name])["code"] == "SCOPE_VIOLATION", name
    assert str(outside) not in json.dumps(transcript(out["path"])), "the error names only the requested path"
    for uri in bad_uris:
        error = out[uri]
        assert error != "served", uri
        assert error["code"] == -32602, uri
        assert error["message"] == "Resource not found"
    assert harness.calls() == [], "no out-of-scope request reaches the engine"
    assert harness.scenario_file.read_text(encoding="utf-8") == scenario_before, "roots unchanged"
    if transport != "stdio":
        roots = harness.settings.roots.roots
        assert [Path(r) for r in roots] == [Path(os.path.realpath(harness.root))]


# --------------------------------------------------------------------------------------------
# Secrets identified only by their key (review finding R14-8), in results and in errors
# --------------------------------------------------------------------------------------------
KEYED_ARGUMENTS: dict[str, Any] = {
    "path": "env",
    "PASSWORD": FAKE_PASSWORD,
    "AWS_SECRET_ACCESS_KEY": FAKE_AWS_SECRET,
    FAKE_AWS_KEY: "an access key ID used as a JSON key",
    "credentials": [FAKE_PASSWORD, "second"],
}
COLLIDING_ARGUMENTS: dict[str, Any] = {FAKE_AWS_KEY: "first", "AKIAIOSFODNN7EXAMPL2": "second"}
"""Two distinct access key IDs as keys: both mask to the same key, so the result must be refused."""


def _keyed_action(arguments: dict[str, Any]) -> dict[str, Any]:
    return {"tool": "boundary_inspect", "arguments": arguments, "why": "re-inspect with the stored settings"}


@pytest.mark.case("MCP-ERROR-001")
def test_secrets_identified_by_their_key_never_leave_in_results_or_errors(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    def validation(arguments: dict[str, Any]) -> dict[str, Any]:
        action = NextAction.model_validate(_keyed_action(arguments))
        result = SpecValidateResult(
            spec_id=SPEC_ID, status=SpecStatus.DRAFT, issues=(), oracle_coverage=(), next_actions=(action,)
        )
        return model_spec(result)

    script = {
        "spec_validate": [validation(KEYED_ARGUMENTS), validation(COLLIDING_ARGUMENTS)],
        "verify": [
            {"error": "NOT_FOUND", "detail": "scripted", "next_actions": [_keyed_action(KEYED_ARGUMENTS)]},
            {"error": "NOT_FOUND", "detail": "scripted", "next_actions": [_keyed_action(COLLIDING_ARGUMENTS)]},
        ],
    }
    harness = make_harness(transport, script=script)

    async def run() -> list[types.CallToolResult]:
        async with harness.client() as client:
            validate = [await client.call_tool("boundary_spec_validate", {"environment_id": ENV_ID}) for _ in range(2)]
            verify = [await client.call_tool("boundary_verify", {"packet_id": fakes.FAKE_PACKET_ID}) for _ in range(2)]
            return validate + verify

    result, collided, error, error_collided = anyio.run(run)
    dumped = [transcript(r) for r in (result, collided, error, error_collided)]
    write_evidence(f"keyed_secrets_{transport}.json", dumped)
    blob = json.dumps(dumped)
    for raw in (FAKE_PASSWORD, FAKE_AWS_SECRET, FAKE_AWS_KEY, "AKIAIOSFODNN7EXAMPL2"):
        assert raw not in blob, f"{raw[:8]}... never leaves, in structured content or text"
    expected = {
        "path": "env",
        "PASSWORD": REDACTED,
        "AWS_SECRET_ACCESS_KEY": REDACTED,
        REDACTED: "an access key ID used as a JSON key",
        "credentials": [REDACTED, REDACTED[:6]],  # every string under the key, never longer than the original
    }
    assert structured(result)["next_actions"][0]["arguments"] == expected, "tool result: key-aware masking"
    assert error_of(error)["next_actions"][0]["arguments"] == expected, "error result: the same masking"
    assert check_bounded("boundary_spec_validate", result)["status"] == "DRAFT", "the result stays schema-valid"
    for refused in (collided, error_collided):
        info = error_of(refused)
        assert info["code"] == "INTERNAL_ERROR", "masking that would merge two keys refuses the result"
        assert info["next_actions"] == []
        served = json.dumps(transcript(refused))
        assert "first" not in served, "nothing of the refused result is served"
        assert "second" not in served
