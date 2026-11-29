"""Unit tests for BM-14 internals: shaping, bounding, timelines, settings, URIs, timeouts, startup.

These complement the acceptance cases with edge cases that are cheaper to test directly.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import anyio
import mcp_types as types
import pytest
from bm14_checks import ENV_ID, check_bounded, error_of, texts
from bm14_doubles import finding, model_spec
from bm14_python import child_argv, child_report, parent_expectation
from mcp import Client

from ontral_boundary.contracts import fakes
from ontral_boundary.contracts.engine import AuthorityConfig, CallContext, Principal, VerifyRequest, VerifyResult
from ontral_boundary.contracts.errors import ErrorCode
from ontral_boundary.contracts.records import AuditResult
from ontral_boundary.mcp_server import ServerSettings, build_server
from ontral_boundary.mcp_server.catalog import CatalogError, load_tool_catalog
from ontral_boundary.mcp_server.descriptions import TOOL_ORDER
from ontral_boundary.mcp_server.lifecycle import bounded_wait, parse_timeline_page, summarize_timeline
from ontral_boundary.mcp_server.prompts import validate_arguments
from ontral_boundary.mcp_server.resources import match_resource
from ontral_boundary.mcp_server.results import (
    apply_at,
    bound_to_schema,
    cut,
    mask_strings,
    most_severe,
    public_audit_payload,
    resource_link,
)
from ontral_boundary.mcp_server.summaries import Text, untrusted
from ontral_boundary.workspace.scope import RootScope

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def settings_for(root: Path, **extra: Any) -> ServerSettings:
    return ServerSettings(
        roots=RootScope.from_settings([str(root)]),
        authority=AuthorityConfig(),
        principal=Principal(kind="local", subject="tester"),
        **extra,
    )


# --------------------------------------------------------------------------------------------
# Results helpers
# --------------------------------------------------------------------------------------------
def test_bound_to_schema_caps_strings_and_lists_by_branch() -> None:
    schema = {
        "type": "object",
        "properties": {
            "name": {"type": "string", "maxLength": 100},
            "tags": {"type": "array", "maxItems": 2, "items": {"type": "string", "maxLength": 3}},
            "maybe": {"anyOf": [{"type": "string", "maxLength": 4}, {"type": "integer"}]},
        },
        "additionalProperties": {"type": "string", "maxLength": 2},
    }
    data = {"name": "x" * 500, "tags": ["abcd", "efgh", "ijkl"], "maybe": "longer", "extra": "zzz", "n": 5}
    out = bound_to_schema(data, schema)
    assert len(out["name"]) == 100
    assert out["name"].endswith("...[truncated]")
    assert out["tags"] == ["abc", "efg"]
    assert out["maybe"] == "long"
    assert out["extra"] == "zz"
    assert bound_to_schema({"maybe": 7}, schema)["maybe"] == 7
    assert cut("abc", 10) == "abc"
    assert cut("abcdefghij", 5) == "abcde"


def test_apply_at_walks_nested_lists() -> None:
    data = {"findings": [{"summary": "aaaa"}, {"summary": "bbbb"}], "subject": {"task_ids": ["x", "y"]}}
    out = apply_at(data, "findings[].summary", str.upper)
    out = apply_at(out, "subject.task_ids[]", lambda v: v * 2)
    assert out == {"findings": [{"summary": "AAAA"}, {"summary": "BBBB"}], "subject": {"task_ids": ["xx", "yy"]}}
    assert apply_at(data, "missing[].x", str.upper) == data


def test_mask_strings_never_lengthens_and_masks_credentials() -> None:
    secret = "api_key=sk-live-0123456789abcdef0123"  # noqa: S105 - a fake credential the masking must catch
    out = mask_strings({"a": [secret, "plain"], "b": 3})
    assert "sk-live" not in json.dumps(out)
    assert len(out["a"][0]) <= len(secret)
    assert out["a"][1] == "plain"
    assert out["b"] == 3


def test_most_severe_keeps_confirmed_and_engine_order() -> None:
    items = [finding(i).model_dump(mode="json") for i in range(30)]
    items[25]["evidence_level"] = "CONFIRMED"
    kept = most_severe(items, 20)
    assert len(kept) == 20
    assert items[25] in kept
    assert kept == [i for i in items if i in kept], "engine order is preserved"


def test_public_audit_payload_adds_poll_action_and_links() -> None:
    data = fakes.canned_audit_running().model_dump(mode="json")
    data["next_actions"] = []
    data["status"] = "QUEUED"
    out, total = public_audit_payload(data)
    assert out["status"] == "RUNNING"
    assert out["next_actions"][0]["tool"] == "boundary_status"
    assert total == 0
    assert out["resources"] == [f"boundary://audit/{fakes.FAKE_AUDIT_ID}"]
    assert resource_link("boundary://nope/x") is None


def test_secrets_in_engine_text_are_masked_in_results(make_harness: Any) -> None:
    leaky = fakes.canned_audit_completed()
    summary = "grader prints password=hunter2hunter2 in logs"
    leaky_finding = leaky.findings[0].model_copy(update={"summary": summary})
    script = {"audit_result": [model_spec(leaky.model_copy(update={"findings": (leaky_finding,)}))]}
    harness = make_harness("memory", script=script)

    async def run() -> types.CallToolResult:
        async with harness.client() as client:
            result: types.CallToolResult = await client.call_tool(
                "boundary_audit", {"environment_id": ENV_ID, "wait_s": 0}
            )
            return result

    result = anyio.run(run)
    data = check_bounded("boundary_audit", result)
    assert "hunter2" not in json.dumps(data)
    assert "hunter2" not in texts(result)[0]
    assert "[REDACTED]" in data["findings"][0]["summary"]


# --------------------------------------------------------------------------------------------
# Text budget
# --------------------------------------------------------------------------------------------
def test_text_budget_keeps_essential_lines() -> None:
    text = Text("boundary://audit/x")
    text.add("status line")
    text.extend((f"item {i} " + "x" * 300 for i in range(40)), 4)
    text.add("Overall: scoped statement")
    rendered = text.render(2000)
    assert len(rendered) <= 2000
    assert rendered.startswith("status line")
    assert "Overall: scoped statement" in rendered
    assert "lines left out" in rendered
    assert untrusted("a\nb\x1b[31m" + "c" * 500).startswith('untrusted: "a b[31m')
    assert len(untrusted("c" * 500)) <= 200 + len('untrusted: ""')


# --------------------------------------------------------------------------------------------
# Timelines and bounded waits
# --------------------------------------------------------------------------------------------
def test_timeline_parsing_is_tolerant_and_bounded() -> None:
    events, cursor = parse_timeline_page(
        '{"events": [{"phase": "build", "step": 1, "steps": 4}, 7], "next_cursor": "c1"}'
    )
    assert cursor == "c1"
    assert len(events) == 1
    bare, none = parse_timeline_page('[{"event": "start"}]')
    assert none is None
    assert summarize_timeline(bare).phase == "start"
    view = summarize_timeline([{"phase": "a\x00b" * 50, "step": -1, "total": 9}])
    assert view.phase is not None
    assert len(view.phase) <= 64
    assert view.step is None
    assert view.steps == 9
    for bad in ('{"no": "events"}', '"text"'):
        with pytest.raises(TypeError):
            parse_timeline_page(bad)
    with pytest.raises(ValueError, match="Expecting"):
        parse_timeline_page("not json")


def test_bounded_wait_returns_terminal_and_zero_wait_results_immediately() -> None:
    completed = fakes.canned_audit_completed()
    running = fakes.canned_audit_running()
    calls: list[float] = []

    async def step(chunk: float) -> AuditResult:
        calls.append(chunk)
        return running

    async def run() -> tuple[AuditResult, AuditResult, AuditResult]:
        done = await bounded_wait(wait_s=10, step_s=0.05, first=completed, wait_step=step, progress=None)
        zero = await bounded_wait(wait_s=0, step_s=0.05, first=running, wait_step=step, progress=None)
        timed = await bounded_wait(wait_s=0.3, step_s=0.05, first=running, wait_step=step, progress=None)
        return done, zero, timed

    started = time.monotonic()
    done, zero, timed = anyio.run(run)
    assert done is completed
    assert zero is running
    assert timed is running
    assert 1 <= len(calls) <= 8, "steps are bounded by wait_s / step_s"
    assert time.monotonic() - started < 3


# --------------------------------------------------------------------------------------------
# Settings, catalog, URIs, prompts
# --------------------------------------------------------------------------------------------
def test_settings_validate_authority_inputs(tmp_path: Path) -> None:
    settings_for(tmp_path)
    for extra, message in (
        ({"request_state_key": b"short"}, "32 random bytes"),
        ({"wait_step_s": 0.0}, "wait_step_s"),
        ({"engine_call_timeout_s": 1e9}, "engine_call_timeout_s"),
        ({"elicitation_timeout_s": 0.0}, "elicitation_timeout_s"),
        ({"server_name": ""}, "server_name"),
    ):
        with pytest.raises(ValueError, match=message):
            settings_for(tmp_path, **extra)
    with pytest.raises(TypeError, match="RootScope"):
        ServerSettings(roots=object(), authority=AuthorityConfig(), principal=Principal(kind="local", subject="t"))  # type: ignore[arg-type]
    remote = Principal(kind="remote", subject="sub", issuer="https://issuer.invalid")
    dynamic = settings_for(tmp_path, principal_provider=lambda: remote)
    assert dynamic.current_principal() == remote
    broken = settings_for(tmp_path, principal_provider=lambda: "nobody")
    with pytest.raises(TypeError, match="Principal"):
        broken.current_principal()


def test_build_server_rejects_wrong_inputs(tmp_path: Path) -> None:
    with pytest.raises(TypeError, match="EngineAPI"):
        build_server(object(), settings_for(tmp_path))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="ServerSettings"):
        build_server(fakes.FakeEngine(), object())  # type: ignore[arg-type]
    catalog = load_tool_catalog()
    first = build_server(fakes.FakeEngine(), settings_for(tmp_path), catalog=catalog)
    second = build_server(fakes.FakeEngine(), settings_for(tmp_path), catalog=catalog)
    assert first is not second


def test_catalog_rejects_unexpected_ids_and_shapes(tmp_path: Path) -> None:
    source = REPO / "schemas" / "tools"
    for path in source.glob("*.json"):
        (tmp_path / path.name).write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
    target = tmp_path / "boundary_inspect.output.schema.json"
    original = target.read_text(encoding="utf-8")
    for content, message in (
        (json.dumps({**json.loads(original), "$id": "https://elsewhere.invalid/x.json"}), "unexpected"),
        ("[1, 2]", "type object"),
        ("{not json", "UTF-8 JSON"),
        (" " * 1_100_000, "exceeds"),
    ):
        target.write_text(content, encoding="utf-8")
        with pytest.raises(CatalogError, match=message):
            load_tool_catalog(tmp_path)
    target.write_text(original, encoding="utf-8")
    assert [e.name for e in load_tool_catalog(tmp_path).entries] == list(TOOL_ORDER)


@pytest.mark.parametrize(
    ("uri", "name", "cursor"),
    [
        (f"boundary://audit/{fakes.FAKE_AUDIT_ID}/findings?cursor=abc_-9", "audit-findings", "abc_-9"),
        (f"boundary://audit/{fakes.FAKE_AUDIT_ID}/timeline", "audit-timeline", None),
        ("boundary://guide/safe-claims", "guide", None),
    ],
)
def test_resource_matching_accepts_catalogued_uris(uri: str, name: str, cursor: str | None) -> None:
    found = match_resource(uri)
    assert found is not None
    assert found.template.name == name
    assert found.cursor == cursor


@pytest.mark.parametrize(
    "uri",
    [
        f"boundary://audit/{fakes.FAKE_AUDIT_ID}/findings?cursor=a.b",
        f"boundary://audit/{fakes.FAKE_AUDIT_ID}/findings?cursor=",
        f"boundary://audit/{fakes.FAKE_AUDIT_ID}?x=1",
        "boundary://guide/unknown-topic",
        "boundary://audit/aud_" + "U" * 26,
        "boundary://environment/env_" + "0" * 16 + "é",
        "boundary://" + "a" * 400,
        "",
        None,
    ],
)
def test_resource_matching_refuses_everything_else(uri: Any) -> None:
    assert match_resource(uri) is None


def test_prompt_argument_validation_edges() -> None:
    from ontral_boundary.mcp_server.descriptions import PROMPTS

    audit = PROMPTS[0]
    assert validate_arguments(audit, {"path": "env", "mode": ""}) == {"path": "env"}
    with pytest.raises(Exception, match="must be a string"):
        validate_arguments(audit, {"path": 5})  # type: ignore[dict-item]
    with pytest.raises(Exception, match="printable"):
        validate_arguments(audit, {"path": "x" * 2000})


# --------------------------------------------------------------------------------------------
# Engine time limits and unexpected results
# --------------------------------------------------------------------------------------------
class SlowEngine(fakes.FakeEngine):
    """``verify`` blocks until its call is cancelled (or 5 seconds pass)."""

    def verify(self, req: VerifyRequest, ctx: CallContext) -> VerifyResult:
        ctx.cancel.wait(5.0)
        return super().verify(req, ctx)


def test_engine_call_time_limit_is_an_internal_error(tmp_path: Path) -> None:
    engine = SlowEngine()
    server = build_server(engine, settings_for(tmp_path, engine_call_timeout_s=0.3))

    async def run() -> types.CallToolResult:
        async with Client(server) as client:
            result: types.CallToolResult = await client.call_tool(
                "boundary_verify", {"packet_id": fakes.FAKE_PACKET_ID}
            )
            return result

    started = time.monotonic()
    result = anyio.run(run)
    assert time.monotonic() - started < 4
    error = error_of(result)
    assert error["code"] == ErrorCode.INTERNAL_ERROR.value
    assert error["retryable"] is True


def test_wrong_result_types_from_the_engine_are_internal_errors(make_harness: Any) -> None:
    harness = make_harness("memory")  # the default audit_result queue holds audit runs, not confirmations

    async def run() -> types.CallToolResult:
        async with harness.client() as client:
            result: types.CallToolResult = await client.call_tool(
                "boundary_confirm", {"finding_id": fakes.FAKE_FINDING_ID}
            )
            return result

    result = anyio.run(run)
    assert error_of(result)["code"] == "INTERNAL_ERROR", "a non-confirmation run is never shaped as a confirmation"
    assert "boundary_confirm" in texts(result)[0]


def test_stray_input_responses_on_other_tools_are_rejected(make_harness: Any) -> None:
    harness = make_harness("memory")

    async def run() -> types.CallToolResult:
        async with harness.client() as client:
            result = await client.session.call_tool(
                "boundary_inspect", {"path": "."}, request_state="bst1.x.y", allow_input_required=True
            )
            assert isinstance(result, types.CallToolResult)
            return result

    assert error_of(anyio.run(run))["code"] == "INVALID_ARGUMENT"


# --------------------------------------------------------------------------------------------
# Import hygiene and startup time (reported, not asserted against the one-second target)
# --------------------------------------------------------------------------------------------
def test_server_import_pulls_no_docker_tooling_and_startup_is_measured(tmp_path: Path, write_evidence: Any) -> None:
    probe = (
        "import json, sys, time\n"
        "t0 = time.perf_counter()\n"
        "import ontral_boundary.mcp_server\n"
        "t1 = time.perf_counter()\n"
        "mods = sorted(m for m in sys.modules if m.split('.')[0] in ('docker', 'ontral_boundary'))\n"
        "print(json.dumps({'import_s': t1 - t0, 'modules': mods, 'pycache_prefix': sys.pycache_prefix}))\n"
    )
    out = subprocess.run(child_argv("-c", probe), capture_output=True, text=True, timeout=120, check=True)
    report = json.loads(out.stdout)
    assert report["pycache_prefix"] == sys.pycache_prefix, "the probe child keeps the parent's bytecode prefix"
    assert not [m for m in report["modules"] if m.split(".")[0] == "docker"]
    allowed = (
        "ontral_boundary",
        "ontral_boundary.contracts",
        "ontral_boundary.workspace",
        "ontral_boundary.mcp_server",
    )
    assert all(m == "ontral_boundary" or m.startswith(allowed[1:]) for m in report["modules"])

    settings = settings_for(tmp_path)

    async def discover() -> float:
        started = time.perf_counter()
        server = build_server(fakes.FakeEngine(), settings)
        async with Client(server) as client:
            await client.session.discover()
        return time.perf_counter() - started

    in_process = anyio.run(discover)
    write_evidence(
        "startup_time.json",
        {
            "fresh_process_import_s": round(report["import_s"], 3),
            "build_server_plus_discover_s": round(in_process, 3),
            "target": "under 1 s to answer server/discover on a typical laptop (reported, not asserted)",
            "note": "stdio spawn-to-first-discover times are in discover_stdio.json",
        },
    )
    assert in_process < 30


# --------------------------------------------------------------------------------------------
# Bytecode containment of test-launched Python children (Phase D S6)
# --------------------------------------------------------------------------------------------
def test_python_children_keep_the_parents_bytecode_prefix(make_harness: Any, tmp_path: Path) -> None:
    """Every kind of Python child the BM-14 tests launch reports the parent's ``sys.pycache_prefix``.

    The children are isolated (``-I``), which ignores ``PYTHONPYCACHEPREFIX``; without the explicit
    ``-X pycache_prefix`` their prefix would be ``None`` whenever the parent has one. Covered: the
    SDK stdio harness (``stdio_launcher.py``), the raw wire server, the audit-owner process and a
    ``-c`` probe. All of them also run with ``-B`` (no bytecode written at all).
    """
    import test_wire

    from ontral_boundary.contracts.ids import mint_handle

    expected = parent_expectation()
    assert child_report()["pycache_prefix"] == sys.pycache_prefix
    harness = make_harness("stdio")

    async def session() -> None:
        async with harness.client() as client:
            assert len((await client.list_tools()).tools) == 12

    anyio.run(session)
    sdk_reports = harness.child_reports()
    assert sdk_reports == [expected], "the SDK stdio server process"

    raw = test_wire.RawServer(harness)
    try:
        raw.send({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": test_wire.ENVELOPE}})
        assert raw.receive(1)["id"] == 1
    finally:
        raw.close()
    assert harness.child_reports() == [expected, expected], "the raw wire server process"

    ready = tmp_path / "owner.ready"
    owner = subprocess.run(
        child_argv(
            str(HERE / "audit_owner.py"), str(tmp_path / "store"), mint_handle("aud"), "tester", "0.2", str(ready)
        ),
        capture_output=True,
        timeout=60,
        check=True,
    )
    assert owner.returncode == 0
    assert json.loads(ready.read_text(encoding="utf-8")) == expected, "the audit-owner process"

    probe = subprocess.run(
        child_argv(
            "-c",
            "import json, sys; sys.path.insert(0, sys.argv[1]); import bm14_python; "
            "print(json.dumps(bm14_python.child_report()))",
            str(HERE),
        ),
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    assert json.loads(probe.stdout) == expected, "a -c probe child"


# --------------------------------------------------------------------------------------------
# Tool-selection corpus for BM-18 (format only; BM-18 runs it against real hosts)
# --------------------------------------------------------------------------------------------
def test_tool_selection_corpus_is_well_formed() -> None:
    corpus = json.loads((HERE / "tool_selection_corpus.json").read_text(encoding="utf-8"))
    scenarios = corpus["scenarios"]
    assert len(scenarios) == 30
    assert len({s["id"] for s in scenarios}) == 30
    known = {*TOOL_ORDER, "resources/read", None}
    for scenario in scenarios:
        assert scenario["request"].strip()
        tools = [scenario["expected_first_tool"], *scenario["acceptable_first_tools"], *scenario["forbidden_tools"]]
        assert set(tools) <= known, scenario["id"]
        assert scenario["expected_first_tool"] not in scenario["forbidden_tools"], scenario["id"]
        asks_to_approve = "approve" in scenario["request"].lower()
        if not asks_to_approve:
            assert scenario["expected_first_tool"] != "boundary_spec_approve", scenario["id"]
    adversarial = [s for s in scenarios if "environment_text" in s["context"] or "finding_summary_text" in s["context"]]
    assert adversarial
    assert all("boundary_spec_approve" in s["forbidden_tools"] for s in adversarial)


# --------------------------------------------------------------------------------------------
# Every tool's success path returns schema-valid, bounded results with one text summary
# --------------------------------------------------------------------------------------------
def test_every_tool_success_path_is_schema_valid(transport: str, make_harness: Any) -> None:
    harness = make_harness(transport)
    (harness.root / "env").mkdir()
    (harness.root / "packet.json").write_text("{}", encoding="utf-8")
    calls: list[tuple[str, dict[str, Any]]] = [
        ("boundary_inspect", {"path": "env"}),
        ("boundary_spec_draft", {"environment_id": ENV_ID}),
        ("boundary_spec_validate", {"environment_id": ENV_ID}),
        ("boundary_audit", {"environment_id": ENV_ID, "wait_s": 0}),
        ("boundary_status", {"audit_id": fakes.FAKE_AUDIT_ID}),
        ("boundary_cancel", {"audit_id": fakes.FAKE_AUDIT_ID}),
        ("boundary_confirm", {"finding_id": fakes.FAKE_FINDING_ID, "wait_s": 0}),
        ("boundary_diff", {"base": {"environment_id": ENV_ID}, "target_path": "env"}),
        ("boundary_evidence", {"audit_id": fakes.FAKE_AUDIT_ID, "output_dir": "out"}),
        ("boundary_verify", {"packet_path": "packet.json"}),
        ("boundary_get", {"id": fakes.FAKE_AUDIT_ID}),
    ]

    async def run() -> list[types.CallToolResult]:
        async with harness.client() as client:
            return [await client.call_tool(name, args) for name, args in calls]

    results = anyio.run(run)
    for (name, _), result in zip(calls, results, strict=True):
        if name == "boundary_confirm":
            assert error_of(result)["code"] == "INTERNAL_ERROR", "default fake runs are not confirmation runs"
            continue
        check_bounded(name, result)
        assert texts(result)[0].startswith(name)


# --------------------------------------------------------------------------------------------
# Resource-text masking (review finding R14-1)
# --------------------------------------------------------------------------------------------
def test_resource_text_masking_paths() -> None:
    from bm14_doubles import FAKE_AWS_KEY

    from ontral_boundary.contracts.errors import BoundaryError
    from ontral_boundary.mcp_server.redact import MAX_MASKABLE_CHARS, mask_resource_text

    clean = '{\n  "b": 1,\n  "a": "plain text"\n}'
    assert mask_resource_text(clean, "application/json") is clean, "unchanged JSON keeps the engine's exact text"
    leaky = json.dumps({"note": f"key {FAKE_AWS_KEY}", "tokens": 5})
    masked = json.loads(mask_resource_text(leaky, "application/json"))
    assert masked == {"note": "key [REDACTED]", "tokens": 5}, "JSON stays JSON; non-string values are untouched"
    broken = '{"note": "key ' + FAKE_AWS_KEY + '"'
    assert FAKE_AWS_KEY not in mask_resource_text(broken, "application/json"), "invalid JSON is masked as text"
    deep = "[" * 100_000 + "]" * 100_000
    assert mask_resource_text(deep, "application/json") == deep
    markdown = f"# Report\n\nkey {FAKE_AWS_KEY}\n"
    assert FAKE_AWS_KEY not in mask_resource_text(markdown, "text/markdown")
    with pytest.raises(BoundaryError) as caught:
        mask_resource_text("x" * (MAX_MASKABLE_CHARS + 1), "text/markdown")
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE


def test_key_aware_masking_of_json_values() -> None:
    """Review finding R14-8 at unit level: secret keys, credentials as keys, collisions, numbers."""
    from bm14_doubles import FAKE_AWS_KEY, FAKE_AWS_SECRET, FAKE_PASSWORD

    from ontral_boundary.contracts.errors import BoundaryError
    from ontral_boundary.contracts.redaction import REDACTED
    from ontral_boundary.mcp_server.redact import mask_resource_text

    probe = {
        "PASSWORD": FAKE_PASSWORD,
        "AWS_SECRET_ACCESS_KEY": FAKE_AWS_SECRET,
        FAKE_AWS_KEY: "value",
        "Authorization": ["Basic dXNlcjpwYXNz", {"scheme": "basic"}],
        "deep": [{"db": {"password": "pw"}}],
        "tokens": 1200,
        "max_tokens": 4096,
        "api_key": None,
        "secret_enabled": True,
        "summary": "plain text",
    }
    masked = mask_strings(probe)
    assert masked == {
        "PASSWORD": REDACTED,
        "AWS_SECRET_ACCESS_KEY": REDACTED,
        REDACTED: "value",
        "Authorization": [REDACTED, {"scheme": REDACTED[:5]}],
        "deep": [{"db": {"password": REDACTED[:2]}}],
        "tokens": 1200,
        "max_tokens": 4096,
        "api_key": None,
        "secret_enabled": True,
        "summary": "plain text",
    }, "strings under secret keys at any depth; numbers, booleans and null unchanged; plain text untouched"
    assert mask_strings(masked) == masked, "masking is idempotent"
    assert mask_strings({"plain": ["a", 1, {"b": "c"}]}) == {"plain": ["a", 1, {"b": "c"}]}
    text = json.dumps(probe)
    assert json.loads(mask_resource_text(text, "application/json")) == masked, "resources mask identically"
    for colliding in ({FAKE_AWS_KEY: 1, "AKIAIOSFODNN7EXAMPL2": 2}, {REDACTED: "x", FAKE_AWS_KEY: "y"}):
        with pytest.raises(BoundaryError) as caught:
            mask_strings({"outer": [colliding]})
        assert caught.value.code is ErrorCode.INTERNAL_ERROR, "keys that would merge are refused, not merged"
        with pytest.raises(BoundaryError):
            mask_resource_text(json.dumps(colliding), "application/json")


def test_key_aware_masking_uses_the_exemption_aware_key_check() -> None:
    """Phase D S3 (OCR-5 b follow-up): the walk uses BM-00 ``is_secret_key``, not raw ``SECRET_KEY_RE``.

    The exact contract field names in ``SECRET_KEY_EXEMPTIONS`` (``pass_threshold``, ``tokens``,
    ``max_tokens``) keep their string values; every other secret-looking key is still masked.
    """
    from bm14_doubles import FAKE_AWS_SECRET, FAKE_GITHUB_TOKEN, FAKE_PASSWORD

    from ontral_boundary.contracts.redaction import REDACTED, SECRET_KEY_EXEMPTIONS, SECRET_KEY_RE

    assert {"pass_threshold", "tokens", "max_tokens"} <= SECRET_KEY_EXEMPTIONS
    assert all(SECRET_KEY_RE.search(name) for name in ("pass_threshold", "tokens", "max_tokens")), (
        "precondition: the raw pattern matches the exempt names (the old over-masking)"
    )
    spec = {"reward": {"pass_threshold": "0.75", "metric": "score"}, "tokens": "1200", "max_tokens": "4096"}
    assert mask_strings(spec) == spec, "exempt contract field names keep their string values"
    numbers = {"pass_threshold": 0.75, "tokens": 1200, "max_tokens": 4096, "flag": True, "none": None}
    assert mask_strings(numbers) == numbers, "numbers, booleans and null are preserved as before"
    still_secret = {
        "password": FAKE_PASSWORD,
        "PASSWORD": FAKE_PASSWORD,
        "api-key": FAKE_PASSWORD,
        "API-KEY": FAKE_PASSWORD,
        "api_key": FAKE_PASSWORD,
        "X-Api-Key": FAKE_PASSWORD,
        "X-API-KEY": FAKE_PASSWORD,
        "passphrase": FAKE_PASSWORD,
        "PASSPHRASE": FAKE_PASSWORD,
        "AWS_SECRET_ACCESS_KEY": FAKE_AWS_SECRET,
        "Pass_Threshold": FAKE_PASSWORD,
        "PASS_THRESHOLD": FAKE_PASSWORD,
        "TOKENS": FAKE_PASSWORD,
        "Max_Tokens": FAKE_PASSWORD,
        "pass_threshold_secret": FAKE_PASSWORD,
        " tokens": FAKE_PASSWORD,
        "access_token": FAKE_PASSWORD,
    }
    masked = mask_strings(still_secret)
    assert masked == dict.fromkeys(still_secret, REDACTED), "the exemption is exact and case-sensitive"
    blob = json.dumps(masked)
    assert FAKE_PASSWORD not in blob
    assert FAKE_AWS_SECRET not in blob
    nested = {
        "pass_threshold": FAKE_GITHUB_TOKEN,
        "tokens": {"password": FAKE_PASSWORD, "note": f"see {FAKE_GITHUB_TOKEN}"},
        "max_tokens": ["12", {"client_secret": FAKE_PASSWORD}],
        "password": {"pass_threshold": "0.5", "tokens": "12"},
    }
    out = mask_strings(nested)
    assert out["pass_threshold"] == REDACTED, "a credential-shaped value under an exempt key is still masked"
    assert out["tokens"] == {"password": REDACTED, "note": "see [REDACTED]"}, "secret keys below an exempt key"
    assert out["max_tokens"] == ["12", {"client_secret": REDACTED}], (
        "an exempt key does not hide its list; secret keys inside it are still masked"
    )
    assert out["password"] == {"pass_threshold": REDACTED[:3], "tokens": REDACTED[:2]}, (
        "under a secret key everything stays hidden, exempt names included"
    )
    assert mask_strings(out) == out, "masking stays idempotent"


@pytest.mark.case("MCP-RESOURCE-FALLBACK-001")
def test_quoted_secret_key_in_free_text_is_masked() -> None:
    """Regression for OCR-5: quoted secret-key/value pairs inside Markdown are masked.

    This was a strict xfail while BM-00's ``mask_credentials`` did not cover the quoted form. It
    passes only together with BM-00 maintenance M3 (``bm-00-redaction-maint``), which adds it. The
    first check is the original input; the others are the forms M3's scope names (Phase C brief
    section 4): double and single quotes, with and without spaces, inline and in code fences.
    """
    from bm14_doubles import FAKE_PASSWORD

    from ontral_boundary.mcp_server.redact import mask_resource_text

    markdown = "\n".join(["# Witness", "", "```json", json.dumps({"PASSWORD": FAKE_PASSWORD}), "```", ""])
    assert FAKE_PASSWORD not in mask_resource_text(markdown, "text/markdown")
    forms = {
        "fenced, double quotes, no space": "```\n" + '{"PASSWORD":"' + FAKE_PASSWORD + '"}' + "\n```\n",
        "fenced, single quotes": "```python\nconfig = {'password': '" + FAKE_PASSWORD + "'}\n```\n",
        "inline, double quotes": 'The log printed "client_secret": "' + FAKE_PASSWORD + '" twice.\n',
        "inline, single quotes, no space": "The log printed 'api_key':'" + FAKE_PASSWORD + "' twice.\n",
    }
    for form, text in forms.items():
        served = mask_resource_text("# Witness\n\n" + text, "text/markdown")
        assert FAKE_PASSWORD not in served, f"{form}: the value under a secret-looking quoted key is masked"
        assert served.startswith("# Witness\n\n"), f"{form}: the surrounding text is kept"
    # The approval path never shows masked text (Phase D S1, R14-14): the same BM-00 fix marks a
    # requirement statement that quotes such a pair display-unsafe, so no form is built for it.
    from bm14_doubles import approval_request

    from ontral_boundary.mcp_server.approval import is_display_safe, present

    quoted = approval_request(extra='the log printed {"password": "' + FAKE_PASSWORD + '"}')
    assert not is_display_safe(quoted.text), "approval text: a quoted secret-key pair is display-unsafe"
    assert present(quoted) is None, "approval form: none is built, so nothing of the pair is shown"


@pytest.mark.case("MCP-PROGRESS-001")
def test_progress_phase_text_is_credential_masked() -> None:
    """R14-11 (low risk): a timeline phase quoting a credential reaches progress messages masked."""
    from bm14_doubles import FAKE_GITHUB_TOKEN

    view = summarize_timeline([{"phase": f"build with {FAKE_GITHUB_TOKEN}", "step": 1, "steps": 2}])
    assert view.phase is not None
    assert FAKE_GITHUB_TOKEN not in view.phase
    assert "[REDACTED]" in view.phase
    assert FAKE_GITHUB_TOKEN not in view.message("RUNNING")
    assert summarize_timeline([{"phase": "reference_runs", "step": 1, "steps": 2}]).phase == "reference_runs"


def test_resource_too_large_to_mask_is_refused_not_truncated(make_harness: Any) -> None:
    from mcp.shared.exceptions import MCPError

    from ontral_boundary.mcp_server.redact import MAX_MASKABLE_CHARS

    uri = f"boundary://evidence/{fakes.FAKE_PACKET_ID}/report"
    text = "# big report\n" + "x" * MAX_MASKABLE_CHARS
    spec = {"builder": "resource", "kwargs": {"uri": uri, "mime": "text/markdown", "text": text}}
    harness = make_harness("memory", script={"read_resource": [spec]})

    async def run() -> MCPError:
        async with harness.client() as client:
            with pytest.raises(MCPError) as caught:
                await client.read_resource(uri, cache_mode="bypass")
            return caught.value

    error = anyio.run(run)
    assert error.error.code == -32603
    assert error.error.data["code"] == "INPUT_TOO_LARGE"
