"""Resources, guides, cache semantics and the boundary_get fallback.

Cases: MCP-RESOURCE-001, MCP-RESOURCE-FALLBACK-001, MCP-TOOL-GET-001. The paging engine is a test
double on ``FakeEngine``: it shows that the MCP layer passes cursors, enforces page limits and
serves identical content through both paths, not that a real store pages correctly.
"""

from __future__ import annotations

import json
from typing import Any

import anyio
import mcp_types as types
import pytest
from bm14_checks import AUDIT_ID, SPEC_ID, check_bounded, error_of, json_size, links, structured, transcript
from bm14_doubles import (
    FAKE_AWS_KEY,
    FAKE_AWS_SECRET,
    FAKE_GITHUB_TOKEN,
    FAKE_PACKET_ID,
    FAKE_PASSWORD,
    FAKE_WITNESS_ID,
    RESOURCE_FIXTURES,
    model_spec,
)
from mcp.shared.exceptions import MCPError

from ontral_boundary.contracts.engine import GetResult
from ontral_boundary.contracts.redaction import REDACTED
from ontral_boundary.mcp_server.descriptions import GUIDE_TOPICS, RESOURCE_TEMPLATES
from ontral_boundary.mcp_server.resources import MASKED_META_KEY, match_resource

UNKNOWN_AUDIT = "aud_" + "0" * 25 + "9"


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def catalog_for(uri: str) -> Any:
    found = match_resource(uri)
    assert found is not None, uri
    return found.template


# --------------------------------------------------------------------------------------------
# MCP-RESOURCE-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-RESOURCE-001")
def test_every_template_resolves_with_catalogued_cache_semantics(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    harness = make_harness(transport, engine="paged")
    uris = [uri for uri, _, _ in RESOURCE_FIXTURES]
    uris += [f"boundary://audit/{AUDIT_ID}/findings", f"boundary://witness/{FAKE_WITNESS_ID}"]
    uris += [f"boundary://guide/{topic}" for topic in GUIDE_TOPICS]
    engine_ttl = {uri: ttl for uri, _, ttl in RESOURCE_FIXTURES if ttl is not None}

    async def run() -> dict[str, Any]:
        out: dict[str, Any] = {}
        async with harness.client() as client:
            out["templates"] = await client.list_resource_templates()
            out["resources"] = await client.list_resources()
            for uri in uris:
                out[uri] = await client.read_resource(uri, cache_mode="bypass")
            with pytest.raises(MCPError) as unknown:
                await client.read_resource(f"boundary://audit/{UNKNOWN_AUDIT}", cache_mode="bypass")
            out["unknown"] = unknown.value.error
        return out

    out = anyio.run(run)
    write_evidence(
        f"resource_001_{transport}.json",
        {k: v.model_dump(by_alias=True, mode="json", exclude_none=True) for k, v in out.items()},
    )
    templates = out["templates"].resource_templates
    assert [(t.uri_template, t.name, t.mime_type, t.description) for t in templates] == [
        (t.uri_template, t.name, t.mime_type, t.description) for t in RESOURCE_TEMPLATES
    ]
    listed = out["resources"].resources
    assert [r.uri for r in listed] == [f"boundary://guide/{topic}" for topic in GUIDE_TOPICS]
    assert all(r.mime_type == "text/markdown" for r in listed)
    covered = set()
    for uri in uris:
        result: types.ReadResourceResult = out[uri]
        template = catalog_for(uri)
        covered.add(template.name)
        assert len(result.contents) == 1
        content = result.contents[0]
        assert isinstance(content, types.TextResourceContents)
        assert content.uri == uri
        assert content.mime_type == template.mime_type, uri
        expected_ttl = min(template.ttl_ms, engine_ttl[uri]) if uri in engine_ttl else template.ttl_ms
        assert result.ttl_ms == expected_ttl, uri
        assert result.cache_scope == ("public" if template.name == "guide" else "private"), uri
        if template.mime_type == "application/json":
            json.loads(content.text)
    assert covered == {t.name for t in RESOURCE_TEMPLATES}, "one instance of every template"
    for uri in uris:
        meta = out[uri].contents[0].meta or {}
        assert MASKED_META_KEY not in meta, f"{uri}: unmasked content carries no masked marker"
    unknown = out["unknown"]
    assert unknown.code == -32602
    assert unknown.message == "Resource not found"
    guide_reads = [c for c in harness.calls() if c["method"] == "read_resource" and "guide" in c["request"]["uri"]]
    assert guide_reads == [], "guides are served from the package, not the engine"


# --------------------------------------------------------------------------------------------
# MCP-RESOURCE-FALLBACK-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-RESOURCE-FALLBACK-001")
def test_hosts_without_resources_get_the_same_data_through_get(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    harness = make_harness(transport, engine="paged")
    uri = f"boundary://witness/{FAKE_WITNESS_ID}"

    async def run() -> tuple[types.ReadResourceResult, types.CallToolResult]:
        async with harness.client() as client:
            read = await client.read_resource(uri, cache_mode="bypass")
            got = await client.call_tool("boundary_get", {"id": FAKE_WITNESS_ID})
            return read, got

    read, got = anyio.run(run)
    write_evidence(
        f"resource_fallback_001_{transport}.json", {"resource": read.model_dump(mode="json"), "get": transcript(got)}
    )
    data = check_bounded("boundary_get", got)
    content = read.contents[0]
    assert isinstance(content, types.TextResourceContents)
    assert canonical(json.loads(content.text)) == canonical(data["content"]), "identical canonical content"
    assert data["resource_uri"] == uri
    assert uri in links(got)


# --------------------------------------------------------------------------------------------
# MCP-TOOL-GET-001
# --------------------------------------------------------------------------------------------
@pytest.mark.case("MCP-TOOL-GET-001")
def test_get_pages_large_objects_by_section(transport: str, make_harness: Any, write_evidence: Any) -> None:
    harness = make_harness(transport, engine="paged", paged={"count": 200})

    async def run() -> tuple[list[dict[str, Any]], list[dict[str, Any]], types.CallToolResult]:
        pages: list[dict[str, Any]] = []
        resource_pages: list[dict[str, Any]] = []
        async with harness.client() as client:
            cursor: str | None = None
            for _ in range(50):
                args: dict[str, Any] = {"id": AUDIT_ID, "section": "findings", "max_bytes": 16000}
                if cursor:
                    args["cursor"] = cursor
                result = await client.call_tool("boundary_get", args)
                check_bounded("boundary_get", result)
                pages.append(structured(result))
                cursor = structured(result)["next_cursor"]
                if cursor is None:
                    break
            next_uri: str | None = f"boundary://audit/{AUDIT_ID}/findings"
            for _ in range(50):
                if next_uri is None:
                    break
                read = await client.read_resource(next_uri, cache_mode="bypass")
                content = read.contents[0]
                assert isinstance(content, types.TextResourceContents)
                body = json.loads(content.text)
                resource_pages.append(body)
                token = body["next_cursor"]
                next_uri = f"boundary://audit/{AUDIT_ID}/findings?cursor={token}" if token else None
            wide = await client.call_tool("boundary_get", {"id": AUDIT_ID, "section": "findings", "max_bytes": 200000})
        return pages, resource_pages, wide

    pages, resource_pages, wide = anyio.run(run)
    sizes = [json_size(p["content"]) for p in pages]
    write_evidence(
        f"get_001_{transport}.json",
        {
            "page_bytes": sizes,
            "pages": len(pages),
            "resource_pages": len(resource_pages),
            "items": sum(len(p["content"]) for p in pages),
        },
    )
    assert len(pages) > 1, "200 findings need several 16,000-byte pages"
    assert all(size <= 16000 for size in sizes), "each page within the byte limit"
    assert pages[-1]["next_cursor"] is None
    from_get = [item for page in pages for item in page["content"]]
    from_resource = [item for page in resource_pages for item in page["findings"]]
    assert len(from_get) == 200
    assert canonical(from_get) == canonical(from_resource), "concatenated pages equal the resource content"
    wide_data = check_bounded("boundary_get", wide)
    assert json_size(wide_data["content"]) <= 20000, "max_bytes is clamped so the result stays under 24 KB"
    requested = [c["request"]["max_bytes"] for c in harness.calls() if c["method"] == "get"]
    assert requested[-1] == 20000


@pytest.mark.case("MCP-TOOL-GET-001")
def test_an_engine_page_over_the_limit_is_refused(make_harness: Any) -> None:
    harness = make_harness("memory", engine="paged", paged={"count": 200, "oversize_items": 120})

    async def run() -> types.CallToolResult:
        async with harness.client() as client:
            result: types.CallToolResult = await client.call_tool(
                "boundary_get", {"id": AUDIT_ID, "section": "findings", "max_bytes": 2000}
            )
            return result

    assert error_of(anyio.run(run))["code"] == "INTERNAL_ERROR"


# --------------------------------------------------------------------------------------------
# Review finding R14-1: resources/read masks credentials exactly as tool results do
# --------------------------------------------------------------------------------------------
def _text_of(result: types.ReadResourceResult) -> str:
    content = result.contents[0]
    assert isinstance(content, types.TextResourceContents)
    return content.text


def _assert_keyed_secrets_masked(blob: str, witness_text: str, get_witness: types.CallToolResult) -> None:
    """Review finding R14-8: secrets identified only by their key, and an access key ID used as a key."""
    assert FAKE_PASSWORD not in blob, "a value under a PASSWORD key is masked"
    assert FAKE_AWS_SECRET not in blob, "a value under AWS_SECRET_ACCESS_KEY is masked"
    env = json.loads(witness_text)["env"]
    assert env["PASSWORD"] == REDACTED
    assert env["AWS_SECRET_ACCESS_KEY"] == REDACTED
    assert REDACTED in env, "an access key ID used as a key is masked as a key"
    assert env["nested"]["credentials"][0] == REDACTED, "strings nested under a secret-looking key are masked"
    assert env["nested"]["credentials"][1] == {"user": REDACTED[:3]}, "everything below a secret key is hidden"
    assert env["nested"]["tokens"] == 42, "numbers under secret-looking keys (token counts) are left alone"
    got = structured(get_witness)["content"]
    assert got == json.loads(witness_text), "boundary_get and resources/read mask identically (parity)"


KEY_ONLY_DOC: dict[str, Any] = {"service": "inventory", "settings": {"PASSWORD": FAKE_PASSWORD, "retries": 3}}
"""Masked only because of its key: the value alone is not something ``mask_credentials`` masks."""


@pytest.mark.case("MCP-RESOURCE-FALLBACK-001")
def test_the_masked_marker_is_set_when_key_context_is_the_only_trigger(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """Review finding R14-10: an isolating test for the ``_meta`` marker (key context only)."""
    from ontral_boundary.contracts.redaction import mask_credentials

    assert mask_credentials(FAKE_PASSWORD).count == 0, "precondition: the value alone is not masked"
    assert mask_credentials(json.dumps({"service": "inventory", "retries": 3})).count == 0
    uri = f"boundary://evidence/{FAKE_PACKET_ID}"
    plain = {"service": "inventory", "settings": {"user": "ops", "retries": 3}}
    script = {
        "read_resource": [
            {
                "builder": "resource",
                "kwargs": {"uri": uri, "mime": "application/json", "text": json.dumps(KEY_ONLY_DOC)},
            },
            {"builder": "resource", "kwargs": {"uri": uri, "mime": "application/json", "text": json.dumps(plain)}},
        ]
    }
    harness = make_harness(transport, script=script)

    async def run() -> list[types.ReadResourceResult]:
        async with harness.client() as client:
            return [await client.read_resource(uri, cache_mode="bypass") for _ in range(2)]

    keyed, control = anyio.run(run)
    keyed_text, control_text = _text_of(keyed), _text_of(control)
    write_evidence(f"resource_key_only_marker_{transport}.json", {"keyed": keyed_text, "control": control_text})
    assert FAKE_PASSWORD not in keyed_text
    assert json.loads(keyed_text)["settings"] == {"PASSWORD": REDACTED, "retries": 3}
    assert (keyed.contents[0].meta or {}).get(MASKED_META_KEY) is True, "key-only masking sets the marker"
    assert json.loads(control_text) == plain, "control: nothing to mask, text unchanged"
    assert MASKED_META_KEY not in (control.contents[0].meta or {}), "control: no marker"


SPEC_DOC: dict[str, Any] = {
    "spec_id": SPEC_ID,
    "reward": {"pass_threshold": "0.8", "metric": "score"},
    "budgets": {"tokens": "1200", "max_tokens": "4096"},
    "oracle": {"password": FAKE_PASSWORD, "PASS_THRESHOLD": FAKE_PASSWORD},
}
"""A spec record (string-typed fields, as BoundarySpec reward thresholds travel) with one real secret key."""


@pytest.mark.case("MCP-RESOURCE-FALLBACK-001")
def test_spec_threshold_and_token_fields_are_not_over_masked(
    transport: str, make_harness: Any, write_evidence: Any
) -> None:
    """Phase D S3: ``pass_threshold``, ``tokens`` and ``max_tokens`` are served as written.

    ``resources/read`` and ``boundary_get`` agree; the real secret key (``password``) and a case
    variant of an exempt name (``PASS_THRESHOLD``) are still masked, with the marker.
    """
    uri = f"boundary://spec/{SPEC_ID}"
    script = {
        "read_resource": [
            {"builder": "resource", "kwargs": {"uri": uri, "mime": "application/json", "text": json.dumps(SPEC_DOC)}}
        ],
        "get": [
            model_spec(
                GetResult(
                    id=SPEC_ID, kind="spec", content=SPEC_DOC, next_cursor=None, truncated=False, resource_uri=None
                )
            )
        ],
    }
    harness = make_harness(transport, script=script)

    async def run() -> tuple[types.ReadResourceResult, types.CallToolResult]:
        async with harness.client() as client:
            read = await client.read_resource(uri, cache_mode="bypass")
            got = await client.call_tool("boundary_get", {"id": SPEC_ID})
            return read, got

    read, got = anyio.run(run)
    read_doc = json.loads(_text_of(read))
    get_doc = check_bounded("boundary_get", got)["content"]
    write_evidence(f"spec_exemptions_{transport}.json", {"read": read_doc, "get": get_doc})
    for doc in (read_doc, get_doc):
        assert doc["reward"] == {"pass_threshold": "0.8", "metric": "score"}, "pass_threshold is not over-masked"
        assert doc["budgets"] == {"tokens": "1200", "max_tokens": "4096"}, "token fields are not over-masked"
        assert doc["oracle"] == {"password": REDACTED, "PASS_THRESHOLD": REDACTED}, "secret keys are still masked"
    assert read_doc == get_doc, "resources/read and boundary_get return the same content"
    assert FAKE_PASSWORD not in _text_of(read)
    assert FAKE_PASSWORD not in json.dumps(transcript(got))
    assert (read.contents[0].meta or {}).get(MASKED_META_KEY) is True


@pytest.mark.case("MCP-RESOURCE-FALLBACK-001")
def test_resources_and_get_never_return_raw_credentials(transport: str, make_harness: Any, write_evidence: Any) -> None:
    harness = make_harness(transport, engine="paged", paged={"count": 60, "secrets": True})
    witness_uri = f"boundary://witness/{FAKE_WITNESS_ID}"

    async def run() -> dict[str, Any]:
        out: dict[str, Any] = {}
        async with harness.client() as client:
            out["witness"] = await client.read_resource(witness_uri, cache_mode="bypass")
            out["markdown"] = await client.read_resource(f"{witness_uri}/markdown", cache_mode="bypass")
            pages: list[Any] = []
            uri: str | None = f"boundary://audit/{AUDIT_ID}/findings"
            for _ in range(10):
                if uri is None:
                    break
                body = json.loads(_text_of(await client.read_resource(uri, cache_mode="bypass")))
                pages.append(body)
                uri = (
                    f"boundary://audit/{AUDIT_ID}/findings?cursor={body['next_cursor']}"
                    if body["next_cursor"]
                    else None
                )
            out["finding_pages"] = pages
            out["get_witness"] = await client.call_tool("boundary_get", {"id": FAKE_WITNESS_ID})
            got: list[types.CallToolResult] = []
            cursor: str | None = None
            for _ in range(20):
                args: dict[str, Any] = {"id": AUDIT_ID, "section": "findings", "max_bytes": 16000}
                if cursor:
                    args["cursor"] = cursor
                got.append(await client.call_tool("boundary_get", args))
                cursor = structured(got[-1])["next_cursor"]
                if cursor is None:
                    break
            out["get_pages"] = got
        return out

    out = anyio.run(run)
    dumped = {
        "witness": _text_of(out["witness"]),
        "markdown": _text_of(out["markdown"]),
        "finding_pages": out["finding_pages"],
        "get_witness": transcript(out["get_witness"]),
        "get_pages": [transcript(r) for r in out["get_pages"]],
    }
    write_evidence(f"resource_secrets_{transport}.json", dumped)
    blob = json.dumps(dumped)
    assert FAKE_AWS_KEY not in blob, "no raw AWS key in any resource or tool result"
    assert FAKE_GITHUB_TOKEN not in blob, "no raw GitHub token in any resource or tool result"
    _assert_keyed_secrets_masked(blob, dumped["witness"], out["get_witness"])
    assert "[REDACTED]" in json.loads(dumped["witness"])["note"]
    assert "[REDACTED]" in dumped["markdown"]
    for name in ("witness", "markdown"):
        meta = out[name].contents[0].meta or {}
        assert meta.get(MASKED_META_KEY) is True, f"{name}: masked content is marked as masked"
    witness = check_bounded("boundary_get", out["get_witness"])
    assert canonical(json.loads(dumped["witness"])) == canonical(witness["content"]), "parity holds with secrets"
    from_resource = [item for page in out["finding_pages"] for item in page["findings"]]
    from_get = [item for result in out["get_pages"] for item in check_bounded("boundary_get", result)["content"]]
    assert len(from_get) == 60
    assert canonical(from_resource) == canonical(from_get), "masked pages are identical through both paths"


@pytest.mark.case("MCP-TOOL-GET-001")
def test_an_engine_page_between_max_bytes_and_the_result_limit_is_refused(make_harness: Any) -> None:
    harness = make_harness("memory", engine="paged", paged={"count": 200, "oversize_items": 20})

    async def run() -> types.CallToolResult:
        async with harness.client() as client:
            result: types.CallToolResult = await client.call_tool(
                "boundary_get", {"id": AUDIT_ID, "section": "findings", "max_bytes": 2000}
            )
            return result

    result = anyio.run(run)
    page = [c for c in harness.calls() if c["method"] == "get"]
    assert page, "the engine was asked for the page"
    assert error_of(result)["code"] == "INTERNAL_ERROR", "a 5 KB page for max_bytes 2000 is refused"
