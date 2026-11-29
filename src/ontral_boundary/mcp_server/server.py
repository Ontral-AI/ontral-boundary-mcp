"""``build_server(engine, settings)``: the Boundary MCP server on the official Python SDK.

The server is the SDK's low-level ``mcp.server.lowlevel.Server``: the high-level ``MCPServer``
derives tool schemas from Python signatures and cannot advertise BM-00's frozen schemas, which the
build prompt requires byte for byte. The low-level server provides everything else the module
relies on: ``server/discover`` for 2026-07-28 and the 2025-11-25 ``initialize`` handshake on the
same transport, per-request client capabilities, ``InputRequiredResult`` (multi round-trip
requests), progress notifications, ``notifications/cancelled`` handling and the stdio and
Streamable HTTP runners.

The server holds no protocol session state and no global state: every handler reads only its
request and the explicit IDs in it, so any instance sharing the engine's store answers any call.
Capabilities are derived from the registered handlers: ``tools``, ``resources`` and ``prompts``
without ``listChanged`` or ``subscribe``, no extensions (no Tasks), no logging, no completions.
Building a server imports no Docker tooling and does no I/O beyond reading the frozen schemas and
the packaged guides.
"""

from __future__ import annotations

import os
from typing import Any

import mcp_types as types
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel.server import Server
from mcp.server.stdio import stdio_server

from ontral_boundary.contracts.engine import EngineAPI

from .approval import ApprovalChannel, InMemoryNonceStore
from .calls import EngineCaller
from .catalog import ToolCatalog, load_tool_catalog
from .consent import DeepConsentChannel
from .descriptions import INSTRUCTIONS
from .prompts import PromptService
from .resources import ResourceService
from .settings import ServerSettings
from .tools import ToolService

SERVER_TITLE = "Ontral Boundary"


def build_server(engine: EngineAPI, settings: ServerSettings, *, catalog: ToolCatalog | None = None) -> Server[Any]:
    """Register the 12 tools, 12 resource templates, 5 guides and 4 prompts on a new server.

    Safe to call many times: each call returns an independent server sharing nothing mutable with
    the others (``catalog`` may be shared; it is immutable). Raises ``TypeError`` when ``engine``
    does not implement ``EngineAPI`` and ``CatalogError`` when the frozen schemas or guides are
    missing or malformed.
    """
    if not isinstance(engine, EngineAPI):
        raise TypeError("engine must implement EngineAPI")
    if not isinstance(settings, ServerSettings):
        raise TypeError("settings must be ServerSettings")
    tool_catalog = catalog if catalog is not None else load_tool_catalog()
    key = settings.request_state_key if settings.request_state_key is not None else os.urandom(32)
    nonces = settings.nonce_store if settings.nonce_store is not None else InMemoryNonceStore(clock=settings.clock)
    approval = ApprovalChannel(
        server_key=key,
        nonce_store=nonces,
        clock=settings.clock,
        allowed_channels=settings.authority.approval_channels,
    )
    # Deep-mode consent (OCR-BM00-8) uses the approval channel's key and nonce store.
    consent = DeepConsentChannel(
        server_key=key,
        nonce_store=nonces,
        clock=settings.clock,
        allowed_channels=settings.authority.approval_channels,
    )
    caller = EngineCaller(engine, settings)
    tools = ToolService(caller, tool_catalog, approval, consent)
    resources = ResourceService(caller)
    prompts = PromptService()

    async def list_tools(
        ctx: ServerRequestContext[Any, Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=tool_catalog.mcp_tools())

    async def call_tool(
        ctx: ServerRequestContext[Any, Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult | types.InputRequiredResult:
        return await tools.call(ctx, params)

    async def list_resources(
        ctx: ServerRequestContext[Any, Any], params: types.PaginatedRequestParams | None
    ) -> types.ListResourcesResult:
        return resources.list_resources()

    async def list_resource_templates(
        ctx: ServerRequestContext[Any, Any], params: types.PaginatedRequestParams | None
    ) -> types.ListResourceTemplatesResult:
        return resources.list_templates()

    async def read_resource(
        ctx: ServerRequestContext[Any, Any], params: types.ReadResourceRequestParams
    ) -> types.ReadResourceResult:
        return await resources.read(ctx, params.uri)

    async def list_prompts(
        ctx: ServerRequestContext[Any, Any], params: types.PaginatedRequestParams | None
    ) -> types.ListPromptsResult:
        return prompts.list_prompts()

    async def get_prompt(
        ctx: ServerRequestContext[Any, Any], params: types.GetPromptRequestParams
    ) -> types.GetPromptResult:
        return prompts.get_prompt(params.name, params.arguments)

    return Server(
        settings.server_name,
        version=settings.server_version,
        title=SERVER_TITLE,
        instructions=INSTRUCTIONS,
        get_tool_input_schema=tool_catalog.input_schema,
        on_list_tools=list_tools,
        on_call_tool=call_tool,
        on_list_resources=list_resources,
        on_list_resource_templates=list_resource_templates,
        on_read_resource=read_resource,
        on_list_prompts=list_prompts,
        on_get_prompt=get_prompt,
    )


async def serve_stdio(server: Server[Any]) -> None:
    """Serve ``server`` on this process's stdin and stdout until the client closes stdin.

    Both protocol eras are served (2026-07-28 per-request envelopes and the 2025-11-25 handshake);
    the client's first request decides. Logs must go to stderr or a file, never stdout.
    """
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


__all__ = ["SERVER_TITLE", "build_server", "serve_stdio"]
