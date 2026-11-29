"""``boundary://`` resources: the 12 templates, the static guides and reads through the engine.

URIs are matched against the catalogued templates exactly, with every identifier checked against
BM-00's ID patterns and every guide topic against the closed topic list, before anything reaches
the engine. Anything else (a ``..`` segment, percent-encoded dots, an unknown kind, a malformed ID)
is answered with the protocol's resource-not-found error, as are unknown and foreign IDs reported
by the engine (``NOT_FOUND``, ``HANDLE_EXPIRED`` or ``SCOPE_VIOLATION``). Guides are package data
read locally; every other read goes to ``EngineAPI.read_resource`` for the calling principal.

Cache fields follow the catalog per template (``ttlMs``, ``cacheScope``). The engine may only
shorten the TTL; ``cacheScope`` is ``public`` for guides alone.

Engine resource text is credential-masked before it is served (``redact.mask_resource_text``), the
same way tool results are: JSON key-aware, by string value, by key, and by everything under a
secret-looking key (unchanged text keeps its exact bytes); Markdown as a whole. So ``resources/read``
and ``boundary_get`` return the same canonical content. When masking changed the text, the content
carries ``_meta`` ``{"dev.ontral.boundary/masked": true}``: it no longer matches the record's content
digest. JSON whose masking would merge two keys is refused (``-32603``), never served merged.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from functools import partial
from importlib import resources as package_files
from typing import Any, Final

import anyio
import anyio.to_thread
import mcp_types as types
from mcp.server.context import ServerRequestContext
from mcp.shared.exceptions import MCPError
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from ontral_boundary.contracts.engine import ResourceContent
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import (
    AUDIT_ID_PATTERN,
    DIFF_ID_PATTERN,
    ENVIRONMENT_ID_PATTERN,
    FINDING_ID_PATTERN,
    PACKET_ID_PATTERN,
    SPEC_ID_PATTERN,
    WITNESS_ID_PATTERN,
)

from .calls import EngineCaller, as_boundary_error
from .catalog import CatalogError
from .descriptions import GUIDE_TOPICS, RESOURCE_TEMPLATES, TemplateText
from .redact import MASKED_META_KEY, mask_resource_text

logger = logging.getLogger("ontral_boundary.mcp_server")

MAX_URI_CHARS: Final = 300
MAX_GUIDE_BYTES: Final = 65_536
RESOURCE_NOT_FOUND_MODERN: Final = -32602
RESOURCE_NOT_FOUND_LEGACY: Final = -32002
INTERNAL: Final = -32603
_NOT_FOUND_CODES: Final = frozenset({ErrorCode.NOT_FOUND, ErrorCode.HANDLE_EXPIRED, ErrorCode.SCOPE_VIOLATION})
_CURSOR: Final = r"(?:\?cursor=(?P<cursor>[A-Za-z0-9_-]{1,200}))?"


def _body(pattern: str) -> str:
    return pattern.removeprefix("^").removesuffix("$")


_TOPICS: Final = "|".join(re.escape(topic) for topic in GUIDE_TOPICS)
_ROUTES: Final[dict[str, str]] = {
    "environment": rf"boundary://environment/(?P<id>{_body(ENVIRONMENT_ID_PATTERN)})",
    "spec": rf"boundary://spec/(?P<id>{_body(SPEC_ID_PATTERN)})",
    "audit": rf"boundary://audit/(?P<id>{_body(AUDIT_ID_PATTERN)})",
    "audit-findings": rf"boundary://audit/(?P<id>{_body(AUDIT_ID_PATTERN)})/findings{_CURSOR}",
    "audit-timeline": rf"boundary://audit/(?P<id>{_body(AUDIT_ID_PATTERN)})/timeline{_CURSOR}",
    "finding": rf"boundary://finding/(?P<id>{_body(FINDING_ID_PATTERN)})",
    "witness": rf"boundary://witness/(?P<id>{_body(WITNESS_ID_PATTERN)})",
    "witness-markdown": rf"boundary://witness/(?P<id>{_body(WITNESS_ID_PATTERN)})/markdown",
    "evidence": rf"boundary://evidence/(?P<id>{_body(PACKET_ID_PATTERN)})",
    "evidence-report": rf"boundary://evidence/(?P<id>{_body(PACKET_ID_PATTERN)})/report",
    "diff": rf"boundary://diff/(?P<id>{_body(DIFF_ID_PATTERN)})",
    "guide": rf"boundary://guide/(?P<topic>{_TOPICS})",
}
_COMPILED: Final = tuple((template, re.compile(_ROUTES[template.name], re.ASCII)) for template in RESOURCE_TEMPLATES)


@dataclass(frozen=True, slots=True)
class ResourceMatch:
    """A URI that matched a catalogued template."""

    template: TemplateText
    object_id: str | None
    topic: str | None
    cursor: str | None


def match_resource(uri: object) -> ResourceMatch | None:
    """The template ``uri`` matches exactly, or ``None`` (then it is not a Boundary resource)."""
    if not isinstance(uri, str) or not uri or len(uri) > MAX_URI_CHARS or not uri.isascii():
        return None
    for template, pattern in _COMPILED:
        found = pattern.fullmatch(uri)
        if found is not None:
            groups = found.groupdict()
            return ResourceMatch(template, groups.get("id"), groups.get("topic"), groups.get("cursor"))
    return None


def resource_not_found(uri: str, protocol_version: str) -> MCPError:
    """The protocol's resource-not-found error (``-32602`` on 2026-07-28, ``-32002`` before)."""
    code = RESOURCE_NOT_FOUND_MODERN if protocol_version in MODERN_PROTOCOL_VERSIONS else RESOURCE_NOT_FOUND_LEGACY
    return MCPError(code=code, message="Resource not found", data={"uri": uri[:MAX_URI_CHARS]})


def _load_guides() -> dict[str, str]:
    folder = package_files.files("ontral_boundary.mcp_server").joinpath("guides")
    guides: dict[str, str] = {}
    for topic in GUIDE_TOPICS:
        entry = folder.joinpath(f"{topic}.md")
        if not entry.is_file():
            raise CatalogError(f"guide {topic}.md is missing from the package")
        raw = entry.read_bytes()
        if len(raw) > MAX_GUIDE_BYTES:
            raise CatalogError(f"guide {topic}.md exceeds {MAX_GUIDE_BYTES} bytes")
        guides[topic] = raw.decode("utf-8")
    return guides


def guide_title(text: str, topic: str) -> str:
    """The guide's first Markdown heading, or its topic."""
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return topic


class ResourceService:
    """Lists templates and guides and serves reads (guides locally, everything else via the engine)."""

    def __init__(self, caller: EngineCaller) -> None:
        self._caller = caller
        self._guides = _load_guides()
        self._guide_template = next(t for t in RESOURCE_TEMPLATES if t.name == "guide")

    def guide_text(self, topic: str) -> str:
        return self._guides[topic]

    def list_templates(self) -> types.ListResourceTemplatesResult:
        """The 12 catalogued templates, in catalog order."""
        return types.ListResourceTemplatesResult(
            resource_templates=[
                types.ResourceTemplate(
                    uri_template=t.uri_template, name=t.name, mime_type=t.mime_type, description=t.description
                )
                for t in RESOURCE_TEMPLATES
            ]
        )

    def list_resources(self) -> types.ListResourcesResult:
        """The static guides (the engine contract has no recent-objects listing; see the module docs)."""
        return types.ListResourcesResult(
            resources=[
                types.Resource(
                    uri=f"boundary://guide/{topic}",
                    name=f"guide-{topic}",
                    title=guide_title(self._guides[topic], topic),
                    mime_type=self._guide_template.mime_type,
                    description=f"Static guide: {topic}.",
                )
                for topic in GUIDE_TOPICS
            ]
        )

    async def read(self, rctx: ServerRequestContext[Any, Any], uri: str) -> types.ReadResourceResult:
        """Read ``uri``; protocol errors (``MCPError``) for unknown, foreign or failing reads."""
        version = rctx.protocol_version
        found = match_resource(uri)
        if found is None:
            raise resource_not_found(str(uri), version)
        template = found.template
        if found.topic is not None:
            return self._result(uri, template.mime_type, self._guides[found.topic], template.ttl_ms, "public")
        ctx = self._caller.context(rctx)
        try:
            content: object = await self._caller.read(partial(self._caller.engine.read_resource, uri, ctx), ctx)
        except Exception as exc:  # noqa: BLE001 - the resource boundary: every failure becomes a protocol error
            raise _protocol_error(uri, version, as_boundary_error("resources/read", exc)) from None
        if not isinstance(content, ResourceContent) or content.uri != uri or content.mime_type != template.mime_type:
            wrapped = as_boundary_error("resources/read", TypeError("engine resource content does not match the URI"))
            raise _protocol_error(uri, version, wrapped)
        try:
            text = await anyio.to_thread.run_sync(mask_resource_text, content.text, template.mime_type)
        except BoundaryError as exc:
            raise _protocol_error(uri, version, exc) from None
        ttl = template.ttl_ms if content.ttl_ms is None else min(template.ttl_ms, content.ttl_ms)
        return self._result(uri, template.mime_type, text, ttl, "private", masked=text != content.text)

    @staticmethod
    def _result(
        uri: str, mime: str, text: str, ttl_ms: int, scope: str, *, masked: bool = False
    ) -> types.ReadResourceResult:
        meta = {MASKED_META_KEY: True} if masked else None
        return types.ReadResourceResult(
            contents=[types.TextResourceContents(uri=uri, mime_type=mime, text=text, meta=meta)],
            ttl_ms=ttl_ms,
            cache_scope="public" if scope == "public" else "private",
        )


def _protocol_error(uri: str, version: str, error: BoundaryError) -> MCPError:
    if error.code in _NOT_FOUND_CODES:
        return resource_not_found(uri, version)
    data: dict[str, Any] = {"code": error.code.value, "retryable": error.retryable}
    if error.correlation_id is not None:
        data["correlation_id"] = error.correlation_id
    code = -32602 if error.code is ErrorCode.INVALID_ARGUMENT else INTERNAL
    return MCPError(code=code, message=error.message, data=data)


__all__ = [
    "MASKED_META_KEY",
    "RESOURCE_NOT_FOUND_LEGACY",
    "RESOURCE_NOT_FOUND_MODERN",
    "ResourceMatch",
    "ResourceService",
    "match_resource",
    "resource_not_found",
]
