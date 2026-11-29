"""Tool result shaping: public statuses, size limits, redaction, resource links and errors.

Every successful result goes through the same pipeline:

1. dump the engine's result model to JSON form;
2. apply public mappings: ``CREATED``/``QUEUED`` become ``RUNNING`` (decision D-B-06; the public
   status enums never show them), a running audit always offers ``boundary_status`` as a next
   action, and inline findings beyond 20 are cut to the 20 most severe (counts stay complete);
3. cap every string and list to the frozen output schema's ``maxLength``/``maxItems`` and cap
   environment-derived (untrusted) strings at 600 characters;
4. mask credential-looking text in every string (BM-00 ``mask_credentials``), never lengthening
   a value;
5. re-validate with the tool's contract model, so the structured content always satisfies the
   frozen output schema (a failure here is INTERNAL_ERROR, never an invalid result);
6. shorten designated inline lists until the structured content is at most 24 KB, flagging
   ``truncated`` where the schema has it;
7. render the fixed text template (at most 4,000 characters, masked) and resource links.

Errors become ``isError: true`` results whose structured content is ``{"error": {...}}`` with a
one-line text summary; nothing from an unexpected exception (no traceback, no message) is included.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any, Final

import mcp_types as types
from pydantic import BaseModel, ValidationError

from ontral_boundary.contracts.engine import (
    CancelResult,
    ConfirmResult,
    EvidenceBuildResult,
    GetResult,
    InspectResult,
    SpecApproveResult,
    SpecDraftResult,
    SpecValidateResult,
    VerifyResult,
)
from ontral_boundary.contracts.enums import AuditStatus, EvidenceLevel, Severity
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import AuditResult, DiffResult, NextAction
from ontral_boundary.contracts.redaction import mask_credentials

from . import summaries
from .catalog import ToolEntry
from .descriptions import TemplateText
from .redact import mask_strings
from .resources import match_resource

TEXT_LIMIT: Final = summaries.TEXT_LIMIT
STRUCTURED_LIMIT_BYTES: Final = 24 * 1024
MAX_INLINE_FINDINGS: Final = 20
MAX_UNTRUSTED_CHARS: Final = 600
MAX_GET_PAGE_BYTES: Final = 20_000
MAX_SHED_ROUNDS: Final = 64
TRUNCATION_MARK: Final = "...[truncated]"
NON_PUBLIC_STATUSES: Final = frozenset({AuditStatus.CREATED.value, AuditStatus.QUEUED.value})

_LEVEL_RANK: Final = {
    EvidenceLevel.CONFIRMED.value: 0,
    EvidenceLevel.REPRODUCED.value: 1,
    EvidenceLevel.SUSPICION.value: 2,
    EvidenceLevel.OBSERVATION.value: 3,
}
_SEVERITY_RANK: Final = {s.value: i for i, s in enumerate(Severity)}

_AUDIT_UNTRUSTED: Final = ("findings[].summary", "subject.task_ids[]")
UNTRUSTED_PATHS: Final[dict[str, tuple[str, ...]]] = {
    "boundary_inspect": ("known_unknowns[]", "subject.task_ids[]", "spec.path"),
    "boundary_spec_draft": ("requirements[].statement", "requirements[].source", "open_questions[]", "suggested_path"),
    "boundary_spec_validate": ("issues[].message", "issues[].location"),
    "boundary_audit": _AUDIT_UNTRUSTED,
    "boundary_status": _AUDIT_UNTRUSTED,
    "boundary_diff": ("changed[].path", "unclassified_changes[]"),
    "boundary_evidence": ("files[].path",),
    "boundary_verify": ("checks[].detail",),
}
"""Environment-derived string fields, capped at 600 characters in structured content."""

_AUDIT_SHED: Final = (
    "findings",
    "properties[].tested_scope",
    "properties[].untested_scope",
    "limits.tested",
    "limits.untested",
    "limits.unsupported",
    "subject.task_ids",
)
SHEDDABLE: Final[dict[str, tuple[str, ...]]] = {
    "boundary_inspect": ("known_unknowns", "subject.task_ids"),
    "boundary_spec_draft": ("requirements", "open_questions"),
    "boundary_spec_validate": ("issues", "oracle_coverage"),
    "boundary_audit": _AUDIT_SHED,
    "boundary_status": _AUDIT_SHED,
    "boundary_confirm": ("controls", "limits.tested", "limits.untested", "limits.unsupported"),
    "boundary_diff": ("evidence", "changed", "unclassified_changes"),
    "boundary_evidence": ("files", "completeness.missing"),
    "boundary_verify": ("checks",),
}
"""Inline lists that may be shortened (never emptied below their minimum) to meet the 24 KB limit."""


# --------------------------------------------------------------------------------------------
# Generic JSON helpers
# --------------------------------------------------------------------------------------------
def json_size(value: Any) -> int:
    """Compact UTF-8 JSON size in bytes (the measure for the 24 KB and page limits)."""
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def cut(text: str, limit: int) -> str:
    """``text`` cut to ``limit`` characters, marked when there is room for the marker."""
    if len(text) <= limit:
        return text
    if limit >= 4 * len(TRUNCATION_MARK):
        return text[: limit - len(TRUNCATION_MARK)] + TRUNCATION_MARK
    return text[:limit]


def _json_type(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "null"


def _branch(schema: dict[str, Any], value: Any) -> dict[str, Any]:
    options = schema.get("anyOf") or schema.get("oneOf")
    if not options or "type" in schema or "properties" in schema:
        return schema
    kind = _json_type(value)
    for option in options:
        if not isinstance(option, dict):
            continue
        declared = option.get("type")
        if declared == kind or (kind == "integer" and declared == "number"):
            chosen: dict[str, Any] = option
            return chosen
    return {}


def bound_to_schema(value: Any, schema: dict[str, Any]) -> Any:
    """Cap strings and lists in ``value`` to the ``maxLength``/``maxItems`` the schema declares."""
    schema = _branch(schema, value)
    if isinstance(value, str):
        limit = schema.get("maxLength")
        return cut(value, limit) if isinstance(limit, int) else value
    if isinstance(value, list):
        limit = schema.get("maxItems")
        items = value[:limit] if isinstance(limit, int) else value
        item_schema = schema.get("items")
        return [bound_to_schema(v, item_schema if isinstance(item_schema, dict) else {}) for v in items]
    if isinstance(value, dict):
        raw_properties = schema.get("properties")
        properties: dict[str, Any] = raw_properties if isinstance(raw_properties, dict) else {}
        extra = schema.get("additionalProperties")
        out: dict[str, Any] = {}
        for key, item in value.items():
            sub = properties.get(key) if key in properties else extra
            out[key] = bound_to_schema(item, sub if isinstance(sub, dict) else {})
        return out
    return value


def _walk(value: Any, parts: list[str], apply: Callable[[Any], Any]) -> Any:
    if not parts:
        return apply(value)
    head, rest = parts[0], parts[1:]
    if head.endswith("[]"):
        key = head[:-2]
        target = value.get(key) if key and isinstance(value, dict) else (value if not key else None)
        if not isinstance(target, list):
            return value
        updated = [_walk(item, rest, apply) for item in target]
        if not key:
            return updated
        return {**value, key: updated}
    if isinstance(value, dict) and head in value:
        return {**value, head: _walk(value[head], rest, apply)}
    return value


def apply_at(payload: dict[str, Any], path: str, apply: Callable[[Any], Any]) -> dict[str, Any]:
    """Apply ``apply`` to the value(s) at ``path`` (dotted, ``[]`` for every list item)."""
    result = _walk(payload, path.split("."), apply)
    return result if isinstance(result, dict) else payload


def _cap_untrusted(value: Any) -> Any:
    return cut(value, MAX_UNTRUSTED_CHARS) if isinstance(value, str) else value


def _lists_at(payload: Any, path: str) -> Iterator[tuple[list[Any], Callable[[list[Any]], None]]]:
    """Yield every list found at ``path`` with a setter that replaces it in place."""
    parts = path.split(".")

    def visit(node: Any, index: int) -> Iterator[tuple[list[Any], Callable[[list[Any]], None]]]:
        part = parts[index]
        last = index == len(parts) - 1
        key = part[:-2] if part.endswith("[]") else part
        if not isinstance(node, dict) or key not in node:
            return
        child = node[key]
        if part.endswith("[]"):
            if isinstance(child, list):
                for item in child:
                    yield from visit(item, index + 1)
            return
        if last:
            if isinstance(child, list):

                def setter(new: list[Any], parent: dict[str, Any] = node, name: str = key) -> None:
                    parent[name] = new

                yield child, setter
            return
        yield from visit(child, index + 1)

    yield from visit(payload, 0)


# --------------------------------------------------------------------------------------------
# Public mappings
# --------------------------------------------------------------------------------------------
def public_audit_payload(payload: dict[str, Any]) -> tuple[dict[str, Any], int | None]:
    """Map lifecycle states to public ones and cap inline findings; return (payload, findings total)."""
    data = dict(payload)
    if data.get("status") in NON_PUBLIC_STATUSES:
        data["status"] = AuditStatus.RUNNING.value
        if data.get("poll_after_ms") is None:
            data["poll_after_ms"] = 2000
    audit_id = data.get("audit_id")
    if data.get("status") == AuditStatus.RUNNING.value and isinstance(audit_id, str):
        actions = list(data.get("next_actions") or [])
        if not any(isinstance(a, dict) and a.get("tool") == "boundary_status" for a in actions):
            poll = NextAction(
                tool="boundary_status",
                arguments={"audit_id": audit_id, "wait_s": 25},
                why="poll the running audit; do not start it again",
            ).model_dump(mode="json")
            data["next_actions"] = [poll, *actions][:5]
    findings = data.get("findings")
    total: int | None = None
    if isinstance(findings, list):
        total = len(findings)
        if total > MAX_INLINE_FINDINGS:
            data["findings"] = most_severe(findings, MAX_INLINE_FINDINGS)
    if isinstance(audit_id, str):
        wanted = [f"boundary://audit/{audit_id}"]
        if total or _has_findings_count(data):
            wanted.append(f"boundary://audit/{audit_id}/findings")
        resources = [r for r in data.get("resources") or [] if isinstance(r, str)]
        for uri in wanted:
            if uri not in resources and len(resources) < 10:
                resources.append(uri)
        data["resources"] = resources
    return data, total


def _has_findings_count(data: dict[str, Any]) -> bool:
    """True when the counts report confirmed or suspected findings (so the findings page has content)."""
    counts = data.get("counts")
    return isinstance(counts, dict) and bool(counts.get("confirmed") or counts.get("suspected"))


def most_severe(findings: list[Any], limit: int) -> list[Any]:
    """The ``limit`` most severe findings (evidence level, then severity), kept in engine order."""

    def rank(item: tuple[int, Any]) -> tuple[int, int, int]:
        index, finding = item
        if not isinstance(finding, dict):
            return (9, 9, index)
        return (
            _LEVEL_RANK.get(str(finding.get("evidence_level")), 4),
            _SEVERITY_RANK.get(str(finding.get("severity")), 4),
            index,
        )

    chosen = sorted(sorted(enumerate(findings), key=rank)[:limit], key=lambda pair: pair[0])
    return [finding for _, finding in chosen]


# --------------------------------------------------------------------------------------------
# Shaping
# --------------------------------------------------------------------------------------------
class ResultError(Exception):
    """The engine result cannot be shaped into a valid, bounded tool result (an INTERNAL_ERROR)."""


def _validate(model: type[BaseModel], payload: dict[str, Any]) -> BaseModel:
    try:
        return model.model_validate(payload)
    except ValidationError as exc:
        raise ResultError(f"shaped {model.__name__} failed validation") from exc


def _dump(model: BaseModel) -> dict[str, Any]:
    data: dict[str, Any] = model.model_dump(mode="json")
    return data


def shape_payload(entry: ToolEntry, result: BaseModel) -> tuple[BaseModel, dict[str, Any], int | None]:
    """Run steps 1 to 6 of the pipeline; return the validated model, its payload and the findings total."""
    payload = _dump(result)
    findings_total: int | None = None
    if entry.result_model is AuditResult:
        payload, findings_total = public_audit_payload(payload)
    payload = bound_to_schema(payload, entry.output_schema())
    for path in UNTRUSTED_PATHS.get(entry.name, ()):
        payload = apply_at(payload, path, _cap_untrusted)
    payload = mask_strings(payload)
    model = _validate(entry.result_model, payload)
    payload = _dump(model)
    shed = SHEDDABLE.get(entry.name, ())
    for _ in range(MAX_SHED_ROUNDS):
        if json_size(payload) <= STRUCTURED_LIMIT_BYTES:
            return model, payload, findings_total
        if not _shed_once(payload, shed):
            break
        if "truncated" in payload:
            payload["truncated"] = True
        model = _validate(entry.result_model, payload)
        payload = _dump(model)
    if json_size(payload) <= STRUCTURED_LIMIT_BYTES:
        return model, payload, findings_total
    raise ResultError("the result exceeds the structured-content size limit")


def _shed_once(payload: dict[str, Any], paths: tuple[str, ...]) -> bool:
    best: tuple[int, list[Any], Callable[[list[Any]], None]] | None = None
    for path in paths:
        for items, setter in _lists_at(payload, path):
            if len(items) < 2:
                continue
            size = json_size(items)
            if best is None or size > best[0]:
                best = (size, items, setter)
    if best is None:
        return False
    _, items, setter = best
    setter(items[: len(items) // 2])
    return True


def resource_link(uri: str) -> types.ResourceLink | None:
    """A ``resource_link`` content block for a catalogued ``boundary://`` URI, else ``None``."""
    found = match_resource(uri)
    if found is None:
        return None
    template: TemplateText = found.template
    return types.ResourceLink(
        uri=uri, name=template.name, mime_type=template.mime_type, description=template.description
    )


def _links(uris: list[str]) -> list[types.ResourceLink]:
    seen: list[str] = []
    for uri in uris:
        if uri not in seen:
            seen.append(uri)
    return [link for link in (resource_link(uri) for uri in seen) if link is not None]


def render_text(entry: ToolEntry, model: BaseModel, findings_total: int | None, payload: dict[str, Any]) -> str:
    """The fixed text template for ``model``, masked and capped at 4,000 characters."""
    text = _template_text(entry.name, model, findings_total, payload)
    masked = mask_credentials(text).text
    return masked if len(masked) <= TEXT_LIMIT else masked[: TEXT_LIMIT - 3] + "..."


def _template_text(name: str, model: BaseModel, findings_total: int | None, payload: dict[str, Any]) -> str:
    if isinstance(model, AuditResult):
        return summaries.audit_text(name, model, findings_total=findings_total)
    if isinstance(model, ConfirmResult):
        return summaries.confirm_text(model)
    if isinstance(model, InspectResult):
        return summaries.inspect_text(model)
    if isinstance(model, SpecDraftResult):
        return summaries.draft_text(model)
    if isinstance(model, SpecValidateResult):
        return summaries.validate_text(model)
    if isinstance(model, SpecApproveResult):
        return summaries.approve_text(model)
    if isinstance(model, CancelResult):
        return summaries.cancel_text(model)
    if isinstance(model, DiffResult):
        return summaries.diff_text(model)
    if isinstance(model, EvidenceBuildResult):
        return summaries.evidence_text(model)
    if isinstance(model, VerifyResult):
        return summaries.verify_text(model)
    if isinstance(model, GetResult):
        return summaries.get_text(model, json_size(payload.get("content")))
    raise ResultError(f"no text template for {type(model).__name__}")


def success_result(entry: ToolEntry, result: BaseModel, *, extra_links: tuple[str, ...] = ()) -> types.CallToolResult:
    """The complete ``CallToolResult`` for a successful engine call (raises ``ResultError``)."""
    model, payload, findings_total = shape_payload(entry, result)
    text = render_text(entry, model, findings_total, payload)
    uris = [u for u in payload.get("resources", []) if isinstance(u, str)] + list(extra_links)
    content: list[types.ContentBlock] = [types.TextContent(text=text), *_links(uris)]
    return types.CallToolResult(content=content, structured_content=payload, is_error=False)


def error_result(tool: str, error: BoundaryError) -> types.CallToolResult:
    """``isError: true`` with ``{"error": {code, message, retryable, next_actions, ...}}`` and one text line.

    The payload is credential-masked like every result (key-aware). If masking itself refuses it
    (two keys would merge), a fresh INTERNAL_ERROR, which carries no engine data, is returned instead.
    """
    try:
        payload = mask_strings(error.to_payload())
    except BoundaryError:
        error = internal_error("credential masking refused an error result")
        payload = error.to_payload()
    text = mask_credentials(summaries.error_text(tool, payload["error"])).text[:TEXT_LIMIT]
    return types.CallToolResult(content=[types.TextContent(text=text)], structured_content=payload, is_error=True)


def internal_error(detail: str = "result shaping failed") -> BoundaryError:
    """A fresh INTERNAL_ERROR (its message names only the correlation ID)."""
    return BoundaryError(ErrorCode.INTERNAL_ERROR, detail)


__all__ = [
    "MAX_GET_PAGE_BYTES",
    "MAX_INLINE_FINDINGS",
    "MAX_UNTRUSTED_CHARS",
    "STRUCTURED_LIMIT_BYTES",
    "TEXT_LIMIT",
    "ResultError",
    "apply_at",
    "bound_to_schema",
    "cut",
    "error_result",
    "internal_error",
    "json_size",
    "mask_strings",
    "most_severe",
    "public_audit_payload",
    "resource_link",
    "shape_payload",
    "success_result",
]
