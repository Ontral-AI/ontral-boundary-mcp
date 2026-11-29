"""The error model: 18 catalogued codes and ``BoundaryError``.

Errors are stable string codes inside tool results, never JSON-RPC codes. Every error that
crosses a surface is a ``BoundaryError``; anything else is wrapped by :func:`wrap_exception`
as ``INTERNAL_ERROR`` with a correlation ID that points to the local log. Payloads never carry
stack traces, exception text from unexpected failures, environment-variable values, tokens or
file contents.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum, unique
from types import MappingProxyType
from typing import Annotated, Final

from pydantic import Field, StringConstraints, ValidationError

from ._base import FrozenModel, ShortStr
from .ids import CorrelationId, new_correlation_id
from .records import NextAction

MAX_MESSAGE_CHARS: Final = 500
MAX_LISTED_FIELDS: Final = 20
_CONTROL_RE: Final = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


@unique
class ErrorCode(StrEnum):
    INVALID_ARGUMENT = "INVALID_ARGUMENT"
    INVALID_SPEC = "INVALID_SPEC"
    SPEC_NOT_APPROVED = "SPEC_NOT_APPROVED"
    UNSUPPORTED_ENVIRONMENT = "UNSUPPORTED_ENVIRONMENT"
    UNSUPPORTED_CAPABILITY = "UNSUPPORTED_CAPABILITY"
    MISSING_ORACLE = "MISSING_ORACLE"
    EXECUTION_BACKEND_UNAVAILABLE = "EXECUTION_BACKEND_UNAVAILABLE"
    AUTHORIZATION_REQUIRED = "AUTHORIZATION_REQUIRED"
    SCOPE_VIOLATION = "SCOPE_VIOLATION"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    AUDIT_CANCELLED = "AUDIT_CANCELLED"
    EVIDENCE_INCOMPLETE = "EVIDENCE_INCOMPLETE"
    NOT_FOUND = "NOT_FOUND"
    HANDLE_EXPIRED = "HANDLE_EXPIRED"
    CONFLICT = "CONFLICT"
    STORE_INTEGRITY_ERROR = "STORE_INTEGRITY_ERROR"
    INPUT_TOO_LARGE = "INPUT_TOO_LARGE"
    INTERNAL_ERROR = "INTERNAL_ERROR"


@dataclass(frozen=True, slots=True)
class ErrorSpec:
    """Catalog entry: retryability, meaning, recommended next action and message template.

    ``message_template`` uses ``{detail}`` for the caller-supplied, already-sanitized detail.
    """

    code: ErrorCode
    retryable: bool
    meaning: str
    next_action: str
    message_template: str


def _spec(code: ErrorCode, retryable: bool, meaning: str, next_action: str, template: str) -> ErrorSpec:
    return ErrorSpec(code, retryable, meaning, next_action, template)


ERROR_CATALOG: Final[Mapping[ErrorCode, ErrorSpec]] = MappingProxyType(
    {
        s.code: s
        for s in (
            _spec(
                ErrorCode.INVALID_ARGUMENT,
                False,
                "Arguments failed schema or semantic validation.",
                "Fix the arguments as described in message.",
                "Invalid arguments: {detail}",
            ),
            _spec(
                ErrorCode.INVALID_SPEC,
                False,
                "BoundarySpec is malformed or internally inconsistent.",
                "Run boundary_spec_validate and fix the listed issues.",
                "The BoundarySpec is invalid: {detail}",
            ),
            _spec(
                ErrorCode.SPEC_NOT_APPROVED,
                False,
                "Operation requires approved requirements and the spec is DRAFT or STALE.",
                "Ask the user to approve via boundary_spec_approve or the CLI; or run with approved_only=false "
                "where allowed (results stay non-claimable).",
                "The BoundarySpec is not approved: {detail}",
            ),
            _spec(
                ErrorCode.UNSUPPORTED_ENVIRONMENT,
                False,
                "No installed adapter recognizes the environment, or a required feature is outside adapter support.",
                "Check boundary_inspect known_unknowns; use a supported format.",
                "Unsupported environment: {detail}",
            ),
            _spec(
                ErrorCode.UNSUPPORTED_CAPABILITY,
                False,
                "The host or a backend lacks a capability the operation needs (e.g. elicitation).",
                "Follow next_actions (e.g. the CLI fallback).",
                "A required capability is unavailable: {detail}",
            ),
            _spec(
                ErrorCode.MISSING_ORACLE,
                False,
                "Operation strictly requires an independent oracle and none is configured for the requirement.",
                "Add an oracle to the spec; audits report NO_INDEPENDENT_ORACLE instead of failing.",
                "No independent oracle is configured: {detail}",
            ),
            _spec(
                ErrorCode.EXECUTION_BACKEND_UNAVAILABLE,
                True,
                "No usable execution backend (e.g. Docker daemon unreachable).",
                "Start the backend or use mode=quick static checks; runtime properties will be UNSUPPORTED.",
                "No usable execution backend: {detail}",
            ),
            _spec(
                ErrorCode.AUTHORIZATION_REQUIRED,
                False,
                "Operation exceeds configured authority (scope expansion, model use, network, approval).",
                "Ask the user to grant it through the host UI or the CLI command in next_actions.",
                "User authorization is required: {detail}",
            ),
            _spec(
                ErrorCode.SCOPE_VIOLATION,
                False,
                "A path resolves outside approved roots, through a symlink escape, or into a denied location.",
                "Use a path inside an approved root.",
                "Path is outside the approved scope: {detail}",
            ),
            _spec(
                ErrorCode.BUDGET_EXHAUSTED,
                False,
                "A budget limit was reached; partial evidence retained, audit INCOMPLETE.",
                "Raise the budget explicitly or accept INCOMPLETE results.",
                "Budget exhausted: {detail}",
            ),
            _spec(
                ErrorCode.AUDIT_CANCELLED,
                False,
                "The audit was cancelled; partial evidence retained.",
                "Start a new audit if needed.",
                "The audit was cancelled: {detail}",
            ),
            _spec(
                ErrorCode.EVIDENCE_INCOMPLETE,
                False,
                "Required evidence is missing or failed integrity checks.",
                "Re-run the affected checks.",
                "Evidence is incomplete: {detail}",
            ),
            _spec(
                ErrorCode.NOT_FOUND,
                False,
                "Unknown handle or object.",
                "Re-run boundary_inspect or check the ID.",
                "Not found: {detail}",
            ),
            _spec(
                ErrorCode.HANDLE_EXPIRED,
                False,
                "The handle exists but its retention period lapsed.",
                "Re-run the producing tool.",
                "The handle has expired: {detail}",
            ),
            _spec(
                ErrorCode.CONFLICT,
                True,
                "A conflicting operation is in progress or an idempotency key was reused with different arguments.",
                "Use the existing audit_id or a new idempotency key.",
                "Conflict: {detail}",
            ),
            _spec(
                ErrorCode.STORE_INTEGRITY_ERROR,
                False,
                "Local store records failed integrity verification (possible tampering).",
                "Run boundary doctor; do not trust affected evidence.",
                "Local store integrity check failed: {detail}",
            ),
            _spec(
                ErrorCode.INPUT_TOO_LARGE,
                False,
                "Input exceeds configured size, file-count or archive limits.",
                "Narrow the path or raise limits in user config.",
                "Input too large: {detail}",
            ),
            _spec(
                ErrorCode.INTERNAL_ERROR,
                True,
                "Unexpected failure; details are in local logs, never in the tool result.",
                "Retry once; report with the correlation ID if it persists.",
                "Unexpected internal failure; see the local log entry {detail}.",
            ),
        )
    }
)


class ErrorInfo(FrozenModel):
    """The ``error`` object inside an ``isError`` tool result."""

    code: ErrorCode
    message: Annotated[str, StringConstraints(max_length=MAX_MESSAGE_CHARS)]
    retryable: bool
    next_actions: tuple[NextAction, ...] = Field(default=(), max_length=5)
    correlation_id: CorrelationId | None = None
    fields: tuple[Annotated[str, StringConstraints(max_length=128)], ...] = Field(
        default=(), max_length=MAX_LISTED_FIELDS
    )


def sanitize_text(text: str, limit: int = MAX_MESSAGE_CHARS) -> str:
    """Strip control characters (except tab and newline) and cap the length of ``text``."""
    cleaned = _CONTROL_RE.sub("", text)
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."


class BoundaryError(Exception):
    """The only exception type that may cross a surface.

    ``detail`` is a short, caller-written description; it must not contain secrets, file
    contents or exception text from unexpected failures (use :func:`wrap_exception`).
    ``fields`` lists offending argument paths for INVALID_ARGUMENT.
    """

    def __init__(
        self,
        code: ErrorCode,
        detail: str,
        *,
        next_actions: Sequence[NextAction] = (),
        fields: Sequence[str] = (),
        correlation_id: str | None = None,
    ) -> None:
        self.code = ErrorCode(code)
        self.detail = sanitize_text(detail, 400)
        self.next_actions: tuple[NextAction, ...] = tuple(next_actions)[:5]
        self.fields: tuple[str, ...] = tuple(sanitize_text(f, 128) for f in fields)[:MAX_LISTED_FIELDS]
        if self.code is ErrorCode.INTERNAL_ERROR and correlation_id is None:
            correlation_id = new_correlation_id()
        self.correlation_id = correlation_id
        super().__init__(self.message)

    @property
    def spec(self) -> ErrorSpec:
        return ERROR_CATALOG[self.code]

    @property
    def retryable(self) -> bool:
        return self.spec.retryable

    @property
    def message(self) -> str:
        detail = self.correlation_id if self.code is ErrorCode.INTERNAL_ERROR else self.detail
        return sanitize_text(self.spec.message_template.format(detail=detail))

    def to_info(self) -> ErrorInfo:
        """The structured ``error`` payload for tool results (never includes a traceback)."""
        return ErrorInfo(
            code=self.code,
            message=self.message,
            retryable=self.retryable,
            next_actions=self.next_actions,
            correlation_id=self.correlation_id,
            fields=self.fields,
        )

    def to_payload(self) -> dict[str, object]:
        """``{"error": {...}}`` in JSON mode, ready to use as structured tool content."""
        return {"error": self.to_info().model_dump(mode="json")}

    def __repr__(self) -> str:
        return f"BoundaryError({self.code.value}, {self.detail!r})"


def wrap_exception(exc: BaseException) -> BoundaryError:
    """Return ``exc`` if it is a ``BoundaryError``; otherwise an ``INTERNAL_ERROR``.

    The wrapper keeps the original as ``__cause__`` for local logging only. Its message names
    a fresh correlation ID and contains nothing from the original exception.
    """
    if isinstance(exc, BoundaryError):
        return exc
    wrapped = BoundaryError(ErrorCode.INTERNAL_ERROR, "unexpected failure")
    wrapped.__cause__ = exc
    return wrapped


def _loc_to_path(loc: Iterable[int | str]) -> str:
    parts: list[str] = []
    for item in loc:
        if isinstance(item, int):
            parts.append(f"[{item}]")
        else:
            parts.append(("." if parts else "") + str(item))
    return "".join(parts) or "(root)"


def invalid_argument_from(error: ValidationError, *, what: str = "arguments") -> BoundaryError:
    """Convert a pydantic ``ValidationError`` into ``INVALID_ARGUMENT``.

    Unknown fields are listed by name first (they are never accepted, so request text cannot
    add authority-bearing keys); other problems are listed by path. Input values are never
    echoed back.
    """
    unknown: list[str] = []
    invalid: list[str] = []
    for item in error.errors(include_input=False, include_url=False):
        path = _loc_to_path(item.get("loc", ()))
        if item.get("type") == "extra_forbidden":
            unknown.append(path)
        else:
            invalid.append(f"{path} ({sanitize_text(str(item.get('msg', 'invalid')), 120)})")
    parts = []
    if unknown:
        parts.append("unknown field(s) not accepted: " + ", ".join(unknown))
    if invalid:
        parts.append("invalid value(s): " + "; ".join(invalid))
    detail = f"{what}: " + " | ".join(parts) if parts else f"{what} failed validation"
    return BoundaryError(ErrorCode.INVALID_ARGUMENT, detail, fields=[*unknown, *(i.split(" (", 1)[0] for i in invalid)])


ERROR_CODE_NAMES: Final[tuple[ShortStr, ...]] = tuple(code.value for code in ErrorCode)

__all__ = [
    "ERROR_CATALOG",
    "ERROR_CODE_NAMES",
    "BoundaryError",
    "ErrorCode",
    "ErrorInfo",
    "ErrorSpec",
    "invalid_argument_from",
    "sanitize_text",
    "wrap_exception",
]
