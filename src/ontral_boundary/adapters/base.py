"""Shared helpers for adapters that implement the BM-00 protocols.

* Capabilities: :data:`NO_CAPABILITIES` (every flag ``False``) is the starting point. An adapter
  turns a flag on only for a feature it implements and tests; :func:`capability_map` gives the
  ``dict[str, bool]`` form that ``EnvironmentManifest.capabilities`` stores.
* Paths: :func:`require_safe_path` accepts only BM-01 ``SafePath`` objects. Every read in an
  adapter goes through that object and BM-01's bounded readers.
* Text: :class:`KnownUnknowns` keeps the ``known_unknowns`` list within the contract limits
  (280 characters per entry, 200 entries) without losing the fact that something was dropped.
  Every display string BM-04 builds is masked over its **full** length with BM-00
  ``mask_credentials`` before it is cut (:func:`masked`, :func:`masked_clip`,
  :func:`masked_display`, ``KnownUnknowns(mask=True)``; Phase D S4): cutting first could leave a
  partial credential that no detector recognises later. Text too long to mask completely (more
  than BM-00 ``MAX_TEXT_CHARS``) is withheld as ``[WITHHELD]``, never shown partly. Values that
  feed a plan or a matching decision stay exact (:func:`exact_or_none`) and are masked by the
  consumer that displays them.
* Plans: :class:`PlanCaps` holds the user-config maxima that plans are capped to.
* Events: :func:`log_event` writes one ASCII-only JSON line per event to the
  ``ontral_boundary.adapters`` logger. Callers pass relative paths only.
"""

from __future__ import annotations

import json
import logging
import math
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, fields
from decimal import Decimal, InvalidOperation
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, SerializationInfo, SerializerFunctionWrapHandler, model_serializer

from ontral_boundary.contracts.enums import AuditMode
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import AdapterCapabilities, SafePathRef
from ontral_boundary.contracts.records import UserConfig
from ontral_boundary.contracts.redaction import MAX_TEXT_CHARS, mask_credentials
from ontral_boundary.workspace.safepath import SafePath

LOGGER: Final = logging.getLogger("ontral_boundary.adapters")
NO_CAPABILITIES: Final = AdapterCapabilities()
"""Every capability ``False``: the conservative default for any adapter and any description."""

MAX_KNOWN_UNKNOWNS: Final = 200
MAX_TEXT: Final = 280
MAX_DECIMAL_CHARS: Final = 64
WITHHELD: Final = "[WITHHELD]"
"""Shown instead of a display value that is too long to credential-mask completely."""
_PLAIN_DECIMAL: Final = re.compile(r"[0-9]+(\.[0-9]+)?")
_BIDI: Final = frozenset(
    chr(code)
    for code in (0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069)
)


class FrozenRecord(BaseModel):
    """Base of the adapter's own records: the same rules as BM-00's contract records.

    Frozen, unknown fields refused, and an optional field whose value is ``None`` left out of
    dumps (a required field that allows ``None`` is always written). BM-00 keeps its base class
    private, so the adapter restates these rules here instead of importing it.
    """

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        use_enum_values=False,
        hide_input_in_errors=True,
        defer_build=True,
    )

    @model_serializer(mode="wrap")
    def _omit_absent_optionals(self, handler: SerializerFunctionWrapHandler, info: SerializationInfo) -> Any:
        data = handler(self)
        if not isinstance(data, dict):
            return data
        for name, model_field in type(self).model_fields.items():
            if model_field.is_required():
                continue
            key = (model_field.serialization_alias or model_field.alias or name) if info.by_alias is not False else name
            if key in data and data[key] is None:
                del data[key]
        return data


def capability_map(capabilities: AdapterCapabilities) -> dict[str, bool]:
    """Every flag of ``capabilities`` by field name, in declaration order."""
    return {f.name: bool(getattr(capabilities, f.name)) for f in fields(capabilities)}


def require_safe_path(root: SafePathRef) -> SafePath:
    """Return ``root`` if it is a BM-01 ``SafePath``; raise INVALID_ARGUMENT otherwise.

    Adapters read files only through ``SafePath.join`` and BM-01's bounded readers, so a bare
    path-like object (which could point anywhere) is refused rather than trusted.
    """
    if not isinstance(root, SafePath):
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT, "an adapter needs a BM-01 SafePath resolved inside an approved root"
        )
    return root


def masked(text: str) -> str:
    """``text`` with credentials masked by BM-00 ``mask_credentials`` over its **full** length.

    Returns :data:`WITHHELD` when ``text`` is longer than BM-00 ``MAX_TEXT_CHARS``: complete
    masking cannot be guaranteed there (``mask_credentials`` reads only that much), so no part of
    it is shown. Never cut a string before calling this.
    """
    if len(text) > MAX_TEXT_CHARS:
        return WITHHELD
    return mask_credentials(text).text


def display(text: str, limit: int = 200) -> str:
    """``text`` with control, bidi and backslash characters escaped, cut to ``limit`` characters.

    Raw: it does not mask. BM-04 itself shows repository-derived names with :func:`masked_display`;
    this function keeps its original behaviour for the consumers that mask on their side (BM-06).
    """
    out: list[str] = []
    for char in text:
        if char == "\\":
            out.append("\\\\")
        elif char in _BIDI or unicodedata.category(char) in ("Cc", "Cf", "Zl", "Zp"):
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    escaped = "".join(out)
    return escaped if len(escaped) <= limit else escaped[: limit - 3] + "..."


def clip(text: str, limit: int = MAX_TEXT) -> str:
    """``text`` cut to ``limit`` characters (with ``...``), for contract fields capped at a length.

    Raw: it does not mask. BM-04 itself cuts environment text with :func:`masked_clip`; this function
    keeps its original behaviour for the consumers that mask before they cut (BM-06).
    """
    return text if len(text) <= limit else text[: limit - 3] + "..."


def masked_display(text: str, limit: int = 200) -> str:
    """:func:`display` of the full text after :func:`masked`: mask, then escape, then cut.

    Use it for every repository-derived name BM-04 places in a message, event or known unknown.
    """
    return display(masked(text), limit)


def masked_clip(text: str, limit: int = MAX_TEXT) -> str:
    """Display text for a field capped at ``limit``: masked over the full text, then cut (with ``...``).

    For display, message and log fields only. A value that a plan executes or that a matching
    decision compares must stay exact: use :func:`exact_or_none`.
    """
    return clip(masked(text), limit)


def exact_or_none(text: str, limit: int) -> str | None:
    """``text`` unchanged when it fits ``limit``; ``None`` (withheld) when it does not.

    For values that feed a plan or a matching decision: they are never masked here (the consumer
    that displays them masks them) and never cut (a cut value is wrong and can leave a partial
    credential). The caller records a defect for a withheld value, so plans are refused.
    """
    return text if len(text) <= limit else None


class KnownUnknowns:
    """An ordered, de-duplicated list of known-unknown statements within the contract limits.

    Entries are clipped to 280 characters; with ``mask=True`` (every list BM-04 builds) each entry is
    masked as a whole first (:func:`masked_clip`). Past 200 entries the last slot states how many more
    were dropped, so a long list never silently loses that it was truncated.
    """

    def __init__(self, *, mask: bool = False) -> None:
        self._items: list[str] = []
        self._seen: set[str] = set()
        self._dropped = 0
        self._mask = mask

    def add(self, text: str) -> None:
        """Add one statement (ignored if already present)."""
        item = masked_clip(text) if self._mask else clip(text)
        if item in self._seen:
            return
        if len(self._items) >= MAX_KNOWN_UNKNOWNS - 1:
            self._dropped += 1
            return
        self._seen.add(item)
        self._items.append(item)

    def extend(self, texts: Iterable[str]) -> None:
        """Add several statements in order."""
        for text in texts:
            self.add(text)

    def __contains__(self, text: object) -> bool:
        return text in self._seen

    def items(self) -> tuple[str, ...]:
        """The statements, with a final "N more" entry when some were dropped."""
        if self._dropped:
            return (*self._items, f"{self._dropped} more known unknowns were omitted (limit {MAX_KNOWN_UNKNOWNS})")
        return tuple(self._items)


def log_event(event: str, **fields_: object) -> None:
    """Emit ``event`` as one ASCII-only JSON line on the ``ontral_boundary.adapters`` logger.

    ``fields_`` must hold relative paths and short facts only, never file contents, environment
    variable values or absolute paths. The same data is attached to the record as
    ``boundary_event`` and ``boundary_fields``.
    """
    payload = {"event": event, "module": "BM-04", "fields": fields_}
    LOGGER.info(
        json.dumps(payload, ensure_ascii=True, sort_keys=True, default=str),
        extra={"boundary_event": event, "boundary_fields": dict(fields_)},
    )


def unsupported(detail: str) -> BoundaryError:
    """An UNSUPPORTED_ENVIRONMENT error with ``detail`` masked as a whole (:func:`masked`).

    The error's own 400-character cap then cuts masked text only.
    """
    return BoundaryError(ErrorCode.UNSUPPORTED_ENVIRONMENT, masked(detail))


def decimal_text(value: Decimal | int) -> str | None:
    """Plain decimal notation of a finite number (``1E+2`` becomes ``100``), or ``None``.

    ``None`` means the value is not finite or its plain form is longer than 64 characters (the
    contract's decimal-string limit); callers then report the value as unknown, never rounded.
    """
    if isinstance(value, bool):
        return None
    number = Decimal(value) if isinstance(value, int) else value
    if not number.is_finite():
        return None
    text = format(number, "f")
    if len(text) > MAX_DECIMAL_CHARS:
        return None
    return text


def to_decimal(value: object) -> Decimal | None:
    """``value`` as a finite ``Decimal`` if it is an int, ``Decimal`` or finite float; else ``None``.

    Booleans are refused (they are ints in Python but not numbers in task configuration).
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, Decimal):
        return value if value.is_finite() else None
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, float) and math.isfinite(value):
        try:
            return Decimal(repr(value))
        except InvalidOperation:  # pragma: no cover - repr of a finite float always parses
            return None
    return None


@dataclass(frozen=True, slots=True)
class PlanCaps:
    """User-config maxima that every run plan is capped to.

    ``cpus`` is a decimal string (BM-00 decimal rule). ``phase_timeout_s`` caps each agent and
    verifier phase and is also the timeout used when a task leaves its agent timeout unset.
    The defaults apply when the user config sets no budget for the audit mode.
    """

    cpus: str = "2"
    memory_mb: int = 4096
    pids: int = 1024
    phase_timeout_s: int = 3600
    build_timeout_s: int = 1800
    prepare_timeout_s: int = 60

    def __post_init__(self) -> None:
        cpus: object = self.cpus
        if not isinstance(cpus, str) or _PLAIN_DECIMAL.fullmatch(cpus) is None or Decimal(cpus) <= 0:
            raise ValueError("cpus must be a positive plain decimal string such as '2' or '1.5'")
        for name in ("memory_mb", "pids"):
            number = getattr(self, name)
            if isinstance(number, bool) or not isinstance(number, int) or number < 1:
                raise ValueError(f"{name} must be a positive integer")
        for name in ("phase_timeout_s", "build_timeout_s", "prepare_timeout_s"):
            number = getattr(self, name)
            if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= 86400:
                raise ValueError(f"{name} must be an integer between 1 and 86400")

    @classmethod
    def from_user_config(cls, config: UserConfig | None, mode: AuditMode = AuditMode.STANDARD) -> PlanCaps:
        """Caps from ``[budgets.<mode>]`` of the user config (the only source that can raise them).

        ``cpus_per_execution`` and ``memory_mb_per_execution`` replace the CPU and memory caps;
        ``wall_time_s`` replaces the per-phase timeout cap. Missing values keep the defaults.
        """
        defaults = cls()
        budgets = config.budgets if config is not None else None
        budget = getattr(budgets, mode.value, None) if budgets is not None else None
        if budget is None:
            return defaults
        return cls(
            cpus=budget.cpus_per_execution or defaults.cpus,
            memory_mb=budget.memory_mb_per_execution or defaults.memory_mb,
            pids=defaults.pids,
            phase_timeout_s=budget.wall_time_s or defaults.phase_timeout_s,
            build_timeout_s=defaults.build_timeout_s,
            prepare_timeout_s=defaults.prepare_timeout_s,
        )


__all__ = [
    "LOGGER",
    "MAX_KNOWN_UNKNOWNS",
    "NO_CAPABILITIES",
    "WITHHELD",
    "FrozenRecord",
    "KnownUnknowns",
    "PlanCaps",
    "capability_map",
    "clip",
    "decimal_text",
    "display",
    "exact_or_none",
    "log_event",
    "masked",
    "masked_clip",
    "masked_display",
    "require_safe_path",
    "to_decimal",
    "unsupported",
]
