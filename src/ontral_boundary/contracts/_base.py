"""Model base class and constrained scalar types shared by every contract model.

``FrozenModel`` is frozen, forbids unknown fields (so request text cannot smuggle
authority-bearing keys) and serializes deterministically: an optional field whose value is
``None`` is omitted, while a *required* field that allows ``None`` is always written as
``null``. That rule makes the canonical form independent of how a model was constructed.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import UTC, datetime
from typing import Annotated, Any, Final

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    SerializationInfo,
    SerializerFunctionWrapHandler,
    StringConstraints,
    model_serializer,
)

from .canonical import DIGEST_PATTERN

SAFE_WORD_PATTERN: Final = r"\b[Ss][Aa][Ff][Ee]\b"
"""ECMA-262 compatible pattern for the forbidden word; used in schemas as ``not: {pattern}``."""
_SAFE_RE: Final = re.compile(SAFE_WORD_PATTERN)
# Python's IGNORECASE also folds compatibility letters such as U+017F (long s) to "s".
_SAFE_I_RE: Final = re.compile(r"\bsafe\b", re.IGNORECASE)

DECIMAL_PATTERN: Final = r"^-?[0-9]+(\.[0-9]+)?$"
NON_NEGATIVE_DECIMAL_PATTERN: Final = r"^[0-9]+(\.[0-9]+)?$"
OMIT_SERIALIZER_NAME: Final = "_omit_absent_optionals"


class FrozenModel(BaseModel):
    """Base for every contract record: immutable, ``extra="forbid"``, deterministic dumps."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        use_enum_values=False,
        ser_json_bytes="base64",
        hide_input_in_errors=True,
        # Build validators on first use so importing the contracts stays cheap.
        defer_build=True,
    )

    @model_serializer(mode="wrap")
    def _omit_absent_optionals(self, handler: SerializerFunctionWrapHandler, info: SerializationInfo) -> Any:
        data = handler(self)
        if not isinstance(data, dict):
            return data
        for name, field in type(self).model_fields.items():
            if field.is_required():
                continue
            key = (field.serialization_alias or field.alias or name) if info.by_alias is not False else name
            if key in data and data[key] is None:
                del data[key]
        return data


def _reject_safe_word(value: str) -> str:
    if contains_safe_word(value):
        raise ValueError("Boundary statements never use the word 'safe'; state the tested scope instead")
    return value


def _to_utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


Digest = Annotated[str, StringConstraints(pattern=DIGEST_PATTERN)]
"""``sha256:<64 lowercase hex>``."""

DecimalStr = Annotated[str, StringConstraints(pattern=DECIMAL_PATTERN, max_length=64)]
"""A decimal number written as a string (rewards); never a JSON float."""

NonNegativeDecimalStr = Annotated[str, StringConstraints(pattern=NON_NEGATIVE_DECIMAL_PATTERN, max_length=64)]
"""A non-negative decimal written as a string (costs, CPU counts)."""

UtcDatetime = Annotated[AwareDatetime, AfterValidator(_to_utc)]
"""Timezone-aware timestamp, normalized to UTC (serialized as ``...Z``)."""

ShortStr = Annotated[str, StringConstraints(max_length=64)]
NameStr = Annotated[str, StringConstraints(max_length=128)]
RefStr = Annotated[str, StringConstraints(max_length=256)]
Text280 = Annotated[str, StringConstraints(max_length=280)]
Text500 = Annotated[str, StringConstraints(max_length=500)]
Text2000 = Annotated[str, StringConstraints(max_length=2000)]
PathStr = Annotated[str, StringConstraints(max_length=1024)]
ScopeItem = Annotated[str, StringConstraints(max_length=280)]

ScopedStatement = Annotated[
    str,
    StringConstraints(max_length=2000),
    AfterValidator(_reject_safe_word),
    Field(json_schema_extra={"not": {"pattern": SAFE_WORD_PATTERN}}),
]
"""Human-facing statement text that may never contain the word "safe"."""


def contains_safe_word(text: str) -> bool:
    """True when ``text`` contains the standalone word "safe" in any letter case or form.

    The check covers the text itself (case-insensitively, including Python's Unicode case
    folding) and its NFKC-normalized, case-folded form, so homoglyphs such as "\u017fafe" (long s)
    or fullwidth letters cannot get past it. The JSON Schema ``not`` pattern is ASCII-only; this
    function is the authoritative check behind every ``ScopedStatement``.
    """
    if _SAFE_I_RE.search(text):
        return True
    return _SAFE_I_RE.search(unicodedata.normalize("NFKC", text).casefold()) is not None


__all__ = [
    "DECIMAL_PATTERN",
    "NON_NEGATIVE_DECIMAL_PATTERN",
    "SAFE_WORD_PATTERN",
    "DecimalStr",
    "Digest",
    "FrozenModel",
    "NameStr",
    "NonNegativeDecimalStr",
    "PathStr",
    "RefStr",
    "ScopeItem",
    "ScopedStatement",
    "ShortStr",
    "Text280",
    "Text500",
    "Text2000",
    "UtcDatetime",
    "contains_safe_word",
]
