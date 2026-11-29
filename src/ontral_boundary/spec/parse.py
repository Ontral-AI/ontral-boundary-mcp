"""Bounded TOML parsing of ``boundary.spec.toml`` into BM-00's ``BoundarySpec`` model.

Order of checks, each failing closed before the next runs:

1. size: more than 256 KiB is INPUT_TOO_LARGE before any decoding or parsing;
2. requirement count: a line scan counts ``[[requirements]]`` headers and stops at 201, so a
   spec with more than 200 requirement *headers* is INPUT_TOO_LARGE before TOML parsing. The
   inline-array form (``requirements = [{...}, ...]``) is counted right after the one tomllib
   parse, which step 1 bounds at 256 KiB, and still before any per-requirement work (steps 4-6).
   Counting inline entries before parsing would need a TOML lexer (strings, escapes, comments,
   bracket depth); a byte-pattern count is bypassed by escapes or quoted keys and over-counts
   nested inline tables, so it is deliberately not attempted;
3. UTF-8 and TOML syntax: INVALID_SPEC naming the line and column;
4. ``llm_judge`` (or any model-judged) oracle types: INVALID_SPEC pointing to human review;
5. duplicate requirement and clause IDs: INVALID_SPEC naming the duplicate's location;
6. the strict BM-00 model: unknown fields (including self-approval keys such as ``approved``,
   ``approval`` or ``trusted``) and invalid values are INVALID_SPEC with their locations
   (``requirements[2].oracle.type``). Values are never echoed back.

The spec is data: nothing in it can set roots, budgets, model use or approval.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from pydantic import ValidationError

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, sanitize_text
from ontral_boundary.contracts.records import BoundarySpec

from ._safe import masked

MAX_SPEC_BYTES: Final = 256 * 1024
MAX_REQUIREMENTS: Final = 200
MAX_LISTED_ISSUES: Final = 8
SELF_APPROVAL_KEYS: Final = frozenset(
    {"approved", "approval", "approvals", "approved_by", "approver", "trusted", "status", "signed", "signature"}
)
CLAUSE_SECTIONS: Final = ("requirements", "side_effects", "forbidden_shortcuts", "alternate_solutions")
_REQUIREMENTS_HEADER: Final = re.compile(rb"^[ \t]*\[\[[ \t]*requirements[ \t]*\]\]", re.MULTILINE)
_TOML_POSITION: Final = re.compile(r"\(at line (\d+), column (\d+)\)\s*$")
_MODEL_JUDGED: Final = re.compile(r"llm|judge|model|gpt|claude", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class ParsedSpec:
    """A parsed spec: the validated model and the digest of the exact file bytes."""

    spec: BoundarySpec
    file_digest: str
    requirement_count: int


def _invalid(detail: str, fields: Sequence[str] = ()) -> BoundaryError:
    return BoundaryError(ErrorCode.INVALID_SPEC, detail, fields=fields)


def _too_large(detail: str) -> BoundaryError:
    return BoundaryError(ErrorCode.INPUT_TOO_LARGE, detail, fields=("boundary.spec.toml",))


def location(parts: Iterable[int | str]) -> str:
    """``("requirements", 2, "oracle")`` -> ``requirements[2].oracle``."""
    out = ""
    for part in parts:
        if isinstance(part, int):
            out += f"[{part}]"
        else:
            out += ("." if out else "") + str(part)
    return out or "(root)"


def _toml_error(exc: tomllib.TOMLDecodeError) -> BoundaryError:
    text = str(exc)
    line = getattr(exc, "lineno", None)
    column = getattr(exc, "colno", None)
    match = _TOML_POSITION.search(text)
    if match is not None:
        line, column = int(match.group(1)), int(match.group(2))
        text = text[: match.start()].strip()
    if line is None or column is None:
        return _invalid(f"TOML syntax error: {sanitize_text(text, 160)}")
    return _invalid(
        f"TOML syntax error at line {line}, column {column}: {sanitize_text(text, 160)}",
        fields=(f"line {line}, column {column}",),
    )


def _check_counts(data: bytes) -> None:
    if len(data) > MAX_SPEC_BYTES:
        raise _too_large(f"the spec is {len(data)} bytes; the limit is {MAX_SPEC_BYTES} bytes (256 KiB)")
    for count, _ in enumerate(_REQUIREMENTS_HEADER.finditer(data), start=1):
        if count > MAX_REQUIREMENTS:
            raise _too_large(f"the spec declares more than {MAX_REQUIREMENTS} requirements")


def _tables(raw: Mapping[str, Any], section: str) -> list[tuple[int, Mapping[str, Any]]]:
    value = raw.get(section)
    if not isinstance(value, list):
        return []
    return [(index, item) for index, item in enumerate(value) if isinstance(item, Mapping)]


def _reject_model_judges(raw: Mapping[str, Any]) -> None:
    for index, requirement in _tables(raw, "requirements"):
        oracle = requirement.get("oracle")
        if not isinstance(oracle, Mapping):
            continue
        kind = oracle.get("type")
        if isinstance(kind, str) and _MODEL_JUDGED.search(kind):
            where = location(("requirements", index, "oracle", "type"))
            raise _invalid(
                f"{where}: '{sanitize_text(kind, 40)}' is a model judgment, and model judgments are not independent "
                "oracles in BoundarySpec v1. Remove the oracle (the requirement is then reported "
                "NO_INDEPENDENT_ORACLE) and rely on human review of the evidence.",
                fields=(where,),
            )


def _reject_duplicates(raw: Mapping[str, Any]) -> None:
    seen: dict[str, str] = {}
    for section in CLAUSE_SECTIONS:
        for index, table in _tables(raw, section):
            ident = table.get("id")
            if not isinstance(ident, str):
                continue
            where = location((section, index, "id"))
            if ident in seen:
                raise _invalid(
                    f"{where}: duplicate ID {sanitize_text(masked(ident, 40), 40)!r} (first used at {seen[ident]}); "
                    "requirement and clause IDs must be unique",
                    fields=(where, seen[ident]),
                )
            seen[ident] = where


def _model_error(error: ValidationError) -> BoundaryError:
    unknown: list[str] = []
    invalid: list[str] = []
    for item in error.errors(include_input=False, include_url=False):
        where = location(item.get("loc", ()))
        if item.get("type") == "extra_forbidden":
            unknown.append(where)
        else:
            invalid.append(f"{where} ({sanitize_text(str(item.get('msg', 'invalid')), 100)})")
    parts: list[str] = []
    if unknown:
        approval_like = [u for u in unknown if u.rsplit(".", 1)[-1].lower() in SELF_APPROVAL_KEYS]
        note = " (a spec file cannot carry approval state; approval is recorded by a human)" if approval_like else ""
        parts.append("unknown field(s): " + ", ".join(unknown[:MAX_LISTED_ISSUES]) + note)
    if invalid:
        parts.append("invalid value(s): " + "; ".join(invalid[:MAX_LISTED_ISSUES]))
    extra = len(unknown) + len(invalid) - 2 * MAX_LISTED_ISSUES
    detail = " | ".join(parts) + (f" | and {extra} more" if extra > 0 else "")
    return _invalid(detail, fields=[*unknown, *(i.split(" (", 1)[0] for i in invalid)])


def parse_spec_bytes(data: bytes) -> ParsedSpec:
    """Parse the bytes of a ``boundary.spec.toml`` (see the module docstring for the checks).

    Raises INPUT_TOO_LARGE (size and ``[[requirements]]`` header count before TOML parsing;
    inline-array count after one parse bounded at 256 KiB) and INVALID_SPEC
    (encoding, syntax, model judges, duplicate IDs, unknown fields, invalid values).
    """
    _check_counts(data)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise _invalid("the spec is not valid UTF-8 (TOML files are UTF-8)") from None
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise _toml_error(exc) from None
    requirements = raw.get("requirements")
    if isinstance(requirements, list) and len(requirements) > MAX_REQUIREMENTS:
        raise _too_large(f"the spec declares {len(requirements)} requirements; the limit is {MAX_REQUIREMENTS}")
    _reject_model_judges(raw)
    _reject_duplicates(raw)
    try:
        spec = BoundarySpec.model_validate(raw)
    except ValidationError as exc:
        raise _model_error(exc) from None
    return ParsedSpec(spec, digest_bytes(data), len(spec.requirements))
