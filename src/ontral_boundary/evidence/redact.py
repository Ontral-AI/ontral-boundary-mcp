"""Redaction policies ``default`` and ``strict`` for evidence packets, reports and artifacts.

Built only from BM-00 primitives (:mod:`ontral_boundary.contracts.redaction`):

``default``
    Credentials are masked everywhere (``mask_credentials``). Hidden evaluation material (grader
    source, oracle source, hidden fixture content, supplied as :class:`~.model.HiddenMaterial`)
    never appears: a text field that contains it is replaced entirely by its digest marker
    ``[REDACTED sha256:<hex>]``; recipe content that contains it, holds credentials or exceeds
    4 KiB travels by ``content_digest`` only; text artifacts have every hidden fragment substituted
    by its marker and credentials masked; an artifact whose bytes *are* a hidden file, or that
    cannot be checked (not UTF-8), is not shipped (digest only).
``strict``
    Everything ``default`` does, plus: requirement and clause statements are omitted, every inline
    recipe content becomes a digest and every exec ``argv`` element is replaced by its digest
    marker, so no inline action content remains.

Every changed field is recorded (``redacted_fields``, at most 500 paths) in the packet's
``redaction`` block. Matching is best effort for Boundary's own outputs; it is not a secret
scanner.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from typing import Any, Final

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.enums import RedactionPolicy
from ontral_boundary.contracts.records import RecipeBody, RedactionInfo
from ontral_boundary.contracts.redaction import (
    MAX_TEXT_CHARS,
    REDACTED,
    hidden_marker,
    mask_credentials,
    redact_text,
    substitute_hidden,
)

from .model import MAX_INLINE_BYTES, ArtifactInput, HiddenMaterial

MAX_REDACTED_FIELDS: Final = 500
MIN_FRAGMENT_CHARS: Final = 8
MAX_FRAGMENTS: Final = 20_000
"""Distinct hidden fragments matched; beyond this the matcher is saturated and fails closed."""
MAX_SCAN_WORK: Final = 2_000_000_000
"""Upper bound of (artifact characters x hidden fragments) scanned for one artifact; larger ones are withheld."""


def _normal(text: str) -> str:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n".join(line.rstrip() for line in lines).strip()


class HiddenMatcher:
    """Recognizes hidden material inside text, not only as whole files.

    A text is hidden when (after unifying line endings and trailing whitespace) it contains a
    hidden text, or any hidden line of at least 8 characters, or equals a short hidden text.

    The matcher is *saturated* (every text counts as hidden) when the hidden material is
    incomplete or yields more than ``MAX_FRAGMENTS`` fragments: matching then stays bounded and
    fails closed instead of letting unmatched hidden content through.
    """

    def __init__(self, hidden: HiddenMaterial) -> None:
        fragments: set[str] = set()
        short: set[str] = set()
        for material in hidden.texts:
            normal = _normal(material)
            if not normal:
                continue
            (fragments if len(normal) >= MIN_FRAGMENT_CHARS else short).add(normal)
            for line in normal.split("\n"):
                stripped = line.strip()
                if len(stripped) >= MIN_FRAGMENT_CHARS:
                    fragments.add(stripped)
            if len(fragments) + len(short) > MAX_FRAGMENTS:
                break
        self.saturated = not hidden.complete or len(fragments) + len(short) > MAX_FRAGMENTS
        self.fragments: tuple[str, ...] = () if self.saturated else tuple(sorted(fragments, key=lambda f: (-len(f), f)))
        self.short = frozenset() if self.saturated else frozenset(short)
        self.digests = hidden.digests

    def text_hits(self, text: str) -> bool:
        """True when ``text`` holds hidden material (always, when saturated)."""
        if self.saturated:
            return True
        normal = _normal(text)
        if normal in self.short:
            return True
        return any(fragment in normal for fragment in self.fragments)

    def is_hidden_file(self, content: bytes) -> bool:
        """True when ``content`` has a hidden file's digest or equals a hidden text."""
        if digest_bytes(content) in self.digests:
            return True
        try:
            normal = _normal(content.decode("utf-8"))
        except UnicodeDecodeError:
            return False
        return normal in self.short or (bool(normal) and normal in self.fragments)


class Redactor:
    """Applies one policy and records every field it changed (in first-change order)."""

    def __init__(self, policy: RedactionPolicy, hidden: HiddenMaterial) -> None:
        self.policy = policy
        self.hidden = hidden
        self.matcher = HiddenMatcher(hidden)
        self._substitutions: tuple[str, ...] = self.matcher.fragments
        self._fields: list[str] = []

    @property
    def strict(self) -> bool:
        return self.policy is RedactionPolicy.STRICT

    def mark(self, where: str) -> None:
        """Record ``where`` as redacted (deduplicated, capped)."""
        where = where[:256]
        if where not in self._fields and len(self._fields) < MAX_REDACTED_FIELDS:
            self._fields.append(where)

    def info(self) -> RedactionInfo:
        """The packet's ``redaction`` block."""
        return RedactionInfo(policy=self.policy, redacted_fields=tuple(self._fields))

    # -- text ---------------------------------------------------------------------------------
    def sensitive(self, text: str) -> bool:
        """True when ``text`` holds hidden material or credentials."""
        if self.matcher.text_hits(text):
            return True
        return substitute_hidden(text, self._substitutions).count > 0 or mask_credentials(text).count > 0

    def text(self, value: str, where: str) -> str:
        """``value`` with credentials masked; its digest marker when it holds hidden material."""
        if self.matcher.text_hits(value):
            self.mark(where)
            return hidden_marker(value)
        result = redact_text(value, self._substitutions)
        if result.count or result.truncated:
            self.mark(where)
            return result.text
        return value

    def note(self, value: str, where: str) -> str:
        """Boundary's own notice text: credentials masked and hidden fragments substituted in place.

        Notices are never replaced wholesale (even when the matcher is saturated), so the reason
        for a withheld item stays readable.
        """
        result = redact_text(value, self._substitutions)
        if result.count or result.truncated:
            self.mark(where)
            return result.text
        return value

    def optional_text(self, value: str | None, where: str) -> str | None:
        return None if value is None else self.text(value, where)

    def statement(self, value: str | None, where: str) -> str | None:
        """Requirement or clause text: omitted under ``strict``, redacted under ``default``."""
        if value is None:
            return None
        if self.strict:
            self.mark(where)
            return None
        return self.text(value, where)

    def capped(self, value: str, where: str, limit: int) -> str:
        """:meth:`text`, then capped at ``limit`` characters (a marker is never cut in half)."""
        out = self.text(value, where)
        if len(out) <= limit:
            return out
        self.mark(where)
        return hidden_marker(value) if len(hidden_marker(value)) <= limit else REDACTED

    # -- recipes ------------------------------------------------------------------------------
    def recipe(self, recipe: RecipeBody, where: str) -> dict[str, Any]:
        """JSON-mode recipe with inline content moved to digests where the policy requires it."""
        data = recipe.model_dump(mode="json")
        steps: list[dict[str, Any]] = []
        for index, step in enumerate(recipe.steps):
            at = f"{where}.steps[{index}]"
            item = step.model_dump(mode="json")
            if step.content_inline is not None:
                raw = step.content_inline.encode("utf-8")
                if self.strict or len(raw) > MAX_INLINE_BYTES or self.sensitive(step.content_inline):
                    item.pop("content_inline", None)
                    item["content_digest"] = digest_bytes(raw)
                    self.mark(f"{at}.content_inline")
            if step.argv:
                item["argv"] = [self._argv(arg, f"{at}.argv[{j}]") for j, arg in enumerate(step.argv)]
            if step.path is not None:
                item["path"] = self.capped(step.path, f"{at}.path", 1024)
            steps.append(item)
        data["steps"] = steps
        if recipe.origin_ref is not None:
            data["origin_ref"] = self.capped(recipe.origin_ref, f"{where}.origin_ref", 256)
        return data

    def _argv(self, arg: str, where: str) -> str:
        if self.strict:
            self.mark(where)
            return hidden_marker(arg)
        return self.capped(arg, where, 4096)

    # -- verbatim exports ---------------------------------------------------------------------
    def shippable_bytes(self, data: bytes) -> bool:
        """True when ``data`` may ship verbatim: UTF-8 text, within the scan bound, holding no
        hidden material or credentials, and not a hidden file (fails closed when saturated)."""
        if self.matcher.saturated or self.matcher.is_hidden_file(data):
            return False
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return False
        if min(len(text), MAX_TEXT_CHARS) * max(1, len(self._substitutions)) > MAX_SCAN_WORK:
            return False
        return len(text) <= MAX_TEXT_CHARS and not self.sensitive(text)

    def shippable_json(self, data: bytes) -> bool:
        """True when every key and string value of JSON ``data`` may ship verbatim (see :meth:`shippable_bytes`).

        Strings are checked decoded, because JSON escaping (``\\"``, ``\\n``) would otherwise hide
        hidden text from a byte search. Undecodable or unparsable content is not shippable.
        """
        if not self.shippable_bytes(data):
            return False
        try:
            value = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return False
        try:
            return not any(self.sensitive(text) for text in _strings(value, 0))
        except TooDeepError:
            return False

    def shippable_manifest(self, data: bytes) -> bool:
        """True when no path in a file-manifest artifact holds hidden or credential-looking text."""
        if self.matcher.saturated:
            return False
        try:
            value = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return False
        rows = value.get("files") if isinstance(value, dict) else None
        if not isinstance(rows, list):
            return False
        return not any(isinstance(row, list) and row and self.sensitive(str(row[0])) for row in rows)

    # -- artifacts ----------------------------------------------------------------------------
    def artifact(self, artifact: ArtifactInput, where: str) -> tuple[bytes | None, str | None]:
        """Bytes to ship for ``artifact`` (or ``None``) and why it was withheld or changed.

        Missing data gives ``(None, None)``. Withheld (digest only): hidden files, binary or
        non-UTF-8 content (it cannot be checked for credentials or hidden material), content whose
        scan would exceed ``MAX_SCAN_WORK``, and everything while the matcher is saturated. Text
        content gets hidden fragments substituted and credentials masked; text beyond BM-00's
        1,000,000-character redaction bound is cut there and marked ``[TRUNCATED]``.
        """
        data = artifact.data
        if data is None:
            return None, None
        if self.matcher.is_hidden_file(data):
            self.mark(where)
            return None, "withheld: hidden evaluation material"
        if not artifact.text:
            self.mark(where)
            return None, "withheld: binary content cannot be checked for credentials or hidden material"
        if self.matcher.saturated:
            self.mark(where)
            return None, "withheld: the hidden material could not be fully read or matched, so redaction fails closed"
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            self.mark(where)
            return None, "withheld: content is not UTF-8 text and cannot be checked"
        if min(len(text), MAX_TEXT_CHARS) * max(1, len(self._substitutions)) > MAX_SCAN_WORK:
            self.mark(where)
            return None, "withheld: too large to check for hidden material within the scan bound"
        result = redact_text(text, self._substitutions)
        out = result.text
        if self.matcher.text_hits(out):
            self.mark(where)
            return None, "withheld: hidden evaluation material could not be separated"
        if result.truncated:
            self.mark(where)
            return out.encode("utf-8"), f"redacted and truncated to {MAX_TEXT_CHARS} characters"
        if result.count:
            self.mark(where)
            return out.encode("utf-8"), "redacted"
        return data, None


MAX_JSON_DEPTH: Final = 64


class TooDeepError(ValueError):
    """JSON nested deeper than ``MAX_JSON_DEPTH``: it cannot be checked, so it is not shippable."""


def _strings(value: Any, depth: int) -> Iterator[str]:
    """Every key and string value of parsed JSON; :class:`TooDeepError` beyond ``MAX_JSON_DEPTH``."""
    if depth > MAX_JSON_DEPTH:
        raise TooDeepError("JSON nesting exceeds the redaction depth bound")
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item, depth + 1)


def redact_strings(redactor: Redactor, items: Sequence[str], where: str, limit: int) -> tuple[str, ...]:
    """Redact each of ``items`` (capped at ``limit`` characters) recording ``where[i]``."""
    return tuple(redactor.capped(item, f"{where}[{i}]", limit) for i, item in enumerate(items))


__all__ = ["MAX_REDACTED_FIELDS", "HiddenMatcher", "Redactor", "redact_strings"]
