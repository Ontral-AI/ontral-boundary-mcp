"""Credential masking for everything the server returns: tool results, errors and resource text.

Every path uses the same functions, built only on BM-00's public redaction API (``mask_credentials``,
``is_secret_key``, ``REDACTED``), so a resource read and the equivalent ``boundary_get`` page carry
identical canonical content even when something had to be masked.

JSON (structured tool content, error payloads, and resource text served as ``application/json``):

* every string value is passed through ``mask_credentials``;
* every mapping **key** is passed through ``mask_credentials`` too (a credential used as a key);
  if masking would make two keys of one mapping equal, the result is refused with a typed
  ``INTERNAL_ERROR`` instead of silently merging them;
* every string under a secret key (BM-00 ``is_secret_key``: ``SECRET_KEY_RE`` minus the exact,
  case-sensitive contract field names in ``SECRET_KEY_EXEMPTIONS``; so ``password``, ``token``,
  ``AWS_SECRET_ACCESS_KEY`` ... but not ``pass_threshold``, ``tokens`` or ``max_tokens``), at any
  depth and including strings nested in lists or objects under that key, becomes ``[REDACTED]``.
  Below a secret key everything stays hidden, exempt names included. Numbers, booleans and null are
  left alone: a number is not text;
* a masked string is never longer than the original, so schema length limits still hold.

JSON resource text is parsed, masked and re-serialized only when something changed; otherwise the
engine's exact text is returned, so unchanged content-addressed records keep their bytes.

Markdown, and text that is not valid JSON, is masked as a whole with ``mask_credentials``. It reads
at most ``MAX_TEXT_CHARS`` (1,000,000) characters, so a longer text is refused (``INPUT_TOO_LARGE``)
rather than served partly unmasked or silently truncated.

Key-aware masking uses ``is_secret_key`` rather than ``redact_mapping``: ``redact_mapping`` replaces
*any* value under a matching key, which would turn integer counts into strings and make
re-validation of the result fail. Until Phase D the walk used the raw ``SECRET_KEY_RE``, which also
matches the non-secret contract field names ``pass_threshold``, ``tokens`` and ``max_tokens``, so
their string values were redacted (fail closed; owner-change request OCR-5 b). BM-00 now publishes
those names as ``SECRET_KEY_EXEMPTIONS``, and its free-text scanner applies the same set, so a JSON
resource and the same pair quoted in Markdown are treated alike. A string under an exempt key is
still passed through ``mask_credentials``, so a credential-shaped value there is masked by its shape.

Quoted ``"KEY": "value"`` pairs inside free text (for example JSON quoted in a Markdown resource)
are masked by BM-00's ``mask_credentials`` from BM-00 maintenance M3 on (owner-change request
OCR-5); ``tests/BM-14/test_units.py::test_quoted_secret_key_in_free_text_is_masked`` is the
regression test. JSON documents never depended on it: the key-aware walk above covers them.

A masked witness or packet no longer matches its content digest. That is deliberate: it was
altered to remove a credential, and ``boundary_verify`` checks integrity on the files themselves.
"""

from __future__ import annotations

import json
from typing import Any, Final

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.redaction import MAX_TEXT_CHARS, REDACTED, is_secret_key, mask_credentials

JSON_MIME: Final = "application/json"
MASKED_META_KEY: Final = "dev.ontral.boundary/masked"
"""Set to true in ``_meta`` when credential masking changed a served resource.

Approval forms never carry it: display-unsafe approval text is refused, never shown masked.
"""
MAX_MASKABLE_CHARS: Final = MAX_TEXT_CHARS


def _no_longer(masked: str, original: str) -> str:
    return masked if len(masked) <= len(original) else masked[: len(original)]


def _mask_string(value: str) -> str:
    masked = mask_credentials(value).text
    return value if masked == value else _no_longer(masked, value)


def _hide(value: Any) -> Any:
    """Everything under a secret-looking key: strings become ``[REDACTED]``; numbers stay."""
    if isinstance(value, str):
        return value if value in ("", REDACTED) else _no_longer(REDACTED, value)
    if isinstance(value, list):
        return [_hide(item) for item in value]
    if isinstance(value, dict):
        return _mask_mapping(value, hide_all=True)
    return value


def _mask_mapping(value: dict[Any, Any], *, hide_all: bool = False) -> dict[Any, Any]:
    out: dict[Any, Any] = {}
    for key, item in value.items():
        new_key = _mask_string(key) if isinstance(key, str) else key
        if new_key in out:
            raise BoundaryError(
                ErrorCode.INTERNAL_ERROR, "credential masking would merge two keys; the result is withheld"
            )
        secret = hide_all or (isinstance(key, str) and is_secret_key(key))
        out[new_key] = _hide(item) if secret else mask_strings(item)
    return out


def mask_strings(value: Any) -> Any:
    """Mask a JSON-like value: string values, mapping keys and values under secret-looking keys.

    Raises ``BoundaryError(INTERNAL_ERROR)`` when masking would make two keys of one mapping equal.
    """
    if isinstance(value, str):
        return _mask_string(value)
    if isinstance(value, list):
        return [mask_strings(item) for item in value]
    if isinstance(value, dict):
        return _mask_mapping(value)
    return value


def mask_text(text: str) -> str:
    """Whole-text masking; ``BoundaryError(INPUT_TOO_LARGE)`` beyond what can be masked completely."""
    if len(text) > MAX_MASKABLE_CHARS:
        raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, "resource text is too large to mask completely before serving")
    return mask_credentials(text).text


def mask_resource_text(text: str, mime_type: str) -> str:
    """Engine resource text with credentials masked (see the module docs for the two paths)."""
    if mime_type == JSON_MIME:
        try:
            data = json.loads(text)
            masked = mask_strings(data)
        except (ValueError, RecursionError):
            return mask_text(text)
        if masked == data:
            return text
        return json.dumps(masked, ensure_ascii=False, separators=(",", ":"))
    return mask_text(text)


__all__ = ["MASKED_META_KEY", "MAX_MASKABLE_CHARS", "mask_resource_text", "mask_strings", "mask_text"]
