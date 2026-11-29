"""Canonical JSON (``boundary-canonical-json-v1``) and ``sha256:`` digests.

Rules, applied to plain JSON values and to pydantic models (dumped in JSON mode):

1. UTF-8 output; every string, including object keys, is normalized to Unicode NFC.
2. Object keys are sorted and must be unique after normalization. Keys are ordered by their
   UTF-16 code units, exactly as RFC 8785 (JCS) requires; this equals code-point order
   except when one object mixes keys above U+FFFF with keys in U+E000..U+FFFF.
3. No insignificant whitespace.
4. Numbers are integers within the IEEE-754 safe range (+/- 2**53 - 1). A float anywhere
   raises ``TypeError`` naming its path, so decimals (rewards, costs) must travel as strings.
5. Arrays keep their order; callers sort where the schema says "sorted".
6. ``None`` is written as ``null``; models omit absent optional fields themselves.

Within this value space the bytes equal RFC 8785 output. The functions are pure, bounded
(nesting depth ``MAX_DEPTH``) and never import environment content.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any, Final

CANONICALIZATION_ID: Final = "boundary-canonical-json-v1"
MAX_SAFE_INTEGER: Final = 2**53 - 1
MAX_DEPTH: Final = 64
DIGEST_PREFIX: Final = "sha256:"
DIGEST_PATTERN: Final = r"^sha256:[0-9a-f]{64}$"
_DIGEST_RE: Final = re.compile(DIGEST_PATTERN)
_SURROGATE_RE: Final = re.compile("[\ud800-\udfff]")
_KEY_RE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _path_join(path: str, key: str) -> str:
    if _KEY_RE.match(key):
        return f"{path}.{key}"
    return f"{path}[{json.dumps(key, ensure_ascii=True)}]"


def _normalize_string(value: str, path: str) -> str:
    # str.__str__ yields an exact ``str`` copy for subclasses such as StrEnum members.
    plain = value if type(value) is str else str.__str__(value)
    if _SURROGATE_RE.search(plain):
        raise ValueError(f"canonical JSON: lone surrogate in string at {path}")
    return unicodedata.normalize("NFC", plain)


def _utf16_key(key: str) -> bytes:
    return key.encode("utf-16-be")


def _to_plain(obj: Any) -> Any:
    """Turn a pydantic model into JSON-mode Python data; leave anything else unchanged."""
    dump = getattr(obj, "model_dump", None)
    if dump is not None and callable(dump) and hasattr(type(obj), "model_fields"):
        return dump(mode="json")
    return obj


def _normalize(value: Any, path: str, depth: int) -> Any:
    if depth > MAX_DEPTH:
        raise ValueError(f"canonical JSON: nesting deeper than {MAX_DEPTH} at {path}")
    value = _to_plain(value)
    if value is None or value is True or value is False:
        return value
    if isinstance(value, str):
        return _normalize_string(value, path)
    if isinstance(value, float):
        raise TypeError(
            f'canonical JSON: float {value!r} at {path} is not allowed; encode decimals as strings (e.g. "0.1")'
        )
    if isinstance(value, int):
        if not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            raise ValueError(f"canonical JSON: integer at {path} is outside the IEEE-754 safe range")
        return int(value)
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for raw_key, item in value.items():
            if not isinstance(raw_key, str):
                raise TypeError(f"canonical JSON: object key {raw_key!r} at {path} is not a string")
            key = _normalize_string(raw_key, path)
            if key in out:
                raise ValueError(f"canonical JSON: duplicate key {key!r} after NFC normalization at {path}")
            out[key] = _normalize(item, _path_join(path, key), depth + 1)
        return {k: out[k] for k in sorted(out, key=_utf16_key)}
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray, memoryview)):
        return [_normalize(item, f"{path}[{i}]", depth + 1) for i, item in enumerate(value)]
    raise TypeError(f"canonical JSON: unsupported type {type(value).__name__} at {path}")


def normalize(obj: Any) -> Any:
    """Return the canonical Python value of ``obj`` (NFC strings, key-sorted dicts, lists).

    Raises ``TypeError`` for floats, non-string keys and unsupported types, and ``ValueError``
    for out-of-range integers, lone surrogates, duplicate keys after NFC and excessive nesting.
    Each message names the offending path, for example ``$.findings[0].reward``.
    """
    return _normalize(obj, "$", 0)


def canonical_json(obj: Any) -> bytes:
    """Serialize ``obj`` to canonical JSON bytes (see module docstring for the rules).

    Logically equal inputs (same content, any key order, NFC or NFD strings) produce identical
    bytes on every OS and supported Python version. Failure modes are those of :func:`normalize`.
    """
    text = json.dumps(normalize(obj), ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return text.encode("utf-8")


def digest_bytes(data: bytes) -> str:
    """Return ``sha256:<64 hex>`` of raw bytes (file contents, canonical JSON, artifacts)."""
    return DIGEST_PREFIX + hashlib.sha256(data).hexdigest()


def digest(obj: Any) -> str:
    """Return ``sha256:<64 hex>`` over :func:`canonical_json` of ``obj``."""
    return digest_bytes(canonical_json(obj))


def is_digest(value: object) -> bool:
    """True when ``value`` is a well-formed ``sha256:<64 lowercase hex>`` digest string."""
    return isinstance(value, str) and _DIGEST_RE.fullmatch(value) is not None


def digest_hex(value: str) -> str:
    """Return the 64-hex part of a digest string; ``ValueError`` if it is malformed."""
    if not is_digest(value):
        raise ValueError("expected a digest of the form sha256:<64 lowercase hex>")
    return value[len(DIGEST_PREFIX) :]


def without_keys(obj: Any, keys: Sequence[str]) -> dict[str, Any]:
    """Return the JSON-mode top-level object of ``obj`` without ``keys`` (for integrity blocks)."""
    plain = _to_plain(obj)
    if not isinstance(plain, Mapping):
        raise TypeError("expected an object at $")
    return {k: v for k, v in plain.items() if k not in keys}


def integrity_digest(obj: Any) -> str:
    """Digest of a record without its ``integrity`` member (``integrity.content_digest``)."""
    return digest(without_keys(obj, ("integrity",)))


__all__ = [
    "CANONICALIZATION_ID",
    "DIGEST_PATTERN",
    "DIGEST_PREFIX",
    "MAX_DEPTH",
    "MAX_SAFE_INTEGER",
    "canonical_json",
    "digest",
    "digest_bytes",
    "digest_hex",
    "integrity_digest",
    "is_digest",
    "normalize",
    "without_keys",
]
