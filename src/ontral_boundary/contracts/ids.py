"""Identifier types, validation, handle minting and content-derived IDs.

Two kinds of identifiers exist:

* **Handles** (``aud_``, ``fnd_``) are ULIDs: a 48-bit millisecond timestamp followed by 80
  bits from ``secrets`` (a CSPRNG). They are capabilities, not authentication: the store binds
  each handle to the creating principal.
* **Content IDs** (``env_``, ``spec_``, ``wit_``, ``evp_``, ``dif_``) are the first 16 hex
  characters of a SHA-256 over canonical JSON, so identical content always gets the same ID.

Correlation IDs (``cor_``) use the handle format and only label local log entries.
"""

from __future__ import annotations

import posixpath
import re
import secrets
import time
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Any, Final, Literal

from pydantic import StringConstraints

from .canonical import digest, digest_hex, is_digest, without_keys
from .enums import ComponentClass

CROCKFORD_ALPHABET: Final = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
ULID_LENGTH: Final = 26
ULID_RANDOM_BITS: Final = 80
ULID_TIME_BITS: Final = 48
CONTENT_HEX_LENGTH: Final = 16

HandlePrefix = Literal["aud", "fnd", "cor"]
ContentPrefix = Literal["env", "spec", "wit", "evp", "dif"]

_ULID_BODY: Final = "[0-7][0-9A-HJKMNP-TV-Z]{25}"
_CONTENT_BODY: Final = "[0-9a-f]{16}"

AUDIT_ID_PATTERN: Final = f"^aud_{_ULID_BODY}$"
FINDING_ID_PATTERN: Final = f"^fnd_{_ULID_BODY}$"
CORRELATION_ID_PATTERN: Final = f"^cor_{_ULID_BODY}$"
ENVIRONMENT_ID_PATTERN: Final = f"^env_{_CONTENT_BODY}$"
SPEC_ID_PATTERN: Final = f"^spec_{_CONTENT_BODY}$"
WITNESS_ID_PATTERN: Final = f"^wit_{_CONTENT_BODY}$"
PACKET_ID_PATTERN: Final = f"^evp_{_CONTENT_BODY}$"
DIFF_ID_PATTERN: Final = f"^dif_{_CONTENT_BODY}$"

ID_PATTERNS: Final[Mapping[str, str]] = {
    "aud": AUDIT_ID_PATTERN,
    "fnd": FINDING_ID_PATTERN,
    "cor": CORRELATION_ID_PATTERN,
    "env": ENVIRONMENT_ID_PATTERN,
    "spec": SPEC_ID_PATTERN,
    "wit": WITNESS_ID_PATTERN,
    "evp": PACKET_ID_PATTERN,
    "dif": DIFF_ID_PATTERN,
}
_COMPILED: Final = {prefix: re.compile(pattern) for prefix, pattern in ID_PATTERNS.items()}

AuditId = Annotated[str, StringConstraints(pattern=AUDIT_ID_PATTERN, max_length=32)]
FindingId = Annotated[str, StringConstraints(pattern=FINDING_ID_PATTERN, max_length=32)]
CorrelationId = Annotated[str, StringConstraints(pattern=CORRELATION_ID_PATTERN, max_length=32)]
EnvironmentId = Annotated[str, StringConstraints(pattern=ENVIRONMENT_ID_PATTERN, max_length=32)]
SpecId = Annotated[str, StringConstraints(pattern=SPEC_ID_PATTERN, max_length=32)]
WitnessId = Annotated[str, StringConstraints(pattern=WITNESS_ID_PATTERN, max_length=32)]
PacketId = Annotated[str, StringConstraints(pattern=PACKET_ID_PATTERN, max_length=32)]
DiffId = Annotated[str, StringConstraints(pattern=DIFF_ID_PATTERN, max_length=32)]


def _encode_ulid(value: int) -> str:
    chars = []
    for _ in range(ULID_LENGTH):
        chars.append(CROCKFORD_ALPHABET[value & 0x1F])
        value >>= 5
    return "".join(reversed(chars))


def _decode_ulid(text: str) -> int:
    value = 0
    for char in text:
        value = (value << 5) | CROCKFORD_ALPHABET.index(char)
    return value


def mint_handle(prefix: HandlePrefix) -> str:
    """Mint a fresh random handle such as ``aud_01JABC...``.

    The 80-bit random part comes from :func:`secrets.token_bytes`; the 48-bit time part is the
    current Unix time in milliseconds. Raises ``ValueError`` for a prefix that is not a handle.
    """
    if prefix not in ("aud", "fnd", "cor"):
        raise ValueError(f"not a handle prefix: {prefix!r}")
    now_ms = time.time_ns() // 1_000_000
    if not 0 <= now_ms < 2**ULID_TIME_BITS:
        raise ValueError("system clock outside the ULID time range")
    random_part = int.from_bytes(secrets.token_bytes(ULID_RANDOM_BITS // 8), "big")
    return f"{prefix}_{_encode_ulid((now_ms << ULID_RANDOM_BITS) | random_part)}"


def new_correlation_id() -> str:
    """Mint a ``cor_`` ID for an ``INTERNAL_ERROR`` and the local log entry it points to."""
    return mint_handle("cor")


@dataclass(frozen=True, slots=True)
class ParsedHandle:
    """Decoded handle: prefix, millisecond timestamp and the 80-bit random part."""

    prefix: str
    timestamp_ms: int
    random_bits: int


def is_valid_id(prefix: str, value: object) -> bool:
    """True when ``value`` matches the pattern registered for ``prefix``."""
    compiled = _COMPILED.get(prefix)
    return compiled is not None and isinstance(value, str) and compiled.fullmatch(value) is not None


def validate_id(prefix: str, value: object) -> str:
    """Return ``value`` if it is a well-formed ID for ``prefix``; raise ``ValueError`` otherwise.

    The message names the expected prefix but never echoes the rejected value.
    """
    compiled = _COMPILED.get(prefix)
    if compiled is None:
        raise ValueError(f"unknown ID prefix: {prefix!r}")
    if not isinstance(value, str) or compiled.fullmatch(value) is None:
        raise ValueError(f"malformed {prefix}_ identifier")
    return value


def parse_handle(value: str) -> ParsedHandle:
    """Decode an ``aud_``/``fnd_``/``cor_`` handle; ``ValueError`` if it is malformed."""
    prefix, _, body = value.partition("_")
    validate_id(prefix, value)
    if prefix not in ("aud", "fnd", "cor"):
        raise ValueError(f"{prefix}_ identifiers are content IDs, not handles")
    number = _decode_ulid(body)
    return ParsedHandle(prefix, number >> ULID_RANDOM_BITS, number & ((1 << ULID_RANDOM_BITS) - 1))


def content_id(prefix: ContentPrefix, content_digest: str) -> str:
    """Build a content ID (``env_<16 hex>``) from a ``sha256:<64 hex>`` digest.

    Raises ``ValueError`` for an unknown prefix or a malformed digest.
    """
    if prefix not in ("env", "spec", "wit", "evp", "dif"):
        raise ValueError(f"not a content-ID prefix: {prefix!r}")
    return f"{prefix}_{digest_hex(content_digest)[:CONTENT_HEX_LENGTH]}"


def derive_content_id(prefix: ContentPrefix, record: Any, id_field: str) -> str:
    """Content ID of a witness, packet or diff.

    The digest covers the canonical record without its ``integrity`` block and without its
    own ID field (which cannot be known before it is computed). Timestamps inside the record
    come from audit records, so rebuilding the same record yields the same ID.
    """
    return content_id(prefix, digest(without_keys(record, ("integrity", id_field))))


@dataclass(frozen=True, slots=True)
class IdentityFile:
    """One file in an environment identity manifest.

    ``rel_path`` is relative, POSIX-separated and normalized to NFC; ``sha256`` is a
    ``sha256:<hex>`` digest of the file bytes; ``size`` is the byte count.
    """

    rel_path: str
    component_class: ComponentClass
    sha256: str
    size: int

    def __post_init__(self) -> None:
        path = self.rel_path
        if not path or path.startswith("/") or "\x00" in path:
            raise ValueError("identity paths must be non-empty and relative")
        if posixpath.normpath(path) != path or any(part in ("", ".", "..") for part in path.split("/")):
            raise ValueError("identity paths must be normalized POSIX paths without '.' or '..' segments")
        if not is_digest(self.sha256):
            raise ValueError("identity file digest must be sha256:<64 hex>")
        if self.size < 0:
            raise ValueError("identity file size must be non-negative")

    def as_row(self) -> list[str | int]:
        return [unicodedata.normalize("NFC", self.rel_path), self.component_class.value, self.sha256, self.size]


def _rows(files: Iterable[IdentityFile]) -> list[list[str | int]]:
    rows = [f.as_row() for f in files]
    rows.sort(key=lambda row: str(row[0]).encode("utf-8"))
    paths = [row[0] for row in rows]
    if len(paths) != len(set(paths)):
        raise ValueError("duplicate path in environment identity manifest")
    return rows


def environment_manifest_digest(files: Iterable[IdentityFile], adapter: str, adapter_format_version: str) -> str:
    """Digest of ``canonical({"files": sorted rows, "adapter": ..., "adapter_format_version": ...})``."""
    return digest({"files": _rows(files), "adapter": adapter, "adapter_format_version": adapter_format_version})


def derive_environment_id(files: Iterable[IdentityFile], adapter: str, adapter_format_version: str) -> str:
    """``env_`` + first 16 hex of the environment manifest digest.

    Rows are ``[rel_path, component_class, sha256, size]`` sorted by UTF-8 path bytes. Callers
    (BM-02) exclude ``.git/``, ``.boundary/``, ``__pycache__/`` and user-configured paths before
    calling; repository files cannot add exclusions. Raises ``ValueError`` on duplicate paths.
    """
    return content_id("env", environment_manifest_digest(files, adapter, adapter_format_version))


def derive_component_digests(files: Iterable[IdentityFile]) -> dict[ComponentClass, str]:
    """Per-class digest: ``sha256(canonical([rows of that class]))`` for every class present."""
    rows = _rows(files)
    by_class: dict[ComponentClass, list[list[str | int]]] = {}
    for row in rows:
        by_class.setdefault(ComponentClass(str(row[1])), []).append(row)
    return {cls: digest(class_rows) for cls, class_rows in sorted(by_class.items())}


def derive_spec_id(parsed_spec: Mapping[str, Any], referenced_files: Sequence[tuple[str, str]]) -> str:
    """``spec_`` + 16 hex over the parsed spec and the digests of the files it references.

    ``referenced_files`` holds ``(path, sha256:<hex>)`` pairs for oracle, probe and alternate
    files; they are sorted by path. Raises ``ValueError`` for a malformed digest.
    """
    refs = sorted(([unicodedata.normalize("NFC", p), d] for p, d in referenced_files), key=lambda r: r[0])
    for _, file_digest in refs:
        digest_hex(file_digest)
    return content_id("spec", digest({"spec": dict(parsed_spec), "referenced_files": refs}))


__all__ = [
    "AUDIT_ID_PATTERN",
    "CORRELATION_ID_PATTERN",
    "CROCKFORD_ALPHABET",
    "DIFF_ID_PATTERN",
    "ENVIRONMENT_ID_PATTERN",
    "FINDING_ID_PATTERN",
    "ID_PATTERNS",
    "PACKET_ID_PATTERN",
    "SPEC_ID_PATTERN",
    "ULID_RANDOM_BITS",
    "WITNESS_ID_PATTERN",
    "AuditId",
    "ContentPrefix",
    "CorrelationId",
    "DiffId",
    "EnvironmentId",
    "FindingId",
    "HandlePrefix",
    "IdentityFile",
    "PacketId",
    "ParsedHandle",
    "SpecId",
    "WitnessId",
    "content_id",
    "derive_component_digests",
    "derive_content_id",
    "derive_environment_id",
    "derive_spec_id",
    "environment_manifest_digest",
    "is_valid_id",
    "mint_handle",
    "new_correlation_id",
    "parse_handle",
    "validate_id",
]
