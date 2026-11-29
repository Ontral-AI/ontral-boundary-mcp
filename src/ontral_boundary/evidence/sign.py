"""Optional Ed25519 detached signatures over a packet's content digest (provenance and integrity only).

A signature says *who* produced a packet and that it is intact. It never says the findings are
correct; every surface that reports a signature says so (:data:`~.model.PROVENANCE_NOTE`).

Format (``packet.sig.json``, :class:`~.model.SignatureEnvelope`)::

    {"algorithm": "ed25519", "keyid": "ed25519:<32 hex>", "signed_digest": "sha256:<64 hex>",
     "signature": "<base64 of 64 bytes>"}

The signed message is ``b"boundary-evidence-signature-v1\\n" + signed_digest.encode("ascii")``
(domain-separated, so a Boundary signature cannot be replayed as a signature over anything else).
``keyid`` is ``ed25519:`` plus the first 32 hex characters of the SHA-256 of the raw 32-byte public
key. Public keys are written ``ed25519:<64 hex>`` in the user config's ``evidence.trusted_keys``.

Trust comes only from that list: an envelope names a key ID, never a key, so a key embedded in or
shipped with a packet is never trusted automatically. Private keys live in the user config
directory (``evidence.signing_key``), PKCS#8 PEM, created exclusively with owner-only permissions.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import stat
from collections.abc import Iterable
from pathlib import Path
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ontral_boundary.contracts.canonical import is_digest
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

from .model import PUBLIC_KEY_PATTERN, SignatureEnvelope, SignatureStatus

SIGNATURE_DOMAIN: Final = b"boundary-evidence-signature-v1\n"
MAX_KEY_FILE_BYTES: Final = 16 * 1024
DEFAULT_KEY_FILE: Final = "evidence-signing-key.pem"
_PUBLIC_RE: Final = re.compile(PUBLIC_KEY_PATTERN)
_O_BINARY: Final = getattr(os, "O_BINARY", 0)
_O_NOFOLLOW: Final = getattr(os, "O_NOFOLLOW", 0)

KEYGEN_GUIDANCE: Final = (
    "signing needs a private key configured as evidence.signing_key in the user config file; create one with "
    "`python -m ontral_boundary.evidence keygen --out <user config dir>/ontral-boundary/evidence-signing-key.pem` "
    "(exposed as `boundary evidence keygen` by the CLI) and list its public key in evidence.trusted_keys of every "
    "verifier; the unsigned packet can still be built"
)


def _authorization(detail: str) -> BoundaryError:
    return BoundaryError(ErrorCode.AUTHORIZATION_REQUIRED, f"{detail}; {KEYGEN_GUIDANCE}")


def message(signed_digest: str) -> bytes:
    """The exact bytes an Ed25519 signature covers for ``signed_digest``."""
    return SIGNATURE_DOMAIN + signed_digest.encode("ascii")


def public_key_text(key: Ed25519PublicKey) -> str:
    """``ed25519:<64 hex>`` of a public key (the form used in ``evidence.trusted_keys``)."""
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + raw.hex()


def key_id(public_text: str) -> str:
    """``ed25519:<32 hex>`` key ID of a public key written ``ed25519:<64 hex>``.

    Raises ``ValueError`` when ``public_text`` is not of that form.
    """
    if not _PUBLIC_RE.fullmatch(public_text):
        raise ValueError("a public key is written ed25519:<64 lowercase hex>")
    raw = bytes.fromhex(public_text.removeprefix("ed25519:"))
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:32]


def parse_public_key(public_text: str) -> Ed25519PublicKey | None:
    """The public key written ``ed25519:<64 hex>``, or ``None`` for anything else."""
    if not _PUBLIC_RE.fullmatch(public_text):
        return None
    try:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_text.removeprefix("ed25519:")))
    except ValueError:
        return None


def generate_key() -> Ed25519PrivateKey:
    """A fresh Ed25519 private key (from the OS CSPRNG via ``cryptography``)."""
    return Ed25519PrivateKey.generate()


def write_private_key(path: Path, key: Ed25519PrivateKey) -> str:
    """Write ``key`` to ``path`` (PKCS#8 PEM, created exclusively, mode 0600); return its public key text.

    Raises ``BoundaryError(CONFLICT)`` if ``path`` already exists (a key is never overwritten) and
    ``INVALID_ARGUMENT`` if it cannot be created.
    """
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY | _O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise BoundaryError(
            ErrorCode.CONFLICT, "a signing key already exists at that path; it is never overwritten"
        ) from None
    except OSError as exc:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the signing key file cannot be created") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem)
    except OSError as exc:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the signing key file cannot be written") from exc
    return public_key_text(key.public_key())


def load_private_key(path: Path | None) -> Ed25519PrivateKey:
    """Load the configured signing key; ``AUTHORIZATION_REQUIRED`` (with keygen guidance) when unusable.

    The file must be a regular, non-link file of at most 16 KiB holding an unencrypted PKCS#8 PEM
    Ed25519 key. Error details never include key material.
    """
    if path is None:
        raise _authorization("no signing key is configured")
    try:
        info = os.lstat(path)
    except OSError:
        raise _authorization("the configured signing key file does not exist") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > MAX_KEY_FILE_BYTES:
        raise _authorization("the configured signing key is not a regular key file")
    try:
        fd = os.open(path, os.O_RDONLY | _O_BINARY | _O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(MAX_KEY_FILE_BYTES + 1)
    except OSError:
        raise _authorization("the configured signing key file cannot be read") from None
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError):
        raise _authorization("the configured signing key file is not an unencrypted PEM private key") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise _authorization("the configured signing key is not an Ed25519 key")
    return key


def sign(content_digest: str, key: Ed25519PrivateKey) -> SignatureEnvelope:
    """Sign ``content_digest`` (a packet's ``integrity.content_digest``) with ``key``.

    Raises ``ValueError`` for a malformed digest.
    """
    if not is_digest(content_digest):
        raise ValueError("expected a digest of the form sha256:<64 lowercase hex>")
    signature = key.sign(message(content_digest))
    return SignatureEnvelope(
        algorithm="ed25519",
        keyid=key_id(public_key_text(key.public_key())),
        signed_digest=content_digest,
        signature=base64.b64encode(signature).decode("ascii"),
    )


def trusted_key_map(trusted_keys: Iterable[str]) -> dict[str, Ed25519PublicKey]:
    """Key ID -> public key for every well-formed entry of ``trusted_keys`` (others are ignored)."""
    out: dict[str, Ed25519PublicKey] = {}
    for entry in trusted_keys:
        key = parse_public_key(entry)
        if key is not None:
            out[key_id(entry)] = key
    return out


def check_signature(
    envelope: SignatureEnvelope | None, trusted_keys: Iterable[str], expected_digest: str
) -> SignatureStatus:
    """Status of ``envelope`` for a packet whose content digest is ``expected_digest``.

    ``ABSENT`` without an envelope; ``INVALID`` when it signs another digest or its signature does
    not verify; ``UNTRUSTED_KEY`` when its key ID is not one of ``trusted_keys`` (nothing else can be
    concluded); ``VALID`` only for a correct signature by a trusted key over ``expected_digest``.
    ``VALID`` means provenance and integrity, never correctness. Never raises.
    """
    if envelope is None:
        return "ABSENT"
    if envelope.signed_digest != expected_digest:
        return "INVALID"
    key = trusted_key_map(trusted_keys).get(envelope.keyid)
    if key is None:
        return "UNTRUSTED_KEY"
    try:
        raw = base64.b64decode(envelope.signature, validate=True)
    except (binascii.Error, ValueError):
        return "INVALID"
    try:
        key.verify(raw, message(envelope.signed_digest))
    except InvalidSignature:
        return "INVALID"
    return "VALID"


__all__ = [
    "DEFAULT_KEY_FILE",
    "KEYGEN_GUIDANCE",
    "SIGNATURE_DOMAIN",
    "check_signature",
    "generate_key",
    "key_id",
    "load_private_key",
    "message",
    "parse_public_key",
    "public_key_text",
    "sign",
    "trusted_key_map",
    "write_private_key",
]
