"""Witness bundles: ``witness.json`` plus ``witness.md`` plus content-addressed ``artifacts/``.

A bundle is the shareable, immutable form of a witness::

    <parent>/<witness_id>/witness.json      canonical bytes (boundary-canonical-json-v1)
    <parent>/<witness_id>/witness.md        Markdown rendering (never trusted by the loader)
    <parent>/<witness_id>/artifacts/<hex>   recipe content shipped by digest (sha256 hex name)

:func:`write_bundle` creates every file exclusively and never overwrites; rewriting identical
bytes is idempotent, anything else is ``CONFLICT``. :func:`load_bundle` treats a bundle as
untrusted input: it checks file type and size, parses strictly, verifies the integrity digest and
the content-derived ``witness_id`` before schema validation, then verifies every listed artifact.
Any failure raises ``BoundaryError(EVIDENCE_INCOMPLETE)`` (or ``INPUT_TOO_LARGE`` for size caps)
naming the failed digest; nothing in a bundle is used before these checks pass.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, NoReturn

from pydantic import ValidationError

from ontral_boundary.contracts.canonical import digest_bytes, digest_hex, integrity_digest, is_digest
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import derive_content_id
from ontral_boundary.contracts.records import Witness

from .build import BuiltWitness
from .model import (
    ARTIFACT_REF_KIND,
    ARTIFACTS_DIR,
    MARKDOWN_FILE,
    MAX_ARTIFACT_BYTES,
    MAX_ARTIFACTS,
    MAX_BUNDLE_BYTES,
    MAX_WITNESS_BYTES,
    WITNESS_FILE,
    WitnessState,
)

_O_BINARY: Final = getattr(os, "O_BINARY", 0)
_O_NOFOLLOW: Final = getattr(os, "O_NOFOLLOW", 0)
_READ_CHUNK: Final = 1024 * 1024


@dataclass(frozen=True, slots=True)
class LoadedBundle:
    """A bundle that passed every integrity check; ``artifacts`` holds only listed, verified files."""

    witness: Witness
    artifacts: Mapping[str, bytes]
    path: Path
    json_bytes: bytes
    state: WitnessState = WitnessState.BUNDLED

    @property
    def witness_id(self) -> str:
        """The verified content-derived ``wit_`` identifier."""
        return self.witness.witness_id

    @property
    def digest(self) -> str:
        """``sha256:`` of the ``witness.json`` bytes as loaded."""
        return digest_bytes(self.json_bytes)


def _incomplete(detail: str) -> NoReturn:
    raise BoundaryError(ErrorCode.EVIDENCE_INCOMPLETE, detail)


def bundle_files(built: BuiltWitness) -> dict[str, bytes]:
    """Relative POSIX path -> bytes of every file a bundle of ``built`` contains."""
    files = {WITNESS_FILE: built.json_bytes, MARKDOWN_FILE: built.markdown.encode("utf-8")}
    for digest, data in built.artifacts.items():
        files[f"{ARTIFACTS_DIR}/{digest_hex(digest)}"] = data
    return files


def _write_exclusive(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY | _O_NOFOLLOW
    descriptor = os.open(path, flags, 0o644)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
    finally:
        os.close(descriptor)


def _matches(directory: Path, files: Mapping[str, bytes]) -> bool:
    """True when ``directory`` holds exactly ``files`` (regular files, identical bytes)."""
    seen: set[str] = set()
    for current, dirs, names in os.walk(directory, followlinks=False):
        for name in dirs:
            if (Path(current) / name).is_symlink():
                return False
        for name in names:
            full = Path(current) / name
            rel = full.relative_to(directory).as_posix()
            expected = files.get(rel)
            if expected is None:
                return False
            info = os.lstat(full)
            if not stat.S_ISREG(info.st_mode) or info.st_size != len(expected):
                return False
            if full.read_bytes() != expected:
                return False
            seen.add(rel)
    return seen == set(files)


def write_bundle(built: BuiltWitness, parent: Path) -> Path:
    """Write ``built`` as ``parent/<witness_id>/`` and return that directory.

    Files are written into a fresh temporary directory inside ``parent`` (exclusive creation, no
    link following) and the directory is renamed into place, so a bundle is never seen half
    written. An existing bundle with byte-identical files is returned unchanged (idempotent);
    one with any differing, missing or extra file raises ``BoundaryError(CONFLICT)``. ``OSError``
    while writing raises ``BoundaryError(INTERNAL_ERROR)``.
    """
    files = bundle_files(built)
    parent.mkdir(parents=True, exist_ok=True)
    target = parent / built.witness_id
    if target.exists() or target.is_symlink():
        if not target.is_symlink() and target.is_dir() and _matches(target, files):
            return target
        raise BoundaryError(ErrorCode.CONFLICT, f"a different bundle already exists for {built.witness_id}")
    staging = parent / f".tmp-{secrets.token_hex(6)}"
    try:
        staging.mkdir()
        (staging / ARTIFACTS_DIR).mkdir()
        for rel, data in files.items():
            _write_exclusive(staging.joinpath(*rel.split("/")), data)
        try:
            os.rename(staging, target)
        except OSError:
            if target.is_dir() and not target.is_symlink() and _matches(target, files):
                return target  # written concurrently with identical content
            raise BoundaryError(
                ErrorCode.CONFLICT, f"a different bundle already exists for {built.witness_id}"
            ) from None
    except OSError as exc:
        raise BoundaryError(ErrorCode.INTERNAL_ERROR, "the witness bundle could not be written") from exc
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
    return target


def _read_regular(path: Path, cap: int, what: str) -> bytes:
    """Bytes of the regular, non-link file ``path`` (at most ``cap``); refuses anything else."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        _incomplete(f"{what} is missing")
    except OSError:
        _incomplete(f"{what} cannot be read")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _incomplete(f"{what} is not a regular file")
    if info.st_size > cap:
        raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"{what} is larger than {cap} bytes")
    try:
        descriptor = os.open(path, os.O_RDONLY | _O_BINARY | _O_NOFOLLOW)
    except OSError:
        _incomplete(f"{what} cannot be read")
    chunks: list[bytes] = []
    total = 0
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            _incomplete(f"{what} is not a regular file")
        while True:
            chunk = os.read(descriptor, min(_READ_CHUNK, cap + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"{what} is larger than {cap} bytes")
            chunks.append(chunk)
    finally:
        os.close(descriptor)
    return b"".join(chunks)


_REPARSE_POINT: Final = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT (junctions, symlinks) on Windows


def _check_artifacts_dir(directory: Path) -> None:
    """Refuse an ``artifacts`` entry that is a link, a junction or anything but a plain directory."""
    location = directory / ARTIFACTS_DIR
    try:
        info = os.lstat(location)
    except FileNotFoundError:
        _incomplete("the witness bundle has no artifacts directory")
    except OSError:
        _incomplete("the witness artifacts directory cannot be read")
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISDIR(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & _REPARSE_POINT
    ):
        _incomplete("the witness artifacts directory is a link or not a directory")
    real_dir = os.path.realpath(directory)
    if os.path.commonpath([os.path.realpath(location), real_dir]) != real_dir:
        _incomplete("the witness artifacts directory is outside the bundle")


def _reject_constant(_value: str) -> NoReturn:
    raise ValueError("non-finite number")


def _reject_float(_value: str) -> NoReturn:
    raise ValueError("float")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _parse(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
        data = json.loads(
            text, object_pairs_hook=_unique_pairs, parse_float=_reject_float, parse_constant=_reject_constant
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        _incomplete("witness.json is not valid canonical-compatible JSON")
    if not isinstance(data, dict):
        _incomplete("witness.json is not a JSON object")
    integrity = data.get("integrity")
    if not isinstance(integrity, dict) or not is_digest(integrity.get("content_digest")):
        _incomplete("witness.json has no integrity digest")
    return data


def _witness_path(path: Path) -> tuple[Path, Path]:
    """(bundle directory, witness.json path) for a directory or a ``witness.json`` path."""
    try:
        info = os.lstat(path)
    except OSError:
        _incomplete("the witness bundle is missing")
    if stat.S_ISDIR(info.st_mode):
        return path, path / WITNESS_FILE
    return path.parent, path


def load_bundle(path: Path) -> LoadedBundle:
    """Load and verify an untrusted witness bundle (a bundle directory or its ``witness.json``).

    Checks, in order: ``witness.json`` is a regular non-link file of at most ``MAX_WITNESS_BYTES``
    (``INPUT_TOO_LARGE`` above); it parses as strict JSON (UTF-8, no duplicate keys, no floats or
    non-finite numbers); its ``integrity.content_digest`` equals the canonical digest of the record
    without the integrity block; its ``witness_id`` equals the content-derived ID; it validates as
    BoundaryWitness v1; every ``artifact`` evidence reference names a regular file
    ``artifacts/<hex>`` within the size caps whose sha256 matches. Every failure raises
    ``BoundaryError(EVIDENCE_INCOMPLETE)`` naming the failed digest (or ``INPUT_TOO_LARGE``);
    error details never contain file contents. Unlisted files are ignored and never read.
    """
    directory, witness_file = _witness_path(path)
    raw = _read_regular(witness_file, MAX_WITNESS_BYTES, "witness.json")
    data = _parse(raw)
    claimed = data["integrity"]["content_digest"]
    try:
        actual = integrity_digest(data)
    except (TypeError, ValueError):
        _incomplete(f"witness integrity check failed: expected {claimed}, content is not canonicalizable")
    if actual != claimed:
        _incomplete(f"witness integrity check failed: expected {claimed}, computed {actual}")
    claimed_id = data.get("witness_id")
    try:
        derived = derive_content_id("wit", data, "witness_id")
    except (TypeError, ValueError):
        _incomplete("witness ID check failed: content is not canonicalizable")
    if claimed_id != derived:
        shown = claimed_id if isinstance(claimed_id, str) and len(claimed_id) <= 32 else "(malformed)"
        _incomplete(f"witness ID check failed: {shown} is not the content-derived ID {derived}")
    try:
        witness = Witness.model_validate(data)
    except (ValidationError, ValueError, TypeError):
        _incomplete("witness.json does not validate against BoundaryWitness v1")
    refs = sorted({r.digest for r in witness.evidence_refs if r.kind == ARTIFACT_REF_KIND})
    if len(refs) > MAX_ARTIFACTS:
        raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"a witness lists at most {MAX_ARTIFACTS} artifacts")
    artifacts: dict[str, bytes] = {}
    total = len(raw)
    if refs:
        _check_artifacts_dir(directory)
    for digest in refs:
        location = directory / ARTIFACTS_DIR / digest_hex(digest)
        try:
            info = os.lstat(location)
        except FileNotFoundError:
            _incomplete(f"witness artifact {digest} is missing")
        except OSError:
            _incomplete(f"witness artifact {digest} cannot be read")
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            _incomplete(f"witness artifact {digest} is not a regular file")
        if total + info.st_size > MAX_BUNDLE_BYTES:
            raise BoundaryError(
                ErrorCode.INPUT_TOO_LARGE, f"the witness bundle is larger than {MAX_BUNDLE_BYTES} bytes"
            )
        content = _read_regular(location, MAX_ARTIFACT_BYTES, f"witness artifact {digest}")
        total += len(content)
        if digest_bytes(content) != digest:
            _incomplete(f"witness artifact {digest} does not match its digest")
        artifacts[digest] = content
    return LoadedBundle(witness=witness, artifacts=artifacts, path=directory, json_bytes=raw)


__all__ = ["LoadedBundle", "bundle_files", "load_bundle", "write_bundle"]
