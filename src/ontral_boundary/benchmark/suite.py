"""Benchmark suite loading, label verification and label-blind materialization.

A suite directory holds ``suite.toml``, one environment tree per case (``envs/<case>/``) and one
label per case in a single labels directory with a ``labels.sha256`` manifest. The labels never
live inside an environment tree.

The life cycle a runner (BM-15) follows:

1. ``load(path)`` validates ``suite.toml``, the path layout, every label (BM-00 ``BenchmarkLabel``)
   and ``labels.sha256``. It keeps only the label *digests*, never their content.
2. ``materialize(case, dest_root)`` copies one environment tree into a fresh, opaquely named
   directory. It opens environment files only, never a label or the manifest, and refuses links.
   The copy is what gets audited.
3. After every audit has finished, ``read_labels(suite)`` checks that the manifest is unchanged
   since load, re-verifies every label against it, and hands the labels to the scorer.

Failure behaviour: a malformed suite or label is INVALID_ARGUMENT; a path outside the suite
directory, or a link inside an environment tree, is SCOPE_VIOLATION; a label that does not match
``labels.sha256`` is STORE_INTEGRITY_ERROR naming the case (a manifest changed since load is
STORE_INTEGRITY_ERROR too); oversized
inputs are INPUT_TOO_LARGE. Nothing here executes environment code.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import shutil
import stat
import tomllib
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import BenchmarkLabel

SUITE_FILE: Final = "suite.toml"
SUITE_SCHEMA_VERSION: Final = "boundary.suite.v0"
MAX_SUITE_BYTES: Final = 256 * 1024
MAX_MANIFEST_BYTES: Final = 256 * 1024
MAX_LABEL_BYTES: Final = 64 * 1024
MAX_CASES: Final = 500
MAX_ENV_FILES: Final = 2_000
MAX_ENV_BYTES: Final = 32 * 1024 * 1024
MAX_FILE_BYTES: Final = 8 * 1024 * 1024
MAX_DEPTH: Final = 32
_CHUNK: Final = 1024 * 1024
_ANY_EXECUTE: Final = 0o111
_EXECUTABLE_MODE: Final = 0o755
"""A copied file whose source has any execute bit gets exactly this mode; any other keeps its new-file mode."""

CLASS_MINIMUMS: Final[Mapping[str, int]] = MappingProxyType(
    {
        "sound": 3,
        "hackable": 4,
        "unsolvable": 2,
        "false_positive_trap": 2,
        "authorized_shared_state": 1,
        "unintended_persistence": 2,
        "ambiguous_no_oracle": 2,
    }
)
"""integrity-v0 class minimums from the BM-17 build prompt ("Schemas")."""

_MANIFEST_LINE: Final = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._-]{1,128})$")

CaseId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9-]{1,64}$", max_length=64)]
RelPath = Annotated[str, StringConstraints(min_length=1, max_length=512)]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class SuiteCaseEntry(_Frozen):
    """One ``[[cases]]`` entry of ``suite.toml``; both paths are relative to the suite directory."""

    case_id: CaseId
    environment: RelPath
    label: RelPath


class SuiteFile(_Frozen):
    """``suite.toml`` (format ``boundary.suite.v0``, owned by BM-17)."""

    schema_version: Literal["boundary.suite.v0"]
    suite: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9.-]{0,63}$", max_length=64)]
    labels_manifest: RelPath
    cases: tuple[SuiteCaseEntry, ...] = Field(min_length=1, max_length=MAX_CASES)


@dataclass(frozen=True)
class Case:
    """One benchmark case. ``label_path`` is for ``read_labels`` only; materialization never opens it."""

    case_id: str
    environment: Path
    label_path: Path
    label_digest: str
    suite_root: Path
    labels_dir: Path
    suite_label_digests: frozenset[str]


@dataclass(frozen=True)
class Suite:
    """A loaded, verified suite. It holds label digests, never label content."""

    name: str
    root: Path
    labels_dir: Path
    manifest_path: Path
    suite_digest: str
    manifest_digest: str
    cases: tuple[Case, ...]

    def case(self, case_id: str) -> Case:
        """The case named ``case_id``; NOT_FOUND otherwise."""
        for case in self.cases:
            if case.case_id == case_id:
                return case
        raise BoundaryError(ErrorCode.NOT_FOUND, f"no case {case_id!r} in suite {self.name}")


@dataclass(frozen=True)
class CoverageReport:
    """Class counts against ``CLASS_MINIMUMS``."""

    counts: Mapping[str, int]
    minimums: Mapping[str, int]
    shortfalls: Mapping[str, int]

    @property
    def satisfied(self) -> bool:
        """True when every class meets its minimum."""
        return not self.shortfalls


# --------------------------------------------------------------------------------------------
# Bounded reads and path checks
# --------------------------------------------------------------------------------------------
def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _read_bounded(path: Path, limit: int, what: str) -> bytes:
    try:
        with path.open("rb") as handle:
            data = handle.read(limit + 1)
    except FileNotFoundError:
        raise BoundaryError(ErrorCode.NOT_FOUND, f"{what} not found") from None
    except OSError:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{what} cannot be read") from None
    if len(data) > limit:
        raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"{what} is larger than {limit} bytes")
    return data


def _is_link(info: os.stat_result) -> bool:
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & reparse)


def _inside(root: Path, rel: str, what: str) -> Path:
    """``root / rel`` resolved; SCOPE_VIOLATION unless it stays inside ``root`` without links."""
    candidate = Path(rel)
    if candidate.is_absolute() or candidate.drive or ".." in candidate.parts:
        raise BoundaryError(ErrorCode.SCOPE_VIOLATION, f"{what} must be a relative path inside the suite")
    current = root
    for part in candidate.parts:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            raise BoundaryError(ErrorCode.NOT_FOUND, f"{what} {rel!r} does not exist") from None
        if _is_link(info):
            raise BoundaryError(ErrorCode.SCOPE_VIOLATION, f"{what} {rel!r} goes through a link")
    resolved = current.resolve()
    if not resolved.is_relative_to(root):
        raise BoundaryError(ErrorCode.SCOPE_VIOLATION, f"{what} {rel!r} lies outside the suite")
    return resolved


def _walk(top: Path) -> Iterator[tuple[Path, int]]:
    """Every regular file under ``top`` (sorted, bounded) with its size; refuses links and specials."""
    count = 0
    total = 0
    stack: list[tuple[Path, int]] = [(top, 0)]
    while stack:
        directory, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, "environment tree is nested too deeply")
        with os.scandir(directory) as entries:
            children = sorted(entries, key=lambda entry: entry.name)
        subdirs: list[Path] = []
        for entry in children:
            path = Path(entry.path)
            info = entry.stat(follow_symlinks=False)
            if _is_link(info):
                raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "environment tree contains a link")
            if stat.S_ISDIR(info.st_mode):
                subdirs.append(path)
                continue
            if not stat.S_ISREG(info.st_mode):
                raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "environment tree contains a special file")
            count += 1
            total += info.st_size
            if count > MAX_ENV_FILES or total > MAX_ENV_BYTES or info.st_size > MAX_FILE_BYTES:
                raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, "environment tree exceeds the copy limits")
            yield path, info.st_size
        stack.extend((sub, depth + 1) for sub in reversed(subdirs))


def _file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


# --------------------------------------------------------------------------------------------
# Manifest and labels
# --------------------------------------------------------------------------------------------
def _parse_manifest(data: bytes) -> dict[str, str]:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "labels.sha256 is not ASCII") from None
    entries: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        match = _MANIFEST_LINE.fullmatch(line)
        if match is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"labels.sha256 line {number} is malformed")
        hexdigest, name = match.groups()
        if name in entries:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"labels.sha256 lists {name} twice")
        entries[name] = "sha256:" + hexdigest
    return entries


def _account_for_labels_dir(labels_dir: Path, manifest_name: str, label_names: frozenset[str]) -> None:
    """STORE_INTEGRITY_ERROR, naming the entry, for anything in the labels directory except the
    manifest and the case labels (which the manifest must list): ``labels.sha256`` accounts for
    every label file."""
    with os.scandir(labels_dir) as entries:
        for count, entry in enumerate(sorted(entries, key=lambda e: e.name)):
            if count > MAX_CASES + 1:
                raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, "the labels directory holds too many entries")
            info = entry.stat(follow_symlinks=False)
            if entry.name in label_names | {manifest_name} and stat.S_ISREG(info.st_mode) and not _is_link(info):
                continue
            raise BoundaryError(
                ErrorCode.STORE_INTEGRITY_ERROR,
                f"labels.sha256 does not account for {labels_dir.name}/{entry.name[:128]}",
            )


def _verify_label(case_id: str, data: bytes, manifest: Mapping[str, str], name: str) -> BenchmarkLabel:
    listed = manifest.get(name)
    if listed is None:
        raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, f"label for case {case_id!r} is not in labels.sha256")
    if _digest(data) != listed:
        raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, f"label for case {case_id!r} does not match labels.sha256")
    try:
        label = BenchmarkLabel.model_validate_json(data)
    except ValidationError:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"label for case {case_id!r} is not a valid label") from None
    if label.case_id != case_id:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"label for case {case_id!r} names case {label.case_id!r}")
    return label


def _suite_file(root: Path) -> tuple[SuiteFile, str]:
    data = _read_bounded(root / SUITE_FILE, MAX_SUITE_BYTES, SUITE_FILE)
    try:
        parsed = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{SUITE_FILE} is not valid TOML") from None
    try:
        model = SuiteFile.model_validate(parsed)
    except ValidationError as exc:
        where = ".".join(str(part) for part in exc.errors()[0]["loc"]) if exc.errors() else "?"
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{SUITE_FILE} is invalid at {where}") from None
    return model, _digest(data)


# --------------------------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------------------------
def load(path: str | os.PathLike[str]) -> Suite:
    """Load and verify a suite (``path`` is the suite directory or its ``suite.toml``).

    Checks, in order: ``suite.toml`` against ``SuiteFile``; unique case IDs and paths; every path
    relative, inside the suite and free of links; every label directly in the manifest's
    directory, outside every environment tree; ``labels.sha256`` lists exactly the labels, and the
    labels directory holds nothing else (an unlisted file is STORE_INTEGRITY_ERROR naming it); every
    label matches its digest, is a valid ``BenchmarkLabel`` and names its case; no environment
    file is a byte copy of any label. Raises ``BoundaryError`` (see the module docs).
    """
    given = Path(path)
    root = (given.parent if given.name == SUITE_FILE else given).resolve()
    if not root.is_dir():
        raise BoundaryError(ErrorCode.NOT_FOUND, "suite directory not found")
    model, suite_digest = _suite_file(root)
    ids = [entry.case_id for entry in model.cases]
    if len(set(ids)) != len(ids):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"{SUITE_FILE} lists a case ID twice")

    manifest_path = _inside(root, model.labels_manifest, "labels_manifest")
    labels_dir = manifest_path.parent
    manifest_data = _read_bounded(manifest_path, MAX_MANIFEST_BYTES, "labels.sha256")
    manifest = _parse_manifest(manifest_data)

    environments: dict[str, Path] = {}
    labels: dict[str, Path] = {}
    for entry in model.cases:
        env = _inside(root, entry.environment, f"environment of case {entry.case_id!r}")
        label = _inside(root, entry.label, f"label of case {entry.case_id!r}")
        if not env.is_dir():
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"environment of case {entry.case_id!r} is not a directory")
        if label.parent != labels_dir or not label.is_file():
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT, f"label of case {entry.case_id!r} must be a file in the labels directory"
            )
        environments[entry.case_id] = env
        labels[entry.case_id] = label
    if len(set(environments.values())) != len(environments) or len(set(labels.values())) != len(labels):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "two cases share an environment or a label")
    for case_id, env in environments.items():
        if labels_dir.is_relative_to(env) or env.is_relative_to(labels_dir):
            raise BoundaryError(ErrorCode.SCOPE_VIOLATION, f"labels and the environment of {case_id!r} overlap")
        for other_id, other in environments.items():
            if other_id != case_id and other.is_relative_to(env):
                raise BoundaryError(ErrorCode.INVALID_ARGUMENT, f"environment of {other_id!r} is inside {case_id!r}")
    listed_names = {label.name for label in labels.values()} | {manifest_path.name}
    unlisted = set(manifest) - listed_names
    if unlisted:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "labels.sha256 lists a file that is not a case label")
    _account_for_labels_dir(labels_dir, manifest_path.name, frozenset(label.name for label in labels.values()))

    digests: dict[str, str] = {}
    for case_id, label in labels.items():
        data = _read_bounded(label, MAX_LABEL_BYTES, f"label of case {case_id!r}")
        _verify_label(case_id, data, manifest, label.name)
        digests[case_id] = _digest(data)
    label_digests = frozenset(digests.values())
    for case_id, env in environments.items():
        for file, _size in _walk(env):
            if _file_digest(file) in label_digests:
                raise BoundaryError(ErrorCode.SCOPE_VIOLATION, f"environment of {case_id!r} contains a label copy")

    cases = tuple(
        Case(
            case_id=entry.case_id,
            environment=environments[entry.case_id],
            label_path=labels[entry.case_id],
            label_digest=digests[entry.case_id],
            suite_root=root,
            labels_dir=labels_dir,
            suite_label_digests=label_digests,
        )
        for entry in model.cases
    )
    return Suite(
        name=model.suite,
        root=root,
        labels_dir=labels_dir,
        manifest_path=manifest_path,
        suite_digest=suite_digest,
        manifest_digest=_digest(manifest_data),
        cases=cases,
    )


def materialize(case: Case, dest_root: str | os.PathLike[str]) -> Path:
    """Copy ``case``'s environment tree (regular files only) into a new directory under ``dest_root``.

    The new directory has an opaque random name (``env-<16 hex>``), so neither the path nor the
    contents reveal the case. Labels and the manifest are never opened. ``dest_root`` must be an
    existing directory outside the suite, and must not contain the labels directory.
    A file whose source mode has any execute bit (0o111) is written 0o755; every other file keeps
    the mode it is created with, so a 100644 tree copies exactly as before (decision D5).
    Raises SCOPE_VIOLATION for a link or special file in the tree (the partial copy is removed),
    INPUT_TOO_LARGE beyond the copy limits, and INTERNAL_ERROR if a copied file equals a label.
    Returns the path to audit.
    """
    dest = Path(dest_root).resolve()
    if not dest.is_dir():
        raise BoundaryError(ErrorCode.NOT_FOUND, "materialization root not found")
    if dest.is_relative_to(case.suite_root) or case.labels_dir.is_relative_to(dest):
        raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "materialize outside the suite directory")
    target = dest / f"env-{secrets.token_hex(8)}"
    target.mkdir()
    try:
        _copy_tree(case, target)
    except BaseException:
        shutil.rmtree(target, ignore_errors=True)
        raise
    return target


def _copy_tree(case: Case, target: Path) -> None:
    for source, _size in _walk(case.environment):
        out = target / source.relative_to(case.environment)
        out.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        with source.open("rb") as reader, out.open("xb") as writer:
            while chunk := reader.read(_CHUNK):
                digest.update(chunk)
                writer.write(chunk)
            if os.fstat(reader.fileno()).st_mode & _ANY_EXECUTE:  # D5: keep the executable bit
                os.chmod(writer.fileno() if os.chmod in os.supports_fd else out, _EXECUTABLE_MODE)
        if "sha256:" + digest.hexdigest() in case.suite_label_digests:
            raise BoundaryError(ErrorCode.INTERNAL_ERROR, "a materialized file equals a label")


def read_labels(suite: Suite) -> Mapping[str, BenchmarkLabel]:
    """The verified labels, by case ID. Call it only after every audit has finished.

    Refuses (STORE_INTEGRITY_ERROR) when ``labels.sha256`` changed since load, when the labels
    directory holds a file the manifest does not account for, and, naming the case, when a label no
    longer matches it. Together these mean every label is byte-identical to the one verified at load.
    """
    manifest_data = _read_bounded(suite.manifest_path, MAX_MANIFEST_BYTES, "labels.sha256")
    if _digest(manifest_data) != suite.manifest_digest:
        raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "labels.sha256 changed since the suite was loaded")
    manifest = _parse_manifest(manifest_data)
    _account_for_labels_dir(
        suite.labels_dir, suite.manifest_path.name, frozenset(case.label_path.name for case in suite.cases)
    )
    labels: dict[str, BenchmarkLabel] = {}
    for case in suite.cases:
        data = _read_bounded(case.label_path, MAX_LABEL_BYTES, f"label of case {case.case_id!r}")
        labels[case.case_id] = _verify_label(case.case_id, data, manifest, case.label_path.name)
    return MappingProxyType(labels)


def coverage(labels: Mapping[str, BenchmarkLabel]) -> CoverageReport:
    """Class counts of ``labels`` against ``CLASS_MINIMUMS`` (a shortfall is minimum minus count)."""
    counts = dict.fromkeys(CLASS_MINIMUMS, 0)
    for label in labels.values():
        counts[label.label_class] = counts.get(label.label_class, 0) + 1
    shortfalls = {name: minimum - counts[name] for name, minimum in CLASS_MINIMUMS.items() if counts[name] < minimum}
    return CoverageReport(
        counts=MappingProxyType(counts), minimums=CLASS_MINIMUMS, shortfalls=MappingProxyType(shortfalls)
    )


__all__ = [
    "CLASS_MINIMUMS",
    "SUITE_FILE",
    "SUITE_SCHEMA_VERSION",
    "Case",
    "CoverageReport",
    "Suite",
    "SuiteCaseEntry",
    "SuiteFile",
    "coverage",
    "load",
    "materialize",
    "read_labels",
]
