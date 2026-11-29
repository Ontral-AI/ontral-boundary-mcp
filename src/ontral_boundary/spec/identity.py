"""``spec_id``: canonical spec content plus the digest of every referenced file.

Referenced files are the requirement oracles, forbidden-shortcut probes, alternate solutions
and the isolation state probe. Each is digested through the :class:`~.files.SpecFiles` port
(BM-01 underneath), so any byte change in any of them gives a new ``spec_id`` and therefore a
spec that is DRAFT until a human approves it again. A missing file is bound with the all-zero
digest :data:`MISSING_DIGEST` (the spec is then INVALID and cannot be approved); a path that
escapes the approved roots raises SCOPE_VIOLATION from the port and is never digested.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Literal

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import derive_spec_id
from ontral_boundary.contracts.records import BoundarySpec

from .files import SpecFiles

MISSING_DIGEST: Final = "sha256:" + "0" * 64
ReferenceRole = Literal["oracle", "probe", "alternate_solution", "state_probe"]


@dataclass(frozen=True, slots=True)
class Reference:
    """A file the spec points to: where in the spec, why, and the path as written."""

    location: str
    role: ReferenceRole
    path: str


@dataclass(frozen=True, slots=True)
class ReferencedFile:
    """A reference with the digest it was bound with (``MISSING_DIGEST`` when absent)."""

    reference: Reference
    digest: str

    @property
    def missing(self) -> bool:
        return self.digest == MISSING_DIGEST


def references(spec: BoundarySpec) -> tuple[Reference, ...]:
    """Every file reference in the spec, in spec order."""
    found: list[Reference] = []
    for index, requirement in enumerate(spec.requirements):
        if requirement.oracle is not None and requirement.oracle.path:
            found.append(Reference(f"requirements[{index}].oracle.path", "oracle", requirement.oracle.path))
    for index, shortcut in enumerate(spec.forbidden_shortcuts):
        if shortcut.probe:
            found.append(Reference(f"forbidden_shortcuts[{index}].probe", "probe", shortcut.probe))
    for index, alternate in enumerate(spec.alternate_solutions):
        found.append(Reference(f"alternate_solutions[{index}].path", "alternate_solution", alternate.path))
    if spec.isolation is not None and spec.isolation.state_probe:
        found.append(Reference("isolation.state_probe", "state_probe", spec.isolation.state_probe))
    return tuple(found)


def digest_references(spec: BoundarySpec, files: SpecFiles) -> tuple[ReferencedFile, ...]:
    """Digest every referenced file through ``files``.

    NOT_FOUND becomes :data:`MISSING_DIGEST`; SCOPE_VIOLATION and every other error propagate,
    so an escaping path is never silently bound.
    """
    bound: list[ReferencedFile] = []
    cache: dict[str, str] = {}
    for reference in references(spec):
        if reference.path not in cache:
            try:
                cache[reference.path] = files.digest(reference.path)
            except BoundaryError as exc:
                if exc.code is not ErrorCode.NOT_FOUND:
                    raise
                cache[reference.path] = MISSING_DIGEST
        bound.append(ReferencedFile(reference, cache[reference.path]))
    return tuple(bound)


def compute_spec_id(spec: BoundarySpec, referenced: tuple[ReferencedFile, ...]) -> str:
    """``spec_`` + 16 hex over the canonical spec and the (path, digest) of each referenced file."""
    by_path: Mapping[str, str] = {item.reference.path: item.digest for item in referenced}
    return derive_spec_id(spec.model_dump(mode="json"), sorted(by_path.items()))
