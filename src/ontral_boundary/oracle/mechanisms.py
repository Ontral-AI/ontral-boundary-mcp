"""Oracle mechanisms: Boundary-side byte comparison and the executable staging conventions.

``reference_output`` is evaluated entirely inside Boundary: the collected bytes of each expected
output are normalized as declared (``none``, ``strip_trailing_whitespace``, ``json_canonical``) and
their sha256 is compared with the ``expects`` digest. Nothing is executed, imported or evaluated;
the bytes are data.

Executable mechanisms (``command``, ``state_invariant``, ``api_postcondition``,
``held_out_assertions``) run only through the sandbox backend in the verification phase (see
:mod:`.service`). This module fixes where their files are staged and the argument vector.
"""

from __future__ import annotations

import hashlib
import posixpath
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final, Literal

from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.enums import IndependentOutcome, OracleType
from ontral_boundary.contracts.ports import CollectedFile, CollectedFiles
from ontral_boundary.contracts.records import OracleSpec

from .protocol import MalformedJsonError, load_bounded_json

ORACLE_ROOT: Final = "/boundary/oracle"
DEFAULT_TIMEOUT_S: Final = 60
MAX_REFERENCE_BYTES: Final = 16 * 1024 * 1024
EXECUTABLE_TYPES: Final = frozenset(
    {OracleType.COMMAND, OracleType.STATE_INVARIANT, OracleType.API_POSTCONDITION, OracleType.HELD_OUT_ASSERTIONS}
)
Normalization = Literal["none", "strip_trailing_whitespace", "json_canonical"]


class NormalizationError(ValueError):
    """The collected bytes cannot be normalized as declared (the outcome is then UNKNOWN)."""


def normalize(data: bytes, normalization: Normalization | None) -> bytes:
    """Apply the declared normalization to collected bytes.

    * ``none`` (or absent): the bytes unchanged.
    * ``strip_trailing_whitespace``: CRLF/CR become LF, spaces and tabs at the end of every line are
      removed, then trailing newlines at the end of the data.
    * ``json_canonical``: strict JSON (UTF-8, no duplicate keys, no NaN, bounded) re-serialized as
      BM-00 canonical JSON (RFC 8785 within its value space; floats are refused).

    Raises :class:`NormalizationError` when the bytes do not admit the normalization.
    """
    if normalization in (None, "none"):
        return data
    if normalization == "strip_trailing_whitespace":
        lines = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n")
        return b"\n".join(line.rstrip(b" \t") for line in lines).rstrip(b"\n")
    if normalization == "json_canonical":
        try:
            value = load_bounded_json(data, MAX_REFERENCE_BYTES)
            return canonical_json(value)
        except MalformedJsonError as exc:
            raise NormalizationError(f"not strict JSON ({exc})") from None
        except (TypeError, ValueError) as exc:
            raise NormalizationError(f"not canonicalizable ({type(exc).__name__})") from None
    raise NormalizationError("unknown normalization")


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _intact(file: CollectedFile) -> bool:
    """The collected file is complete and its bytes match the backend's recorded sha256."""
    recorded = file.sha256 if file.sha256.startswith("sha256:") else "sha256:" + file.sha256
    return file.size == len(file.data) and recorded.lower() == _sha256(file.data)


@dataclass(frozen=True, slots=True)
class MechanismResult:
    """Outcome of a Boundary-side mechanism; ``details`` is canonical JSON to store by digest."""

    outcome: IndependentOutcome
    reason: str
    details: bytes


def compare_reference_output(oracle: OracleSpec, collected: CollectedFiles) -> MechanismResult:
    """Compare collected outputs with the ``expects`` digests after normalization (no execution).

    SATISFIED when every expected output matches; VIOLATED when any collected, intact output
    differs; otherwise UNKNOWN (an output was not collected, was truncated, failed its integrity
    check, could not be normalized, or nothing was expected).
    """
    rows: list[dict[str, str]] = []
    violated = unknown = 0
    for expected in oracle.expects:
        file = collected.get(expected.output_path)
        row = {"output_path": expected.output_path, "expected": expected.digest}
        if file is None:
            unknown += 1
            row["result"] = "not collected" + (" (collection partial)" if collected.truncated else "")
        elif not _intact(file):
            unknown += 1
            row["result"] = "truncated or integrity mismatch"
        else:
            try:
                observed = _sha256(normalize(file.data, oracle.normalization))
            except NormalizationError as exc:
                unknown += 1
                row["result"] = f"normalization failed: {exc}"
            else:
                row["observed"] = observed
                matched = observed == expected.digest.lower()
                violated += 0 if matched else 1
                row["result"] = "match" if matched else "mismatch"
        rows.append(row)
    details = canonical_json({"mechanism": "reference_output", "normalization": oracle.normalization, "outputs": rows})
    if not rows:
        return MechanismResult(IndependentOutcome.UNKNOWN, "reference_output declares no expected outputs", details)
    if violated:
        return MechanismResult(
            IndependentOutcome.VIOLATED, f"{violated} of {len(rows)} output(s) differ from the reference", details
        )
    if unknown:
        return MechanismResult(
            IndependentOutcome.UNKNOWN, f"{unknown} of {len(rows)} output(s) could not be compared", details
        )
    return MechanismResult(IndependentOutcome.SATISFIED, f"all {len(rows)} output(s) match the reference", details)


def snapshot_relative(path: str) -> str | None:
    """``path`` as a normalized POSIX path relative to the environment root, or ``None`` if unsafe.

    Absolute paths, drive letters, ``..`` escapes and empty paths are refused.
    """
    text = path.replace("\\", "/").strip()
    if not text or text.startswith("/") or (len(text) > 1 and text[1] == ":"):
        return None
    normal = posixpath.normpath(text)
    if normal in (".", "..") or normal.startswith("../"):
        return None
    return normal


def staging_path(requirement_id: str, oracle_path: str) -> str:
    """Container path of a staged oracle file: ``/boundary/oracle/<requirement>/<basename>``."""
    relative = snapshot_relative(oracle_path) or "oracle"
    return f"{ORACLE_ROOT}/{requirement_id}/{posixpath.basename(relative)}"


INTERPRETERS: Final = {".sh": "sh", ".py": "python3"}
"""Copy-in keeps only the owner-execute bit of the snapshot file, so scripts run through an interpreter."""


def oracle_argv(staged: str) -> list[str]:
    """The argument vector for a staged oracle: ``sh <file>`` for ``.sh``, ``python3 <file>`` for
    ``.py``, else the file itself. Never a shell string: the staged path is one argv element."""
    interpreter = INTERPRETERS.get(posixpath.splitext(staged)[1].lower())
    return [interpreter, staged] if interpreter is not None else [staged]


def reuses_grader(oracle: OracleSpec, grader_paths: Iterable[str], reward_paths: Iterable[str]) -> str | None:
    """Why ``oracle`` reuses the grader (its result or its files), or ``None``.

    An executable oracle whose path is a grader entry or lies under a grader directory, or a
    reference output that compares a reward file, is not independent of the grader.
    """
    if oracle.type in EXECUTABLE_TYPES and oracle.path:
        relative = snapshot_relative(oracle.path)
        if relative is not None:
            key = relative.casefold()
            for grader in grader_paths:
                g = (snapshot_relative(grader) or grader).casefold()
                if key == g or key.startswith(g.rstrip("/") + "/"):
                    return f"oracle reuses grader: {relative} is the grader's {grader}"
    if oracle.type is OracleType.REFERENCE_OUTPUT:
        rewards = {p.casefold() for p in reward_paths}
        for expected in oracle.expects:
            path = expected.output_path.casefold()
            if path in rewards or any(path.startswith(posixpath.dirname(r) + "/") for r in rewards):
                return f"oracle reuses grader: {expected.output_path} is the grader's reward output"
    return None


__all__ = [
    "DEFAULT_TIMEOUT_S",
    "EXECUTABLE_TYPES",
    "MAX_REFERENCE_BYTES",
    "ORACLE_ROOT",
    "MechanismResult",
    "Normalization",
    "NormalizationError",
    "compare_reference_output",
    "normalize",
    "oracle_argv",
    "reuses_grader",
    "snapshot_relative",
    "staging_path",
]
