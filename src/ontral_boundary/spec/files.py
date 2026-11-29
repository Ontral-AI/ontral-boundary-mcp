"""The ``SpecFiles`` port: bounded, scope-checked access to the spec and the files it references.

BM-03 depends only on BM-00 and BM-02, so it never opens environment files itself. The
composition root (BM-15) implements this port on BM-01's ``SafePath`` and bounded readers,
which resolve every path inside the approved roots; the BM-03 tests do the same through BM-01's
public API. Paths are relative to the environment root, exactly as written in the spec.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class SpecFiles(Protocol):
    """Read access to one environment tree inside the approved roots.

    Every method raises ``BoundaryError``: SCOPE_VIOLATION when the path escapes the approved
    roots (``..``, absolute paths elsewhere, links out of the root), NOT_FOUND when it does not
    exist, INPUT_TOO_LARGE past ``max_bytes``, and INVALID_ARGUMENT for a non-regular file.
    """

    def read(self, rel_path: str, max_bytes: int) -> bytes:
        """The file's bytes, never more than ``max_bytes`` (INPUT_TOO_LARGE otherwise)."""
        ...

    def digest(self, rel_path: str) -> str:
        """``sha256:<hex>`` of the file's bytes, streamed and bounded."""
        ...

    def exists(self, rel_path: str) -> bool:
        """Whether the path exists inside the scope (SCOPE_VIOLATION if it escapes)."""
        ...
