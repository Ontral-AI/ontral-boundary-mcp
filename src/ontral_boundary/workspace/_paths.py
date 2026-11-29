"""Low-level path helpers shared by the scope, resolver, walker, readers and snapshots.

Containment is decided on real paths (``os.path.realpath``), compared exactly after
``normpath``; only a Windows drive letter is upper-cased. On Windows ``realpath`` already
returns the on-disk case and expands 8.3 short names and junctions, so an exact comparison
denies when in doubt instead of approving a path that merely differs in case.
"""

from __future__ import annotations

import os
from typing import Final

IS_WINDOWS: Final = os.name == "nt"


def canonical(path: str) -> str:
    """``normpath`` of ``path`` with a Windows drive letter upper-cased."""
    normalized = os.path.normpath(path)
    if IS_WINDOWS and len(normalized) >= 2 and normalized[1] == ":":
        normalized = normalized[0].upper() + normalized[1:]
    return normalized


def is_within(path: str, root: str) -> bool:
    """True when the real path ``path`` is ``root`` or lies below it (both already real)."""
    child, parent = canonical(path), canonical(root)
    if child == parent:
        return True
    prefix = parent if parent.endswith(os.sep) else parent + os.sep
    return child.startswith(prefix)


def real(path: str, *, strict: bool = False) -> str:
    """``os.path.realpath`` followed by :func:`canonical`; raises ``OSError`` like realpath."""
    return canonical(os.path.realpath(path, strict=strict))


def is_filesystem_root(path: str) -> bool:
    """True for ``/``, a drive root such as ``C:\\`` or a UNC share root."""
    normalized = canonical(path)
    return os.path.dirname(normalized) == normalized
