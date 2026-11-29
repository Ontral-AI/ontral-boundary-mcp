"""Container path identity shared by BM-10 and BM-11 (OCR-BM11-11, BM-00 correction 3d).

BM-10's ``conformance.locations`` defined these first; BM-11 needs the same identity for
arch 09's paths, so they live here and keep BM-10's semantics exactly. BM-10 and BM-11 switch to
this module in their own passes.

Paths come from specs, compose files and task files, so they are untrusted text: only absolute,
bounded POSIX paths without control characters, backslashes or ``..`` components are usable.
"""

from __future__ import annotations

import posixpath
import re
from typing import Final

MAX_PATH_CHARS: Final = 1024
"""The longest usable path, in characters."""
_CONTROL_RE: Final = re.compile(r"[\x00-\x1f\x7f]")


def clean_path(path: str) -> str | None:
    """``path`` as a normalized absolute POSIX path, or ``None`` when it is unusable."""
    if not path or len(path) > MAX_PATH_CHARS or _CONTROL_RE.search(path) or "\\" in path:
        return None
    if not path.startswith("/"):
        return None
    if any(part == ".." for part in path.split("/")):
        return None
    normalized = posixpath.normpath(path)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return normalized


def within(path: str, prefix: str) -> bool:
    """True when ``path`` equals ``prefix`` or lies below it (component-wise)."""
    if prefix == "/":
        return True
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


__all__ = ["MAX_PATH_CHARS", "clean_path", "within"]
