"""Credential and secret path patterns: never read for content, never copied into reports.

The list only prevents reading; it is not a secret scanner and reports nothing about what the
files contain. Matching is case-insensitive (``str.casefold``) on every path component, with
``/`` or ``\\`` as separators, so it holds on case-insensitive filesystems too.
"""

from __future__ import annotations

from typing import Final

DENIED_DIRECTORIES: Final = frozenset({".ssh", ".aws", ".gnupg", ".kube", ".boundary"})
"""A path is denied when any of its components is one of these directories."""
DENIED_NAMES: Final = frozenset({".netrc", ".pypirc", ".git-credentials", ".env", ".envrc"})
DENIED_PREFIXES: Final = ("id_rsa", "id_ed25519", ".env.")
DENIED_SUFFIXES: Final = (".pem", ".key", ".env")
DENIED_PAIRS: Final = ((".docker", "config.json"),)
"""(parent directory, file name) pairs that are denied together."""


def is_denylisted(rel_path: str) -> bool:
    """True when ``rel_path`` (relative, POSIX or Windows separators) matches a credential pattern.

    Patterns: any ``.ssh/``, ``.aws/``, ``.gnupg/``, ``.kube/`` or ``.boundary/`` component;
    ``.docker/config.json``; the names ``.netrc``, ``.pypirc``, ``.git-credentials``, ``.env``
    and ``.envrc``; names starting with ``id_rsa``, ``id_ed25519`` or ``.env.``; names ending in
    ``.pem``, ``.key`` or ``.env``.
    """
    parts = [part.casefold() for part in rel_path.replace(chr(0x5C), "/").split("/") if part not in ("", ".")]
    if not parts:
        return False
    if DENIED_DIRECTORIES.intersection(parts):
        return True
    name = parts[-1]
    if name in DENIED_NAMES or name.startswith(DENIED_PREFIXES) or name.endswith(DENIED_SUFFIXES):
        return True
    return any(len(parts) >= 2 and parts[-2] == parent and name == child for parent, child in DENIED_PAIRS)
