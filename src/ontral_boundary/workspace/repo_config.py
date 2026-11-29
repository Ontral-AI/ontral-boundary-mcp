"""Repository configuration files are data, never authority.

A ``boundary.toml`` inside an environment cannot add roots, raise limits, enable models or
change anything else the user config controls. :func:`check_repository_config` only reports
the keys such a file tries to set (one ``config.repository_key_ignored`` WARNING each) so the
user can see the attempt; it never returns values and nothing in BM-01 applies them.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator, Mapping
from typing import Any, Final

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.records import UserConfig

from ._events import display, emit
from .readers import read_toml
from .safepath import SafePath

REPOSITORY_CONFIG_NAMES: Final = ("boundary.toml", ".boundary.toml")
AUTHORITY_KEYS: Final = frozenset(UserConfig.model_fields)
MAX_REPORTED_KEYS: Final = 200
_REASON: Final = "repository files cannot change approved roots or any user-config setting"


def _leaf_keys(table: Mapping[str, Any], prefix: str = "", depth: int = 0) -> Iterator[str]:
    for key, value in table.items():
        dotted = f"{prefix}{key}"
        if isinstance(value, Mapping) and value and depth < 8:
            yield from _leaf_keys(value, dotted + ".", depth + 1)
        else:
            yield dotted


def check_repository_config(env_root: SafePath) -> tuple[str, ...]:
    """Dotted names of every key that repository config files in ``env_root`` try to set.

    Each key is logged as a ``config.repository_key_ignored`` WARNING (file, key, whether it is
    an authority key, reason) and then ignored. A file that is not valid TOML is reported as
    the single key ``<unparsed>``. At most 200 keys are reported per file.
    """
    reported: list[str] = []
    for name in REPOSITORY_CONFIG_NAMES:
        try:
            config = env_root.join(name)
        except BoundaryError as error:
            if error.code is ErrorCode.NOT_FOUND:
                continue
            raise
        try:
            keys = list(_leaf_keys(read_toml(config)))[:MAX_REPORTED_KEYS]
        except BoundaryError as error:
            if error.code is not ErrorCode.INVALID_ARGUMENT:
                raise
            keys = ["<unparsed>"]
        for key in keys:
            emit(
                logging.WARNING,
                "config.repository_key_ignored",
                file=display(config.rel_path),
                key=display(key),
                authority=key.split(".", 1)[0] in AUTHORITY_KEYS,
                reason=_REASON,
            )
            reported.append(key)
    return tuple(reported)
