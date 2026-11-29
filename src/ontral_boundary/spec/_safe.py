"""Credential-shaped repository text on BM-03's outward surfaces (Phase D A3 and A7).

Requirement and clause IDs, service names and other spec values are repository text, and the ID
grammar admits credential-shaped strings (an AWS-access-key-ID-shaped requirement ID, a
GitHub-token-shaped clause ID). Their identity is unchanged: binding digests, records, lookups and
the approval request a human reviews use the exact values. What leaves BM-03 as an error field,
an error detail, a log event or a listed ID in a status or validation result never carries such a
value raw: an ID is **counted, never listed**, and free text is masked with BM-00
``mask_credentials`` on the full text before any clip.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Final

from ontral_boundary.contracts.redaction import REDACTED, mask_credentials

MAX_SHOWN: Final = 200


def credential_like(text: str) -> bool:
    """True when BM-00 ``mask_credentials`` would change ``text``."""
    return mask_credentials(text).text != text


def masked(text: str, limit: int = MAX_SHOWN) -> str:
    """``text`` credential-masked in full, then clipped to ``limit`` characters."""
    shown = mask_credentials(text).text
    return shown if len(shown) <= limit else shown[: limit - 3] + "..."


def listable(ids: Iterable[str]) -> tuple[tuple[str, ...], int]:
    """The IDs that may be listed, in order, and how many credential-like ones were withheld."""
    shown: list[str] = []
    withheld = 0
    for item_id in ids:
        if credential_like(item_id):
            withheld += 1
        else:
            shown.append(item_id)
    return tuple(shown), withheld


def ids_for_log(ids: Iterable[str]) -> str:
    """A comma-separated ID list for a log event; each credential-like ID becomes ``[REDACTED]``."""
    return ",".join(REDACTED if credential_like(item_id) else item_id for item_id in ids)


def withheld_note(count: int) -> str:
    """`` (N credential-like ID(s) not listed)`` or the empty string."""
    return f" ({count} credential-like ID(s) not listed)" if count else ""
