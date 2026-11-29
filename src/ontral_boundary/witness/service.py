"""``WitnessService``: read access to stored witness bundles for resources and ``boundary witness show``.

Bundles live under one directory (``<state>/witnesses/<witness_id>/``, written by
:func:`.bundle.write_bundle`). Every read goes through :func:`.bundle.load_bundle`, so a bundle that
was modified on disk is reported ``EVIDENCE_INCOMPLETE`` instead of being served. Resources:

* ``boundary://witness/{witness_id}``: the canonical ``witness.json`` (``application/json``);
* ``boundary://witness/{witness_id}/markdown``: Markdown rendered from the verified record
  (``text/markdown``), never the stored ``witness.md`` (which the loader does not trust).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Final, Literal

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import WITNESS_ID_PATTERN

from .bundle import LoadedBundle, load_bundle
from .render_md import render_markdown

_URI_RE: Final = re.compile(r"^boundary://witness/(wit_[0-9a-f]{16})(/markdown)?$")
_ID_RE: Final = re.compile(WITNESS_ID_PATTERN)
MimeType = Literal["application/json", "text/markdown"]


class WitnessService:
    """Serves verified witness bundles stored under ``root``."""

    def __init__(self, root: Path) -> None:
        self._root = root

    def load(self, witness_id: str) -> LoadedBundle:
        """The verified bundle of ``witness_id``.

        Raises ``BoundaryError``: INVALID_ARGUMENT for a malformed ID, NOT_FOUND when no bundle exists,
        EVIDENCE_INCOMPLETE / INPUT_TOO_LARGE when the stored bundle fails its checks, and
        STORE_INTEGRITY_ERROR when the bundle's content belongs to another witness ID.
        """
        if _ID_RE.fullmatch(witness_id) is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "malformed wit_ identifier")
        path = self._root / witness_id
        if not path.is_dir():
            raise BoundaryError(ErrorCode.NOT_FOUND, "unknown witness")
        bundle = load_bundle(path)
        if bundle.witness_id != witness_id:
            raise BoundaryError(ErrorCode.STORE_INTEGRITY_ERROR, "a stored witness bundle is filed under another ID")
        return bundle

    def json_text(self, witness_id: str) -> str:
        """The canonical ``witness.json`` text of a verified bundle."""
        return self.load(witness_id).json_bytes.decode("utf-8")

    def markdown(self, witness_id: str) -> str:
        """Markdown rendered from the verified witness record."""
        return render_markdown(self.load(witness_id).witness)

    def resource(self, uri: str) -> tuple[MimeType, str]:
        """``(mime_type, text)`` for a ``boundary://witness/...`` URI (NOT_FOUND for any other URI)."""
        match = _URI_RE.fullmatch(uri)
        if match is None:
            raise BoundaryError(ErrorCode.NOT_FOUND, "not a witness resource")
        witness_id, markdown = match.group(1), match.group(2)
        if markdown:
            return "text/markdown", self.markdown(witness_id)
        return "application/json", self.json_text(witness_id)


__all__ = ["WitnessService"]
