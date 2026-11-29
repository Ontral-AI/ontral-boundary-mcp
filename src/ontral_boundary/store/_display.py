"""Display masking for paths, names and IDs the store shows, logs or puts into errors (Phase D S5).

A file name can be credential-shaped (a token pasted into a name, an access key ID used as a
directory). The store keeps every path **exact** wherever it is identity: manifests, components,
the stat cache, CAS references and records, so no content-ID algorithm, record schema or the
database schema changes. Only the *rendered* copy is masked: reports' ``to_json``, log events,
error details and identity warnings. The **full** text is masked with BM-00 ``mask_credentials``
first; any clipping happens afterwards, so a cut can never leave part of a token behind.
"""

from __future__ import annotations

from ontral_boundary.contracts.redaction import mask_credentials


def masked(text: str) -> str:
    """``text`` with every credential-like substring replaced by ``[REDACTED]`` (full text, no clip)."""
    return mask_credentials(text).text


def masked_all(values: tuple[str, ...]) -> list[str]:
    """:func:`masked` applied to each value, order kept (for report lists)."""
    return [masked(value) for value in values]
