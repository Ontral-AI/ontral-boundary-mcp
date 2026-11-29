"""BM-13: Boundary Evidence Format v1 packets, reports, redaction, signatures and offline verification.

Public entry points (import from the submodules):

* :class:`~.service.EvidenceService` (``build``, ``verify``) over an
  :class:`~.source.EvidenceSource` such as :class:`~.source.StoreEvidenceSource`;
* :func:`~.build.assemble` (pure, deterministic packet assembly);
* :func:`~.render_md.render_markdown` and :func:`~.render_html.render_html` (pure);
* :func:`~.sign.sign` and :func:`~.sign.check_signature` (Ed25519, provenance and integrity only);
* :func:`~.verify.verify_packet_path` and :func:`~.verify.verify_witness_path` (offline, never raise);
* ``python -m ontral_boundary.evidence verify|keygen`` (:mod:`.__main__`), usable with no store.

This package module imports nothing, so importing a submodule stays cheap.
"""

__all__: list[str] = []
