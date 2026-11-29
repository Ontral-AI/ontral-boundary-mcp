"""BM-01: approved roots and the safe filesystem.

Every filesystem path another module uses comes from :meth:`SafePath.resolve`, every directory
listing from :func:`bounded_walk`, every untrusted file read from :mod:`.readers`, and every
sandbox build context from :class:`Snapshot`. Import from the submodules.
"""
