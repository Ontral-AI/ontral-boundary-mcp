"""BM-02: the local store, environment identity and record integrity.

``Store.open(state_dir, key_provider, approved_roots=...)`` (in :mod:`.store`) opens the ``.boundary/`` state
directory: an SQLite database whose every row carries an HMAC-SHA256 over its canonical
bytes (:mod:`.mac`, :mod:`.db`), a content-addressed object store (:mod:`.cas`), per-audit
JSONL logs and a snapshot area. :mod:`.identity` hashes environment trees, :mod:`.handles`
and :mod:`.idempotency` bind handles and idempotency keys to principals, :mod:`.recovery`
sweeps audits whose owner process died and :mod:`.retention` collects garbage. Import from
the submodules; this package module imports nothing.
"""

__all__: list[str] = []
