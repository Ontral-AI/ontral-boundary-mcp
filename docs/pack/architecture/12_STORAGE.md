# 12 — Storage

Implementation: BM-02. Principle: local, inspectable state that untrusted repository content cannot contaminate.

## Layout

```text
<root>/.boundary/            (or --state-dir; created 0700; added to .gitignore)
  boundary.db                SQLite (WAL): environments, components, specs, approvals, audits,
                             runs, receipts, findings, finding_events, witnesses, packets, diffs,
                             artifacts, idempotency_keys, handles, stat_cache, nonces, schema_migrations
  objects/sha256/ab/<hex>    content-addressed artifacts (logs, receipts, transcripts, manifests)
  evidence/<packet_id>/      evidence bundles
  witnesses/<witness_id>/    witness bundles
  logs/<audit_id>.jsonl      audit timelines
  tmp/<run_id>/              snapshots and copy-out staging (removed after use)

<user config dir>/ontral-boundary/
  config.toml                user configuration (authority)
  store.key                  MAC key (0600 or user-only ACL)
  signing/                   optional Ed25519 keys
```

## Integrity against planted or edited records

Every row stores the canonical record JSON and an HMAC-SHA256 over it, keyed by `store.key`, which lives outside every approved root and every state directory. A `.boundary/` directory committed to a repository by someone else is therefore inert: its records fail verification and surface as STORE_INTEGRITY_ERROR (STORE-PLANT-001). Terminal audit records and finding events are append-only.

## Environment identity

Per-file SHA-256 of every classified file (excluding `.git/`, `.boundary/`, caches, and exclusions from user config only), component digests per class, and `environment_id` from the canonical manifest. A stat cache keyed by path, size, modification time and file ID avoids re-reading unchanged files during inspection; evidence binding always uses a full re-hash (ID-CACHE-001).

## Not used

No database server, no queue, no object storage service, no replication. Concurrency between a CLI process and an MCP server process uses SQLite WAL with bounded busy timeouts. Encryption at rest is out of scope for v0.1; users can place the state directory on an encrypted volume.

## Retention

`boundary gc --older-than DAYS` removes expired logs and unreferenced run artifacts; evidence packets, witnesses and everything they reference are kept (RETENTION-001).

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
