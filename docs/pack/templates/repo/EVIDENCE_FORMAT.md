# Boundary Evidence Format v1

> Draft for `docs/EVIDENCE_FORMAT.md` (owned by BM-13). Schema: `schemas/evidence_packet.schema.json`.

A packet records one audit of one environment version: what was tested, under which spec and profile, what passed, failed and remains unknown, and how to reproduce every confirmed finding.

## Bundle

```text
evp_<id>/packet.json        canonical JSON
evp_<id>/report.md          human-readable, scoped statement first
evp_<id>/report.html        static HTML, no scripts, no external resources
evp_<id>/packet.sig.json    optional Ed25519 detached signature
evp_<id>/artifacts/sha256/  referenced artifacts (logs, receipts, witnesses, file manifest)
```

## Canonicalization and integrity

UTF-8 with NFC strings, sorted object keys, no insignificant whitespace, integers only (decimals as strings). `integrity.content_digest` is SHA-256 over the canonical packet without the `integrity` member. Within this value space the encoding equals RFC 8785 output.

## Signatures

Optional Ed25519 signatures over `content_digest`. A valid signature proves who produced the packet and that it was not modified. **It does not prove the findings are correct.**

## Verify

```bash
boundary evidence verify packet.json --check-environment
```

Checks schema, digests, artifacts, signature status against your trusted keys, and optionally whether your current environment tree still matches the packet's subject.

## Stability

`schema_version = "boundary.evidence.v1"`. Additive optional fields bump the minor version of the schema document; any other change creates `boundary.evidence.v2` with a migration note.
