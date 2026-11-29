# 05 — Identity and canonicalization

Owner: BM-00 (rules), BM-02 (hashing implementation).

## Canonical JSON (`boundary-canonical-json-v1`)

1. Encoding UTF-8; strings normalized to Unicode NFC.
2. Object keys sorted by Unicode code point; no duplicate keys.
3. No insignificant whitespace.
4. Numbers: integers only, within the IEEE-754 safe range (±2^53−1); decimals (rewards, costs) are strings. Floats raise `TypeError`.
5. Arrays keep the documented order (sorted where the schema says "sorted").
6. `null` is written only where the schema allows it; absent optional fields are omitted.

Within this value space the output equals RFC 8785 (JCS) output. Digests are written `sha256:<64 hex>`.

## Environment identity

```text
files    = sorted [rel_path (POSIX separators, NFC), component_class, sha256, size]
manifest = canonical({"files": files, "adapter": name, "adapter_format_version": v})
environment_id = "env_" + sha256(manifest)[:16]
component_digest[class] = sha256(canonical([entries of that class]))
```

Excluded from identity: `.git/`, `.boundary/`, `__pycache__/`, and exclusions configured in user config. Repository files cannot add exclusions.

## Spec identity

`spec_id = "spec_" + sha256(canonical({"spec": parsed spec, "referenced_files": sorted [path, sha256]}))[:16]`. Approval records bind `spec_id`, requirement texts and the TASK_DEFINITION and INSTRUCTION digests; a change to any of them makes the approval inapplicable (STALE or new DRAFT).

## Content IDs for evidence

`witness_id`, `packet_id` and `diff_id` are the first 16 hex characters of the SHA-256 of the canonical object without its integrity block. Timestamps inside these objects come from the underlying audit records, not from build time, so rebuilding yields the same IDs.

## Handles

`aud_` and `fnd_` IDs are ULIDs (48-bit time, 80-bit cryptographically random part), minted with `secrets`.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
