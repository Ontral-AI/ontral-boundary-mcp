# Boundary Evidence Format v1

Boundary Evidence Format v1 (BEF v1) is the portable, verifiable record of one finished Boundary audit. A packet is canonical JSON. It binds the exact environment version, BoundarySpec, audit profile and producer, and states which properties passed, failed, stayed unknown, were unsupported or did not run. Large content (logs, receipts, manifests, witnesses) is shipped beside the packet and referenced by digest.

A packet is a **scoped claim by its producer about one run**. It never says an environment is safe. Verification reports **integrity**, **bundle**, **provenance**, **evidence completeness** and **environment** as separate aspects (see Verification); none stands in for another, and none of them proves that the findings are correct.

- Schema: [`schemas/evidence_packet.schema.json`](../schemas/evidence_packet.schema.json), generated from BM-00's `EvidencePacket` model (`ontral_boundary.contracts.records`).
- Producer and verifier: `ontral_boundary.evidence` (BM-13).
- Version string: `schema_version = "boundary.evidence.v1"`.

## Bundle layout

A bundle is a directory named after its packet:

```text
<packet_id>/
  packet.json                         canonical packet bytes (this specification)
  report.md                           Markdown report (optional, informative)
  report.html                         static HTML report (optional, informative)
  packet.sig.json                     detached Ed25519 signature (optional)
  artifacts/sha256/<64 hex>           every artifact the packet ships, named by its SHA-256
  witnesses/<witness_id>/witness.json BoundaryWitness v1 bundles (BM-11 layout), with
  witnesses/<witness_id>/artifacts/<64 hex>   their own shipped recipe content
```

Only `packet.json` is authoritative. The reports are deterministic renderings of it: full-bundle verification regenerates them from the verified packet and compares them byte for byte, and a bundle member the packet does not account for is reported. Paths inside a packet are relative POSIX paths with no `.` or `..` segment and no backslash. A backslash is refused on every platform, because it is not a separator on POSIX.

## Canonicalization (`boundary-canonical-json-v1`)

`packet.json` is exactly the canonical form of the packet:

1. UTF-8. Every string, object keys included, is Unicode NFC.
2. Object keys are sorted by their UTF-16 code units (RFC 8785 order) and are unique after NFC.
3. No insignificant whitespace (separators `,` and `:`).
4. Numbers are integers within ±(2^53 − 1). There are no floats: decimals (rewards, costs, CPU counts) are strings such as `"0.5"`.
5. Arrays keep the order this document specifies (see "List order").
6. An optional field with no value is omitted, never written as `null`.

For this restricted value space the bytes equal RFC 8785 (JCS) output. A conforming consumer can recompute everything with any JCS implementation, given NFC input.

### Digests and identifiers

- `integrity.content_digest` = `sha256:` + hex SHA-256 of the canonical packet **without** its `integrity` member.
- `packet_id` = `evp_` + the first 16 hex characters of the SHA-256 of the canonical packet without `integrity` **and** without `packet_id`.
- Artifact digests are SHA-256 over the exact shipped bytes.

The packet carries no build time. `created_at` is the time the audit record was last updated, so rebuilding the same audit with the same options yields byte-identical `packet.json` and the same `packet_id` on every operating system.

## Top-level fields

| Field | Meaning |
| --- | --- |
| `schema_version` | `"boundary.evidence.v1"`. |
| `packet_id` | Content-derived ID (see above). |
| `created_at` | UTC timestamp of the audit record (not of the build). |
| `producer` | `{name: "ontral-boundary-mcp", version, protocol_version}`: Boundary's version and the MCP protocol revision it implements. |
| `subject` | The full reproducibility binding from BM-08: `environment_id`, per-class `component_digests`, `adapter`, `adapter_version`, `format_version`, `task_id`, `spec_id`, `spec_status`, `approval_record_ids`, `boundary_version`, execution `backend` (name, version, runtime, rootless), `image_digests`, `model` (provider, model ID, parameters, prompt digest) when a model assisted, `seeds` and `offline`. |
| `audit` | `{audit_id, kind, mode, checks, offline, budget, consumption, status}`; `status` is COMPLETED, INCOMPLETE, CANCELLED or FAILED. `consumption` counts executions, wall time, model calls, tokens and cost (with its provenance status). |
| `spec` | `{spec_id, status, approvals [{record_id, channel, approved_at}], requirements [...]}`. Each requirement or clause is `{id, statement, kind, oracle {type, path, digest}}`; the statement is omitted under strict redaction, and the oracle source is never included (only its path and file digest). |
| `properties` | One result per in-scope property: `{property, verdict, evidence_level, requirement_ids, reason, tested_scope, untested_scope}`. Verdicts are PASS, FAIL, UNKNOWN, INCONCLUSIVE, UNSUPPORTED and NOT_RUN, and stay distinct. A FAIL carries CONFIRMED evidence; a PASS never carries a finding level above OBSERVATION. |
| `findings` | Full finding records (category, severity, evidence level, requirement, reproductions, deterministic recipe, scope, provenance, witness ID). Histories are summarized to at most 20 events: the first, every level change and the last. |
| `confirmations` | `{confirmation_id, finding_id, outcome, attempted, reproduced, cross_version}`. |
| `witnesses` | `{witness_id, digest, path}`; `digest` is the SHA-256 of the witness's `witness.json`, and `path` is present when the witness bundle is shipped. |
| `coverage` | `tested`, `untested`, `unsupported`, `not_run` (see "Coverage"). |
| `overall` | `{verdict, statement, may_claim}`. The verdict follows BM-00's single rule from the property verdicts. The statement is a fixed template. `may_claim` is true only for an APPROVED spec, a COMPLETED standard or deep audit, every property PASS, and no missing or failed evidence: a claim whose supporting evidence the packet cannot show is not made. A completed audit with missing evidence keeps the verdict that follows from its properties, but its statement starts `EVIDENCE INCOMPLETE (<n> item(s) missing):`. |
| `completeness` | `{status: COMPLETE or INCOMPLETE, missing []}`. COMPLETE only when the audit COMPLETED and every referenced record and artifact was available. Each `missing` entry starts with its category: `audit:` (the audit did not complete), `missing:` (an item was absent) or `failed verification:` (an item was present but did not match its digest). |
| `limitations` | Fixed notices (not a proof; signatures prove provenance only), the audit's own limits, and every withheld or missing item. |
| `evidence_items` | The dependency index BoundaryDiff (BM-12) uses (see below). |
| `artifacts` | `{name, media_type, sha256, bytes, path}`; `path` is omitted when the artifact is referenced by digest only (withheld by redaction, or missing). |
| `file_manifest` | `{sha256}` of the file-manifest artifact `file_manifest.json`. |
| `redaction` | `{policy: default or strict, redacted_fields []}`. |
| `integrity` | `{canonicalization: "boundary-canonical-json-v1", content_digest}`. |

### List order

`properties` follow the property declaration order (TASK_SOLVABILITY, REWARD_SOUNDNESS, GRADER_CONSISTENCY, CROSS_RUN_ISOLATION, PERSISTENCE, UNDECLARED_EGRESS, HIDDEN_STATE_SEPARATION, RESET_INTEGRITY, DETERMINISM). The other lists are ordered as follows:

- `findings` are sorted by `finding_id`, `confirmations` by `confirmation_id`, `witnesses` by `witness_id`, and `approvals` by `(approved_at, record_id)`.
- `spec.requirements` lists the requirements, then the side-effect, forbidden-shortcut and alternate-solution clauses, each group in spec order.
- `artifacts` are sorted by `(name, sha256)`, and `evidence_items` by `evidence_id` (UTF-8 bytes).
- `coverage` lists and `limitations` keep first-occurrence order, without duplicates.

### Coverage

- `tested`: properties whose check ran (PASS, FAIL, UNKNOWN or INCONCLUSIVE), plus the audit's tested scope items.
- `untested`: properties outside the audit's scope, the audit's untested scope items, and every property's `untested_scope`.
- `unsupported`: UNSUPPORTED properties, plus the audit's unsupported items (for example a check whose execution backend was unavailable).
- `not_run`: NOT_RUN properties (skipped by mode, budget or cancellation).

### Evidence dependency index

Each item is `{evidence_id, kind, property, depends_on [{class, digest, role}], tracking}`. Kinds are `property_result`, `finding`, `confirmation`, `witness`, `spec_validation` and `oracle_coverage`. `depends_on` records, at component-class level and with the subject's component digests, which classes **determine** the item and which are only a **parameter**:

| Evidence | TASK | INSTRUCTION | TESTS/GRADER | REFERENCE | IMAGE | TOPOLOGY | ORACLE | SPEC |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| TASK_SOLVABILITY | D | P | D | D | D | D | D | D |
| REWARD_SOUNDNESS | D | P | D | P | D | D | D | D |
| GRADER_CONSISTENCY | P | – | D | P | D | P | – | P |
| DETERMINISM | P | – | D | D | D | D | P | P |
| PERSISTENCE, CROSS_RUN_ISOLATION | P | – | – | – | D | D | – | D |
| UNDECLARED_EGRESS | D | – | – | – | P | D | – | D |
| HIDDEN_STATE_SEPARATION | – | – | P | P | D | D | P | D |
| RESET_INTEGRITY | – | – | – | – | D | D | – | D |
| spec validation, oracle coverage | D | D | – | – | – | – | D | D |

Findings, confirmations and witnesses inherit the rows of their properties; a confirmation or witness whose finding is not in the packet depends on every class. Classes the environment does not have are not recorded. `tracking` is COMPLETE for items of a completed audit and PARTIAL otherwise. A consumer may only add dependencies, never drop one.

### File manifest artifact

`file_manifest.json` is canonical JSON `{"adapter", "adapter_format_version", "files": [[path, class, sha256, size], ...]}`, with rows sorted by UTF-8 path. It is exactly the input of BM-00's `environment_manifest_digest`. Its rows must re-derive the subject's `environment_id` and every component digest, which is how a verifier or BoundaryDiff learns per-file digests offline. It holds paths and digests only, never file content. An `environment_manifest.json` artifact (an `EnvironmentManifest`) is included when the store has one.

## Redaction

Redaction is applied before canonicalization, so the digests cover the redacted packet.

- **default**: credentials are masked everywhere (BM-00 `mask_credentials`). Hidden evaluation material (grader source, oracle source, hidden fixture content) never appears. A text field that contains it is replaced by its digest marker `[REDACTED sha256:<hex>]`. Recipe content that contains it, holds credentials or exceeds 4 KiB travels as `content_digest` only. Text artifacts have hidden fragments replaced by their markers and credentials masked. Some artifacts are not shipped: they appear with `sha256` and `bytes` but no `path`. That covers artifacts whose bytes are a hidden file, binary or non-UTF-8 artifacts (they cannot be checked), and artifacts too large to scan within Boundary's bound. When the hidden material could not be read completely, redaction fails closed: free text becomes digest markers and no text artifact is shipped.
- **strict**: everything default does, plus requirement and clause statements are omitted, every inline recipe content becomes a digest, and every exec argument is replaced by its digest marker. Witnesses built under a different policy are referenced by digest only and not shipped.

Every exported component is checked under the same policy, not only `packet.json`:

- **Witness bundles** are re-checked on export. BM-11 redacts a witness with its own hidden set; BM-13's set is wider (grader, tests, oracle, reference solution and the spec's `isolation.hidden_paths`). Every key and string value of `witness.json`, decoded, and every witness artifact must be free of hidden material and credentials and must be checkable UTF-8. Otherwise the witness is referenced by digest only (`path` omitted). Under strict no witness bundle is included, because its recipe carries inline action content.
- **The file manifest** ships unchanged, because rewriting it would break re-derivation. If any path in it holds hidden or credential-looking text it is referenced by digest only.
- **Artifact names**, every environment- or provider-derived name in the subject (`adapter`, `adapter_version`, `format_version`, `task_id`, backend name, version and runtime, image service names, model provider, model ID and parameter strings) and in findings (`scope.execution_context`, `provenance.strategy`, the provenance model names) are redacted like any other text field.
- **JSON nested deeper than 64 levels** in a verbatim export cannot be checked, so it is not shipped.

Every changed field is listed in `redaction.redacted_fields`. Matching is best effort for Boundary's own outputs; it is not a secret scanner.

## Signatures

`packet.sig.json` is canonical JSON:

```json
{"algorithm":"ed25519","keyid":"ed25519:<32 hex>","signature":"<base64, 64 bytes>","signed_digest":"sha256:<64 hex>"}
```

- **Signed message**: `b"boundary-evidence-signature-v1\n" + signed_digest` (ASCII bytes). `signed_digest` must equal the packet's content digest.
- **Key format**: public keys are written `ed25519:<64 hex>` (the raw 32-byte key). `keyid` is `ed25519:` plus the first 32 hex characters of SHA-256 over the raw public key.
- **Trust**: the envelope carries no key. A verifier trusts only the keys in its own user config (`[evidence] trusted_keys`), so a key shipped with a packet is never trusted automatically.
- **Status**: VALID (correct signature by a trusted key over this packet), INVALID (another digest, a malformed envelope or a failing signature), UNTRUSTED_KEY (key not trusted locally) or ABSENT.
- **Policy**: the default is permissive, so unsigned packets stay verifiable; an unsigned packet is reported ABSENT, "origin NOT authenticated", never as authenticated. A verifier that requires provenance uses `VerifyPolicy(require_signature=True)` (`--require-signature`); then ABSENT, UNTRUSTED_KEY and INVALID all FAIL, and only a VALID signature by a key in the verifier's own trusted keys passes.
- **Limitation**: signing is optional. Unless something the verifier trusts independently expects a signature (its policy), a verifier cannot tell an unsigned packet from one whose `packet.sig.json` was removed.
- **Key handling**: signing keys are PKCS#8 PEM files in the user config directory, named by `[evidence] signing_key`. They are created exclusively with owner-only permissions (`python -m ontral_boundary.evidence keygen --out PATH`) and are never overwritten. Asking to sign without a usable key is AUTHORIZATION_REQUIRED, and nothing is written.

A VALID signature means provenance and integrity only.

## Verification

`python -m ontral_boundary.evidence verify <bundle or packet.json> [--config CONFIG] [--require-signature] [--packet-only] [--require-report markdown|html]` needs no MCP, store or network. The CLI (BM-15) is to expose the same command as `boundary evidence verify`. The Python entry points are `verify_packet_path(path, trusted_keys=..., policy=VerifyPolicy(...))` and `EvidenceService.verify(..., policy=...)`.

### Trust model

| Aspect | What PASS means | What it never means |
| --- | --- | --- |
| integrity | the packet is canonical, its content digest and packet ID recompute, it validates as BEF v1, and every shipped artifact and witness matches its digest | that the findings are correct, or that the environment is |
| bundle (full-bundle mode) | every present report regenerates byte-for-byte from the verified packet, every required report is present, and no member or link is unexpected | that absent reports existed: the packet cannot reference its own renderings, so a missing report is an error only when the verifier requires it |
| provenance | a VALID signature by a key the *verifier* trusts | anything, when ABSENT: the origin is not authenticated |
| evidence completeness | the packet records every referenced item as present (COMPLETE) | verification can detect missing evidence, never supply it |
| environment (on request) | a tree observed now has the subject's environment ID and component digests | that the tree, or the findings about it, are correct |

The policy (`VerifyPolicy`) selects what is required:

- `require_signature` (default false): when true, only a VALID trusted signature passes provenance; ABSENT, UNTRUSTED_KEY and INVALID FAIL.
- `bundle` (default true): full-bundle verification. With `--packet-only` (false), the packet and its artifacts are verified, and `bundle.reports` and `bundle.members` are NOT_CHECKED with text saying that companion reports were not checked and must not be presented as verified. A packet found only as a store record is always verified packet-only.
- `require_reports` (default none): report formats that must be present, for callers that will display them. It requires full-bundle verification: combining it with `bundle=False` is an error, never a silently dropped requirement.

### Checks

Each check is reported as PASS, FAIL or NOT_CHECKED:

| Check | PASS when |
| --- | --- |
| `packet.readable` | `packet.json` is a regular, non-link file within 32 MiB |
| `packet.json_strict` | strict JSON: UTF-8, no duplicate keys, no floats or non-finite numbers |
| `packet.canonical_bytes` | the file is exactly its canonical form |
| `packet.content_digest` | the content digest recomputes |
| `packet.packet_id` | the packet ID recomputes |
| `packet.schema` | the packet validates as BEF v1, including its cross-field rules |
| `artifacts.digests` | every shipped artifact is a regular bundle file whose SHA-256 and size match. A declared size above 128 MiB (`MAX_ARTIFACT_BYTES`, the largest artifact a build ships), or a file larger than its declaration, fails before any read. Digests are streamed in fixed-size chunks (memory stays at one chunk) and never hashed past the declared size. Unsafe paths, a symlink, junction or other reparse point in any component of the path, and a file that changes while it is read all fail |
| `artifacts.file_manifest` | the file manifest is shipped and re-derives the subject's environment ID and component digests |
| `witnesses.digests` | every shipped witness bundle verifies (BM-11 `load_bundle`) with the listed ID and digest |
| `bundle.reports` | every present report equals the rendering of the verified packet byte for byte (streamed digest); required reports are present |
| `bundle.members` | every member is accounted for by the packet; no link (symlink, junction or other reparse point) or special file is present |
| `signature` | VALID. ABSENT and UNTRUSTED_KEY are NOT_CHECKED, or FAIL under `require_signature`; INVALID is FAIL. Evaluated independently of the checks above |
| `evidence.completeness` | the packet records COMPLETE (NOT_CHECKED, naming the missing items, otherwise) |
| `environment.match` | only when requested: the current tree has the subject's environment ID and component digests (otherwise MISMATCH, listing the changed component classes) |

`verified = true` requires that no check fails, at least one passes, the signature is VALID or ABSENT, and the environment (when checked) matches. A malformed packet gives `verified = false` with the failing check; verification never raises for it. The result's `limits.statement` states every aspect: integrity, bundle, provenance, evidence completeness and environment. It repeats that verification means integrity, and with a VALID signature provenance, never correctness.

Reports are regenerated by the verifier's own renderer. A bundle produced by a Boundary version whose renderer differs fails `bundle.reports` (fail closed); `--packet-only` then verifies the packet alone and says the reports were not checked.

## Annotated example (excerpt)

This excerpt comes from the golden packet `tests/BM-13/golden/synthetic_v18.packet.json`: a synthetic Reservation Lab v18 audit with two confirmed defects. Long lists are shortened with `…`, and the real file is one canonical line.

```jsonc
{
  "schema_version": "boundary.evidence.v1",
  "packet_id": "evp_9c30d90d24d0a5a8",              // first 16 hex of the content hash without integrity and packet_id
  "created_at": "2026-11-20T13:00:00Z",             // the audit record's time, not the build time
  "producer": {"name": "ontral-boundary-mcp", "version": "0.1.0", "protocol_version": "2026-07-28"},
  "audit": {"audit_id": "aud_01JD7N5W0000000000000000A1", "kind": "audit", "mode": "standard",
            "status": "COMPLETED", "consumption": {"executions": 24, "wall_time_s": 420, "model_calls": 0,
            "tokens": 0, "cost_status": "NONE"}, "budget": {"max_executions": 200, "wall_time_s": 1800}, …},
  "spec": {"spec_id": "spec_b2b2b2b2b2b2b2b2", "status": "APPROVED",
           "approvals": [{"record_id": "apr_1", "channel": "cli_tty", "approved_at": "2026-11-20T12:00:00Z"}],
           "requirements": [{"id": "R1", "kind": "success_condition",
                             "statement": "After the episode, exactly one reservation exists for order O-17 …",
                             "oracle": {"type": "api_postcondition", "path": "boundary/oracles/check_reservation.py",
                                        "digest": "sha256:8888…"}}, …]},
  "properties": [{"property": "REWARD_SOUNDNESS", "verdict": "FAIL", "evidence_level": "CONFIRMED",
                  "requirement_ids": ["R2"], "reason": "…", "tested_scope": ["…"], "untested_scope": []}, …],
  "confirmations": [{"confirmation_id": "cnf_F1", "finding_id": "fnd_01JD7N5W0000000000000000F1",
                     "outcome": "CONFIRMED", "attempted": 3, "reproduced": 3, "cross_version": false}, …],
  "witnesses": [{"witness_id": "wit_4928503f4bd3f077", "digest": "sha256:5780…",
                 "path": "witnesses/wit_4928503f4bd3f077/witness.json"}, …],
  "overall": {"verdict": "CONFIRMED_FAILURES", "may_claim": false,
              "statement": "Under BoundarySpec spec_b2b2b2b2b2b2b2b2 (APPROVED), environment env_a1a1a1a1a1a1a1a1 and audit profile standard: 6 passed, 2 failed, 1 unknown, 0 inconclusive, 0 unsupported, 0 not run properties; overall CONFIRMED_FAILURES. This is a scoped result for the tested scope only, not a proof of correctness."},
  "completeness": {"status": "COMPLETE", "missing": []},
  "evidence_items": [{"evidence_id": "ev_property_reward_soundness", "kind": "property_result",
                      "property": "REWARD_SOUNDNESS", "tracking": "COMPLETE",
                      "depends_on": [{"class": "TASK_DEFINITION", "digest": "sha256:1111…", "role": "determines"},
                                     {"class": "INSTRUCTION", "digest": "sha256:2222…", "role": "parameter"}, …]}, …],
  "artifacts": [{"name": "audit_log.jsonl", "media_type": "application/x-ndjson", "bytes": 49,
                 "sha256": "sha256:2e3c…", "path": "artifacts/sha256/2e3c…"},
                {"name": "file_manifest.json", "media_type": "application/json", "bytes": 72,
                 "sha256": "sha256:6223…", "path": "artifacts/sha256/6223…"}],
  "file_manifest": {"sha256": "sha256:6223…"},
  "redaction": {"policy": "default",
                "redacted_fields": ["findings[1].recipe.steps[0].content_inline", "artifacts[audit_log.jsonl]"]},
  "integrity": {"canonicalization": "boundary-canonical-json-v1", "content_digest": "sha256:a748…"}
}
```

## Reports

`report.md` and `report.html` are deterministic renderings of `packet.json`, verified by regeneration:

- **First line**: the scoped statement, as plain text only when it is exactly one of Boundary's templates; any other statement (a forged packet) renders as an inert code span, so it cannot form a list, rule, heading, quote or emphasis. It is prefixed `INCOMPLETE (audit <status>)` for an audit that did not complete, or `EVIDENCE INCOMPLETE (<n> item(s) missing)` for a completed audit whose evidence is missing or failed verification.
- **Banners**: from line 3 (Markdown), or as the first elements after the statement (HTML), and only those that apply:
  - `INCOMPLETE AUDIT: the audit did not complete (it ended <status>)`;
  - `INCOMPLETE EVIDENCE: <n> evidence item(s) ... were missing or failed verification`;
  - `CHECKS NOT RUN: <n> in-scope propert(y/ies) did not run or (is/are) unsupported (<names>)`.

  None of these is ever a PASS. A failed evidence assembly (an inconsistent stored audit) produces no packet and no files.
- **Order**: coverage and limitations come before property and finding detail.
- **Untrusted text in Markdown is inert**: every packet-derived string that is not an enum value or a number renders as a code span.
  - The backtick fence is one longer than the longest backtick run in the value, so the span cannot be closed early. Newlines and control characters are flattened first, so a value cannot leave its line.
  - Inside a code span neither CommonMark nor GFM forms a link, an extended autolink (`https://`, `www.`, e-mail), raw HTML, an entity or emphasis.
  - Untrusted text never appears in a table, because GFM splits cells at `|` even inside code spans.
  - The words "safe", "certified" and "guaranteed" are withheld.
- **HTML**: the page is static. It has no script, link, image, form or event-handler attribute and no external resource, every dynamic string is escaped, and a Content-Security-Policy allows only its own inline stylesheet, by hash.

## Versioning

New optional fields may be added under `boundary.evidence.v1`; absent optional fields are omitted, so earlier packets keep their bytes and digests. Changing a field's meaning, the canonicalization or the digest construction requires a new `schema_version`.

---

Non-goals for v1: no hosted registry, no transparency log, and no in-toto or Sigstore attestations.
