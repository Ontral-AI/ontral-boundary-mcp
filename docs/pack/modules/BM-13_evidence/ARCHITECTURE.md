# BM-13 — Boundary Evidence Format v1, reports and verification

**Module architecture · Ontral Boundary MCP · Layer: Evidence · First release: v0.1.0 · V4 lineage: OB4-32 (evidence packets and attestations, simplified to a portable file format)**

## Mission

Turn a finished audit into a portable, verifiable artifact that works without MCP, without Boundary's store and without trusting the producer's word: Boundary Evidence Format v1. A packet is canonical JSON with content digests, full version provenance, the BoundarySpec and approval status, property results, findings with evidence levels, confirmations and witness references, explicit tested, untested, unsupported and not-run coverage, the evidence dependency index used by BoundaryDiff, and references to large artifacts instead of embedding them. Render Markdown and static HTML reports from it, apply redaction, optionally sign it, and verify packets and witnesses offline.

## User value

The packet is the thing an engineer attaches to a pull request, a vendor ships with an environment, or a reviewer diffs against next week's version. A precise public format may matter more than the server: it lets other tools consume Boundary results, and lets anyone check that a report was not edited after the fact. Signatures say who produced it and that it is intact; the report says, in its first line, that it is not a proof of correctness.

## Owned paths

Exclusive repository paths (CI's ownership check rejects edits outside them):

- `src/ontral_boundary/evidence/`
- `tests/BM-13/`
- `docs/modules/BM-13.md`
- `docs/EVIDENCE_FORMAT.md`

Planned files (responsibilities, not a request for empty stubs):

| Planned path | Responsibility |
| --- | --- |
| src/ontral_boundary/evidence/model.py | BEF v1 records mirroring `schemas/evidence_packet.schema.json`. |
| src/ontral_boundary/evidence/build.py | Packet assembly from audit, spec, findings, confirmations, witnesses, receipts and manifests; completeness computation; deterministic `packet_id`. |
| src/ontral_boundary/evidence/bundle.py | Bundle layout on disk (`packet.json`, `report.md`, `report.html`, `artifacts/sha256/<hex>`, optional `packet.sig.json`). |
| src/ontral_boundary/evidence/redact.py | Redaction policies `default` and `strict` applied with BM-00 primitives; redaction manifest. |
| src/ontral_boundary/evidence/render_md.py | Markdown report: scoped statement first, property table, findings, witnesses, limitations, untested scope, reproducibility binding. |
| src/ontral_boundary/evidence/render_html.py | Static HTML report: no JavaScript, no external resources, all untrusted strings escaped. |
| src/ontral_boundary/evidence/sign.py | Optional Ed25519 detached signatures over the content digest; key management in the user config directory; trusted-key list. |
| src/ontral_boundary/evidence/verify.py | Offline verification: schema, canonical digest, artifact digests, signature status, optional environment match. |
| docs/EVIDENCE_FORMAT.md | Public specification of BEF v1 with canonicalization rules and an annotated example. |
| tests/BM-13/ | Packet, determinism, redaction, rendering, signing and verification tests. |

## Forbidden paths

- Every path owned by another module in `orchestration/dag.json`; request an owner change instead of editing it.
- `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `schemas/` and `src/ontral_boundary/contracts/` (owned by BM-00).
- `src/ontral_boundary/app/` (the composition root, owned by BM-15); production code outside BM-15 never imports another module's private implementation.
- Another module's tests, fixtures, golden files or coverage thresholds, even to make an integration pass.
- Any change that makes Boundary execute environment, grader or candidate code inside the trusted server process.

## Dependencies

| Dependency | Why it is needed |
| --- | --- |
| [BM-02](../BM-02_store/ARCHITECTURE.md) — Local store, identity and record integrity | Reads MAC-verified audit, finding, receipt and manifest records; stores packets and artifacts in the CAS. |
| [BM-08](../BM-08_audit_engine/ARCHITECTURE.md) — Audit engine: plans, modes, budgets, lifecycle and verdicts | Uses the persisted audit result (properties, overall verdict, limits, consumption, subject). |
| [BM-11](../BM-11_confirmation_witness/ARCHITECTURE.md) — Fresh-state confirmation and BoundaryWitness | Includes confirmation records and witness bundles by reference. |

A hard dependency means this module is dispatched only after the listed modules are merged to the integration branch with their acceptance cases green. Consumers use contracts from BM-00 and injected implementations; they never reach into a dependency's private modules.

## Consumers

This module provides `EvidenceService` (Boundary Evidence Format v1, reports, redaction, verification, signatures). Modules with a hard dependency on it: [BM-15](../BM-15_api_cli_composition/ARCHITECTURE.md).

- BM-12 consumes packets (file manifest artifact and `evidence_items[].depends_on`) for offline diffs.
- BM-14 exposes `boundary_evidence`, `boundary_verify` and the `boundary://evidence/...` resources; BM-15 exposes `boundary evidence build|show|verify`.

## API and interfaces

| Interface | Shape | Semantics |
| --- | --- | --- |
| `EvidenceService.build(audit_id, formats, redaction, output_dir, sign, ctx) -> EvidenceBuildResult` | method | Deterministic for identical inputs and options; writes inside the store or an approved-root output directory. |
| `EvidenceService.verify(packet_path or packet_id or witness_path, check_environment, ctx) -> VerifyResult` | method | Checks listed individually with PASS, FAIL or NOT_CHECKED; never re-executes anything. |
| `render_markdown(packet) -> str` / `render_html(packet) -> str` | functions | Pure; first line is the scoped statement. |
| `sign(content_digest, key) -> SignatureEnvelope` / `check_signature(envelope, trusted_keys)` | functions | VALID, INVALID, ABSENT or UNTRUSTED_KEY. |

## Schemas

Boundary Evidence Format v1 (`schemas/evidence_packet.schema.json`): `schema_version = "boundary.evidence.v1"`, `packet_id`, `created_at`, `producer {name, version, protocol_version}`, `subject` (full binding from BM-08), `audit {audit_id, kind, mode, checks, offline, budget, consumption, status}`, `spec {spec_id, status, approvals [{record_id, channel, approved_at}], requirements [{id, statement or redacted, kind, oracle {type, digest} or null}]}`, `properties [{property, verdict, evidence_level, requirement_ids, reason, tested_scope, untested_scope}]`, `findings [...]` (full finding records with histories summarized), `confirmations [...]`, `witnesses [{witness_id, digest, path}]`, `coverage {tested [], untested [], unsupported [], not_run []}`, `overall {verdict, statement, may_claim}`, `limitations []`, `evidence_items [{evidence_id, kind, property, depends_on [{class, digest, role}], tracking}]`, `artifacts [{name, media_type, sha256, bytes, path or null}]`, `file_manifest {artifact sha256}`, `redaction {policy, redacted_fields []}`, `integrity {canonicalization: "boundary-canonical-json-v1", content_digest}`. Canonicalization: sorted keys, UTF-8 NFC strings, no insignificant whitespace, integers only (decimals as strings), arrays in documented order; compatible with RFC 8785 for this restricted value space. `content_digest` covers the canonical packet without `integrity`. Signatures live in `packet.sig.json` (`{algorithm: "ed25519", keyid, signed_digest, signature}`).

## State

Packet: BUILT (immutable). Completeness is a field: COMPLETE when the audit COMPLETED and every referenced artifact is present; otherwise INCOMPLETE with `missing []`. Verification results are not persisted as packet state.

## Invariants

- Packets of INCOMPLETE, CANCELLED or FAILED audits are labeled INCOMPLETE at the top of every rendering and their overall verdict is INCOMPLETE.
- Reports never state that an environment is safe; the first line is the scoped statement, and the limitations and untested scope always appear.
- Signatures are described everywhere as provenance and integrity only; `verified = true` means integrity checks passed, not that findings are correct.
- Large artifacts (logs, transcripts, file manifests) are referenced by digest and included as files, never inlined beyond 4 KiB.
- Default redaction excludes secrets, grader source, oracle source and hidden fixture content; `strict` additionally excludes requirement text and all inline action content.
- Byte-identical inputs and options produce byte-identical packets and the same `packet_id` (timestamps derive from the audit record, not the build time).

## Trust assumptions

- Packets received from others are untrusted until verified; even verified packets are claims by their producer about their run.
- Trusted signing keys come only from user config; a key embedded in a packet is never trusted automatically.

## Failure behavior

| Failure | Required behavior |
| --- | --- |
| Audit still RUNNING | EVIDENCE_INCOMPLETE with next action `boundary_status`; offer an explicitly labeled interim packet only with `--allow-incomplete` on the CLI. |
| Artifact missing from CAS | Packet INCOMPLETE listing missing digests. |
| Output directory outside roots | SCOPE_VIOLATION. |
| Signing key absent | `sign = true` fails with AUTHORIZATION_REQUIRED and the `boundary evidence keygen`-style guidance documented in user config; unsigned packet still buildable. |
| Verification of a malformed packet | `verified = false` with the failing check; no exception escapes. |

## Implementation steps

1. Model and deterministic assembly; completeness.
2. Bundle layout and artifact export.
3. Redaction policies.
4. Markdown and HTML renderers with golden files.
5. Verification (schema, digests, artifacts, environment match).
6. Optional signing and signature checks.
7. `docs/EVIDENCE_FORMAT.md`.

## Performance

Packet build is proportional to record count; typical audits build in well under a second excluding artifact copying. Verification streams artifact hashes.

## Observability

Log `evidence.built` (packet ID, completeness, artifact bytes, redaction policy) and `evidence.verified` (result per check).

## Security

Defends against report tampering (digests, optional signatures), secret and hidden-answer leakage (redaction), HTML injection (escaping, no scripts, no remote resources) and overclaiming (fixed statement templates, INCOMPLETE banners). Uses Ed25519 from the `cryptography` package already required by the MCP SDK's dependency set; declared explicitly in `pyproject.toml`.

## Non-goals

- No hosted evidence registry, no transparency log in v0.1, no in-toto or Sigstore attestations yet (candidates after v0.2 based on demand).

## Testing strategy

Golden packets and reports for Reservation Lab audits; property tests for determinism; tamper matrix (packet field, artifact byte, signature byte, swapped artifact); renderer escaping tests with hostile strings.

Acceptance cases with evidence profiles and gate bindings are in [ACCEPTANCE.md](ACCEPTANCE.md).

## Acceptance summary

| Case | Scenario | Polarity | Evidence profile | Gates |
| --- | --- | --- | --- | --- |
| MCP-TOOL-EVIDENCE-001 | Evidence build returns a concise, schema-valid result | POSITIVE | `FIXTURE` | EVIDENCE_READY |
| EVIDENCE-CANON-001 | Packets are canonical and deterministic | POSITIVE | `FIXTURE` | EVIDENCE_READY |
| EVIDENCE-TAMPER-001 | Any edit to a packet or artifact fails verification | NEGATIVE | `FIXTURE` | EVIDENCE_READY |
| MCP-TOOL-VERIFY-001 | Verification reports each check and optional environment match | POSITIVE | `FIXTURE` | EVIDENCE_READY |
| EVIDENCE-SIGN-001 | Signatures verify and are described as provenance only | POSITIVE | `FIXTURE` | EVIDENCE_READY |
| EVIDENCE-SIGN-002 | Untrusted or invalid signatures are reported as such | NEGATIVE | `FIXTURE` | EVIDENCE_READY |
| EVIDENCE-INCOMPLETE-001 | Incomplete audits produce clearly incomplete packets | NEGATIVE | `FIXTURE` | EVIDENCE_READY |
| EVIDENCE-REDACT-001 | Redaction keeps secrets and hidden material out | NEGATIVE | `FIXTURE` | EVIDENCE_READY |
| EVIDENCE-UNTESTED-001 | Coverage lists tested, untested, unsupported and not-run properties | POSITIVE | `FIXTURE` | EVIDENCE_READY |
| EVIDENCE-MD-001 | Markdown report leads with the scoped statement and never says safe | NEGATIVE | `FIXTURE` | EVIDENCE_READY |
| EVIDENCE-HTML-001 | HTML reports are static and escape untrusted strings | NEGATIVE | `FIXTURE` | EVIDENCE_READY |
| EVIDENCE-OFFLINE-001 | Packets verify without MCP or the producer's store | POSITIVE | `FIXTURE` | EVIDENCE_READY |
| EVIDENCE-PROVENANCE-001 | Packets carry complete version provenance | POSITIVE | `FIXTURE` | EVIDENCE_READY |

## Related files

- [Standalone build prompt](BUILD_PROMPT.md)
- [Acceptance cases](ACCEPTANCE.md)
- [Product architecture](../../architecture/01_PRODUCT_ARCHITECTURE.md)
- [Module DAG](../../architecture/15_MODULE_DAG.md)
- [Contracts](../../contracts/README.md)
- [Gate catalog](../../validation/01_GATE_CATALOG.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)
