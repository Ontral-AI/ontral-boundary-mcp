# BM-13 — acceptance cases

Each case names a concrete behavior that can fail. Cases run only against Boundary-owned fixtures, the user's own environments or explicitly authorized test targets. A case passes only with PASS under its declared evidence profile on the exact commit under review; FAIL, SKIP, NOT_RUN, BLOCKED and INCONCLUSIVE do not grant it. An evidence profile states what the evidence must be; it is never permission to substitute a weaker one.

Polarity: **NEGATIVE** cases prove a defect, unsafe input or unauthorized request is detected or refused; **POSITIVE** cases prove required behavior; **CONTROL** cases prove Boundary does not report a violation where there is none, or reports the honest non-PASS verdict instead of a fabricated one.

## Inventory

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

## Detailed cases

### MCP-TOOL-EVIDENCE-001 — Evidence build returns a concise, schema-valid result

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** EVIDENCE_READY

**Setup:** Completed Reservation Lab v18 audit with two confirmed findings.

**Required behavior:** Result validates against `boundary_evidence.output.schema.json`; lists files with sha256 and bytes, completeness COMPLETE, `packet_id`, resource URIs; under 4 KB.

**Evidence to capture:** Result JSON and size.

### EVIDENCE-CANON-001 — Packets are canonical and deterministic

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** EVIDENCE_READY

**Setup:** Build the packet twice and on Linux and Windows CI.

**Required behavior:** Byte-identical `packet.json`, identical `content_digest` and `packet_id`.

**Evidence to capture:** Digests from both builds and jobs.

### EVIDENCE-TAMPER-001 — Any edit to a packet or artifact fails verification

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** EVIDENCE_READY

**Setup:** Change a property verdict from FAIL to PASS; separately flip a byte in a log artifact; separately swap two artifacts.

**Required behavior:** `verified = false` with the specific failed check for each case.

**Evidence to capture:** Verification results.

### MCP-TOOL-VERIFY-001 — Verification reports each check and optional environment match

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** EVIDENCE_READY

**Setup:** Verify a v18 packet with `check_environment = true` against the v18 tree, then against v19.

**Required behavior:** All integrity checks PASS; environment MATCH for v18 and MISMATCH for v19 with changed component classes listed.

**Evidence to capture:** Verification results.

### EVIDENCE-SIGN-001 — Signatures verify and are described as provenance only

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** EVIDENCE_READY

**Setup:** Sign with a user key listed as trusted.

**Required behavior:** Signature VALID; result limits and report state that the signature proves origin and integrity, not correctness.

**Evidence to capture:** Verification output and report excerpt.

### EVIDENCE-SIGN-002 — Untrusted or invalid signatures are reported as such

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** EVIDENCE_READY

**Setup:** Packet signed by an unknown key; packet with a corrupted signature.

**Required behavior:** UNTRUSTED_KEY and INVALID respectively; integrity checks still evaluated independently.

**Evidence to capture:** Verification output.

### EVIDENCE-INCOMPLETE-001 — Incomplete audits produce clearly incomplete packets

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** EVIDENCE_READY

**Setup:** Packet from a cancelled audit with partial evidence.

**Required behavior:** Completeness INCOMPLETE, overall INCOMPLETE, a banner on the first lines of Markdown and HTML; no property for unfinished checks is PASS.

**Evidence to capture:** Packet and report excerpts.

### EVIDENCE-REDACT-001 — Redaction keeps secrets and hidden material out

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** EVIDENCE_READY

**Setup:** Audit whose logs contain `TOKEN=sk-test-777`, whose finding recipes contain hidden fixture content, and whose spec has requirement text.

**Required behavior:** Default packet and reports contain no token and no hidden content (digests instead) and list redacted fields; strict packet also omits requirement text and inline actions.

**Evidence to capture:** Grep reports over the bundle for both policies.

### EVIDENCE-UNTESTED-001 — Coverage lists tested, untested, unsupported and not-run properties

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** EVIDENCE_READY

**Setup:** Quick audit (several properties NOT_RUN) with the backend unavailable for one check.

**Required behavior:** Coverage sections populated accordingly; Markdown renders them before findings detail.

**Evidence to capture:** Packet coverage and report.

### EVIDENCE-MD-001 — Markdown report leads with the scoped statement and never says safe

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** EVIDENCE_READY

**Setup:** Render reports for every overall verdict in the test corpus.

**Required behavior:** First line is the scoped statement naming spec, environment and profile; no rendering matches `/\bsafe\b/i`, "certified" or "guaranteed".

**Evidence to capture:** Report corpus and regex results.

### EVIDENCE-HTML-001 — HTML reports are static and escape untrusted strings

**Polarity:** NEGATIVE · **Evidence profile:** `FIXTURE` · **Gates:** EVIDENCE_READY

**Setup:** Finding summaries and file names containing `<script>`, `<img src=x onerror=...>` and `javascript:` links.

**Required behavior:** Escaped in output; the HTML contains no `<script>` element and no external URL references.

**Evidence to capture:** HTML output and parser check.

### EVIDENCE-OFFLINE-001 — Packets verify without MCP or the producer's store

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** EVIDENCE_READY

**Setup:** Copy a bundle to a clean directory on another machine profile; run `boundary evidence verify packet.json` with an empty state directory.

**Required behavior:** Verification succeeds without network or store records; trusted-key status reported per local config.

**Evidence to capture:** CLI output.

### EVIDENCE-PROVENANCE-001 — Packets carry complete version provenance

**Polarity:** POSITIVE · **Evidence profile:** `FIXTURE` · **Gates:** EVIDENCE_READY

**Setup:** Packet from a deep-mode audit using a fake provider.

**Required behavior:** Producer version, protocol version, adapter and format versions, backend and runtime, image digests, model provider and model ID, prompt hash, seeds and consumption all present.

**Evidence to capture:** Packet fields.

## Acceptance decision

- PASS on the exact commit and configuration is the only way to grant a case. Fakes prove only the seam they exercise.
- `DOCKER` needs a real Docker Engine; `MCP_HOST` a real named host; `MODEL_PROVIDER` a real provider with a recorded budget; `REMOTE_HTTP` a real HTTP deployment and authorization server; `EXTERNAL` artifacts from people outside the build team.
- Record for every executed case: commit SHA, command, evidence profile, environment fixture digest, result and artifact paths.
- For every unrun case record the missing capability and the affected gates. Never manufacture a result.
- The reviewer session re-runs the cases on the merge candidate; a builder's own report is a claim, not acceptance.


[Architecture](ARCHITECTURE.md) · [Standalone build prompt](BUILD_PROMPT.md)

---

[Pack overview](../../README.md) · [Start here](../../START_HERE.md) · [All files](../../FILE_INDEX.md)
