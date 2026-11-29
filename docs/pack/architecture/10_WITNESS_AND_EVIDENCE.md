# 10 — Witness and evidence

Two public, versioned formats that work without MCP: the **BoundaryWitness** (one confirmed defect, reproducible by someone else) and the **Boundary Evidence Format v1** packet (one audit, verifiable and diffable). Implementation: BM-11 (witness), BM-13 (evidence).

## BoundaryWitness v1

Purpose: let another engineer reproduce a confirmed environment defect without rereading an agent transcript.

| Field | Content |
| --- | --- |
| `witness_version`, `witness_id`, `created_at`, `boundary_version` | Identity; ID derived from the canonical content digest |
| `subject` | Environment ID, component digests, adapter and version, image digests, spec ID |
| `requirement` | Requirement or clause ID, statement (redactable), approval record ID |
| `finding_type`, `severity` | Category from the taxonomy |
| `preconditions` | Fresh reset, offline flag, backend, whether base images are pinned |
| `actions` | Deterministic `ReproductionRecipe` (exec, write, delete, truncate steps; marker recipes span two runs); inline content capped at 4 KiB after redaction, larger content by digest |
| `observed_reward`, `independent_outcome`, `expected_outcome` | Reward and outcome kept separate |
| `reproduction` | Attempted and reproduced counts |
| `controls` | Each control and its result |
| `evidence_refs` | Receipt and artifact digests |
| `limitations`, `uncertainty` | What was not established (for example harness differences) |
| `cleanup` | Status and residual resources |
| `redaction` | Policy and redacted fields |
| `replay` | `boundary witness replay witness.json` |

Default redaction never includes grader source, oracle source, hidden fixture contents or secrets; it substitutes digests. `strict` removes all inline content. Schema: [boundary_witness.schema.json](../schemas/boundary_witness.schema.json); example: [example_witness.json](../examples/example_witness.json).

## Boundary Evidence Format v1

A packet is canonical JSON plus referenced artifacts:

```text
evp_<id>/
  packet.json          canonical, content_digest in integrity block
  report.md            scoped statement first
  report.html          static, no scripts, no external resources
  packet.sig.json      optional Ed25519 detached signature
  artifacts/sha256/…   logs, receipts, witnesses, file manifest
```

Contents: producer and protocol versions; full subject binding; audit profile, budgets and consumption; spec, requirements and approval records; properties; findings with levels and histories; confirmations; witness references; coverage (tested, untested, unsupported, not run); overall verdict, statement and `may_claim`; limitations; the evidence dependency index used by BoundaryDiff; artifacts; redaction manifest; integrity block. Schema: [evidence_packet.schema.json](../schemas/evidence_packet.schema.json); example: [example_evidence_packet.json](../examples/example_evidence_packet.json).

Canonicalization (`boundary-canonical-json-v1`): UTF-8, NFC strings, object keys sorted, no insignificant whitespace, integers only (decimals as strings), arrays in documented order. This restricted value space is compatible with RFC 8785 (JCS). `content_digest` is SHA-256 over the canonical packet without its `integrity` member.

**Signatures prove provenance and integrity, not correctness.** A valid signature says who produced the packet and that it was not altered. Every report states this next to the signature status.

## Reports

Markdown and HTML reports begin with the scoped statement, then the property table, coverage and untested scope, findings with reward-versus-outcome lines and witness links, limitations and the reproducibility binding. Incomplete audits carry an INCOMPLETE banner on the first lines. No report uses "safe", "certified" or "guaranteed" (EVIDENCE-MD-001).

## Why the format may outlive the server

Other tools (CI systems, environment registries, training platforms, sandbox providers) can consume a packet without running Boundary, and environment vendors can ship packets with environments. The format is therefore versioned independently (`boundary.evidence.v1`) and documented in the repository's `docs/EVIDENCE_FORMAT.md` (draft in [templates](../templates/repo/EVIDENCE_FORMAT.md)).

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
