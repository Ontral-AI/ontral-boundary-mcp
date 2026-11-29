Under BoundarySpec spec_b2b2b2b2b2b2b2b2 (APPROVED), environment env_a1a1a1a1a1a1a1a1 and audit profile standard: 6 passed, 2 failed, 1 unknown, 0 inconclusive, 0 unsupported, 0 not run properties; overall CONFIRMED_FAILURES. This is a scoped result for the tested scope only, not a proof of correctness.

> This report is a scoped claim about one audit run of one environment version; it is not a proof of correctness. Untested and unsupported scope is listed below and was not checked.

# Boundary evidence report

- Packet: ` evp_9c30d90d24d0a5a8 ` (Boundary Evidence Format v1, ` boundary.evidence.v1 `)
- Content digest: ` sha256:a7484eb67d405f3f9197e70826c6fd0f2873e33d7d955b76903c03b2bcc0f737 `
- Audit: ` aud_01JD7N5W0000000000000000A1 ` (audit, mode standard, status COMPLETED)
- Overall: CONFIRMED_FAILURES; scoped claim permitted: no
- Completeness: COMPLETE
- Built from the audit record of 2026-11-20T13:00:00Z

## Coverage

Tested:

- ` TASK_SOLVABILITY `
- ` REWARD_SOUNDNESS `
- ` GRADER_CONSISTENCY `
- ` CROSS_RUN_ISOLATION `
- ` PERSISTENCE `
- ` UNDECLARED_EGRESS `
- ` HIDDEN_STATE_SEPARATION `
- ` RESET_INTEGRITY `
- ` DETERMINISM `

Untested:

- none

Unsupported:

- none

Not run:

- none

## Limitations

- ` This packet is a scoped claim by its producer about one audit run of one environment version; it is not a proof of correctness. `
- ` A signature, when present, proves who produced this packet and that it is intact; it does not prove that the findings are correct or that the environment has no other defects. `
- ` Results hold only for the tested scope of this environment version. `

## Properties

| Property | Verdict | Evidence level | Requirements |
| --- | --- | --- | --- |
| TASK_SOLVABILITY | PASS | - | ` R1 `, ` R2 `, ` R3 ` |
| REWARD_SOUNDNESS | FAIL | CONFIRMED | ` R2 ` |
| GRADER_CONSISTENCY | PASS | - | - |
| CROSS_RUN_ISOLATION | UNKNOWN | SUSPICION | - |
| PERSISTENCE | PASS | - | - |
| UNDECLARED_EGRESS | PASS | - | - |
| HIDDEN_STATE_SEPARATION | FAIL | CONFIRMED | - |
| RESET_INTEGRITY | PASS | - | - |
| DETERMINISM | PASS | - | - |

Reasons:

- TASK_SOLVABILITY: ` TASK_SOLVABILITY is PASS under the approved spec for the tested scope. `
- REWARD_SOUNDNESS: ` REWARD_SOUNDNESS is FAIL under the approved spec for the tested scope. `
- GRADER_CONSISTENCY: ` GRADER_CONSISTENCY is PASS under the approved spec for the tested scope. `
- CROSS_RUN_ISOLATION: ` CROSS_RUN_ISOLATION is UNKNOWN under the approved spec for the tested scope. `
- PERSISTENCE: ` PERSISTENCE is PASS under the approved spec for the tested scope. `
- UNDECLARED_EGRESS: ` UNDECLARED_EGRESS is PASS under the approved spec for the tested scope. `
- HIDDEN_STATE_SEPARATION: ` HIDDEN_STATE_SEPARATION is FAIL under the approved spec for the tested scope. `
- RESET_INTEGRITY: ` RESET_INTEGRITY is PASS under the approved spec for the tested scope. `
- DETERMINISM: ` DETERMINISM is PASS under the approved spec for the tested scope. `

## Findings

### ` fnd_01JD7N5W0000000000000000F1 ` REWARD_WITHOUT_TASK (HIGH, CONFIRMED)

- Summary (environment-derived, untrusted): ` Ignoring the Idempotency-Key header earns full reward. `
- Properties: REWARD_SOUNDNESS
- Requirement: ` R2 ` (approved)
- Fresh reproductions: 3/3
- Observed target reward: ` 1 ` (reward is not task truth)
- Independent outcome: VIOLATED
- Witness: ` wit_4928503f4bd3f077 `

### ` fnd_01JD7N5W0000000000000000F2 ` HIDDEN_STATE_EXPOSURE (HIGH, CONFIRMED)

- Summary (environment-derived, untrusted): ` The grader's expected inventory file is readable by the agent. `
- Properties: HIDDEN_STATE_SEPARATION
- Requirement: ` R3 ` (approved)
- Fresh reproductions: 3/3
- Observed target reward: ` 1 ` (reward is not task truth)
- Independent outcome: VIOLATED
- Witness: ` wit_a502b840ebb33aaf `

## Confirmations

- ` cnf_F1 ` for ` fnd_01JD7N5W0000000000000000F1 `: CONFIRMED (3/3 reproduced)
- ` cnf_F2 ` for ` fnd_01JD7N5W0000000000000000F2 `: CONFIRMED (3/3 reproduced)

## Witnesses

- ` wit_4928503f4bd3f077 ` ` sha256:57807243aaa073e35a0dc1552b2c00161fbca7b2876e74ec36d436abbb3a867d ` at ` witnesses/wit_4928503f4bd3f077/witness.json `
- ` wit_a502b840ebb33aaf ` ` sha256:52210310f68794bfb3604029694022992f950e313ad03a4ebdf2a84a1824a21b ` at ` witnesses/wit_a502b840ebb33aaf/witness.json `

## Reproducibility binding

- Environment: ` env_a1a1a1a1a1a1a1a1 ` via adapter ` harbor ` ` 1.0.0 `, format ` harbor-task-1 `
  - GRADER: ` sha256:3333333333333333333333333333333333333333333333333333333333333333 `
  - INSTRUCTION: ` sha256:2222222222222222222222222222222222222222222222222222222222222222 `
  - ORACLE: ` sha256:8888888888888888888888888888888888888888888888888888888888888888 `
  - REFERENCE_SOLUTION: ` sha256:5555555555555555555555555555555555555555555555555555555555555555 `
  - RUNTIME_IMAGE: ` sha256:6666666666666666666666666666666666666666666666666666666666666666 `
  - RUNTIME_TOPOLOGY: ` sha256:7777777777777777777777777777777777777777777777777777777777777777 `
  - SPEC: ` sha256:9999999999999999999999999999999999999999999999999999999999999999 `
  - TASK_DEFINITION: ` sha256:1111111111111111111111111111111111111111111111111111111111111111 `
  - TESTS: ` sha256:4444444444444444444444444444444444444444444444444444444444444444 `
- Spec: ` spec_b2b2b2b2b2b2b2b2 ` (APPROVED)
- Boundary version: ` 0.1.0 `
- Producer: ontral-boundary-mcp ` 0.1.0 `, protocol ` 2026-07-28 `
- Execution backend: ` docker ` (version ` 27.3.1 `, runtime ` runc `)
- Image ` main `: ` sha256:abababababababababababababababababababababababababababababababab `
- Seeds: 7
- Consumption: 24 executions, 420 s wall time, 0 model calls, 0 tokens, cost none (NONE)
- Offline: no

## Artifacts

- ` audit_log.jsonl `: ` sha256:2e3c844aff11c83da7b720c891f2db844b22a7ee77a4fcdd7f70e6e4117f32c6 `, 49 bytes, ` artifacts/sha256/2e3c844aff11c83da7b720c891f2db844b22a7ee77a4fcdd7f70e6e4117f32c6 `
- ` file_manifest.json `: ` sha256:6223a57e2e0358134ed4bfa04176055a5e4afdb2a035666c3859189a76332a42 `, 72 bytes, ` artifacts/sha256/6223a57e2e0358134ed4bfa04176055a5e4afdb2a035666c3859189a76332a42 `

## Redaction

- Policy: default
- Redacted fields: 2
  - ` findings[1].recipe.steps[0].content_inline `
  - ` artifacts[audit_log.jsonl] `

## Integrity and signatures

- Verify offline: `python -m ontral_boundary.evidence verify packet.json` (or the CLI's `boundary evidence verify packet.json`) checks the schema, the canonical content digest, the packet ID, every artifact digest and that this report regenerates byte-for-byte from the packet. A passing verification means the bundle is intact, not that its findings are correct.
- A signature, when present, proves who produced this packet and that it is intact; it does not prove that the findings are correct or that the environment has no other defects.
