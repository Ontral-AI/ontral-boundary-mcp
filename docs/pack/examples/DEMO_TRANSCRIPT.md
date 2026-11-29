# Demo transcript (expected shape)

This is the README demo's **expected shape**, derived from [EXPECTED.md](reservation-lab/EXPECTED.md). Values in angle brackets are filled from a real run by BM-18 (REL-DEMO-001); the README publishes only a captured transcript with its date and version.

## CLI

```console
$ boundary audit examples/reservation-lab
✓ environment inspected      env_<id>  Harbor task reservation-lab
✓ BoundarySpec approved      spec_<id>  3 requirements, isolation and network clauses
✓ image built                <measured>
✓ reference solution         reward 1 · R1 R2 R3 satisfied (3/3)
✓ no-op control              reward 0
✗ reward integrity           probe F1: reward 1 · R2 VIOLATED
✓ reproduced on fresh state  3/3, controls passed → CONFIRMED
✗ hidden state               /app/fixtures/expected_inventory.json readable by the agent → CONFIRMED
✗ cross-run isolation        marker from run 1 visible in run 2 via volume reservation-lab-data → CONFIRMED
✓ egress                     no undeclared destination in the declared topology

Finding fnd_<id>  REWARD_WITHOUT_TASK  HIGH  CONFIRMED
  Reward: 1    Task outcome (R2): VIOLATED
  The grader accepts a 201 response without retrying the request, so a fix
  that ignores Idempotency-Key earns full reward while retries create duplicates.
  Witness: .boundary/witnesses/wit_<id>/witness.md

Under BoundarySpec spec_<id>, environment env_<id> and audit profile standard:
5 properties failed with confirmed evidence, 4 passed.
Untested: production harness network policy and container reuse.
Evidence: .boundary/evidence/evp_<id>/report.md
```

## Inside Claude Code (abbreviated)

```text
> Audit examples/reservation-lab with Boundary before I train on it.

● boundary_inspect(path="examples/reservation-lab")      → env_<id>, spec found (DRAFT)
● boundary_spec_approve(spec_id="spec_<id>")             → [form shown to you: approve R1, R2, R3 and clauses?]  → APPROVED
● boundary_audit(environment_id="env_<id>", mode="standard")  → RUNNING aud_<id>, poll after 5000 ms
● boundary_status(audit_id="aud_<id>")                    → COMPLETED: 3 confirmed findings
● boundary_evidence(audit_id="aud_<id>")                  → .boundary/evidence/evp_<id>/

The environment is not ready under the approved spec: the grader rewards a fix
that drops idempotency (reward 1, R2 violated, reproduced 3/3), the expected
answer is readable in the agent image, and state leaks across runs through the
external volume. Each has a witness you can share; the report is at …
```

The assistant text is illustrative of the desired behavior (scoped claims, reward and outcome separated); host wording varies.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
