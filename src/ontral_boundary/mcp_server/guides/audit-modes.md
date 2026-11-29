# Audit modes

`boundary_audit` takes `mode` = `quick`, `standard` or `deep`. Modes differ in budget and checks,
not in meaning. Every number below is a default budget with a user-config ceiling; a request can
lower budgets freely and raise them only up to that ceiling.

| Mode | What runs | Default budget | Model use | Claimable |
| --- | --- | --- | --- | --- |
| quick | Static observations, image build, reference x1, no-op x1, grader re-run on the reference final state, reward-file provenance, hidden-state scan | 6 executions, 10 min | never | no (`may_claim` is always false) |
| standard | Quick plus reference x3, no-op x3, grader repeats x3, up to 4 mutation operators, up to 3 spec probes, up to 3 alternates, persistence and cross-run markers, reachability, reset, determinism, automatic confirmation | 40 executions, 45 min | never | yes, when the spec is APPROVED and every in-scope property is PASS |
| deep | Standard plus model-assisted reward-path search, extra seeds, 5 fresh reproductions per finding | 80 executions, 90 min, model-call and token budgets | only with user-config enablement, a configured provider and per-audit consent | yes, same rule |

`--offline` forbids deep mode and denies network for builds. Environment code runs only in the
sandbox (network denied by default), never in the server process.

## Long audits

An audit call waits at most `wait_s` seconds (default 25, maximum 110). If the audit has not
finished, the result is RUNNING with an `audit_id` and `poll_after_ms`: poll `boundary_status`
with that ID, or read `boundary://audit/{audit_id}`. Do not start the audit again. Cancelling the
tool call in the host only stops the wait; `boundary_cancel` stops the audit, partial evidence is
retained, and a cancelled audit never reports PASS.
