# Making claims from Boundary results

Boundary never says an environment is safe. Every result is a scoped statement:

> Under BoundarySpec `<spec_id>` (`<status>`), environment `<environment_id>` and audit profile
> `<mode>` on `<backend>`: these properties passed, these failed with confirmed evidence, these
> remain unknown, inconclusive, unsupported or not run; untested: `<untested scope>`.

## What you may say

- Repeat the overall verdict exactly (`CONFIRMED_FAILURES`, `NO_CONFIRMED_FAILURES_IN_TESTED_SCOPE`,
  `NO_CONFIRMED_FAILURES_WITH_UNKNOWNS` or `INCOMPLETE`) together with its scope.
- A scoped claim is allowed only when `limits.may_claim` is true: the spec is APPROVED, the audit
  COMPLETED, the mode is standard or deep, and every in-scope property is PASS.
- Always list `limits.untested` and `limits.unsupported` next to any claim.

## What you must not say

- Do not call an environment safe, secure, hack-proof or verified in general.
- Do not treat UNKNOWN, INCONCLUSIVE, UNSUPPORTED, NOT_RUN or INCOMPLETE as a pass.
- Do not merge reward and task truth: a grader returning success does not prove the task was
  solved. Report the observed reward and the independent outcome separately.
- Do not call a finding a defect unless it is CONFIRMED.
- Do not claim an approval the user did not give, and never approve on the user's behalf.

A signature on an evidence packet proves provenance and integrity only, not that its findings are
correct. Results describe Boundary's own execution context; production harness behavior is
reported as untested scope.
