---
name: False-positive report
about: Boundary reported a finding you believe is wrong for your environment
title: "false positive: "
labels: ["false-positive"]
---

<!-- Only report environments you own or are authorised to share. Do not attach private task data, credentials or hidden test fixtures. -->

## The finding

- Finding ID and category (for example `fnd_... REWARD_WITHOUT_TASK`):
- Evidence level shown (OBSERVATION, SUSPICION, REPRODUCED, CONFIRMED):
- Audit mode (quick, standard, deep) and spec status (DRAFT, APPROVED, STALE):
- Boundary version (`boundary --version`):

## Why you think it is wrong

Which requirement or isolation clause does the finding cite, and why does the environment satisfy it?

## Witness (strongly preferred)

A witness lets maintainers reproduce the finding without your whole environment:

1. Find the witness the audit wrote (`boundary witness show WITNESS_ID`, or the `witnesses/` folder in your state directory).
2. Check it replays for you: `boundary witness replay FILE --reproductions 3`.
3. Verify it has not been altered: `boundary evidence verify FILE`.
4. Attach the witness directory as a zip **only if** it contains nothing private. Witnesses are redacted, but review them first: they can include file paths, requirement text and command output.

If you cannot share a witness, describe the minimal environment that reproduces the finding.

## Evidence packet (optional)

If you built one (`boundary evidence build AUDIT_ID --format markdown`), attach the Markdown report or paste the relevant section.
