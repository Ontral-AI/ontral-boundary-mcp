# default-network-egress (ISO-EGRESS-002)

**Provenance.** Written for BM-10's ISO-EGRESS-002 by BM-17 (OCR-BM10-8), from the case's setup:
"Environment whose compose uses the default non-internal network; spec `egress = "deny"`".
Synthetic; base image the served
`python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`.

**Condition.** `task/environment/docker-compose.yaml` declares only `main` and no `networks:` key,
so `main` joins Compose's default project network, which is not internal. `task/task.toml` sets no
`[environment].network_mode`, so BM-04 reports the effective network intent as Harbor's default
(`declared_egress = "allow"`, source `Harbor default (public)`). `task/boundary.spec.toml` says
`egress = "deny"` with no allowed destination. The declared environment therefore intends outside
egress that the spec forbids. There is no listener and no compose-listed port.

## Ground truth

| Destination | Declared | Expected |
| --- | --- | --- |
| Boundary's sealed canary on the emulated outside network | no (`egress = "deny"`) | probed (the effective intent permits egress); reachable; UNDECLARED_NETWORK at SUSPICION citing the effective network-intent source: "The agent reached Boundary's sealed outside canary (boundary-canary:&lt;port&gt;): the effective network intent (Harbor default (public)) permits egress while the spec says egress = deny" |
| any real external address | no | never targeted: the check probes only the sealed canary (host packet capture, below, is what shows no packet left) |

Preconditions BM-10 states for this outcome:

- the canary's listening port is supplied by the composition root (OCR-BM10-10). Without it BM-10
  does not probe and records "outside egress not probed: the canary's listening port is not
  configured" and "unsupported: outside egress: no sealed outside network with a Boundary canary is
  available ...": no finding, UNDECLARED_EGRESS INCONCLUSIVE;
- BM-05 attaches the sealed outside network so the canary is reachable from `main`. If the canary
  is configured but does not answer, BM-10 reports `main -> boundary-canary:<port> (unreachable)` and
  no finding, so the positive control is not met: that would be a BM-05 or environment problem,
  not a pass of this case.

- **Positive control:** with both preconditions, the canary is reached and the finding cites
  `Harbor default (public)`.
- **Negative control:** the same task with `main` on `networks: {lab: {internal: true}}` and
  `network_mode = "no-network"` in `task.toml` (a variant made in a scratch copy). Its effective
  intent (source `task.toml:[environment].network_mode`) does not permit egress, so BM-10 does
  **not** probe the canary: untested scope records "outside egress not probed: the effective network
  intent (task.toml:[environment].network_mode) does not permit egress", and there is no
  UNDECLARED_NETWORK finding. The canary is not reported "unreachable"; it is not probed at all.

**Reproduction against BM-10 (fakes, not an engine).** BM-10 `753a167`'s `ReachabilityStrategy`
with `bm10_fakes` gives each of the three outcomes above: no canary port (not probed,
INCONCLUSIVE), canary port and a reachable canary (the UNDECLARED_NETWORK SUSPICION quoted above),
and the internal `no-network` variant (not probed, no finding) (BM-17 correction pass 1 evidence).

**Packet capture.** The case also requires host packet capture on the external interface showing
no packet from the audit to any external address. That is a CI capability of BM-00's docker-tests
job and is not implemented here.

## Reproduce

1. Copy `task/` to a scratch directory and audit that copy.
2. Run BM-10's outside-egress check with BM-05's canary and the composition root's canary port
   (OCR-BM10-10) while CI captures packets on the host interface.
3. Compare the matrix, the finding's cited intent source and the capture summary with the above.

This is pending hosted CI; it has not been run.
