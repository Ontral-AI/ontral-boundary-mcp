# Security policy

## Reporting a vulnerability in Boundary

Report privately through GitHub security advisories for this repository ("Report a vulnerability" on the Security tab). Do not open a public issue for a vulnerability. Include the Boundary version (`boundary --version`), your OS, the Docker version (`boundary doctor` prints both and no secrets), a minimal reproduction and the impact you observed. We acknowledge reports and coordinate disclosure with you. Response times will be published here once the maintainers commit to them; until then no time is promised.

## Supported versions

| Version | Security fixes |
| --- | --- |
| 1.x (latest minor release) | Yes |
| 1.x (older minor releases) | No: upgrade to the latest 1.x minor, which stays compatible (see the versioning rule in [CHANGELOG.md](CHANGELOG.md)) |
| 0.x pre-releases | No |

Experimental features (deep mode, model-assisted search) receive fixes in the latest minor release only and are outside the 1.x stability promise.

## In scope: vulnerabilities in Boundary

- Escaping approved roots: path traversal, symlink or junction escape, reading denylisted credential files.
- Causing environment, grader, solution, probe or model-generated code to run on the host or inside the Boundary process instead of the sandbox backend.
- Network access from audits beyond the sandbox topology the run declares.
- Forging or altering store records, witnesses or evidence packets without detection.
- Approving a BoundarySpec, or enabling model-assisted audits, without the human approval channel.
- Repository text (README files, task text, file names) changing permissions, roots, budgets, evidence levels or approval state.
- Leaking secrets or tokens into tool results, logs, reports, witnesses or model prompts.
- Remote mode: token, audience, scope or handle-binding bypass, or one principal reading another principal's objects.

## Out of scope

- Defects Boundary finds in someone's environment. Those are findings, not Boundary vulnerabilities: report them to the environment owner, ideally with a witness (`boundary witness replay FILE` lets them reproduce it).
- Container or kernel escapes in Docker itself: report them upstream. Boundary documents that containers are not a strong isolation boundary; run hostile code with rootless Docker or a hardened runtime.
- Attacks that require control of the user's account, the user-level config directory or Boundary's store key.
- Results that are UNKNOWN, INCONCLUSIVE, UNSUPPORTED or NOT_RUN. These are designed outcomes, not failures to detect. A PASS shown for something that was not checked is in scope.

## Threat model and SDK advisories

The threats, their mitigations, residual risks and the test cases that check them are in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Each release records the exact `mcp` SDK version resolved in `uv.lock` and assesses it against the SDK's published security advisories. See the release notes in [CHANGELOG.md](CHANGELOG.md#security-baseline-for-100) and `tests/BM-18/sdk_advisories.json`. The release workflow refuses to publish while a published advisory is not assessed, or while the resolved version is inside an affected range for a feature the release enables.
