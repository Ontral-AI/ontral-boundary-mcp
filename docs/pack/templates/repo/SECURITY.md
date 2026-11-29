# Security policy

> Draft for `SECURITY.md` (BM-18).

## Reporting a vulnerability in Boundary

Report privately through GitHub security advisories for this repository. Please include the Boundary version, OS, Docker version, a minimal reproduction and the impact. We aim to acknowledge reports quickly and to coordinate disclosure; specific response times will be stated here once maintainers commit to them.

## In scope (Boundary vulnerabilities)

- Escaping approved roots (path traversal, symlink or junction escape, reading denylisted credential files).
- Causing environment, grader, solution, probe or model-generated code to run on the host or in the Boundary process.
- Network access from audits beyond the sandbox topology.
- Forging or altering store records, witnesses or evidence packets without detection.
- Approving a spec or enabling model-assisted audits without the human channel.
- Leaking secrets or tokens into results, logs, reports or model prompts.
- Remote mode: token, scope, audience or handle-binding bypass.

## Out of scope

- Defects Boundary finds in someone's environment (report them to the environment owner, ideally with a witness).
- Container or kernel escapes in Docker itself (report upstream); Boundary documents that containers are not a strong isolation boundary and supports hardened runtimes.
- Attacks requiring control of the user's account or Boundary's MAC key.

## Supported versions

The latest minor release receives security fixes during 0.x.
