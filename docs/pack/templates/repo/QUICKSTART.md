# Quickstart

> Draft for `docs/QUICKSTART.md` (BM-18). Commands match the CLI reference; outputs are described, not invented.

## 1. Check your machine

```bash
uvx ontral-boundary-mcp --help
```

```bash
boundary doctor
```

`doctor` reports Python and SDK versions, whether Docker and Compose are available, the state directory and key, and optional providers. Without Docker you can still inspect, validate specs, diff and verify evidence.

## 2. Inspect an environment

```bash
boundary inspect examples/reservation-lab
```

You get the environment ID, task source, grader, reward source, reference solution, runtime, declared network, static observations and known unknowns.

## 3. Write or validate a BoundarySpec

```bash
boundary spec validate examples/reservation-lab
```

No spec yet? Draft one and edit it; requirements stay drafts until you approve them:

```bash
boundary spec draft examples/reservation-lab --write examples/reservation-lab/boundary.spec.toml
```

```bash
boundary spec approve SPEC_ID
```

Approval asks you, at an interactive terminal, to type the first characters of the digest shown with the exact requirement text.

## 4. Audit

```bash
boundary audit examples/reservation-lab
```

Start with quick mode for a cheap first look (`--mode quick`), then standard mode for confirmation and isolation checks. Every audit has a budget; results report what it actually consumed.

## 5. Confirm, read and share

```bash
boundary confirm FINDING_ID
```

```bash
boundary evidence build AUDIT_ID --format markdown
```

```bash
boundary evidence show ID
```

```bash
boundary witness replay witness.json
```

## 6. After a change

```bash
boundary diff report-a.json report-b.json
```

The diff lists which prior evidence is REUSE, RERUN, INVALID or UNKNOWN (treated as RERUN) and the checks to re-run.
