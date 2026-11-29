---
name: Bug report
about: Boundary itself misbehaves (crash, wrong exit code, wrong verdict handling, documentation error)
title: "bug: "
labels: ["bug"]
---

<!-- Security vulnerabilities in Boundary: do not file them here. Use a private security advisory (see SECURITY.md). -->

## What happened

## What you expected

## How to reproduce

Commands you ran (with `--json` output if possible), and the smallest environment that shows it:

```text
(paste the full command lines here)
```

## Versions

Paste the output of `boundary doctor` (it prints no secrets; check it before posting anyway):

```text
```

- Boundary version (`boundary --version`):
- MCP host and version, if the problem is in an MCP session:
- OS:

## Logs

Errors print a correlation ID. If you can, attach the matching lines from the local log under your state directory (`<state-dir>/logs/`). Remove anything private first.
