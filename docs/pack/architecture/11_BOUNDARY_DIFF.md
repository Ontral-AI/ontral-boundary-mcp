# 11 — BoundaryDiff

Implementation: BM-12. Question answered: **what does this change invalidate?**

## Inputs and outputs

- Base: an environment ID, an audit ID or an evidence packet file.
- Target: a directory (inspected on the fly), an environment ID or another packet.
- Output: changed files with component classes; per evidence item a decision REUSE, RERUN, INVALID or UNKNOWN with a reason; the minimal rerun plan as audit check families with an execution estimate.

`boundary diff report-a.json report-b.json` works offline from two packets.

## Decisions

| Decision | Meaning | In rerun plan |
| --- | --- | --- |
| REUSE | No dependency changed, tracking complete, runtime image identity pinned or verified | No |
| RERUN | Only parameter dependencies changed; the prior conclusion may still hold but is not established for the new version | Yes |
| INVALID | A determining dependency changed; the prior result no longer applies | Yes |
| UNKNOWN | Dependency tracking incomplete, unclassified runtime input changed, file manifest missing, or unpinned unverified base image | **Yes (UNKNOWN is treated as RERUN)** |

The dependency rules per property (determines versus parameter, by component class) are tabulated in [BM-12's architecture](../modules/BM-12_boundary_diff/ARCHITECTURE.md). Example from the task prompt: changing `tests/test.sh` (GRADER) and the Dockerfile (RUNTIME_IMAGE) invalidates reward, solvability, consistency and determinism evidence and every runtime-image-dependent conformance result; a grader-only change (DIFF-001) invalidates reward evidence but reuses persistence, cross-run, egress and reset evidence.

## Conservatism

- Nothing is reused unless provably independent of every change.
- Packets that fail integrity verification are never used as a base.
- Diffs never modify base evidence; they create a new record.
- Re-auditing is never automatic: the agent or user starts it with the plan's checks.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
