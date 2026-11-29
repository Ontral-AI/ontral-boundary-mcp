# Completion report template

Every builder session ends with this report. It is a claim for the reviewer to verify, not an acceptance.

```markdown
# Completion report — <ID> <name>

- Branch: bm-<NN>-<slug>
- Base commit: <sha>   Head commit: <sha>
- Files changed: <list; all inside allowed paths>

## Acceptance cases
| Case | Result (PASS / FAIL / NOT_RUN) | Evidence profile used | Command | Artifact or log |
| --- | --- | --- | --- | --- |

## Negative-test mutation demonstrations
| Case | Guard removed (locally, not committed) | Test failed as expected? |
| --- | --- | --- |

## Owner-change requests filed
| # | Owner | Failing use case | Proposed change |
| --- | --- | --- | --- |

## Known limitations and next bounded step
<text>
```

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
