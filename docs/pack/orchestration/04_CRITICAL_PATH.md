# Critical path analysis (generated)

Computed from the module DAG with each module's effort points (relative builder effort; planning weights, not delivery promises).

## Audit engine (BM-08)

- Critical path (20 effort points): BM-00 → BM-01 → BM-04 → BM-06 → BM-08
- Modules in dependency closure: 8

## Confirmation and witness (BM-11)

- Critical path (24 effort points): BM-00 → BM-01 → BM-04 → BM-06 → BM-08 → BM-11
- Modules in dependency closure: 10

## MCP server (BM-14)

- Critical path (12 effort points): BM-00 → BM-01 → BM-14
- Modules in dependency closure: 3

## Composition root, API and CLI (BM-15)

- Critical path (32 effort points): BM-00 → BM-01 → BM-04 → BM-06 → BM-08 → BM-11 → BM-13 → BM-15
- Modules in dependency closure: 17

## v0.1.0 release (BM-18)

- Critical path (36 effort points): BM-00 → BM-01 → BM-04 → BM-06 → BM-08 → BM-11 → BM-13 → BM-15 → BM-18
- Modules in dependency closure: 18

## Remote mode (BM-16, v0.3)

- Critical path (16 effort points): BM-00 → BM-01 → BM-14 → BM-16
- Modules in dependency closure: 5

## Ready sets by DAG level

| Level | Modules dispatchable once their own dependencies are merged |
| ---: | --- |
| 0 | BM-00 |
| 1 | BM-01, BM-02 |
| 2 | BM-03, BM-04, BM-05, BM-14 |
| 3 | BM-06, BM-07, BM-17, BM-16 |
| 4 | BM-08, BM-12 |
| 5 | BM-09, BM-10, BM-11 |
| 6 | BM-13 |
| 7 | BM-15 |
| 8 | BM-18 |

Maximum level width: **4** modules. Levels are an upper bound on waiting: a module is ready as soon as its own dependencies are merged. The [five-session plan](05_FIVE_SESSION_PLAN.md) schedules the actual ready set; the [ten-session analysis](06_TEN_SESSION_PLAN.md) explains why more builders do not shorten this graph.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
