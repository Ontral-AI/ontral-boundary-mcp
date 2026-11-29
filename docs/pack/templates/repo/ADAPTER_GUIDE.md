# Adapter guide

> Draft for `docs/ADAPTER_GUIDE.md` (owned by BM-04).

An adapter teaches Boundary one environment format. It describes; it never runs anything.

## Implement

```python
class MyAdapter:
    name = "myformat"
    version = "0.1.0"

    def detect(self, root): ...          # cheap, read-only: is this my format?
    def describe(self, root, walk): ...  # components with classes, phases, reward source, unknowns
    def plan(self, desc, kind, options): ...  # argv-only run plans for build, nop, reference, probe, verify
    def capabilities(self, desc): ...    # honest flags; anything untested is False
```

Register it:

```toml
[project.entry-points."ontral_boundary.adapters"]
myformat = "my_package.adapter:MyAdapter"
```

## Rules

- No execution, Docker calls or network access in `detect`, `describe` or `plan`.
- Missing or unparsable reward is UNKNOWN, never zero.
- Unknown fields become known unknowns; never guess semantics.
- Run plans use argument vectors; never interpolate repository text into host shell strings.

## Test

Run the conformance kit against your fixtures; add at least one benchmark environment in your format before documenting support.

## Harbor mapping (built-in adapter)

Compatibility baseline: Harbor v0.24.0 (tag commit `b53b8134e1241686dca7759af188f987ecc48e8b`). `task.toml` → TASK_DEFINITION; `instruction.md` → INSTRUCTION; `environment/` → RUNTIME_IMAGE and RUNTIME_TOPOLOGY (`Dockerfile`, or `docker-compose.yaml` as an overlay on the reserved `main` service); `tests/` → TESTS (grader entry `tests/test.sh`); `solution/` → REFERENCE_SOLUTION; `boundary.spec.toml` → SPEC; `boundary/` → ORACLE. Reward from `/logs/verifier/reward.json` if it exists, otherwise `/logs/verifier/reward.txt`; missing, empty, malformed, non-finite or non-numeric rewards are UNKNOWN, and `rewards.json` is not read. Multi-step, Windows, separate-verifier and prebuilt-image-only tasks are inspected but not runtime-audited in v0.1.
