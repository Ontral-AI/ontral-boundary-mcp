# Examples

| File | What it shows | Validated against |
| --- | --- | --- |
| [reservation-lab/LAB_DESIGN.md](reservation-lab/LAB_DESIGN.md) | The flagship demo environment and its three designed defects | — |
| [reservation-lab/EXPECTED.md](reservation-lab/EXPECTED.md) | Expected verdicts per mode, diff and replay outcomes | — |
| [DEMO_TRANSCRIPT.md](DEMO_TRANSCRIPT.md) | Expected shape of the README demo in the CLI and in Claude Code | — |
| [benchmark/BENCHMARK_DESIGN.md](benchmark/BENCHMARK_DESIGN.md) | Integrity benchmark v0 cases and label hygiene | — |
| [example_boundary_spec.toml](example_boundary_spec.toml) | Reservation Lab BoundarySpec | `schemas/boundary_spec.schema.json` |
| [example_environment_manifest.json](example_environment_manifest.json) | `boundary_inspect` manifest for v18 | `schemas/environment_manifest.schema.json` |
| [example_audit_result.json](example_audit_result.json) | Concise `boundary_audit` result (standard mode, v18) | `schemas/tools/boundary_audit.output.schema.json` |
| [example_finding.json](example_finding.json) | Full finding record with history and recipe | `schemas/finding.schema.json` |
| [example_witness.json](example_witness.json) | BoundaryWitness for the reward-without-task finding | `schemas/boundary_witness.schema.json` |
| [example_execution_receipt.json](example_execution_receipt.json) | Receipt for the probe run | `schemas/execution_receipt.schema.json` |
| [example_reproduction_recipe.json](example_reproduction_recipe.json) | Two-run marker recipe | `schemas/reproduction_recipe.schema.json` |
| [example_diff.json](example_diff.json) | Packet v18 to repaired v19 diff | `schemas/boundary_diff.schema.json` |
| [example_evidence_packet.json](example_evidence_packet.json) | Boundary Evidence Format v1 packet (abbreviated evidence items) | `schemas/evidence_packet.schema.json` |
| [example_benchmark_label.json](example_benchmark_label.json) | Benchmark label | `schemas/benchmark_label.schema.json` |
| [example_index.json](example_index.json) | Example-to-schema pairs used by documentation QA | — |

All digests in examples are well-formed but synthetic; IDs are illustrative; `wall_time_s` is `0` as a placeholder. Real values come from runs.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
