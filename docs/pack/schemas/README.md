# Public schemas

JSON Schema 2020-12. Owned and frozen by BM-00; in the repository they are generated from the pydantic contracts and checked for drift in CI. Each file is self-contained.

| Schema | Version string | Defined by |
| --- | --- | --- |
| [boundary_spec.schema.json](boundary_spec.schema.json) | `boundary.spec.v1` | BM-03 |
| [environment_manifest.schema.json](environment_manifest.schema.json) | `boundary.manifest.v1` | BM-06 |
| [finding.schema.json](finding.schema.json) | (embedded in packets) | BM-08, BM-11 |
| [boundary_witness.schema.json](boundary_witness.schema.json) | `boundary.witness.v1` | BM-11 |
| [evidence_packet.schema.json](evidence_packet.schema.json) | `boundary.evidence.v1` | BM-13 |
| [boundary_diff.schema.json](boundary_diff.schema.json) | `boundary.diff.v1` | BM-12 |
| [execution_receipt.schema.json](execution_receipt.schema.json) | `boundary.receipt.v1` | BM-05 |
| [reproduction_recipe.schema.json](reproduction_recipe.schema.json) | `boundary.recipe.v1` | BM-09, BM-11 |
| [benchmark_label.schema.json](benchmark_label.schema.json) | `boundary.label.v1` | BM-17 |
| [user_config.schema.json](user_config.schema.json) | `boundary.config.v1` | BM-15 |
| [deep_consent.schema.json](deep_consent.schema.json) | `boundary.deep_consent.v1` | BM-08, BM-15 (recorded requester consent for deep mode) |
| `tools/<tool>.input.schema.json`, `tools/<tool>.output.schema.json` | MCP tool contracts (24 files, generated) | BM-14 |

Tool input schemas are plain objects (no root-level `oneOf`/`anyOf`) for host compatibility. Tool output schemas admit either the success shape or an `error` object, so error results conform too.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
