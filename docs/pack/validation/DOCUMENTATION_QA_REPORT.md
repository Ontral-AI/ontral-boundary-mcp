# Documentation QA report (generated)

**Overall: PASS** — 59/59 checks passed.

Executed by `gen/qa.py` when the pack was generated. These are document and consistency checks. They do not establish that Ontral Boundary MCP software exists, that any MCP host works with it, or that any external user, producer or benchmark result exists. Those require the gates in the [gate catalog](01_GATE_CATALOG.md).

| Check | Result | Evidence |
| --- | --- | --- |
| required_files | PASS | 53 required; missing=[] |
| required_directories | PASS | 13 required; missing=[] |
| three_files_per_module | PASS | 19 module folders; violations=[] |
| module_ids_unique | PASS | 19 IDs: BM-00, BM-01, BM-02, BM-03, BM-04, BM-05, BM-06, BM-07, BM-08, BM-09, BM-10, BM-11, BM-12, BM-13, BM-14, BM-15, BM-16, BM-17, BM-18 |
| module_count_in_range | PASS | 19 modules; target 12-20 |
| dependencies_valid | PASS | unknown deps=[] |
| dag_acyclic | PASS | 19 nodes, 49 edges; cycles=[] |
| ownership_non_overlapping | PASS | 94 owned path entries; conflicts=[] |
| planned_files_within_ownership | PASS | violations=[] |
| case_ids_unique | PASS | 266 cases; duplicates=[] |
| case_id_format | PASS | pattern FAMILY-TOPIC-NNN; violations=[] |
| required_named_cases | PASS | 12 prompt-mandated cases; missing=[] |
| case_count_in_range | PASS | 266 cases; target 180-300 |
| case_depth_per_module | PASS | each module >=8 cases and >=2 NEGATIVE; violations=[] |
| case_polarity_values | PASS | values=['CONTROL', 'NEGATIVE', 'POSITIVE'] |
| case_fields_complete | PASS | missing setup/behavior/evidence=[] |
| gate_mappings_valid | PASS | violations=[] |
| gate_inheritance_acyclic | PASS | 18 gates; problems=[] |
| every_gate_has_direct_cases | PASS | gates without direct cases=[] |
| external_gates_not_inferred_from_tests | PASS | EXTERNAL cases only in external gates and vice versa; violations=[] |
| gate_catalog_json_consistent | PASS | 266 cases / 18 gates |
| tool_count_in_range | PASS | 12 tools: boundary_inspect, boundary_spec_draft, boundary_spec_validate, boundary_spec_approve, boundary_audit, boundary_status, boundary_cancel, boundary_confirm, boundary_diff, boundary_evidence, boundary_verify, boundary_get |
| tool_names_valid_and_unique | PASS | pattern [A-Za-z0-9_.-]{1,128} |
| every_tool_has_valid_schemas | PASS | 24 schemas checked against JSON Schema 2020-12; problems=[] |
| every_tool_has_contract_fields | PASS | name, description, input/output schema, side effects, duration, cost class, authorization, idempotency, cancellation, errors, annotations; missing=[] |
| every_tool_has_acceptance_cases | PASS | 34 tool->case links; unknown=[]; tools without cases=[] |
| tool_descriptions_guide_selection | PASS | each description states when to use, when not to use, side effects and cost; violations=[] |
| tool_catalog_documents_every_tool | PASS | mcp/TOOL_CATALOG.md has a section per tool |
| every_prompt_has_acceptance_cases | PASS | 4 prompts; unknown cases=[] |
| resource_uris_documented | PASS | 50 boundary:// references across docs match 12 templates in mcp/resources.json; undocumented=[] |
| resource_catalog_complete | PASS | every template documented with mutability, cache and pagination |
| error_codes_defined | PASS | 18 codes; tool references unknown=[]; error-like tokens not in catalog=[] |
| prompt_hashes_stable | PASS | 21 prompts hashed; unstable=[]; file mismatch=[] |
| dag_json_consistent | PASS | 19 modules; hash mismatches=[] |
| prompts_standalone_and_complete | PASS | 12 required headings, every case, no relative pack links inside the prompt body; violations=[] |
| prompt_size | PASS | 3195-5375 words per module prompt (floor 1800) |
| architecture_standard_sections | PASS | 17 sections x 19 modules; missing=[] |
| markdown_links_resolve | PASS | 1460 relative links; broken=[] |
| repo_doc_links_target_owned_paths | PASS | 12 links in repository doc drafts (templates/repo/) point to repository paths owned by a module; unowned=[] |
| code_fence_balance | PASS | unbalanced=[] |
| json_parses | PASS | 59 JSON documents and blocks; errors=[] |
| toml_parses | PASS | 5 TOML files and blocks; errors=[] |
| schemas_valid_and_examples_conform | PASS | 34 schemas valid under JSON Schema 2020-12; 11 examples validated; schema errors=[]; example errors=[] |
| v4_migration_coverage | PASS | OB4-00..OB4-41 each classified once with rationale; counts={'SIMPLIFY': 17, 'DEFER': 6, 'MERGE': 4, 'REUSE-CONCEPT': 6, 'DROP': 9}; problems=[] |
| module_references_valid | PASS | every BM-NN reference names a real module; invalid=[] |
| no_v4_module_ids_as_live_instructions | PASS | OB4-NN references outside migration/research must be labelled V4 lineage; violations=[] |
| readme_commands_match_cli | PASS | 68 `boundary ...` invocations checked against 18 CLI commands in contracts/cli.json; uvx install documented=True; unknown=[] |
| no_obsolete_mcp_apis | PASS | 20 mentions of removed/deprecated MCP APIs, each marked removed/deprecated/legacy on the same line; unmarked=[] |
| protocol_version_recorded | PASS | 2026-07-28 recorded in baseline, interface, compatibility, SDK decision and tools.json; missing=[] |
| sdk_versions_pinned | PASS | SDK decision records ['mcp>=2.3,<3', '2.3.0', '@modelcontextprotocol/server', '2.3.1', 'requires-python'] and the declared/resolved/security-baseline distinction with the advisory assessment; templates/pyproject.toml pins mcp; BM-16 architecture and prompt require explicit validate_token_resource=True; advisory lines claiming 2.3.x is affected=[] |
| harbor_baseline_consistent | PASS | Harbor v0.24.0 (b53b8134e124) recorded in BM-04 architecture and prompt, research/02 and architecture/06; missing=[]; `rewards.json` named as a reward file=[]; statements giving reward.txt precedence=[] |
| no_safe_or_fabricated_claims | PASS | 47 risky phrases (safety absolutes, external validation, adoption, stars) found, all negated or qualified unless listed; unqualified=[] |
| client_compatibility_not_fabricated | PASS | 4 host rows; rows claiming a tested result=[] |
| dependency_discipline | PASS | PostgreSQL/Redis/Kubernetes/GPU mentioned only as non-requirements, V4 lineage or future hypotheses; violations=[] |
| verdict_and_evidence_vocabulary_documented | PASS | 15 terms; missing in contracts/=[] |
| gate_names_consistent | PASS | undefined gate-like tokens=[] |
| registry_metadata_consistent | PASS | server.json name=io.github.ontral/boundary-mcp, pypi identifier=ontral-boundary-mcp, transport=stdio, README carries mcp-name marker |
| five_session_plan_respects_dag | PASS | 19 modules across 6 phases; ordering violations=[]; unscheduled=[] |
| ten_session_plan_states_real_width | PASS | ten-session analysis states the real parallel width and models coding sessions, sandbox executions, model-provider quota, CPU/RAM and integration queue separately |

## What the less obvious checks do

- `no_obsolete_mcp_apis` scans every document for APIs removed or deprecated in MCP 2026-07-28 (initialize handshake, session header, ping, logging/setLevel, resource subscribe, sampling and roots requests, Tasks `tasks/result`/`tasks/list`, HTTP+SSE, the old resource-not-found code, FastMCP naming) and requires each mention to be marked as removed, deprecated or legacy on the same line.
- `resource_uris_documented` matches every `boundary://` URI in every document against the templates in `mcp/resources.json`.
- `readme_commands_match_cli` matches every `boundary <command>` invocation in user-facing documents against `contracts/cli.json`.
- `no_safe_or_fabricated_claims` flags absolute safety language, claims that external gates are satisfied, adoption or star counts, and host-compatibility claims unless the same line negates or qualifies them.
- `client_compatibility_not_fabricated` requires every host row in `mcp/CLIENT_COMPATIBILITY.md` to say `NOT TESTED` until a real host run exists.
- `sdk_versions_pinned` also requires the SDK security baseline (declared constraint, resolved lock, advisory assessment), explicit `validate_token_resource=True` in BM-16, and no statement that `mcp` 2.3.x is affected by a published advisory.
- `harbor_baseline_consistent` requires the pinned Harbor release and commit in BM-04 and the Harbor documents, forbids naming `rewards.json` as a reward file (Harbor issue 2532), and forbids giving `reward.txt` precedence over `reward.json`.


---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
