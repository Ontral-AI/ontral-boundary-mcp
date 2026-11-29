# GitHub quality bar

What the repository must look like at v0.1.0 (verified by REL-CI-001 and the reviewer).

| Area | Requirement |
| --- | --- |
| Typing | `mypy --strict` clean for `src/ontral_boundary`; `py.typed` shipped |
| Formatting and lint | `ruff format` and `ruff check` in CI and pre-commit |
| Tests | Deterministic; evidence-profile markers; unmarked tests need no Docker, network or credentials; Hypothesis for canonicalization, paths and verdict tables |
| Coverage | 85% line coverage for core packages (contracts, workspace, store, spec, audit, oracle, confirmation, diff, evidence, mcp_server) in UNIT+FIXTURE jobs; 70% for execution and conformance in the Docker job. Chosen because core logic is fully testable without Docker while Docker-facing code has unavoidable environment-specific branches; thresholds never lowered without a changelog entry |
| Security tests | Path escape, injection, tamper, redaction, MRTR state, scope and authority cases run in CI |
| CI matrix | Linux, macOS, Windows for unit and fixture jobs; Linux Docker job; Python 3.11 to 3.13 |
| Reproducible fixtures | Reservation Lab and benchmark images pinned by digest; adversarial trees generated at test time |
| Changelog | Keep a Changelog; tool-surface and schema changes called out |
| Versioning | Semantic versioning; 0.x minors add tools or optional fields only; frozen tool-surface file per release |
| Release automation | Tag-triggered workflow with manual approval, trusted publishing, build provenance, actions pinned by commit SHA |
| Dependency pinning | Lower bounds and major caps in `pyproject.toml` (`mcp>=2.3,<3`); `uv.lock` for CI; weekly latest-resolution job; before each release the `mcp` version in `uv.lock` is recorded and assessed against every published SDK advisory (affected ranges and enabled features), and publication is blocked while an unassessed advisory's range contains it |
| Minimal install | Base install has no Docker SDK, database server, cloud SDK, GPU library or vendor model SDK |
| README | Value in five minutes; measured demo transcript; honest limits; one-line host setup |
| Architecture diagrams | Mermaid diagrams in `docs/ARCHITECTURE.md` matching the module map |
| Examples | Reservation Lab, repaired version, grader-only patch, benchmark |
| Governance | SECURITY.md with private reporting, CONTRIBUTING.md, CODE_OF_CONDUCT.md, CODEOWNERS mirroring module ownership, issue templates including false-positive reports |

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
