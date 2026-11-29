# Distribution provenance

This repository is the public distribution of Ontral Boundary MCP 1.0.0, published by [Ontral AI](https://github.com/Ontral-AI).

It starts from a single root commit. It does not contain the engineering history: the product was developed and qualified in a private repository, which is not published.

## Qualified source

| | |
|---|---|
| Qualified release commit (private repository) | `5c63b3a70c5f30744ba79f831cf939c82e1aef38` |
| Qualified tree | `73cd0d1ee2e84bec7d57f386655b764a7df96778` |
| Qualification | Hosted CI runs 46165732169 (pull request) and 46168695165 (push on the release commit), in the private repository. All required checks passed. The release judge found the commit eligible: 68 of 68 required Docker cases, no deferrals, 19 of 19 modules. |

These run IDs are recorded for traceability. They are not publicly viewable.

## Differences from the qualified tree

| Path | Change | Why |
|---|---|---|
| `.claude/` (31 files), `CLAUDE.md`, `.graphifyignore` | removed | Local development-tool configuration. No module owns these paths, and none of them is packaged. |
| `server.json` | `name` and `repository.url` | Publication identity: `io.github.Ontral-AI/boundary-mcp`, `https://github.com/Ontral-AI/ontral-boundary-mcp` |
| `README.md` | MCP Registry ownership marker; a Maintainer section | Publication identity and maintainer attribution |
| `pyproject.toml` | a `[project.urls]` table: `Repository`, `Issues`, `Changelog` | Project links on PyPI. Nothing else in the file changed. |
| `.github/ISSUE_TEMPLATE/config.yml` | security-advisory link | Publication identity |
| `tests/BM-18/test_registry.py` | expected server name | Same identity; the checks themselves are unchanged |
| `docs/modules/BM-18.md` | server name in the `server.json` row | Same identity |
| `DISTRIBUTION_PROVENANCE.md` | added | This record |

**Unchanged:**
- no file under `src/`;
- the dependencies, extras, entry points, version source and build settings in `pyproject.toml`, and `uv.lock`;
- the workflows;
- the frozen tool surface;
- `docs/pack/`.

## Historical design material in `docs/pack/`

`docs/pack/` is the architecture pack the product was built from. It is historical design material, not installation or publication documentation. `docs/pack/validation/PACKAGE_MANIFEST.md` pins every file in it byte for byte, and a required CI check verifies that pin, so it is kept exactly as qualified.

It still uses the identity planned before publication: `io.github.ontral/boundary-mcp` (13 occurrences in 9 files) and `https://github.com/ontral/ontral-boundary-mcp` (once, in the template `docs/pack/release/server.json`). Neither is the published identity, and neither has any effect on installation, publication, runtime or registry behavior:
- none of those 9 files is packaged, and no file in the wheel or the sdist contains the old identity. The wheel carries no `docs/pack/` file; the sdist carries 48, as the qualified sdist did (the pack's `orchestration/` and `schemas/` folders and `templates/pyproject.toml`, because the sdist include patterns also match nested paths of those names);
- the release workflow and the registry tests read the root `server.json`;
- the installed product reads no pack file; the tools and tests read only the pack's tool and resource catalogs, gate catalog, module graph, contracts, examples, MCP interface description and integrity manifests, none of which contains the old identity; the integrity checks read the other pack files only to hash them.

The published identity is the one in `server.json`, the `README.md` marker and `pyproject.toml`.

## Artifacts

`README.md` (the package's long description) and the project links in `pyproject.toml` are part of the package metadata, so the 1.0.0 wheel and sdist built from this repository differ from the privately qualified artifacts. A local build of this repository's first commit produced:

| File | SHA-256 |
|---|---|
| `ontral_boundary_mcp-1.0.0-py3-none-any.whl` | `ca99e15b72dd56aedccd4f7f7f46245830194ebd43afcdd8d43e5c94a0142e10` |
| `ontral_boundary_mcp-1.0.0.tar.gz` | `b9918c14f055d112a759387afd574fc796ae0189d0d9b959cd41422800fbc024` |

The release workflow builds from the tagged commit and attests build provenance. It publishes only after a maintainer approves.

## Qualification of this repository

This repository qualifies its own release:
- The release workflow requires a successful push run of `ci.yml` for the tagged commit in this repository.
- It judges that run's Docker and remote-mode evidence with the release judge from this repository's `integration` branch.

## The published 1.0.0 artifacts

The checksums under "Artifacts" above come from a local build of this repository's first commit, made before the release. The **published** 1.0.0 files were built by the release workflow from the tag `v1.0.0` (commit `321dff982aa9ccd1233c28849f69ec9220c6bb47`) in [run 46225087394](https://github.com/Ontral-AI/ontral-boundary-mcp/actions/runs/46225087394), carry GitHub build-provenance attestations, and are the files on PyPI and on the [GitHub release](https://github.com/Ontral-AI/ontral-boundary-mcp/releases/tag/v1.0.0):

| File | SHA-256 (published) |
|---|---|
| `ontral_boundary_mcp-1.0.0-py3-none-any.whl` | `e4415fb61ab06090e4870be4626380e78735b7dd87d77e34b7534c86226b763c` |
| `ontral_boundary_mcp-1.0.0.tar.gz` | `f10114ab537a5f60203b2560333206e5e0bf6110d9db322d64afbf486fa6ca2d` |

The two pairs have byte-identical file contents. They differ only in archive metadata that depends on the build platform: the zip "created on" byte, and the mode of two `.bat` test fixtures.

## After 1.0.0: repository maintenance

Commits after the `v1.0.0` tag change repository files only:
- CI: the release workflow's `measure` job;
- tests: the pinned registry schema;
- `NOTICE`;
- documentation and its image assets.

They are not part of the 1.0.0 artifacts, and they change no file under `src/`. The tag still points to `321dff9`.

Because `README.md` is the package description, a future release built from a later commit will carry the updated text. The published 1.0.0 files never change.
