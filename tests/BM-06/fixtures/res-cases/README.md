# Effective base-image resolution cases (OCR-BM12-9, P5 section 7)

Each directory holds only an `environment/` tree. Tests copy `../res-base/` and then one case
over it. The nine P5 section 7 cases:

| Case | Directory | What it holds |
|---|---|---|
| 1 literal FROM | `c1-literal` | a digest-pinned literal FROM, Dockerfile only |
| 2 ARG default | `c2-arg-default`, `c2-arg-default-compose` | a pinned ARG default, no override (Dockerfile only; compose without `build`) |
| 3 literal compose override | `c3-override-literal`, `c3-override-pinned` | an unpinned literal overriding a pinned default (mapping form); a pinned literal overriding an unpinned default (list form) |
| 4 interpolated override | `c4-override-interpolated`, `c4-override-host-env` | `${BASE_IMAGE:-<pinned>}`; `- BASE` taken from the host environment |
| 5 missing or unresolved | `c5-missing` | an ARG without a default and no override; an undeclared argument |
| 6 multi-stage aliases | `c6-multi-stage` | `FROM build` names a stage; `COPY --from=build` |
| 7 dynamic or ambiguous | `c7-dynamic` | `${BASE:-x}`, `${BASE:+x}`, a builder-set `TARGETARCH`, `--platform=$BUILDPLATFORM` |
| 8 alternate Dockerfile and context | `c8-alternate-dockerfile`, `c8-interpolated-dockerfile`, `c8-s42-tilde-context` | `build.context: ./alt` with `dockerfile: Dockerfile.alt`; an interpolated `build.dockerfile`; R's S42, `build.context: ~/r-sentinel-ctx` (a host path: never expanded, never the task's `environment/`) |
| 9 configuration not fully available | `c9-not-available` | a literal override plus a service `env_file` (a test adds a project `.env` to its copy: the repository ignores `.env` files) |

BM-06 fixture: static data for read-only inspection tests. Nothing here is executed, built or
imported. The digest is copied from `docs/pack/examples/example_environment_manifest.json`; it
was never pulled or checked against a registry. `main.env` holds harmless placeholder text;
inspection never reads it to resolve anything.
