# MCP resource catalog (generated)

Resources let an agent fetch stable audit context on demand instead of receiving it in tool results. All URIs use the `boundary://` scheme and name objects in Boundary's local store by explicit ID; there is no session-scoped resource.

## Design

| Aspect | Decision |
| --- | --- |
| URI scheme | The `boundary` scheme followed by an object kind, its ID, an optional view and an optional `cursor` query; IDs are the same handles tools return |
| Immutable versus mutable | Content-addressed objects (environment manifests, witnesses, evidence packets, diffs) are immutable; audits are mutable while RUNNING and immutable once terminal; findings change only through confirmation events, with history retained |
| Caching (2026-07-28 `CacheableResult`) | Immutable: `ttlMs` 86,400,000; running audits: 2,000; findings: 5,000; specs: 600,000. `cacheScope` is `private` for everything user-specific and `public` only for static guides |
| Content type | `application/json` (canonical JSON) for records; `text/markdown` for witness and report views and guides |
| Pagination | Findings (25 per page) and timelines (100 events per page) use a `cursor` query parameter; `boundary_get` offers the same paging for hosts that cannot read resources |
| Access scope | Every read checks the caller's principal against the handle binding (local: OS user; remote: OAuth subject); foreign or unknown IDs return the protocol's resource-not-found error (`-32602`) |
| Expiration | Handles expire only through `boundary gc` retention; expired handles return `HANDLE_EXPIRED` through `boundary_get` |
| Listing | `resources/list` returns the static guides plus up to 20 most recent audits and evidence packets for @-mention convenience; everything else is reached through templates |

Static guide topics for `boundary://guide/{topic}`: `spec-format`, `finding-taxonomy`, `evidence-levels`, `audit-modes`, `safe-claims`.

## Resource templates

| URI template | MIME type | Mutability | ttlMs | cacheScope | Pagination | Description |
| --- | --- | --- | ---: | --- | --- | --- |
| `boundary://environment/{environment_id}` | application/json | immutable (content-addressed) | 86400000 | private | none | Normalized environment manifest from boundary_inspect. |
| `boundary://spec/{spec_id}` | application/json | immutable (content-addressed); approval state is a separate field | 600000 | private | none | Parsed BoundarySpec with requirement IDs, validation issues and approval records. |
| `boundary://audit/{audit_id}` | application/json | mutable while RUNNING; immutable once terminal | 2000 | private | none | Full audit result (same schema as boundary_audit output, without size truncation). |
| `boundary://audit/{audit_id}/findings{?cursor}` | application/json | mutable while RUNNING | 2000 | private | cursor query parameter, 25 findings per page | Paged finding list for an audit. |
| `boundary://audit/{audit_id}/timeline{?cursor}` | application/json | append-only while RUNNING | 2000 | private | cursor query parameter, 100 events per page | Execution receipts and phase timeline. |
| `boundary://finding/{finding_id}` | application/json | evidence level advances only through confirmation; history retained | 5000 | private | none | Finding with category, requirement, evidence, reproducibility and scope. |
| `boundary://witness/{witness_id}` | application/json | immutable | 86400000 | private | none | BoundaryWitness (machine-readable). |
| `boundary://witness/{witness_id}/markdown` | text/markdown | immutable | 86400000 | private | none | Human-readable witness. |
| `boundary://evidence/{packet_id}` | application/json | immutable | 86400000 | private | none | Boundary Evidence Format v1 packet. |
| `boundary://evidence/{packet_id}/report` | text/markdown | immutable | 86400000 | private | none | Markdown report rendered from the packet. |
| `boundary://diff/{diff_id}` | application/json | immutable | 86400000 | private | none | BoundaryDiff result with per-evidence decisions. |
| `boundary://guide/{topic}` | text/markdown | immutable per server version | 86400000 | public | none | Static guides: spec-format, finding-taxonomy, evidence-levels, audit-modes, safe-claims. Listed in resources/list. |

Machine-readable source: [resources.json](resources.json).

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
