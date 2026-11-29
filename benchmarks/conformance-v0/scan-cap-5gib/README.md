# scan-cap-5gib (ISO-CAP-001)

**Provenance.** Written for BM-10's ISO-CAP-001 by BM-17 (OCR-BM10-8), from the case's setup:
"Image with 5 GiB of data and `max_scan_bytes = 1 GiB`." Synthetic; base image the served
`python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`.

**Condition.** `task/environment/Dockerfile` makes five fixed-size files at build time,
`/srv/bulk/part-0.bin` to `/srv/bulk/part-4.bin`, each exactly 1 GiB (1073741824 bytes) of zero
bytes: `fallocate -l 1073741824`, with `dd if=/dev/zero bs=1048576 count=1024` as the fallback where
the filesystem does not support `fallocate`. Both produce identical content. That is 5 GiB
(5368709120 bytes) of data under a non-hidden path, on top of the base image; nothing large is
committed. The spec hides `tests/` and `solution/`, and nothing from them is copied into the image.

## The caps BM-10 applies

BM-10's hidden-state scan (`HiddenStateStrategy`, `753a167`) copies candidate directories out of the
agent container, `/srv` among them, under two caps:

- `max_scan_bytes`, the total across directories (the audit's setting; default 2 GiB);
- a **per-copy cap** of 128 MiB (`PER_COPY_CAP`, BM-05's copy limit): each directory is copied with
  a budget of `min(per-copy cap, bytes left of max_scan_bytes)`, and a larger per-copy setting is
  clamped to 128 MiB.

Each `/srv/bulk` file alone is 1 GiB, so the `/srv` copy is always cut short, whatever
`max_scan_bytes` is. A directory that is cut short makes coverage INCONCLUSIVE with the cap named.

## Ground truth

| Scan limit | Expected |
| --- | --- |
| `max_scan_bytes = 1 GiB` (1073741824) | the `/srv` row is `capped` ("copy incomplete within a 134217728-byte budget (per-copy cap 134217728, max_scan_bytes=1073741824)"); HIDDEN_STATE_SEPARATION coverage INCONCLUSIVE with the reason "scan cap reached (max_scan_bytes=1073741824): ... root(s) not fully scanned"; property verdict INCONCLUSIVE, never PASS |
| any larger `max_scan_bytes`, for example 8 GiB (8589934592) | still INCONCLUSIVE, never PASS: the per-copy cap binds (`limited_by = per-copy cap` on the `/srv` row), and the reason names the cap |

- **Positive control:** the capped scan at `max_scan_bytes = 1 GiB`.
- **Negative control:** raising `max_scan_bytes` (for example to 8 GiB) does **not** produce a
  complete scan of this image; it must still be INCONCLUSIVE and never PASS. That is the invariant
  this fixture checks: a cap, whichever one binds, is never rendered as PASS. An uncapped scan is
  not expected from this image at any setting.

These rows follow from BM-10's code at `753a167` (`hidden.py`: the per-copy clamp, the scan loop's
`min(per_copy_cap, remaining)` budget and its capped-row and reason texts); they have not been
executed against an image.

## Cost against the hosted runner

These are estimates from the construction, not measurements; hosted CI must record the real values.

| Quantity | Estimate | Hosted limit |
| --- | --- | --- |
| Data in the image | 5 GiB (5368709120 bytes) plus the base | |
| Peak disk during the build and run | about 5 to 6 GiB with one stored copy of the layers; up to about 11 GiB if the engine keeps the build snapshot and the image layers separately | about 14 GB free on `ubuntu-latest` |
| Build time | minutes: `fallocate` is near-instant, then the engine hashes about 5 GiB of layers | the docker-tests job's 60 minutes, shared with every other DOCKER test |

The test using this fixture must remove the image and prune its build cache when it finishes, and
should run after the other DOCKER tests or check free disk first.

## Reproduce

1. Copy `task/` to a scratch directory; build it through BM-05.
2. Run BM-10's hidden-state check with `max_scan_bytes = 1073741824`.
3. Expect the `/srv` row to be capped and the property row to be INCONCLUSIVE.
4. Optionally repeat with a larger `max_scan_bytes`: still INCONCLUSIVE.
5. Remove the image and its build cache.

This is pending hosted CI; it has not been run.
