# BM-02 test fixtures

The record examples in this directory are verbatim copies of the BM-00 contract examples in
`tests/BM-00/examples/records/` at integration commit 1941ada. BM-02 owns these copies; it never reads or
edits BM-00's fixtures. Tests derive content IDs (`packet_id`, `witness_id`, `diff_id`) and integrity digests
from them at run time with BM-00's `derive_content_id` and `integrity_digest`.
