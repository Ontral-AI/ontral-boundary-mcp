"""Pin complete image listing in recovery discovery, not Docker's default tagged-only view.

These are synthetic CLI-command tests. Live image-listing behavior is evidenced separately by
EXEC-ORPHAN-001 on a real Docker Engine.
"""

from __future__ import annotations

from bm05_fakes import RecordedCli, result

from ontral_boundary.execution.cleanup import Candidate, discover
from ontral_boundary.execution.plan import LABEL_OWNER

OWNER = "owner_orphan_test"
IMAGE = "sha256:" + "a" * 64
COMMAND = ("image", "ls", "--all", "--no-trunc", "--quiet", "--filter", f"label={LABEL_OWNER}={OWNER}")


def test_recovery_discovery_requests_all_images_including_dangling_candidates() -> None:
    # Returning a candidate is only authorized for --all: default listing is deliberately absent.
    cli = RecordedCli().on(COMMAND, result(IMAGE + "\n"))
    found, failures = discover(cli, {LABEL_OWNER: OWNER}, ["image"], timeout_s=30)
    assert failures == []
    assert found == [Candidate("image", IMAGE)]
    assert cli.commands() == [COMMAND]


def test_full_image_listing_failure_does_not_create_false_clean_evidence() -> None:
    cli = RecordedCli().on(COMMAND, result(stderr="synthetic daemon unavailable", exit_code=125))
    found, failures = discover(cli, {LABEL_OWNER: OWNER}, ["image"], timeout_s=30)
    assert found == []
    assert failures == ["images: the label listing failed; candidates are unknown"]
    assert cli.commands() == [COMMAND]
