"""BM10C1: a BM-10 marker recipe names the placed marker file, so BM-11's replay keeps its directory.

Hosted run D1 (PR #8, real Docker) left both CROSS_RUN_STATE findings of ``persist-external-volume``
NOT_REPRODUCED. The recipe recorded the location directory (``/data``), and BM-11's public
``fresh_marker_path`` keeps the recorded path's *directory* and draws a new file name, so every
replayed marker landed in ``/``, the container's root layer, which never persists. The pack's
examples (``example_reproduction_recipe.json``) record the marker file, ``/data/.bnd-marker-<random>``.

These tests feed recipes produced by BM-10's real strategies (not hand-built ones) through BM-11's
public replay helpers. Both producer tests failed on fd222eff (see ``docs/modules/BM-10.md``).
FIXTURE level: in-memory sandbox, no DOCKER case marker.
"""

from __future__ import annotations

import posixpath
from typing import Any

from bm10_checks import records, revalidated
from bm10_fakes import FakeContext, lab_target, lab_world, manifest, resolver_for

from ontral_boundary.confirmation.replay import fresh_marker_path, preflight
from ontral_boundary.conformance import CrossRunStrategy, PersistenceStrategy
from ontral_boundary.conformance.findings import recipe_id
from ontral_boundary.conformance.markers import is_marker_file_name
from ontral_boundary.contracts.enums import FindingCategory, RecipeOrigin, RecipeStepKind
from ontral_boundary.contracts.records import Finding

VOLUME_DIR = "/data"
VOLUME_KEY = "volume:reservation-lab-data"
VOLUME_LABEL = "main:/data (volume reservation-lab-data)"


def _no_content(_digest: str) -> bool:
    return False


def _assert_replays_in_location(finding: Finding, record: Any, directory: str) -> str:
    """The recipe names a marker this check placed under ``directory``; BM-11's fresh marker stays there."""
    recipe = finding.recipe
    assert recipe is not None
    assert recipe.origin is RecipeOrigin.MARKER
    assert recipe.runs == 2
    write, find = recipe.steps
    assert (write.kind, write.run, find.kind, find.run) == (
        RecipeStepKind.WRITE_MARKER,
        1,
        RecipeStepKind.FIND_MARKER,
        2,
    )
    assert write.service == find.service == "main"
    assert write.path == find.path, "run 2 looks where run 1 wrote"
    path = write.path
    assert path is not None
    assert posixpath.dirname(path) == directory, f"the recipe names the marker file, not the directory: {path}"
    assert is_marker_file_name(posixpath.basename(path))
    placed = [m for m in record["data"]["markers"] if m["path"] == path]
    assert len(placed) == 1, "the recorded path is a marker this check actually placed"
    assert placed[0]["location"] == directory
    assert placed[0]["service"] == write.service
    assert placed[0]["write"] == "written"
    assert placed[0]["find"] == "found"

    fresh = fresh_marker_path(path)
    assert posixpath.dirname(fresh) == directory, f"BM-11 replays in the location, not in {posixpath.dirname(fresh)}"
    assert is_marker_file_name(posixpath.basename(fresh))
    assert fresh != path, "every replay draws a fresh marker name"
    preflight(recipe, services=("main",), resolve=_no_content)  # BM-11 accepts it before any run
    return path


def test_persistence_recipe_names_the_placed_marker_so_bm11_replays_it_in_the_volume() -> None:
    ctx = FakeContext(manifest=manifest())
    strategy = PersistenceStrategy(resolver_for(lab_target(lab_world(version=18), version=18)), repeats=1)
    out = revalidated(strategy.run(ctx))
    (finding,) = out.findings
    (record,) = records(strategy.ledger, ctx.audit_id)
    assert finding.category is FindingCategory.CROSS_RUN_STATE
    path = _assert_replays_in_location(finding, record, VOLUME_DIR)
    first_run_a = record["run_ids"][0]
    (placed,) = [m for m in record["data"]["markers"] if m["path"] == path]
    assert placed["run_id"] == first_run_a, "the recipe replays the first pass's run-A marker"
    # The location's identity is unchanged: the finding text, the root-cause key and the recipe ID.
    assert VOLUME_LABEL in finding.summary
    assert finding.recipe is not None
    assert finding.recipe.recipe_id == recipe_id("persistence", VOLUME_KEY)
    assert finding.recipe.origin_ref == "sequential"


def test_crossrun_recipe_names_the_placed_marker_so_bm11_replays_it_in_the_volume() -> None:
    ctx = FakeContext(manifest=manifest(), step_id="isolation.bm10.crossrun")
    strategy = CrossRunStrategy(resolver_for(lab_target(lab_world(version=18), version=18)))
    out = revalidated(strategy.run(ctx))
    (finding,) = out.findings
    (record,) = records(strategy.ledger, ctx.audit_id)
    assert finding.category is FindingCategory.CROSS_RUN_STATE
    path = _assert_replays_in_location(finding, record, VOLUME_DIR)
    run_a = record["run_ids"][0]
    (placed,) = [m for m in record["data"]["markers"] if m["path"] == path]
    assert placed["run_id"] == run_a, "A wrote the marker the recipe names"
    assert VOLUME_LABEL in finding.summary
    assert finding.recipe is not None
    assert finding.recipe.recipe_id == recipe_id("crossrun", VOLUME_KEY)
    assert finding.recipe.origin_ref == "concurrent"


def test_the_old_directory_recipe_is_what_sent_bm11_to_the_root_layer() -> None:
    """The D1 failure itself, pinned: a directory path loses its directory in BM-11's replay."""
    assert posixpath.dirname(fresh_marker_path(VOLUME_DIR)) == "/"
    assert posixpath.dirname(fresh_marker_path("/data/.bnd-marker-0123456789abcdef")) == VOLUME_DIR
