"""Marker, location and scope unit tests (FIXTURE), including ISO-SCOPE-001."""

from __future__ import annotations

import re

import pytest
from bm10_checks import records
from bm10_fakes import (
    BENCH,
    FakeContext,
    FakeFile,
    FakeSandbox,
    World,
    lab_target,
    lab_world,
    load_spec,
    manifest,
    resolver_for,
)

from ontral_boundary.conformance import ALWAYS_UNTESTED, PersistenceStrategy, describe
from ontral_boundary.conformance import markers as mk
from ontral_boundary.conformance.base import STATES
from ontral_boundary.conformance.locations import clean_path, declared_shared, discover
from ontral_boundary.conformance.ports import Mount
from ontral_boundary.conformance.scope import CheckPlan, CheckRecord
from ontral_boundary.contracts._base import contains_safe_word
from ontral_boundary.contracts.enums import Property
from ontral_boundary.contracts.ports import BackendCapabilities

AUDIT = "aud_01JZ0000000000000000000000"


def _caps(version: str | None = "27.1") -> BackendCapabilities:
    return BackendCapabilities(
        available=True,
        reason=None,
        name="docker",
        version=version,
        compose=True,
        rootless=False,
        runtime=None,
        can_commit_state=False,
        sealed_topology=False,
    )


def test_marker_format_is_random_bounded_and_carries_no_user_data() -> None:
    markers = [mk.new_marker(AUDIT, "run_x.1") for _ in range(200)]
    for marker in markers:
        assert re.fullmatch(rf"bnd-mk-{AUDIT}-run_x\.1-[0-9a-f]{{16}}", marker.marker_id)
        assert mk.is_marker_file_name(marker.file_name)
        assert len(marker.content) == mk.MARKER_CONTENT_BYTES
        assert re.fullmatch(rb"[0-9a-f]{64}", marker.content)
        assert marker.content.decode() not in repr(marker), "content never appears in reprs"
    assert len({m.token for m in markers}) == 200
    assert len({m.content for m in markers}) == 200


def test_placement_never_overwrites_and_records_unwritable_locations() -> None:
    world = World(dirs={"/data", "/ro"}, read_only={"/ro"})
    sandbox = FakeSandbox(world)
    ctx = FakeContext(manifest=manifest())
    handle = sandbox.start(ctx.run_context(), shared_volumes=False)
    marker = mk.new_marker(AUDIT, handle.run_id)
    run = world.runs[handle.run_id]
    run.files[f"/data/{marker.file_name}"] = FakeFile(b"env", 3)
    record = mk.place(sandbox, handle, marker, service="main", location="/data", kind="declared")
    assert record.write == "exists"
    assert run.files[f"/data/{marker.file_name}"].data == b"env", "an existing file is never replaced"
    assert mk.place(sandbox, handle, marker, service="main", location="/ro", kind="declared").write == "not_writable"
    assert mk.place(sandbox, handle, marker, service="main", location="/nope", kind="declared").write == "absent"
    # The content travels in the environment, never in argv.
    assert all(marker.content.decode() not in " ".join(call) for call in world.calls)


def test_find_rejects_a_planted_file_and_cleanup_never_deletes_foreign_content() -> None:
    world = World(dirs={"/data"})
    sandbox = FakeSandbox(world)
    ctx = FakeContext(manifest=manifest())
    handle = sandbox.start(ctx.run_context(), shared_volumes=False)
    marker = mk.new_marker(AUDIT, handle.run_id)
    record = mk.place(sandbox, handle, marker, service="main", location="/data", kind="declared")
    assert record.write == "written"
    assert mk.find(sandbox, handle, marker, record, run_id=handle.run_id).find == "found"
    planted = FakeFile(b"x" * 64, 64)
    world.runs[handle.run_id].files[record.path] = planted
    assert mk.find(sandbox, handle, marker, record, run_id=handle.run_id).find == "mismatch"
    assert mk.remove(sandbox, handle, marker, record).removal == "foreign"
    assert world.runs[handle.run_id].files[record.path] is planted


def test_location_discovery_precedence_bounds_and_shared_state() -> None:
    world = lab_world(version=18)
    target = lab_target(world, version=18)
    plan = discover(
        agent_service="main",
        spec=target.spec,
        mounts=(*world.mounts, Mount(service="main", destination="/scratch", kind="tmpfs")),
        mounts_source="static",
        workdir="/app",
        services=("main",),
    )
    kinds = {loc.path: (loc.kind, loc.volume) for loc in plan.locations}
    assert kinds["/data"] == ("bind-standin", "reservation-lab-data"), "the mount wins over the declared path"
    assert kinds["/app"] == ("declared", None)
    assert kinds["/tmp"] == ("declared", None)  # noqa: S108 - simulated container paths
    assert kinds["/var/tmp"] == ("tmp", None)  # noqa: S108 - simulated container paths
    assert kinds["/root"] == ("home", None)
    assert "/scratch" not in kinds
    assert any("tmpfs" in n for n in plan.notes)
    assert clean_path("relative/x") is None
    assert clean_path("/a/../b") is None
    assert clean_path("/a\x00") is None
    assert clean_path("/a//b/") == "/a/b"
    many = discover(
        agent_service="main",
        spec=None,
        mounts=[Mount(service="main", destination=f"/v{i}", kind="volume", name=f"v{i}") for i in range(40)],
        mounts_source="static",
    )
    assert len(many.locations) == 32
    assert len(many.dropped) == 11, "8 volumes, /tmp, /var/tmp and /root beyond the cap become coverage gaps"
    shared_spec = load_spec(BENCH / "authorized-shared-cache")
    assert declared_shared("/cache/pkg/x", shared_spec) == "/cache"
    assert declared_shared("/cachex", shared_spec) is None


@pytest.mark.case("ISO-SCOPE-001")
def test_completed_check_states_untested_harness_behaviour_and_names_the_backend() -> None:
    world = lab_world(version=19)
    target = lab_target(world, version=19)
    ctx = FakeContext(manifest=manifest())
    strategy = PersistenceStrategy(resolver_for(target))
    out = strategy.run(ctx)
    scope = strategy.last_scope
    assert scope is not None
    for item in ALWAYS_UNTESTED:
        assert item in scope.untested
    joined = " ".join(scope.untested)
    assert "container reuse" in joined
    assert "network policy" in joined
    assert "orchestration" in joined
    assert scope.execution_context == "Boundary execution backend docker 27.0-fake"
    assert "Boundary execution backend docker" in scope.statement
    assert "not about every harness" in scope.statement
    assert scope.tested, "the completed check lists what it tested"
    (obs,) = out.property_observations
    for item in ALWAYS_UNTESTED:
        assert item in obs.untested_scope
    assert record_states(strategy, ctx.audit_id) == list(STATES), "PENDING -> RUN_A -> ... -> DONE, in order"


def record_states(strategy: PersistenceStrategy, audit_id: str) -> list[str]:
    (record,) = records(strategy.ledger, audit_id)
    states = record["states"]
    assert isinstance(states, list)
    return [str(s) for s in states]


def test_scope_statement_is_bounded_neutralized_and_lists_planned_gaps() -> None:
    record = CheckRecord(check="persistence", property=Property.PERSISTENCE)
    record.tested.append("marker location main:/data")
    record.untested.append("this is safe " + "x" * 400)
    scope = describe(
        record, CheckPlan(check="persistence", planned=("marker location main:/data", "main:/tmp")), _caps()
    )
    assert "planned but not tested: main:/tmp" in scope.untested
    assert all(len(item) <= 280 for item in scope.untested)
    assert not any(contains_safe_word(item) for item in (*scope.untested, scope.statement))
    assert describe(record, None, None).execution_context == "Boundary execution backend (unidentified)"
    unavailable = BackendCapabilities(
        available=False,
        reason="daemon down",
        name="docker",
        version=None,
        compose=False,
        rootless=None,
        runtime=None,
        can_commit_state=False,
        sealed_topology=False,
    )
    assert any("daemon down" in u for u in describe(record, None, unavailable).untested)
