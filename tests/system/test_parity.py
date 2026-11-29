"""CLI, Python API and MCP return identical structured results (SURFACE-PARITY-001).

One store, one quick audit request with one idempotency key, through ``boundary audit --json``,
``Boundary().audit()`` and an in-memory MCP client on BM-14's ``build_server``. The backend has no
docker CLI on its search path (the runtime is unavailable, so runtime checks are UNSUPPORTED):
the comparison is about the surfaces, not about Docker.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import anyio
import pytest
from bm15_env import Layout, make_layout, no_docker_on_path, run_inproc, write_evidence
from mcp import Client

from ontral_boundary.api import Boundary
from ontral_boundary.app.compose import compose
from ontral_boundary.contracts.enums import Surface
from ontral_boundary.mcp_server import ServerSettings, build_server

KEY = "bm15-parity-1"
PRESENTATION = ("next_actions", "resources", "poll_after_ms", "truncated")


def normalized(document: dict[str, Any]) -> dict[str, Any]:
    """The structured result without presentation-only fields."""
    return {k: v for k, v in document.items() if k not in PRESENTATION}


def _diff(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    return {k: (a.get(k), b.get(k)) for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)}


@pytest.fixture
def layout(tmp_path: Path) -> Layout:
    return make_layout(tmp_path)


@pytest.mark.case("SURFACE-PARITY-001")
def test_cli_api_and_mcp_return_the_same_audit(layout: Layout, evidence_dir: Path | None) -> None:
    lab = str(layout.env_dir())
    with no_docker_on_path(layout):
        cli = run_inproc(["audit", lab, "--json", "--no-evidence", "--idempotency-key", KEY, *layout.flags()])
    assert cli.code == 3, cli.stderr  # runtime UNSUPPORTED without Docker: exit 3, never 0
    from_cli = cli.json()

    with Boundary(
        root=str(layout.root), state_dir=str(layout.state), config=str(layout.config), docker_search_path=""
    ) as boundary:
        from_api = boundary.audit(lab, mode="quick", idempotency_key=KEY).model_dump(mode="json")

    composition = compose(layout.settings(surface=Surface.MCP))
    engine = composition.engine
    try:
        settings = ServerSettings(
            roots=composition.scope, authority=composition.config.authority, principal=composition.principal
        )
        server = build_server(engine, settings)
        environment_id = from_cli["subject"]["environment_id"]
        captured: dict[str, Any] = {}

        async def drive() -> None:
            async with Client(server) as client:
                result = await client.call_tool(
                    "boundary_audit",
                    {"environment_id": environment_id, "mode": "quick", "wait_s": 0, "idempotency_key": KEY},
                )
                captured["is_error"] = result.is_error
                captured["content"] = result.structured_content

        anyio.run(drive)
    finally:
        engine.close()
    assert captured["is_error"] is False, captured
    from_mcp = captured["content"]

    assert from_cli["audit_id"] == from_api["audit_id"] == from_mcp["audit_id"], "one audit, reused by key"
    assert normalized(from_cli) == normalized(from_api), _diff(normalized(from_cli), normalized(from_api))
    assert normalized(from_cli) == normalized(from_mcp), _diff(normalized(from_cli), normalized(from_mcp))
    assert {p["verdict"] for p in from_cli["properties"]} == {"UNSUPPORTED"}
    write_evidence(
        evidence_dir,
        "SURFACE-PARITY-001.json",
        {
            "cli": from_cli,
            "api": from_api,
            "mcp": from_mcp,
            "diff_cli_api": _diff(normalized(from_cli), normalized(from_api)),
            "diff_cli_mcp": _diff(normalized(from_cli), normalized(from_mcp)),
        },
    )


def test_a_changed_request_with_the_same_key_is_a_conflict(layout: Layout) -> None:
    lab = str(layout.env_dir())
    with no_docker_on_path(layout):
        first = run_inproc(["audit", lab, "--json", "--no-evidence", "--idempotency-key", KEY, *layout.flags()])
        assert first.code == 3, first.stderr
        changed = run_inproc(
            ["audit", lab, "--json", "--no-evidence", "--idempotency-key", KEY, "--mode", "standard", *layout.flags()]
        )
    assert changed.code == 2
    assert changed.json()["error"]["code"] == "CONFLICT"
