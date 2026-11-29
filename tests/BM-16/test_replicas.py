"""MCP-STATELESS-HTTP-001: two server processes sharing a state directory serve the same handles.

Both replicas are separate OS processes running the production plugin on different loopback ports,
with the same canonical URI (as behind a load balancer), the same store, key and environments. The
audit is started on replica 1 and polled and read on replica 2 with the same token; no request or
response carries an ``Mcp-Session-Id`` header.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pytest
from bm16_http import TestIssuer, Transcript
from bm16_lab import write_task
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

HERE = Path(__file__).resolve().parent
CANONICAL = "http://localhost/mcp"
START_TIMEOUT_S = 90.0


@contextlib.contextmanager
def _replica(tmp: Path, name: str, script: str, config: dict[str, Any]) -> Iterator[str]:
    """Start ``script`` as a replica process; it binds its own port and reports it in a ready file."""
    ready = tmp / f"{name}.ready"
    path = tmp / f"{name}.json"
    path.write_text(json.dumps({**config, "ready": str(ready)}), encoding="utf-8")
    log = (tmp / f"{name}.log").open("wb")
    process = subprocess.Popen(
        [sys.executable, str(HERE / script), str(path)],
        stdout=log,
        stderr=subprocess.STDOUT,
        env=dict(os.environ),
    )
    try:
        deadline = time.monotonic() + START_TIMEOUT_S
        while not ready.is_file():  # observed state: the replica listens on the port it chose
            if process.poll() is not None:
                raise RuntimeError(
                    f"replica {name} exited: {(tmp / f'{name}.log').read_text(errors='replace')[-2000:]}"
                )
            if time.monotonic() > deadline:
                raise RuntimeError(f"replica {name} did not start")
            time.sleep(0.1)
        port = int(json.loads(ready.read_text(encoding="utf-8"))["port"])
        base = f"http://127.0.0.1:{port}"
        with httpx2.Client(trust_env=False, timeout=5) as client:
            while True:
                with contextlib.suppress(httpx2.TransportError):
                    if client.get(f"{base}/.well-known/oauth-protected-resource/mcp").status_code == 200:
                        break
                if process.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f"replica {name} does not answer")
                time.sleep(0.1)
        yield f"{base}/mcp"
    finally:
        process.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(30)
        if process.poll() is None:
            process.kill()
            process.wait(30)
        log.close()


def _lab_replica(tmp: Path, name: str, lab: Path, issuer: TestIssuer) -> contextlib.AbstractContextManager[str]:
    config = {"lab": str(lab), "canonical_uri": CANONICAL, "issuer": issuer.issuer, "jwks_uri": issuer.jwks_uri}
    return _replica(tmp, name, "bm16_replica.py", config)


def test_replicas_sharing_a_store_serve_the_same_handles_without_affinity(
    tmp_path: Path, issuer: TestIssuer, transcript: Transcript
) -> None:
    """Seam test over the lab replica (``bm16_replica.py``, the lab facade): bound to no case.

    MCP-STATELESS-HTTP-001 passes only through the composed test below (``bm16_cases``).
    """
    lab = tmp_path / "shared-lab"
    for env in ("a", "b"):
        write_task(lab / "srv" / "envs" / env, env)
    token = issuer.mint(sub="alice", aud=CANONICAL, scope="boundary.read boundary.audit")
    headers_seen: list[dict[str, str]] = []

    async def record(response: httpx2.Response) -> None:
        headers_seen.append({k.lower(): v for k, v in response.headers.items()})

    async def call(url: str, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        async with (
            httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {token}"},
                trust_env=False,
                timeout=httpx2.Timeout(60.0),
                event_hooks={"response": [record]},
            ) as http,
            Client(streamable_http_client(url, http_client=http)) as client,
        ):
            result = await client.call_tool(tool, arguments)
            content = result.structured_content
            assert isinstance(content, dict)
            return content

    async def read(url: str, uri: str) -> str:
        async with (
            httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {token}"},
                trust_env=False,
                timeout=httpx2.Timeout(60.0),
                event_hooks={"response": [record]},
            ) as http,
            Client(streamable_http_client(url, http_client=http)) as client,
        ):
            result = await client.read_resource(uri)
            return json.dumps(result.model_dump(mode="json"))

    from bm16_lab import manifest_of

    env_id = manifest_of(lab / "srv" / "envs" / "a").environment_id
    with (
        _lab_replica(tmp_path, "replica-1", lab, issuer) as one,
        _lab_replica(tmp_path, "replica-2", lab, issuer) as two,
    ):
        started = anyio.run(call, one, "boundary_audit", {"environment_id": env_id, "wait_s": 0})
        audit_id = started["audit_id"]
        on_two = anyio.run(call, two, "boundary_status", {"audit_id": audit_id})
        on_one = anyio.run(call, one, "boundary_status", {"audit_id": audit_id})
        resource_two = anyio.run(read, two, f"boundary://audit/{audit_id}")
        transcript.note(
            "running",
            {"started_on_1": started, "status_on_2": on_two, "status_on_1": on_one, "resource_on_2": resource_two},
        )
        assert on_two["status"] == "RUNNING"
        assert on_one["status"] == "RUNNING"
        assert audit_id in resource_two
        (lab / "release").write_bytes(b"")
        deadline = time.monotonic() + 60
        final: dict[str, Any] = {}
        while time.monotonic() < deadline:
            final = anyio.run(call, two, "boundary_status", {"audit_id": audit_id})
            if final.get("status") == "COMPLETED":
                break
            time.sleep(0.2)
        assert final.get("status") == "COMPLETED"
        assert anyio.run(call, one, "boundary_status", {"audit_id": audit_id})["status"] == "COMPLETED"
        # Another principal still cannot see it on either replica.
        token_b = issuer.mint(sub="bob", aud=CANONICAL, scope="boundary.read")
        with httpx2.Client(trust_env=False, timeout=30) as raw:
            from bm16_http import post_rpc

            for url in (one, two):
                response = post_rpc(
                    raw, url, token_b, "tools/call", {"name": "boundary_status", "arguments": {"audit_id": audit_id}}
                )
                transcript.add(f"bob on {url}", response)
                assert response.status_code == 200
                assert '"NOT_FOUND"' in response.text
        transcript.note("completed", {"final_on_2": final})
    assert headers_seen
    assert all("mcp-session-id" not in headers for headers in headers_seen)
    transcript.note("session headers", {"responses": len(headers_seen), "mcp-session-id": 0})


@pytest.mark.case("MCP-STATELESS-HTTP-001")
def test_composed_replicas_serve_the_same_handles_without_affinity(
    tmp_path: Path, issuer: TestIssuer, transcript: Transcript
) -> None:
    """The same, on BM-15's real composition: two ``boundary mcp serve --http`` processes, one state directory.

    Each replica is a separate OS process running ``cli.main.run`` with BM-05's fake docker CLI
    (``bm16_composed_replica.py``). They share the user config (``[remote]``), the store key, the
    store, the request-state key and the nonce store. An audit started on replica 1 is polled and
    read on replica 2 with the same token; no response carries ``Mcp-Session-Id``; bob gets the
    same NOT_FOUND as for a random ID on both.
    """
    from bm16_composed import DEFAULT_PRINCIPALS, make_layout, remote_toml
    from bm16_http import post_rpc

    from ontral_boundary.contracts.ids import mint_handle

    layout = make_layout(tmp_path / "shared", ("a", "b"))
    (layout.config / "config.toml").write_text(
        remote_toml(layout, 1, issuer, DEFAULT_PRINCIPALS, canonical=CANONICAL), encoding="utf-8", newline="\n"
    )
    config = {"root": str(layout.root), "state": str(layout.state), "config": str(layout.config)}
    token = issuer.mint(sub="alice", aud=CANONICAL, scope="boundary.read boundary.audit")
    headers_seen: list[dict[str, str]] = []

    async def record(response: httpx2.Response) -> None:
        headers_seen.append({k.lower(): v for k, v in response.headers.items()})

    async def call(url: str, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        async with (
            httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {token}"},
                trust_env=False,
                timeout=httpx2.Timeout(60.0),
                event_hooks={"response": [record]},
            ) as http,
            Client(streamable_http_client(url, http_client=http)) as client,
        ):
            result = await client.call_tool(tool, arguments)
            content = result.structured_content
            assert isinstance(content, dict), result
            return content

    async def read(url: str, uri: str) -> str:
        async with (
            httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {token}"},
                trust_env=False,
                timeout=httpx2.Timeout(60.0),
                event_hooks={"response": [record]},
            ) as http,
            Client(streamable_http_client(url, http_client=http)) as client,
        ):
            result = await client.read_resource(uri)
            return json.dumps(result.model_dump(mode="json"))

    with (
        _replica(tmp_path, "composed-1", "bm16_composed_replica.py", config) as one,
        _replica(tmp_path, "composed-2", "bm16_composed_replica.py", config) as two,
    ):
        inspected = anyio.run(call, one, "boundary_inspect", {"path": str(layout.lab("a"))})
        started = anyio.run(
            call, one, "boundary_audit", {"environment_id": inspected["environment_id"], "mode": "quick", "wait_s": 0}
        )
        audit_id = started["audit_id"]
        on_two = anyio.run(call, two, "boundary_status", {"audit_id": audit_id})
        assert on_two["audit_id"] == audit_id, on_two
        deadline = time.monotonic() + 300
        final: dict[str, Any] = on_two
        while final.get("status") not in ("COMPLETED", "INCOMPLETE", "FAILED", "CANCELLED"):
            assert time.monotonic() < deadline, final
            time.sleep(0.2)
            final = anyio.run(call, two, "boundary_status", {"audit_id": audit_id})
        resource_two = anyio.run(read, two, f"boundary://audit/{audit_id}")
        findings_two = anyio.run(read, two, f"boundary://audit/{audit_id}/findings")
        assert final["status"] == "COMPLETED", final
        assert anyio.run(call, one, "boundary_status", {"audit_id": audit_id})["status"] == "COMPLETED"
        assert audit_id in resource_two
        assert audit_id in findings_two
        token_b = issuer.mint(sub="bob", aud=CANONICAL, scope="boundary.read")
        bob: dict[str, str] = {}
        with httpx2.Client(trust_env=False, timeout=30) as raw:
            for url in (one, two):
                for label, handle in (("alice's", audit_id), ("random", mint_handle("aud"))):
                    response = post_rpc(
                        raw, url, token_b, "tools/call", {"name": "boundary_status", "arguments": {"audit_id": handle}}
                    )
                    transcript.add(f"bob, {label} audit, on {url}", response)
                    assert response.status_code == 200
                    bob[f"{label} {url}"] = response.text.replace(handle, "<ID>")
        for url in (one, two):
            assert '"NOT_FOUND"' in bob[f"alice's {url}"]
            assert bob[f"alice's {url}"] == bob[f"random {url}"], "foreign == unknown on every replica"
        transcript.note(
            "composed replicas",
            {"audit_id": audit_id, "started_on_1": started.get("status"), "final_on_2": final.get("status")},
        )
    assert headers_seen
    assert all("mcp-session-id" not in headers for headers in headers_seen)
    transcript.note("session headers (composed)", {"responses": len(headers_seen), "mcp-session-id": 0})
