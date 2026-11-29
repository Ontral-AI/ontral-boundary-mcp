"""OCR-BM16-6: ``get`` of an evidence packet pages by ``max_bytes`` and ``cursor`` (BM15C7 section 3).

BM-14's ``boundary_get`` refused every evidence packet with INTERNAL_ERROR ("engine page exceeds
max_bytes"): the engine cut the packet's canonical JSON text by characters, and a page travels as a
JSON string, whose quotes are escaped. Each page is now measured with BM-14's own ``json_size``.

The packet is a real one: the real composition, BM-05's ``DockerBackend`` over BM-05's fake docker
CLI, a quick audit and BM-13's evidence build. The pages are read locally and as a remote
principal; over HTTP the same check runs in ``test_remote_isolation_http.py``.
"""

from __future__ import annotations

import dataclasses
import importlib
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from bm15_env import LAB_V18, make_layout

from ontral_boundary.app.compose import Composition, compose
from ontral_boundary.cli.serve import remote_authority
from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.engine import AuditRequest, CallContext, EvidenceRequest, GetRequest, InspectRequest
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, AuditMode, Surface
from ontral_boundary.mcp_server.results import json_size

TESTS = Path(__file__).resolve().parents[1]
if str(TESTS / "BM-05") not in sys.path:
    sys.path.append(str(TESTS / "BM-05"))


def _factory(config: Any, sink: Any) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    return DockerBackend(config, cli=fakes.backend_cli(), resolution=fakes.recorded_resolution(), sink=sink)


@dataclasses.dataclass
class World:
    composition: Composition
    contexts: dict[str, CallContext]
    packets: dict[str, str]


def _remote(composition: Composition, subject: str, root: Path) -> CallContext:
    from ontral_boundary.remote.principals import policy_for
    from ontral_boundary.remote.settings import PrincipalConfig

    policy = policy_for(
        PrincipalConfig(subject=subject, roots=(str(root),)),
        "https://issuer.example",
        remote_authority(composition.config.authority),
    )
    return dataclasses.replace(
        composition.context(Surface.MCP), principal=policy.principal, roots=policy.roots, authority=policy.authority
    )


def _packet(composition: Composition, ctx: CallContext, path: Path) -> str:
    engine = composition.engine
    inspected = engine.inspect(InspectRequest(path=str(path)), ctx)
    audit = engine.audit_start(
        AuditRequest(environment_id=inspected.environment_id, mode=AuditMode.QUICK, wait_s=0), ctx
    )
    result = engine.audit_wait(audit.audit_id, 100, ctx)
    while result.status not in TERMINAL_AUDIT_STATUSES:
        result = engine.audit_wait(audit.audit_id, 100, ctx)
    packet: str = engine.evidence_build(EvidenceRequest(audit_id=audit.audit_id), ctx, allow_incomplete=True).packet_id
    return packet


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> Iterator[World]:
    layout = make_layout(tmp_path_factory.mktemp("paging"), ("a", LAB_V18), ("l", LAB_V18))
    composition = compose(layout.settings(docker_search_path=None), backend_factory=_factory)
    try:
        alice = _remote(composition, "alice", layout.root / "a")
        local = composition.context(Surface.MCP)
        packets = {
            "remote": _packet(composition, alice, layout.root / "a"),
            "local": _packet(composition, local, layout.root / "l"),
        }
        yield World(composition, {"remote": alice, "local": local}, packets)
    finally:
        composition.engine.close()


def _pages(engine: Any, packet: str, ctx: CallContext, max_bytes: int) -> list[Any]:
    pages: list[Any] = []
    cursor: str | None = None
    while True:
        page = engine.get(GetRequest(id=packet, max_bytes=max_bytes, cursor=cursor), ctx)
        pages.append(page)
        cursor = page.next_cursor
        if cursor is None:
            return pages
        assert len(pages) < 10_000, "paging makes progress"


@pytest.mark.parametrize("who", ["local", "remote"])
@pytest.mark.parametrize("max_bytes", [1024, 4096, 16000])
def test_an_evidence_packet_pages_within_max_bytes_until_exhausted(world: World, who: str, max_bytes: int) -> None:
    engine, ctx, packet = world.composition.engine, world.contexts[who], world.packets[who]
    resource = engine.read_resource(f"boundary://evidence/{packet}", ctx).text
    pages = _pages(engine, packet, ctx, max_bytes)
    assert len(pages) > 1, "the packet is larger than one page"
    for page in pages:
        assert page.kind == "evidence"
        assert page.truncated is True
        assert isinstance(page.content, str)
        assert json_size(page.content) <= max_bytes, (json_size(page.content), max_bytes)
        assert page.resource_uri == f"boundary://evidence/{packet}"
    joined = "".join(page.content for page in pages)
    assert joined == resource, "the concatenated pages are the resource content"
    assert joined.encode("utf-8") == canonical_json(json.loads(resource)), "and the record's canonical JSON"


def test_a_section_that_fits_is_one_untruncated_page(world: World) -> None:
    engine, ctx, packet = world.composition.engine, world.contexts["local"], world.packets["local"]
    record = json.loads(engine.read_resource(f"boundary://evidence/{packet}", ctx).text)
    section = min(record, key=lambda name: json_size(record[name]))
    page = engine.get(GetRequest(id=packet, section=section, max_bytes=1024), ctx)
    assert (page.truncated, page.next_cursor) == (False, None)
    assert page.content == record[section]
