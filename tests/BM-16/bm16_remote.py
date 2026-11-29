"""BM-16 test helpers: the running-server handle, principals, template settings and the SDK client.

Kept in a uniquely named module (not ``conftest``): with several test directories each having a
``conftest.py``, importing ``conftest`` by name resolves to whichever one ``sys.modules`` holds.
"""

from __future__ import annotations

import contextlib
import os
import re
import sys
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:  # bm16_* helpers under --import-mode=importlib
    sys.path.insert(0, str(HERE))

import httpx2  # noqa: E402
from bm16_http import ServerThread, TestIssuer, Transcript, reserve_socket  # noqa: E402
from bm16_lab import Lab  # noqa: E402
from mcp import Client  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402

from ontral_boundary.contracts.engine import AuthorityConfig, Principal  # noqa: E402
from ontral_boundary.mcp_server import ServerSettings  # noqa: E402
from ontral_boundary.remote.plugin import RemoteApp, build_app, server_for  # noqa: E402
from ontral_boundary.remote.settings import PrincipalConfig, RemoteSettings  # noqa: E402
from ontral_boundary.remote.tokens import BoundaryTokenVerifier  # noqa: E402
from ontral_boundary.workspace.scope import RootScope  # noqa: E402

ISSUER_SUBJECTS = ("alice", "bob", "carol")


def evidence_path(request: pytest.FixtureRequest, tmp_path: Path, evidence_dir: Path | None) -> Path:
    """``--evidence-dir``/BM-16, else ``$BM16_EVIDENCE_DIR``, else the test's tmp_path."""
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", request.node.name)[:120]
    if evidence_dir is not None:
        return evidence_dir / "BM-16" / f"{name}.json"
    root = os.environ.get("BM16_EVIDENCE_DIR")
    return (Path(root) if root else tmp_path) / f"{name}.json"


@dataclass
class Remote:
    """A running remote server, its issuer, its lab and a transcript."""

    issuer: TestIssuer
    lab: Lab
    app: RemoteApp
    url: str
    thread: ServerThread
    transcript: Transcript
    stopped: bool = False
    extra_threads: list[ServerThread] = field(default_factory=list)

    def token(self, **claims: Any) -> str:
        """A correctly signed token for this resource (``aud`` = canonical URI unless overridden)."""
        claims.setdefault("aud", self.url)
        return self.issuer.mint(**claims)

    @property
    def prm_url(self) -> str:
        return self.url.replace("/mcp", "/.well-known/oauth-protected-resource/mcp")

    def stop(self) -> None:
        if not self.stopped:
            self.stopped = True
            self.lab.gate.release()
            self.thread.stop()


def default_principals(lab: Lab) -> tuple[PrincipalConfig, ...]:
    return (
        PrincipalConfig(subject="alice", roots=(str(lab.env["a"]),), max_concurrency=1),
        PrincipalConfig(subject="bob", roots=(str(lab.env["b"]),), max_concurrency=2),
        PrincipalConfig(subject="carol", roots=(str(lab.env["a"]),), max_concurrency=2),
    )


def template_settings(lab: Lab) -> ServerSettings:
    """BM-14 settings as the composition root would build them (roots are replaced per principal)."""
    return ServerSettings(
        roots=RootScope.from_settings([lab.env["a"]]),
        authority=AuthorityConfig(model_audit_enabled=True, model_provider="openai_compatible"),
        principal=Principal(kind="local", subject="template-not-used-remotely"),
        wait_step_s=0.2,
    )


def start_remote(
    issuer: TestIssuer,
    lab: Lab,
    transcript: Transcript,
    *,
    principals: Sequence[PrincipalConfig] | None = None,
    verifier_factory: Callable[[RemoteSettings], BoundaryTokenVerifier] | None = None,
    **overrides: Any,
) -> Remote:
    sock, port = reserve_socket()
    url = f"http://127.0.0.1:{port}/mcp"
    settings = RemoteSettings(
        canonical_uri=url,
        bind=f"127.0.0.1:{port}",
        issuer=issuer.issuer,
        jwks_uri=issuer.jwks_uri,
        principals=tuple(principals) if principals is not None else default_principals(lab),
        jwks_min_refresh_s=1,
        jwks_cache_ttl_s=60,
        **overrides,
    )
    verifier = verifier_factory(settings) if verifier_factory is not None else None
    app = build_app(lab.engine, settings, template_settings(lab), verifier=verifier)
    thread = ServerThread(server_for(app), sock).start()
    transcript.note("effective", app.describe())
    return Remote(issuer=issuer, lab=lab, app=app, url=url, thread=thread, transcript=transcript)


@contextlib.asynccontextmanager
async def mcp_client(url: str, token: str) -> AsyncIterator[Client]:
    """The installed SDK's client over Streamable HTTP, sending ``token`` as a bearer header."""
    async with (
        httpx2.AsyncClient(
            headers={"Authorization": f"Bearer {token}"},
            timeout=httpx2.Timeout(60.0, read=150.0),
            trust_env=False,
        ) as http,
        Client(streamable_http_client(url, http_client=http)) as client,
    ):
        yield client
