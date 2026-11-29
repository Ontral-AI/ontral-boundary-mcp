"""Plugin packaging rules: the ``http`` transport object, and local stdio never loading remote mode."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest
from bm16_lab import Lab
from bm16_remote import template_settings

from ontral_boundary.remote.accesslog import carries_query_token
from ontral_boundary.remote.plugin import TRANSPORT, HttpTransport, RemoteApp

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "src" / "ontral_boundary"


def test_transport_object_builds_from_a_remote_table(tmp_path: Path) -> None:
    lab = Lab(tmp_path / "lab")
    try:
        assert isinstance(TRANSPORT, HttpTransport)
        assert TRANSPORT.name == "http"
        remote = TRANSPORT.build(
            lab.engine,
            {
                "canonical_uri": "http://127.0.0.1:8080/mcp",
                "bind": "127.0.0.1:8080",
                "issuer": "http://127.0.0.1:9/realms/x",
                "jwks_uri": "http://127.0.0.1:9/realms/x/certs",
                "principals": {"alice": {"roots": [str(lab.env["a"])], "max_concurrency": 1}},
            },
            template_settings(lab),
        )
        assert isinstance(remote, RemoteApp)
        described = remote.describe()
        assert described["auth_settings"]["validate_token_resource"] is True
        assert described["stateless"] is True
        assert described["principals"] == 1
        assert "alice" not in str(described)  # subjects are never logged at startup
    finally:
        lab.close()


def test_local_stdio_modules_never_load_remote_mode() -> None:
    probe = (
        "import sys, ontral_boundary, ontral_boundary.mcp_server, ontral_boundary.store.store, "
        "ontral_boundary.audit; "
        "print(sorted(m for m in sys.modules if m.startswith('ontral_boundary.remote')))"
    )
    loaded = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, timeout=120, check=True)
    assert loaded.stdout.strip() == "[]"
    package_only = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, ontral_boundary.remote; print('ontral_boundary.remote.plugin' in sys.modules)",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    assert package_only.stdout.strip() == "False"


def test_no_module_outside_remote_imports_it() -> None:
    offenders = []
    for path in SRC.rglob("*.py"):
        if (SRC / "remote") in path.parents:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            if any(name == "ontral_boundary.remote" or name.startswith("ontral_boundary.remote.") for name in names):
                offenders.append(str(path.relative_to(REPO)))
    assert offenders == []


@pytest.mark.case("REMOTE-PASSTHRU-001")
@pytest.mark.parametrize(
    "query",
    [
        b"access_token=t0k",
        b"a=1&access_token=t0k",
        b"a=1;access_token=t0k",
        b"access_token=t0k;a=1",
        b"a=1;%61ccess_token=t0k",
        b"ACCESS_TOKEN=t0k",
        b"access_token",
        b"a=1&+access_token+=t0k",
    ],
)
def test_query_tokens_are_refused_whatever_the_separator(query: bytes) -> None:
    """RFC 6750's query method is refused for ``&``- and ``;``-separated and percent-encoded names."""
    assert carries_query_token(query) is True


@pytest.mark.case("REMOTE-PASSTHRU-001")
@pytest.mark.parametrize("query", [b"", b"a=1", b"a=access_token", b"cursor=c1;x=2", b"my_access_token=1"])
def test_queries_without_a_token_parameter_pass(query: bytes) -> None:
    assert carries_query_token(query) is False
