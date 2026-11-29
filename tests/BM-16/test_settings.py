"""REMOTE-TLS-001 (UNIT) and the settings, AuthSettings and plugin startup rules.

The TLS refusal is checked at two places: constructing ``RemoteSettings`` and, again, right before
serving (``uvicorn_config``/``serve``). "Starts" is shown without binding a public interface: the
uvicorn configuration is loaded (which builds the TLS context from the files), and one test serves
TLS for real on 127.0.0.1.
"""

from __future__ import annotations

import importlib.metadata
import ssl
import warnings
from pathlib import Path
from typing import Any

import httpx2
import pytest
from bm16_http import ServerThread, make_tls, reserve_socket
from bm16_lab import Lab
from bm16_remote import default_principals, template_settings

from ontral_boundary.remote.plugin import build_app, serve, server_for, uvicorn_config
from ontral_boundary.remote.settings import (
    PrincipalConfig,
    RemoteConfigError,
    RemoteSettings,
    build_auth_settings,
    check_startup,
    describe_auth_settings,
)

ISSUER = "https://idp.example.test/realms/boundary"
JWKS = "https://idp.example.test/realms/boundary/protocol/openid-connect/certs"
PUBLIC = "https://boundary.example.test:8443/mcp"


def _table(**overrides: Any) -> dict[str, Any]:
    table: dict[str, Any] = {
        "canonical_uri": PUBLIC,
        "bind": "0.0.0.0:8443",
        "issuer": ISSUER,
        "jwks_uri": JWKS,
        "principals": {"alice": {"roots": ["/srv/envs/a"], "max_concurrency": 1}},
    }
    table.update(overrides)
    return {k: v for k, v in table.items() if v is not None}


# --------------------------------------------------------------------------------------------- REMOTE-TLS-001
@pytest.mark.case("REMOTE-TLS-001")
def test_non_loopback_bind_without_tls_refuses_to_start_with_an_explanation(record_property: Any) -> None:
    with pytest.raises(RemoteConfigError) as refused:
        RemoteSettings.from_mapping(_table())
    message = str(refused.value)
    record_property("startup_output", message)
    assert message.startswith("refusing to start")
    assert "0.0.0.0:8443" in message
    assert "tls_cert" in message
    assert "trusted_proxy_tls" in message


@pytest.mark.case("REMOTE-TLS-001")
def test_non_loopback_bind_starts_with_tls_configured(tmp_path: Path, record_property: Any) -> None:
    cert, key = make_tls(tmp_path / "tls", hosts=("boundary.example.test",))
    lab = Lab(tmp_path / "lab")
    try:
        table = _table(tls_cert=str(cert), tls_key=str(key))
        table["principals"] = {"alice": {"roots": [str(lab.env["a"])]}}
        settings = RemoteSettings.from_mapping(table)
        remote = build_app(lab.engine, settings, template_settings(lab))
        config = uvicorn_config(remote)
        config.load()  # builds the TLS context from the configured files; binds nothing
        assert isinstance(config.ssl, ssl.SSLContext)
        assert (config.host, config.port) == ("0.0.0.0", 8443)  # noqa: S104 - the refused-then-allowed bind
        record_property("startup_output", f"accepted: bind={settings.bind} tls=True")
    finally:
        lab.close()


@pytest.mark.case("REMOTE-TLS-001")
def test_non_loopback_bind_starts_with_explicit_trusted_proxy_tls(tmp_path: Path) -> None:
    lab = Lab(tmp_path / "lab")
    try:
        table = _table(trusted_proxy_tls=True)
        table["principals"] = {"alice": {"roots": [str(lab.env["a"])]}}
        settings = RemoteSettings.from_mapping(table)
        config = uvicorn_config(build_app(lab.engine, settings, template_settings(lab)))
        config.load()
        assert config.ssl is None
        assert config.proxy_headers is False  # forwarded headers are never trusted
    finally:
        lab.close()


@pytest.mark.case("REMOTE-TLS-001")
@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"trusted_proxy_tls": "yes"}, "trusted_proxy_tls"),
        ({"bind": "[::]:8443"}, "refusing to start"),
        ({"bind": "192.0.2.10:8443"}, "refusing to start"),
        ({"canonical_uri": "http://boundary.example.test/mcp", "trusted_proxy_tls": True}, "https"),
        ({"tls_cert": "/x/cert.pem"}, "together"),
    ],
    ids=["proxy-flag-not-bool", "ipv6-any", "lan-address", "http-canonical", "cert-without-key"],
)
def test_other_unsafe_network_settings_are_refused(overrides: dict[str, Any], fragment: str) -> None:
    with pytest.raises(RemoteConfigError, match=fragment):
        RemoteSettings.from_mapping(_table(**overrides))


@pytest.mark.case("REMOTE-TLS-001")
def test_serve_rechecks_and_refuses_missing_tls_files(tmp_path: Path) -> None:
    cert, key = make_tls(tmp_path / "tls")
    lab = Lab(tmp_path / "lab")
    try:
        table = _table(tls_cert=str(cert), tls_key=str(key))
        table["principals"] = {"alice": {"roots": [str(lab.env["a"])]}}
        remote = build_app(lab.engine, RemoteSettings.from_mapping(table), template_settings(lab))
        key.unlink()
        with pytest.raises(RemoteConfigError, match="tls_key"):
            serve(remote)
    finally:
        lab.close()


@pytest.mark.case("REMOTE-TLS-001")
def test_tls_is_served_for_real_on_loopback(tmp_path: Path) -> None:
    cert, key = make_tls(tmp_path / "tls", hosts=("127.0.0.1",))
    lab = Lab(tmp_path / "lab")
    sock, port = reserve_socket()
    url = f"https://127.0.0.1:{port}/mcp"
    settings = RemoteSettings(
        canonical_uri=url,
        bind=f"127.0.0.1:{port}",
        issuer="http://127.0.0.1:9/realms/x",
        jwks_uri="http://127.0.0.1:9/realms/x/certs",
        principals=default_principals(lab),
        tls_cert=str(cert),
        tls_key=str(key),
    )
    thread = ServerThread(server_for(build_app(lab.engine, settings, template_settings(lab))), sock).start()
    try:
        context = ssl.create_default_context(cafile=str(cert))
        with httpx2.Client(verify=context, trust_env=False, timeout=30) as client:
            prm = client.get(f"https://127.0.0.1:{port}/.well-known/oauth-protected-resource/mcp")
            assert prm.status_code == 200
            assert prm.json()["resource"] == url
            challenged = client.post(url, content=b"{}", headers={"Content-Type": "application/json"})
            assert challenged.status_code == 401
        with httpx2.Client(trust_env=False, timeout=30) as untrusting, pytest.raises(httpx2.ConnectError):
            untrusting.get(f"https://127.0.0.1:{port}/.well-known/oauth-protected-resource")
    finally:
        thread.stop()
        lab.close()


# --------------------------------------------------------------------------------------------- settings
def test_loopback_bind_without_tls_is_allowed() -> None:
    settings = RemoteSettings.from_mapping(_table(bind="127.0.0.1:8080", canonical_uri="http://127.0.0.1:8080/mcp"))
    assert settings.bind_is_loopback
    assert settings.mcp_path == "/mcp"


def test_audience_must_equal_canonical_uri() -> None:
    RemoteSettings.from_mapping(_table(trusted_proxy_tls=True, audience=PUBLIC))
    with pytest.raises(RemoteConfigError, match="audience must equal"):
        RemoteSettings.from_mapping(_table(trusted_proxy_tls=True, audience="https://other.example.test/mcp"))


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("canonical_uri", "https://boundary.example.test/"),
        ("canonical_uri", "https://boundary.example.test/mcp/"),
        ("canonical_uri", "https://boundary.example.test/mcp?x=1"),
        ("canonical_uri", "https://user@boundary.example.test/mcp"),
        ("issuer", "http://idp.example.test/realms/b"),
        ("jwks_uri", "ftp://idp.example.test/certs"),
        ("algorithms", ["HS256"]),
        ("algorithms", ["none"]),
        ("clock_skew_s", 3600),
        ("jwks_cache_ttl_s", 5),
        ("max_request_body_bytes", 10),
        ("typo_key", 1),
    ],
)
def test_invalid_settings_are_refused(key: str, value: Any) -> None:
    with pytest.raises(RemoteConfigError):
        RemoteSettings.from_mapping(_table(trusted_proxy_tls=True, **{key: value}))


def test_principal_entries_are_validated() -> None:
    with pytest.raises(RemoteConfigError, match="at least one root"):
        PrincipalConfig(subject="alice", roots=())
    with pytest.raises(RemoteConfigError, match="max_concurrency"):
        PrincipalConfig(subject="alice", roots=("/srv/a",), max_concurrency=0)
    with pytest.raises(RemoteConfigError, match="unknown keys"):
        RemoteSettings.from_mapping(
            _table(trusted_proxy_tls=True, principals={"alice": {"roots": ["/a"], "admin": True}})
        )
    with pytest.raises(RemoteConfigError, match="budget"):
        RemoteSettings.from_mapping(
            _table(trusted_proxy_tls=True, principals={"alice": {"roots": ["/a"], "budgets_max": {"wall_time_s": 1}}})
        )


def test_build_auth_settings_sets_the_resource_check_explicitly() -> None:
    settings = RemoteSettings.from_mapping(_table(trusted_proxy_tls=True))
    with warnings.catch_warnings():
        warnings.simplefilter("error")  # no SDK deprecation warning: the flag is never left unset
        auth = build_auth_settings(settings)
    assert auth.validate_token_resource is True
    assert "validate_token_resource" in auth.model_fields_set
    assert str(auth.resource_server_url) == PUBLIC
    assert str(auth.issuer_url) == ISSUER
    assert auth.required_scopes is None
    assert describe_auth_settings(auth)["validate_token_resource"] is True
    assert importlib.metadata.version("mcp") == "2.3.0"


def test_check_startup_refuses_no_principals() -> None:
    settings = RemoteSettings.from_mapping(_table(trusted_proxy_tls=True, principals={}))
    with pytest.raises(RemoteConfigError, match=r"no \[remote\.principals\] are configured"):
        check_startup(settings)
