"""REMOTE-E2E-001: a real authorization server, TLS on localhost, the SDK client and a real Boundary.

Evidence profile ``REMOTE_HTTP``. The Boundary under test is served **externally**: the hosted job
starts BM-15's real ``boundary mcp serve --http`` (the production composition, BM-05's Docker
backend on a real Docker daemon) before this test runs, and passes everything through the
environment contract in ``docs/modules/BM-16.md`` ("REMOTE-E2E-001 environment contract"). This
test never builds a server or an engine of its own.

Outcomes:

* profile not enabled (every local run): NOT_RUN, with the evidence plugin's named reason;
* profile enabled but a contract variable missing: FAIL ("not provisioned"), never a pass;
* PASS only when, on the served Boundary:
  - the SDK client discovers the PRM and the authorization server, gets an audience-bound token
    by the client-credentials grant, inspects Reservation Lab, runs a real quick audit and reads
    the audit's own results;
  - :func:`bm16_e2e.production_refusals` (with ``real_docker``) finds nothing: BM-15's startup
    record, a non-canned inspect result equal to BM-03's derivation from the same bytes, and
    MAC-verified BM-05 receipts from a real Docker daemon for every run of the audit. Otherwise
    the test fails and names each reason. It refuses to report PASS against the lab facade or a
    fake docker CLI (the controls in ``test_e2e_contract.py`` prove both);
  - a token with ``boundary.approve`` gets the documented AUTHORIZATION_REQUIRED refusal of
    ``boundary_spec_approve`` (OCR-BM15-13), and no approval is recorded;
  - a token the same authorization server issued for the second resource server gets 401
    ``invalid_token`` end to end on the installed SDK version, while a valid token on the same
    raw request gets 200. That valid token is minted **after** the audit, immediately before the
    request (its ``iat`` is checked), so the control never depends on the audit finishing within
    the realm's 300 s ``accessTokenLifespan``.

Token hygiene (the owner's credential-disclosure rule): every access token and client secret is a
:class:`bm16_e2e.Secret`, whose ``repr`` and ``str`` are redacted. Assertions compare claim values
or booleans computed beforehand, never a token, so a failing assertion (with or without
``--showlocals``) cannot print one to the job log. ``test_e2e_redaction.py`` pins this.

Evidence: ``served_protected_resource_metadata`` is the PRM the served Boundary returned, and
``observed_audience_enforcement`` is the status pair it answered for the foreign and the valid
token. ``expected_auth_settings`` is what the contract expects the server to enforce, built locally
and named as such; it is never presented as the server's own value (the server logs its effective
``AuthSettings`` only at INFO, which the hosted job's server start does not enable).
"""

from __future__ import annotations

import importlib.metadata
import json
import os
import ssl
import time
import tomllib
from pathlib import Path
from typing import Any, Final

import anyio
import httpx2
import pytest
from bm16_e2e import (
    Secret,
    claims,
    echoes,
    observe,
    production_refusals,
    reference_identity,
    require_fresh,
    require_scope,
    served_receipts,
)
from bm16_http import Transcript, rpc, rpc_headers
from mcp import Client
from mcp.client.auth.extensions.client_credentials import ClientCredentialsOAuthProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

pytestmark = [pytest.mark.remote_http, pytest.mark.case("REMOTE-E2E-001")]
SECRETS: Final = ("BM16_E2E_CLIENT_SECRET", "BM16_E2E_OTHER_CLIENT_SECRET")
# Both tuples stay plain literals: BM-00's job test reads REQUIRED with ast.literal_eval, and
# test_e2e_redaction.py pins that every name in SECRETS is also listed here.
REQUIRED: Final = (
    "BM16_E2E_URL",
    "BM16_E2E_ISSUER",
    "BM16_E2E_CA_FILE",
    "BM16_E2E_CLIENT_SECRET",
    "BM16_E2E_OTHER_CLIENT_SECRET",
    "BM16_E2E_ENVIRONMENT",
    "BM16_E2E_ROOT",
    "BM16_E2E_STATE_DIR",
    "BM16_E2E_CONFIG_DIR",
    "BM16_E2E_SERVER_LOG",
    "BOUNDARY_BM05_DOCKER_AUTHORIZED",
)
TIMEOUT_S: Final = 60.0


class _MemoryStorage:
    def __init__(self) -> None:
        self.tokens: OAuthToken | None = None
        self.client: OAuthClientInformationFull | None = None

    async def get_tokens(self) -> OAuthToken | None:
        return self.tokens

    async def set_tokens(self, tokens: OAuthToken) -> None:
        self.tokens = tokens

    async def get_client_info(self) -> OAuthClientInformationFull | None:
        return self.client

    async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
        self.client = client_info


def _env() -> tuple[dict[str, str], dict[str, Secret]]:
    """The contract's variables: the plain ones, and the two client secrets as :class:`Secret`."""
    missing = [name for name in REQUIRED if not os.environ.get(name)]
    if missing:
        pytest.fail(f"REMOTE_HTTP profile enabled but not provisioned; missing: {', '.join(missing)}")
    env = {name: os.environ[name] for name in REQUIRED if name not in SECRETS}
    if env["BOUNDARY_BM05_DOCKER_AUTHORIZED"] != "1":
        pytest.fail("REMOTE_HTTP profile enabled but Docker execution is not authorised for this runner")
    env["BM16_E2E_CLIENT_ID"] = os.environ.get("BM16_E2E_CLIENT_ID", "boundary-e2e-client")
    env["BM16_E2E_OTHER_CLIENT_ID"] = os.environ.get("BM16_E2E_OTHER_CLIENT_ID", "other-rs-client")
    return env, {name: Secret(os.environ[name]) for name in SECRETS}


def _served_config(env: dict[str, str]) -> dict[str, Any]:
    """The served Boundary's own ``[remote]`` table (read from its user config; no secret in it)."""
    config = tomllib.loads(Path(env["BM16_E2E_CONFIG_DIR"], "config.toml").read_text(encoding="utf-8"))
    remote = config.get("remote")
    assert isinstance(remote, dict), "the served user config has no [remote] table"
    return remote


def _token(env: dict[str, str], trust: ssl.SSLContext, client_id: str, secret: Secret, scope: str) -> Secret:
    """A client-credentials access token, as a :class:`Secret` (never held as a plain local)."""
    with httpx2.Client(verify=trust, trust_env=False, timeout=TIMEOUT_S) as raw:
        metadata = raw.get(f"{env['BM16_E2E_ISSUER']}/.well-known/openid-configuration").json()
        issued = raw.post(
            metadata["token_endpoint"],
            data={"grant_type": "client_credentials", "scope": scope},
            auth=(client_id, secret.reveal()),
        )
    assert issued.status_code == 200, issued.status_code
    return Secret(issued.json()["access_token"])


def _raw_tools_list(url: str, trust: ssl.SSLContext, token: Secret) -> httpx2.Response:
    """One raw modern-revision ``tools/list`` (BM-16's own request shape, as in the FIXTURE suites)."""
    with httpx2.Client(verify=trust, trust_env=False, timeout=TIMEOUT_S) as raw:
        return raw.post(url, headers=rpc_headers(token.reveal(), "tools/list"), content=json.dumps(rpc("tools/list")))


def test_real_boundary_valid_token_control_identity_approval_and_foreign_audience(  # noqa: PLR0915
    tmp_path: Path, transcript: Transcript, record_property: Any
) -> None:
    env, secrets = _env()
    url, issuer = env["BM16_E2E_URL"], env["BM16_E2E_ISSUER"]
    trust = ssl.create_default_context(cafile=env["BM16_E2E_CA_FILE"])
    served = _served_config(env)
    assert served.get("canonical_uri") == url, "BM16_E2E_URL is the served [remote].canonical_uri"
    assert served.get("issuer") == issuer, "the served Boundary trusts exactly this issuer"
    assert served.get("tls_cert"), "the served Boundary terminates TLS itself"
    assert served.get("tls_key"), "the served Boundary terminates TLS itself"
    record_property("mcp_version", importlib.metadata.version("mcp"))

    with httpx2.Client(verify=trust, trust_env=False, timeout=TIMEOUT_S) as raw:
        prm = raw.get(url.replace("/mcp", "/.well-known/oauth-protected-resource/mcp", 1)).json()
    transcript.note("protected resource metadata", prm)
    record_property("served_protected_resource_metadata", json.dumps(prm, sort_keys=True))
    assert prm["resource"] == url
    assert [str(server).rstrip("/") for server in prm["authorization_servers"]] == [issuer.rstrip("/")]
    expected = {
        "issuer_url": issuer,
        "resource_server_url": url,
        "validate_token_resource": True,
        "required_scopes": None,
    }
    record_property("expected_auth_settings", json.dumps(expected, sort_keys=True))

    control = _token(
        env, trust, env["BM16_E2E_CLIENT_ID"], secrets["BM16_E2E_CLIENT_SECRET"], "boundary.read boundary.audit"
    )
    subject = claims(control).get("sub")
    assert isinstance(subject, str), "the authorization server issued a token without sub"
    assert subject in (served.get("principals") or {}), "the client's sub is a configured principal"

    # 1. Valid-token control over the SDK client: discovery, client credentials, inspect, quick audit, own results.
    provider = ClientCredentialsOAuthProvider(
        server_url=url,
        storage=_MemoryStorage(),
        client_id=env["BM16_E2E_CLIENT_ID"],
        client_secret=secrets["BM16_E2E_CLIENT_SECRET"].reveal(),
        scope="boundary.read boundary.audit",
        issuer=issuer,
    )

    async def flow() -> Any:
        async with (
            httpx2.AsyncClient(auth=provider, verify=trust, trust_env=False, timeout=TIMEOUT_S) as http,
            Client(streamable_http_client(url, http_client=http)) as client,
        ):
            return await observe(client, env["BM16_E2E_ENVIRONMENT"])

    observed = anyio.run(flow)
    audit_done = time.time()
    observed.url = url
    environment = Path(env["BM16_E2E_ENVIRONMENT"])
    observed.reference = reference_identity(environment, tmp_path)
    observed.receipts = served_receipts(
        Path(env["BM16_E2E_STATE_DIR"]),
        Path(env["BM16_E2E_CONFIG_DIR"]),
        (Path(env["BM16_E2E_ROOT"]),),
        str(observed.audit["audit_id"]),
    )
    observed.server_log = Path(env["BM16_E2E_SERVER_LOG"]).read_text(encoding="utf-8", errors="replace")
    observed.state_dir = Path(env["BM16_E2E_STATE_DIR"])
    transcript.note("valid-token control", observed.summary())
    refusals = production_refusals(observed, real_docker=True)
    transcript.note("production identity refusals", refusals)
    transcript.flush()
    if refusals:
        pytest.fail("not the production composition; REMOTE-E2E-001 is not passed: " + "; ".join(refusals))
    assert observed.audit["status"] == "COMPLETED", observed.audit["status"]

    # 2. boundary.approve: the documented fail-closed refusal (OCR-BM15-13); nothing is approved.
    approver = _token(
        env, trust, env["BM16_E2E_CLIENT_ID"], secrets["BM16_E2E_CLIENT_SECRET"], "boundary.read boundary.approve"
    )
    require_scope(approver, "boundary.approve")
    spec_id = observed.inspect["spec"]["spec_id"]

    async def approve() -> tuple[Any, Any]:
        async with (
            httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {approver.reveal()}"},
                verify=trust,
                trust_env=False,
                timeout=TIMEOUT_S,
            ) as http,
            Client(streamable_http_client(url, http_client=http)) as client,
        ):
            answer = await client.call_tool("boundary_spec_approve", {"spec_id": spec_id})
            after = await client.call_tool("boundary_inspect", {"path": env["BM16_E2E_ENVIRONMENT"]})
            return answer, after

    answer, after = anyio.run(approve)
    refusal_text = json.dumps(answer.model_dump(mode="json"), default=str)
    transcript.note("approve with boundary.approve", {"is_error": answer.is_error, "result": refusal_text[:2000]})
    assert answer.is_error is True
    assert "AUTHORIZATION_REQUIRED" in refusal_text
    assert after.structured_content["subject"]["spec_status"] == observed.inspect["subject"]["spec_status"]
    assert after.structured_content["subject"]["spec_status"] != "APPROVED", "no approval was recorded"

    # 3. Regression: a token for the second resource server, from the same authorization server. Both
    #    tokens of this leg are minted here, after the audit, each immediately before its request.
    foreign = _token(
        env,
        trust,
        env["BM16_E2E_OTHER_CLIENT_ID"],
        secrets["BM16_E2E_OTHER_CLIENT_SECRET"],
        "boundary.read boundary.audit",
    )
    refused = _raw_tools_list(url, trust, foreign)
    transcript.add("foreign-audience token from the same authorization server", refused)
    fresh = _token(
        env, trust, env["BM16_E2E_CLIENT_ID"], secrets["BM16_E2E_CLIENT_SECRET"], "boundary.read boundary.audit"
    )
    require_fresh(fresh, minted_after=audit_done)
    accepted = _raw_tools_list(url, trust, fresh)
    transcript.add("the same request with a valid token minted just before it", accepted)
    transcript.flush()
    record_property(
        "observed_audience_enforcement",
        json.dumps({"foreign_audience_status": refused.status_code, "valid_token_status": accepted.status_code}),
    )
    echoed = echoes(refused.text, foreign, fresh)
    assert refused.status_code == 401
    assert 'error="invalid_token"' in refused.headers["www-authenticate"]
    assert "resource_metadata=" in refused.headers["www-authenticate"]
    assert echoed is False, "the 401 body echoes a token"
    assert accepted.status_code == 200, "the 401 is the token's audience, not the request"
