"""Controls for REMOTE-E2E-001's production-identity gate, and the realm fixture's token shape (FIXTURE).

These tests are deliberately **not** bound to REMOTE-E2E-001: the case passes only through the
hosted ``remote_http`` test. They prove that its gate (``bm16_e2e.production_refusals``):

* **refuses** the BM-16 lab facade (FakeEngine subclass, recording backend), observed through the
  very same client flow over real HTTP: no startup record, canned or non-derived inspect IDs and no
  BM-05 receipt each refuse on their own;
* **accepts** BM-15's real composition served by the real ``boundary mcp serve --http``
  (``bm16_composed``), with BM-05's fake docker CLI, except that ``real_docker`` refuses receipts
  from the fake CLI, so a FIXTURE server can never pass the hosted run.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import anyio
import pytest
from bm16_composed import ComposedServer, composed_server
from bm16_e2e import Observation, canned_ids, observe, production_refusals, reference_identity, served_receipts
from bm16_http import TestIssuer, Transcript
from bm16_lab import Lab
from bm16_remote import mcp_client, start_remote

REALM = Path(__file__).resolve().parent / "fixtures" / "keycloak" / "boundary-e2e-realm.json"


def _observe(url: str, token: str, path: Path) -> Observation:
    async def flow() -> Observation:
        async with mcp_client(url, token) as client:
            return await observe(client, str(path))

    observed = anyio.run(flow)
    observed.url = url
    return observed


def test_the_gate_refuses_the_lab_facade(issuer: TestIssuer, lab: Lab, transcript: Transcript, tmp_path: Path) -> None:
    lab.gate.release()
    remote = start_remote(issuer, lab, transcript)
    try:
        observed = _observe(remote.url, remote.token(sub="bob", scope="boundary.read boundary.audit"), lab.env["b"])
    finally:
        remote.stop()
    observed.reference = reference_identity(lab.env["b"], tmp_path)
    observed.server_log = ""  # the facade has no BM-15 startup; its "store" is the lab's own
    observed.state_dir = tmp_path / "lab"
    refusals = production_refusals(observed, real_docker=False)
    transcript.note("facade observation", observed.summary())
    transcript.note("refusals", refusals)
    transcript.flush()
    assert refusals, "the identity gate accepted the lab facade"
    joined = "\n".join(refusals)
    assert "startup record" in joined
    assert "inspect:" in joined, "the facade's inspect is canned or not derived from the bytes"
    assert "receipts:" in joined, "the facade's audit has no BM-05 receipt"
    assert (observed.inspect.get("spec") or {}).get("spec_id") in canned_ids(), "the facade answers canned IDs"


def _composed_observation(server: ComposedServer, tmp_path: Path) -> Observation:
    path = server.layout.lab("a")
    observed = _observe(server.url, server.token("alice"), path)
    observed.reference = reference_identity(path, tmp_path / "ref")
    observed.receipts = served_receipts(
        server.layout.state, server.layout.config, (server.layout.root,), str(observed.audit["audit_id"])
    )
    observed.server_log = server.stderr.getvalue()
    observed.state_dir = server.layout.state
    return observed


def test_the_gate_accepts_the_real_composition_but_never_a_fake_docker_cli(
    issuer: TestIssuer, transcript: Transcript, tmp_path: Path
) -> None:
    with composed_server(tmp_path / "served", issuer) as server:
        observed = _composed_observation(server, tmp_path)
    transcript.note("composed observation", observed.summary())
    refusals = production_refusals(observed, real_docker=False)
    transcript.note("refusals (FIXTURE)", refusals)
    strict = production_refusals(observed, real_docker=True)
    transcript.note("refusals (real_docker)", strict)
    transcript.flush()
    assert refusals == [], refusals
    assert observed.audit["status"] == "COMPLETED"
    assert len(observed.receipts) >= len(observed.timeline_run_ids) >= 1
    assert strict == ["receipts: produced by BM-05's fake docker CLI, not a Docker daemon"], strict


def _canned(prefix: str) -> str:
    return sorted(i for i in canned_ids() if i.startswith(f"{prefix}_"))[0]


def _canned_inspect() -> dict[str, Any]:
    return {"environment_id": _canned("env"), "spec": {"spec_id": _canned("spec")}, "subject": {"adapter": "harbor"}}


def _canned_reference() -> dict[str, Any]:
    """A reference that agrees with the canned IDs, so only the canned-ID check can refuse."""
    return {"environment_id": _canned("env"), "spec_id": _canned("spec")}


@pytest.mark.parametrize(
    ("damage", "needle"),
    [
        ({"inspect": _canned_inspect, "reference": _canned_reference}, "canned FakeEngine IDs"),
        ({"server_log": ""}, "startup record: the server log"),
        ({"state_dir": None}, "nonce store"),
        ({"receipts": ()}, "no BM-05 receipt"),
        (
            {"reference": {"environment_id": "env_0000000000000000", "spec_id": "spec_2222222222222222"}},
            "environment ID",
        ),
        ({"reference": {"environment_id": "env_1111111111111111", "spec_id": None}}, "spec ID"),
        ({"timeline_run_ids": ()}, "a run the timeline reports"),
        ({"audit": {"audit_id": "aud_X", "status": "COMPLETED", "subject": {}}}, "execution backend"),
    ],
)
def test_each_identity_check_refuses_on_its_own(damage: dict[str, Any], needle: str, tmp_path: Path) -> None:
    """Starting from an accepted observation, removing any one proof refuses."""
    tmp_path.joinpath("mcp").mkdir()
    tmp_path.joinpath("mcp", "request-state-nonces.sqlite3").write_bytes(b"")
    receipt = {
        "audit_id": "aud_X",
        "run_id": "run_aud_X.1",
        "schema_version": "boundary.receipt.v1",
        "backend": {"name": "docker", "version": "27.3.1", "compose_version": "v2.29.0"},
    }
    good = Observation(
        url="http://127.0.0.1:1/mcp",
        inspect={
            "environment_id": "env_1111111111111111",
            "spec": {"spec_id": "spec_2222222222222222"},
            "subject": {"adapter": "harbor"},
        },
        audit={"audit_id": "aud_X", "status": "COMPLETED", "subject": {"execution_backend": "docker"}},
        own_resource='{"audit_id": "aud_X"}',
        findings="{}",
        timeline_run_ids=("run_aud_X.1",),
        reference={"environment_id": "env_1111111111111111", "spec_id": "spec_2222222222222222"},
        receipts=(receipt,),
        server_log="ontral-boundary local server ready; startup_ms=10\n",
        state_dir=tmp_path,
    )
    assert production_refusals(good, real_docker=True) == []
    for key, value in damage.items():
        setattr(good, key, value() if callable(value) else value)
    refusals = production_refusals(good, real_docker=True)
    assert any(needle in reason for reason in refusals), refusals
    if needle == "canned FakeEngine IDs":
        assert refusals == ["inspect: the result carries BM-00's canned FakeEngine IDs"], "only this check refuses"


def test_the_realm_issues_sub_and_scopes_on_keycloak_25_and_later() -> None:
    """The realm defines ``basic`` (with its sub mapper) and each client maps ``sub`` explicitly."""
    realm = json.loads(REALM.read_text(encoding="utf-8"))
    scopes = {scope["name"]: scope for scope in realm["clientScopes"]}
    assert {"basic", "boundary.read", "boundary.audit", "boundary.approve"} <= set(scopes)
    assert any(m["protocolMapper"] == "oidc-sub-mapper" for m in scopes["basic"]["protocolMappers"])
    for client in realm["clients"]:
        assert set(client["defaultClientScopes"]) <= set(scopes), client["clientId"]
        mappers = {m["protocolMapper"] for m in client["protocolMappers"]}
        assert {"oidc-sub-mapper", "oidc-audience-mapper"} <= mappers, client["clientId"]
        assert client["secret"].startswith("${BM16_E2E_"), "a placeholder only"
        assert client["secret"].endswith("}"), "a placeholder only"
    boundary = next(c for c in realm["clients"] if c["clientId"] == "boundary-e2e-client")
    assert boundary["optionalClientScopes"] == ["boundary.approve"], "the approve leg can request it"
