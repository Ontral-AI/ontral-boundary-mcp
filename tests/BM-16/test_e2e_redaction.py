"""Controls for REMOTE-E2E-001's token hygiene and its control token's lifetime (FIXTURE, not case-bound).

The hosted test (``test_e2e_remote.py``) cannot run locally, so these tests pin, without a network:

* **redaction.** A :class:`bm16_e2e.Secret` never renders, and a failing claim assertion, rendered
  the way pytest prints it (the long traceback **with every local**, as ``--showlocals`` does), holds
  no JWS. The hosted module itself never asserts on a token: no ``assert`` names one or reveals one,
  and it decodes claims only through ``bm16_e2e.claims``;
* **renewal.** The token of the final 200 control is minted after the audit and after the approve
  leg, its freshness is checked (``require_fresh``) before it is used, and it is not the early
  control token (the realm's ``accessTokenLifespan`` is 300 s, an audit may take 900 s);
* **the secret names.** The hosted module's ``SECRETS`` and ``REQUIRED`` are plain literal tuples
  (BM-00's job test reads ``REQUIRED`` with ``ast.literal_eval``), and every secret name is also
  in ``REQUIRED``, so the two lists cannot drift apart.

Like ``test_e2e_contract.py`` these tests are deliberately not bound to REMOTE-E2E-001: the case
passes only through the hosted ``remote_http`` test.
"""

from __future__ import annotations

import ast
import json
import pickle
import time
from pathlib import Path
from typing import Final

import pytest
from bm16_e2e import JWS, Secret, claims, echoes, require_fresh, require_scope
from bm16_http import TestIssuer

HOSTED: Final = Path(__file__).resolve().parent / "test_e2e_remote.py"
AUDIENCE: Final = "https://localhost:8443/mcp"


def _rendered(info: pytest.ExceptionInfo[AssertionError]) -> str:
    """What pytest prints for this failure: the message and the long traceback with every local."""
    return str(info.value) + "\n" + str(info.getrepr(showlocals=True, style="long", funcargs=True))


def test_a_secret_never_renders(issuer: TestIssuer) -> None:
    secret = Secret(issuer.mint(sub="alice", aud=AUDIENCE, scope="boundary.read"))
    shown = [repr(secret), str(secret), f"{secret}", f"{secret!r}", "%s" % (secret,), json.dumps([secret], default=str)]  # noqa: UP031
    leaked = any(JWS.search(text) or echoes(text, secret) for text in shown)
    assert leaked is False, shown
    assert set(shown[:5]) == {"Secret(<redacted>)"}
    with pytest.raises(TypeError):
        pickle.dumps(secret)
    with pytest.raises(TypeError):
        Secret("")
    assert JWS.fullmatch(secret.reveal()), "reveal gives the token itself"


def test_a_failing_claim_assertion_prints_no_jws(issuer: TestIssuer) -> None:
    """The approve leg's scope check, failing: its message and its traceback name scopes, never the token."""
    secret = Secret(issuer.mint(sub="alice", aud=AUDIENCE, scope="boundary.read boundary.audit"))
    with pytest.raises(AssertionError) as info:
        require_scope(secret, "boundary.approve")
    rendered = _rendered(info)
    leaked = bool(JWS.search(rendered)) or echoes(rendered, secret)
    assert leaked is False, "a failing scope check printed the token"
    assert "boundary.approve" in str(info.value)
    assert "['boundary.read', 'boundary.audit']" in str(info.value), "the failure names the granted scopes"
    assert "Secret(<redacted>)" in rendered, "the token local is shown, redacted"


def test_a_failing_rewritten_assertion_on_claims_prints_no_jws(issuer: TestIssuer) -> None:
    """pytest's own assertion introspection over ``claims(token)``: claim values only."""
    secret = Secret(issuer.mint(sub="alice", aud=AUDIENCE, scope="boundary.read"))
    with pytest.raises(AssertionError) as info:
        assert claims(secret).get("scope") == "boundary.approve"
    rendered = _rendered(info)
    leaked = bool(JWS.search(rendered)) or echoes(rendered, secret)
    assert leaked is False, "pytest's introspection printed the token"
    assert "boundary.read" in rendered, "the claim value is what the failure shows"


def test_the_freshness_check_refuses_a_token_minted_before_the_audit(issuer: TestIssuer) -> None:
    now = time.time()
    early = Secret(issuer.mint(sub="alice", aud=AUDIENCE, extra={"iat": int(now) - 400}))
    fresh = Secret(issuer.mint(sub="alice", aud=AUDIENCE))
    require_fresh(fresh, minted_after=now)
    with pytest.raises(AssertionError) as info:
        require_fresh(early, minted_after=now)
    rendered = _rendered(info)
    leaked = bool(JWS.search(rendered)) or echoes(rendered, early, fresh)
    assert leaked is False
    assert "iat=" in str(info.value)


# --------------------------------------------------------------------------------------------- the hosted module
def _hosted() -> ast.Module:
    return ast.parse(HOSTED.read_text(encoding="utf-8"), filename=str(HOSTED))


def _calls(node: ast.AST, name: str) -> list[ast.Call]:
    return [
        call
        for call in ast.walk(node)
        if isinstance(call, ast.Call)
        and (
            (isinstance(call.func, ast.Name) and call.func.id == name)
            or (isinstance(call.func, ast.Attribute) and call.func.attr == name)
        )
    ]


def _token_assignments(test: ast.FunctionDef) -> dict[str, int]:
    """``name = _token(...)`` in the hosted test: each token's name and the line it is minted on."""
    minted: dict[str, int] = {}
    for node in ast.walk(test):
        if isinstance(node, ast.Assign) and _calls(node.value, "_token") and isinstance(node.targets[0], ast.Name):
            minted[node.targets[0].id] = node.lineno
    return minted


def _hosted_test() -> ast.FunctionDef:
    tests = [n for n in _hosted().body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
    assert len(tests) == 1, [t.name for t in tests]
    return tests[0]


def test_the_hosted_test_never_asserts_on_a_token() -> None:
    module, test = _hosted(), _hosted_test()
    tokens = _token_assignments(test)
    assert {"control", "approver", "foreign", "fresh"} <= set(tokens), tokens
    imported = {alias.name for n in ast.walk(module) if isinstance(n, ast.Import) for alias in n.names}
    assert "jwt" not in imported, "claims are decoded only through bm16_e2e.claims"
    offending: list[str] = []
    for node in ast.walk(module):
        if not isinstance(node, ast.Assert):
            continue
        names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
        if names & set(tokens) or _calls(node, "reveal") or _calls(node, "decode"):
            offending.append(f"line {node.lineno}: {ast.unparse(node)}")
    assert offending == [], offending
    token_fn = next(n for n in module.body if isinstance(n, ast.FunctionDef) and n.name == "_token")
    assert token_fn.returns is not None, "_token is annotated"
    assert ast.unparse(token_fn.returns) == "Secret", "_token returns a Secret"


def test_the_final_200_control_uses_a_token_minted_just_before_it() -> None:
    test = _hosted_test()
    tokens = _token_assignments(test)
    lines = {
        ast.unparse(node.targets[0]): node.lineno
        for node in ast.walk(test)
        if isinstance(node, ast.Assign) and len(node.targets) == 1
    }
    accepted = next(
        node for node in ast.walk(test) if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "accepted"
    )
    (request,) = _calls(accepted.value, "_raw_tools_list")
    used = request.args[2]
    assert isinstance(used, ast.Name), ast.unparse(used)
    assert used.id in tokens, f"the 200 control's token {used.id!r} is not minted by _token in the test"
    minted_at = tokens[used.id]
    assert minted_at > lines["observed"], "minted after the audit (anyio.run(flow))"
    assert minted_at > lines["(answer, after)"], "minted after the approve leg"
    assert minted_at > lines["refused"], "minted after the foreign-audience request, just before its own"
    assert used.id != "control", "the early control token is never reused for the final control"
    checks = [
        call
        for call in _calls(test, "require_fresh")
        if isinstance(call.args[0], ast.Name) and call.args[0].id == used.id
    ]
    assert checks, "its freshness is checked against the audit's end"
    assert all(minted_at < call.lineno < accepted.lineno for call in checks)
    assert any(kw.arg == "minted_after" and ast.unparse(kw.value) == "audit_done" for kw in checks[0].keywords)


def _hosted_literal(name: str) -> tuple[str, ...]:
    """The hosted module's ``name`` tuple, evaluated the way BM-00's job test reads ``REQUIRED``."""
    (node,) = [
        n
        for n in _hosted().body
        if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.target.id == name
    ]
    assert node.value is not None, name
    value = ast.literal_eval(node.value)  # a starred or computed entry raises ValueError here
    assert isinstance(value, tuple), name
    assert all(isinstance(entry, str) for entry in value), name
    return tuple(value)


def test_every_secret_name_is_a_required_name_and_both_are_literals() -> None:
    secrets = _hosted_literal("SECRETS")
    required = _hosted_literal("REQUIRED")
    assert secrets == ("BM16_E2E_CLIENT_SECRET", "BM16_E2E_OTHER_CLIENT_SECRET")
    assert set(secrets) <= set(required), sorted(set(secrets) - set(required))
    assert len(set(required)) == len(required), required  # no name listed twice
