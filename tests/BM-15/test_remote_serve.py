"""``boundary mcp serve --http`` and the facade rules remote mode relies on (OCR-BM16-4). No Docker, no network.

* ``--http`` is hidden: no ``--help`` text names it or remote mode (until REMOTE_MODE_READY).
* stdio never loads the transport entry point or imports ``ontral_boundary.remote`` (a subprocess
  probe, with ``--http`` as the positive control that the probe sees the import).
* ``--http`` exit codes: plugin missing or unloadable, no ``[remote]`` (a repository
  ``boundary.toml`` is never read for it), a ``[remote]`` the plugin refuses at build or at serve:
  exit 2, one line on stderr, an entry in the local log, no traceback.
* With a valid ``[remote]``, BM-16's real ``TRANSPORT.build`` receives the composed engine, the
  user config's table and the stdio template plus a request-state key and nonce store derived from
  the shared state directory (equal across replicas, single use across instances).
* Principal isolation through the real engine (BM-05's real ``DockerBackend`` over BM-05's fake
  docker CLI, as in ``test_wiring_smoke.py``): what one remote principal produced is NOT_FOUND for
  another (the same answer as an unknown ID) in ``get``, ``read_resource``, ``evidence_build`` and
  ``confirm_start``, and the confirmation run it starts is its own.
* Deep-mode consent is asked of the requesting principal only.
"""

from __future__ import annotations

import contextlib
import dataclasses
import importlib
import io
import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from bm15_env import Layout, approve_all, child_env, python_flags, run_inproc

from ontral_boundary.app.compose import Composition, compose
from ontral_boundary.app.request_state import StateNonceStore, request_state_key
from ontral_boundary.cli import serve as serve_module
from ontral_boundary.contracts.engine import (
    AuditRequest,
    CallContext,
    ConfirmRequest,
    EvidenceRequest,
    GetRequest,
    InspectRequest,
    Principal,
)
from ontral_boundary.contracts.enums import TERMINAL_AUDIT_STATUSES, AuditMode, Surface
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import mint_handle

BM05 = Path(__file__).resolve().parents[1] / "BM-05"
if str(BM05) not in sys.path:
    sys.path.append(str(BM05))

ISSUER = "https://issuer.example"
PROBE = "BM15-REMOTE-PROBE "
PROBE_CODE = (
    "import json, sys\n"
    "from ontral_boundary.cli.main import run\n"
    "rc = run(sys.argv[1:])\n"
    "name = 'ontral_boundary.remote'\n"
    "loaded = sorted(m for m in sys.modules if m == name or m.startswith(name + '.'))\n"
    f"sys.stderr.write({PROBE!r} + json.dumps({{'code': rc, 'loaded': loaded}}) + '\\n')\n"
)


def _remote_toml(layout: Layout, *, port: int = 18765, extra: str = "") -> str:
    root = layout.root.as_posix()
    return (
        'schema_version = "boundary.config.v1"\n\n'
        "[remote]\n"
        f'canonical_uri = "http://127.0.0.1:{port}/mcp"\n'
        f'bind = "127.0.0.1:{port}"\n'
        f'issuer = "{ISSUER}"\n'
        f'jwks_uri = "{ISSUER}/jwks"\n'
        f"{extra}"
        "\n[remote.principals.alice]\n"
        f"roots = ['{root}']\n"
    )


def _serve(layout: Layout, *extra: str) -> Any:
    return run_inproc(["mcp", "serve", *extra, *layout.flags()])


def _local_log(layout: Layout) -> str:
    path = layout.state / "logs" / "boundary-cli.log"
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def _refused(result: Any, layout: Layout, needle: str) -> None:
    assert result.code == 2, (result.code, result.stderr)
    assert needle in result.stderr, result.stderr
    assert "Traceback" not in result.stderr, result.stderr
    assert "refused to start" in _local_log(layout), "a local log entry records the refusal"
    lines = [line for line in result.stderr.splitlines() if line.strip()]
    refusal = [line for line in lines if line.startswith("error:") or "refused to start" in line]
    assert len(refusal) == 1, lines
    assert refusal[0].startswith("error: "), lines
    assert not [line for line in lines if line.startswith("ERROR ")], "the log record goes to the local log only"


# ------------------------------------------------------------------------------------------ help
@pytest.mark.parametrize("argv", [["--help"], ["mcp", "--help"], ["mcp", "serve", "--help"]])
def test_help_never_mentions_remote_mode(argv: list[str]) -> None:
    from ontral_boundary.cli.main import run

    printed, err = io.StringIO(), io.StringIO()  # argparse prints help to sys.stdout
    with contextlib.redirect_stdout(printed):
        assert run(argv, stdout=printed, stderr=err) == 0
    text = printed.getvalue()
    assert text.strip(), "help was printed"
    lowered = text.lower()
    for word in ("--http", "http", "remote", "host:port", "transport"):
        assert word not in lowered, f"{word!r} appears in {' '.join(argv)}:\n{text}"


# ------------------------------------------------------------------------------------------ stdio
def _probe(layout: Layout, *argv: str) -> dict[str, Any]:
    done = subprocess.run(
        [sys.executable, *python_flags(), "-c", PROBE_CODE, *argv, *layout.flags()],
        input=b"",
        capture_output=True,
        cwd=layout.base,
        env=child_env(layout),
        timeout=300,
        check=False,
    )
    stderr = done.stderr.decode("utf-8", "replace")
    lines = [line for line in stderr.splitlines() if line.startswith(PROBE)]
    assert lines, stderr[-3000:]
    report: dict[str, Any] = json.loads(lines[-1][len(PROBE) :])
    report["stderr"] = stderr
    return report


def test_stdio_never_imports_the_remote_module(layout: Layout) -> None:
    served = _probe(layout, "mcp", "serve", "--stdio")
    assert served["code"] == 0, served["stderr"][-3000:]
    assert "server ready" in served["stderr"]
    assert served["loaded"] == [], "stdio imported ontral_boundary.remote"
    # Positive control: the same probe sees the import when --http loads the plugin (it then
    # refuses, because this user config has no [remote] table).
    remote = _probe(layout, "mcp", "serve", "--http")
    assert remote["code"] == 2, remote["stderr"][-3000:]
    assert serve_module.REMOTE_UNCONFIGURED in remote["stderr"]
    assert "ontral_boundary.remote" in remote["loaded"], remote["loaded"]


# ------------------------------------------------------------------------------------------ exit codes
def test_http_without_the_plugin_exits_2(layout: Layout, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(serve_module, "_transport", lambda name: None)
    _refused(_serve(layout, "--http"), layout, serve_module.REMOTE_MISSING)


def test_http_with_an_unloadable_plugin_exits_2(layout: Layout, monkeypatch: pytest.MonkeyPatch) -> None:
    class Broken:
        name = "http"

        def load(self) -> Any:
            raise ImportError("no module named ontral_boundary.remote")

    class NoInterface:
        name = "http"

        def load(self) -> Any:
            return lambda *args: None  # the pre-OCR-BM00-5 call shape: no build/serve

    for entry in (Broken(), NoInterface()):
        monkeypatch.setattr(serve_module, "_transport", lambda name, entry=entry: entry)
        _refused(_serve(layout, "--http"), layout, serve_module.REMOTE_MISSING)


def test_http_needs_remote_in_the_user_config_never_the_repository(layout: Layout) -> None:
    """CONFIG-AUTHORITY-001: a repository ``boundary.toml`` with ``[remote]`` is never read."""
    (layout.env_dir() / "boundary.toml").write_text(_remote_toml(layout), encoding="utf-8")
    (layout.root / "boundary.toml").write_text(_remote_toml(layout), encoding="utf-8")
    _refused(_serve(layout, "--http"), layout, serve_module.REMOTE_UNCONFIGURED)


def test_http_with_an_invalid_remote_table_exits_2(layout: Layout) -> None:
    layout.write_config(_remote_toml(layout, extra='audiance = "typo"\n'))
    result = _serve(layout, "--http")
    _refused(result, layout, "invalid [remote] configuration")
    assert "audiance" in result.stderr, "the offending key is named"


def test_http_refused_at_serve_time_exits_2(layout: Layout) -> None:
    """BM-16's own startup rule (non-loopback bind without TLS) is a clean exit 2; nothing listens."""
    layout.write_config(_remote_toml(layout))
    result = _serve(layout, "--http", "0.0.0.0:18766")
    assert result.code == 2, result.stderr
    assert "Traceback" not in result.stderr
    assert "refused to start" in _local_log(layout)


class _Recording:
    """BM-16's real ``TRANSPORT.build``; ``serve`` records the app instead of listening."""

    def __init__(self, real: Any) -> None:
        self.real = real
        self.built: list[tuple[Any, dict[str, Any], Any, Any]] = []
        self.served: list[Any] = []

    def build(self, engine: Any, table: Any, template: Any) -> Any:
        app = self.real.build(engine, table, template)
        self.built.append((engine, dict(table), template, app))
        return app

    def serve(self, app: Any) -> None:
        self.served.append(app)


def test_http_builds_bm16s_app_over_the_composed_engine(layout: Layout, monkeypatch: pytest.MonkeyPatch) -> None:
    real = serve_module.load_transport("http")
    assert real is not None, "BM-16's transport entry point is installed"
    recording = _Recording(real)
    monkeypatch.setattr(serve_module, "load_transport", lambda name="http": recording)
    layout.write_config(_remote_toml(layout))
    result = _serve(layout, "--http", "127.0.0.1:18767")
    assert result.code == 0, result.stderr
    assert "server ready" in result.stderr
    assert len(recording.built) == 1
    engine, table, template, app = recording.built[0]
    assert recording.served == [app]
    assert type(engine).__module__ == "ontral_boundary.app.engine", "the real composed Engine"
    assert table["bind"] == "127.0.0.1:18767", "HOST:PORT replaces [remote].bind"
    assert table["issuer"] == ISSUER
    assert app.settings.bind == "127.0.0.1:18767"
    assert template.request_state_key == request_state_key(layout.config, layout.state)
    assert isinstance(template.nonce_store, StateNonceStore)
    assert template.nonce_store.path.is_relative_to(layout.state)
    assert template.principal.kind == "local", "the stdio template; BM-16 derives each remote principal"


# ------------------------------------------------------------------------------------------ replicas
def test_replicas_share_the_request_state_key_and_nonces(tmp_path: Path, layout: Layout) -> None:
    composition = compose(layout.settings())
    composition.engine.close()
    first = request_state_key(layout.config, layout.state)
    assert len(first) == 32
    assert request_state_key(layout.config, layout.state) == first, "every replica derives the same key"
    other_state = tmp_path / "other-state"
    other = compose(layout.settings(state_dir=str(other_state)))
    other.engine.close()
    assert request_state_key(layout.config, other_state) != first, "another state directory, another key"
    replica_a, replica_b = StateNonceStore(layout.state), StateNonceStore(layout.state)
    assert replica_a.consume("nonce-1", 4_102_444_800.0) is True
    assert replica_b.consume("nonce-1", 4_102_444_800.0) is False, "a nonce burnt on A is refused on B"
    assert StateNonceStore(layout.state).consume("nonce-1", 4_102_444_800.0) is False, "and after a restart"
    assert replica_b.consume("nonce-2", 4_102_444_800.0) is True
    assert StateNonceStore(other_state).consume("nonce-1", 4_102_444_800.0) is True, "nothing shared across states"


# ------------------------------------------------------------------------------------------ isolation
def _factory(config: Any, sink: Any) -> Any:
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    return DockerBackend(config, cli=fakes.backend_cli(), resolution=fakes.recorded_resolution(), sink=sink)


def _as(composition: Composition, subject: str) -> CallContext:
    principal = Principal(kind="remote", issuer=ISSUER, subject=subject)
    return dataclasses.replace(composition.context(Surface.MCP), principal=principal)


def _not_found(call: Any) -> str:
    with pytest.raises(BoundaryError) as caught:
        call()
    assert caught.value.code is ErrorCode.NOT_FOUND, caught.value
    return caught.value.message


@pytest.fixture
def composed(layout: Layout) -> Iterator[Composition]:
    composition = compose(layout.settings(docker_search_path=None), backend_factory=_factory)
    try:
        yield composition
    finally:
        composition.engine.close()


def _finished(engine: Any, audit_id: str, ctx: CallContext) -> Any:
    result = engine.audit_wait(audit_id, 100, ctx)
    while result.status not in TERMINAL_AUDIT_STATUSES:
        result = engine.audit_wait(audit_id, 100, ctx)
    return result


def test_what_one_principal_produced_is_not_found_for_another(layout: Layout, composed: Composition) -> None:
    engine = composed.engine
    alice, bob = _as(composed, "alice"), _as(composed, "bob")
    inspected = engine.inspect(InspectRequest(path=str(layout.env_dir())), alice)
    assert inspected.spec.spec_id is not None
    # The operator approves after a local inspection: a remote inspection never writes the location the
    # local operator resolves (BM15C7, per-principal resolution).
    engine.inspect(InspectRequest(path=str(layout.env_dir())), composed.context())
    approve_all(engine, composed.context(), inspected.spec.spec_id)
    handle = engine.audit_start(
        AuditRequest(environment_id=inspected.environment_id, mode=AuditMode.QUICK, wait_s=0), alice
    )
    audit_id = handle.audit_id
    _finished(engine, audit_id, alice)
    with engine.sessions.open() as store:
        findings = [f.finding_id for f in store.findings.query(audit_id=audit_id)]
    assert findings, "the fake backend's audit produced findings to isolate"
    finding = findings[-1]
    unknown = _not_found(lambda: engine.get(GetRequest(id=mint_handle("fnd")), alice))

    # get and read_resource (rule 2), for the finding, the audit and its findings listing
    assert engine.get(GetRequest(id=finding), alice).id == finding
    assert engine.read_resource(f"boundary://finding/{finding}", alice).text
    assert _not_found(lambda: engine.get(GetRequest(id=finding), bob)) == unknown, "foreign == unknown"
    _not_found(lambda: engine.read_resource(f"boundary://finding/{finding}", bob))
    _not_found(lambda: engine.get(GetRequest(id=audit_id), bob))
    _not_found(lambda: engine.read_resource(f"boundary://audit/{audit_id}/findings", bob))
    _not_found(lambda: engine.audit_status(audit_id, bob))

    # evidence_build checks the audit; the packet is bound to its builder (rules 1 and 2)
    _not_found(lambda: engine.evidence_build(EvidenceRequest(audit_id=audit_id), bob, allow_incomplete=True))
    built = engine.evidence_build(EvidenceRequest(audit_id=audit_id), alice, allow_incomplete=True)
    assert engine.get(GetRequest(id=built.packet_id), alice).id == built.packet_id
    assert _not_found(lambda: engine.get(GetRequest(id=built.packet_id), bob)) == unknown
    _not_found(lambda: engine.read_resource(f"boundary://evidence/{built.packet_id}/report", bob))

    # confirm_start checks the finding; the confirmation run belongs to its starter
    _not_found(lambda: engine.confirm_start(ConfirmRequest(finding_id=finding, wait_s=0), bob))
    confirming = engine.confirm_start(ConfirmRequest(finding_id=finding, reproductions=1, wait_s=0), alice)
    _not_found(lambda: engine.audit_status(confirming.audit_id, bob))
    _not_found(lambda: engine.cancel(confirming.audit_id, "not yours", bob))
    engine.cancel(confirming.audit_id, "test over", alice)
    assert engine.audit_status(confirming.audit_id, alice).audit_id == confirming.audit_id

    # what bob produces himself is his (the same environment, inspected by bob)
    mine = engine.inspect(InspectRequest(path=str(layout.env_dir())), bob)
    assert engine.get(GetRequest(id=mine.environment_id), bob).id == mine.environment_id
    local = composed.context()
    assert engine.get(GetRequest(id=finding), local).id == finding, "the local OS user owns the whole store"


# ------------------------------------------------------------------------------------------ consent
class _RecordingGate:
    """BM-08 ``ConsentGate`` double that answers no and records whose context asked."""

    def __init__(self) -> None:
        self.asked: list[Principal] = []

    def request_consent(self, request: Any, ctx: CallContext) -> bool:
        self.asked.append(ctx.principal)
        return False


DEEP_TOML = (
    'schema_version = "boundary.config.v1"\n\n'
    "[model_audit]\n"
    "enabled = true\n"
    'provider = "openai_compatible"\n'
    'model = "lab-model"\n\n'
    "[providers.openai_compatible]\n"
    'base_url = "http://127.0.0.1:9/v1"\n'
)


def _deep(composition: Composition, layout: Layout, ctx: CallContext) -> BoundaryError:
    engine = composition.engine
    inspected = engine.inspect(InspectRequest(path=str(layout.env_dir())), ctx)
    with pytest.raises(BoundaryError) as caught:
        engine.audit_start(AuditRequest(environment_id=inspected.environment_id, mode=AuditMode.DEEP, wait_s=0), ctx)
    return caught.value


WAIVED_TOML = DEEP_TOML.replace('model = "lab-model"\n', 'model = "lab-model"\nrequire_consent = "waived"\n')


class _StubProvider:
    """BM-00 ``ModelProvider`` that records every call and never reaches a network."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def describe(self) -> Any:
        from ontral_boundary.contracts.ports import ProviderIdentity

        self.calls.append("describe")
        return ProviderIdentity(provider="stub", model_id="stub-model")

    def capabilities(self) -> Any:
        from ontral_boundary.contracts.ports import ProviderCapabilities

        self.calls.append("capabilities")
        return ProviderCapabilities()

    def turn(self, messages: Any, tools: Any, params: Any, limits: Any) -> Any:
        self.calls.append("turn")
        raise RuntimeError("stub provider: no model behind it")


def _remote_from(composition: Composition, subject: str, authority: Any) -> CallContext:
    """BM-16's own derivation (``policy_for``) of a remote principal's context over ``authority``."""
    from ontral_boundary.remote.principals import policy_for
    from ontral_boundary.remote.settings import PrincipalConfig

    root = str(composition.scope.roots[0])
    policy = policy_for(PrincipalConfig(subject=subject, roots=(root,)), "https://issuer.example", authority)
    return dataclasses.replace(
        composition.context(Surface.MCP), principal=policy.principal, roots=policy.roots, authority=policy.authority
    )


def test_remote_deep_mode_never_inherits_the_operators_consent_waiver(
    layout: Layout, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Invariant 2: ``require_consent = "waived"`` is the operator's; a remote deep audit fails closed.

    Since BM15C8 the refusal is BM-08's enforcement of the requester's own consent (BM-00 rule 1: a
    remote principal always needs its own), not BM-15's former blanket ``REMOTE_DEEP_REFUSAL``.
    """
    from ontral_boundary.app import compose as compose_module
    from ontral_boundary.cli.serve import remote_authority
    from ontral_boundary.contracts.consent import DEEP_CONSENT_REFUSAL_PREFIX

    layout.write_config(WAIVED_TOML)
    stub = _StubProvider()
    monkeypatch.setattr(compose_module, "_provider", lambda config: stub)
    gate = _RecordingGate()
    composition = compose(layout.settings(), consent=gate)
    try:
        operator = composition.config.authority
        assert operator.model_consent == "waived", "the operator's own waiver is in force"
        for authority in (operator, remote_authority(operator)):  # inherited as is, and via the HTTP template
            bob = _remote_from(composition, "bob", authority)
            refused = _deep(composition, layout, bob)
            assert refused.code is ErrorCode.AUTHORIZATION_REQUIRED, refused
            assert f"{DEEP_CONSENT_REFUSAL_PREFIX}MISSING)" in refused.message, refused.message
            assert any(a.requires_user for a in refused.next_actions), "the requesting human must consent"
        # BM-08 reads the provider's identity (local metadata) to build the consent subject before it
        # refuses; no request ever reaches a model (BM15C8: the refusal is BM-08's, not BM-15's).
        assert "turn" not in stub.calls, "no model request for a remote deep request"
        assert set(stub.calls) <= {"describe", "capabilities"}, stub.calls
        assert gate.asked == [], "and no consent channel was consulted on the remote caller's behalf"
        assert composition.engine._owned == {}, "no audit was created"
        # Local deep mode keeps the operator's [model_audit] semantics: the waiver applies.
        local = composition.context()
        inspected = composition.engine.inspect(InspectRequest(path=str(layout.env_dir())), local)
        handle = composition.engine.audit_start(
            AuditRequest(environment_id=inspected.environment_id, mode=AuditMode.DEEP, wait_s=0), local
        )
        assert "describe" in stub.calls, "the local deep audit reached the provider's identity"
        assert gate.asked == [], "waived: no consent prompt locally"
        composition.engine.cancel(handle.audit_id, "test over", local)
    finally:
        composition.engine.close()


def test_the_remote_template_drops_the_consent_waiver(layout: Layout, monkeypatch: pytest.MonkeyPatch) -> None:
    """The HTTP template's authority (BM-16's base for every principal) is ``per_audit`` even when waived."""
    real = serve_module.load_transport("http")
    assert real is not None
    recording = _Recording(real)
    monkeypatch.setattr(serve_module, "load_transport", lambda name="http": recording)
    layout.write_config(_remote_toml(layout).replace('schema_version = "boundary.config.v1"\n\n', WAIVED_TOML + "\n"))
    result = _serve(layout, "--http", "127.0.0.1:18768")
    assert result.code == 0, result.stderr
    _engine, _table, template, app = recording.built[0]
    assert template.authority.model_consent == "per_audit"
    assert template.authority.model_audit_enabled is True, "only the waiver is dropped"
    assert template.authority.model_provider == "openai_compatible"
    assert all(policy.authority.model_consent == "per_audit" for policy in app.policies.values())


def test_the_consent_gate_is_never_asked_for_a_remote_principal(layout: Layout) -> None:
    """Remote deep mode is refused before BM-08; only a local caller's deep audit reaches the gate."""
    layout.write_config(DEEP_TOML)
    gate = _RecordingGate()
    composition = compose(layout.settings(), consent=gate)
    try:
        refused = _deep(composition, layout, _as(composition, "bob"))
        assert refused.code is ErrorCode.AUTHORIZATION_REQUIRED, refused
        assert gate.asked == [], "the operator's consent channel never answers for a remote principal"
        local = composition.context()
        refused = _deep(composition, layout, local)
        assert refused.code is ErrorCode.AUTHORIZATION_REQUIRED, refused
        assert gate.asked == [local.principal], "the local requester's own context reached the gate"
        assert any(action.requires_user for action in refused.next_actions), "a human must consent"
    finally:
        composition.engine.close()
