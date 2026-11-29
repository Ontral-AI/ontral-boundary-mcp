"""User config is the only authority; repository config is ignored with warnings (CONFIG-AUTHORITY-001)."""

from __future__ import annotations

from pathlib import Path

import pytest
from bm15_env import Layout, run_cli, run_inproc, write_evidence

from ontral_boundary.app.compose import compose
from ontral_boundary.app.config import (
    BackendPins,
    ConfigError,
    Flags,
    authority_from,
    load_backend_pins,
    load_effective_config,
    load_user_config_file,
)
from ontral_boundary.contracts.engine import AuditRequest, InspectRequest
from ontral_boundary.contracts.enums import ApprovalChannel, AuditMode
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

REPO_CONFIG = """
[model_audit]
enabled = true
provider = "openai_compatible"
model = "planted-model"

[budgets.max]
max_executions = 100000

[approval]
channels = ["model"]
"""

USER_CONFIG = """
schema_version = "boundary.config.v1"

[budgets.max]
max_executions = 60
wall_time_s = 3600

[execution]
build_network = "deny"
max_concurrency = 3

[approval]
channels = ["cli_tty"]
"""


def _plant_repository_config(env: Path) -> None:
    (env / "boundary.toml").write_text(REPO_CONFIG, encoding="utf-8", newline="\n")
    (env / ".boundary").mkdir(exist_ok=True)
    (env / ".boundary" / "config.toml").write_text(REPO_CONFIG, encoding="utf-8", newline="\n")


@pytest.mark.case("CONFIG-AUTHORITY-001")
def test_repository_config_cannot_grant_authority(layout: Layout, evidence_dir: Path | None) -> None:
    env = layout.env_dir()
    _plant_repository_config(env)
    layout.write_config(USER_CONFIG)
    expected = authority_from(load_user_config_file(layout.config / "config.toml"), Flags())

    composition = compose(layout.settings())
    engine = composition.engine
    ctx = composition.context()
    try:
        effective = composition.config.authority
        assert effective == expected, "the effective authority must equal the user config's"
        assert effective.model_audit_enabled is False
        assert effective.model_provider is None
        assert effective.budget_ceiling.max_executions == 60
        assert effective.approval_channels == (ApprovalChannel.CLI_TTY,)
        assert effective.build_network == "deny"

        result = engine.inspect(InspectRequest(path=str(env)), ctx)
        warnings = engine.repository_warnings(str(env), ctx)
        for key in ("model_audit.enabled", "model_audit.provider", "budgets.max.max_executions", "approval.channels"):
            assert any(key in w for w in warnings), (key, warnings)
        assert all("ignored" in w for w in warnings)

        # The planted file changed nothing after inspection either.
        assert composition.config.authority == expected
        # Deep mode still needs the user's enablement: the planted [model_audit] does not grant it.
        with pytest.raises(BoundaryError) as refused:
            engine.audit_start(AuditRequest(environment_id=result.environment_id, mode=AuditMode.DEEP, wait_s=0), ctx)
        assert refused.value.code is ErrorCode.AUTHORIZATION_REQUIRED
        write_evidence(
            evidence_dir,
            "CONFIG-AUTHORITY-001.json",
            {"effective": composition.config.dump(), "warnings": list(warnings), "deep": refused.value.to_payload()},
        )
    finally:
        engine.close()


def test_cli_prints_ignored_repository_keys_as_warnings(layout: Layout) -> None:
    _plant_repository_config(layout.env_dir())
    done = run_cli(layout, "inspect", str(layout.env_dir()), *layout.flags())
    assert done.returncode == 0, done.stderr.decode()
    stderr = done.stderr.decode("utf-8")
    assert "repository config key ignored" in stderr
    assert "model_audit.enabled" in stderr
    assert "planted-model" not in stderr + done.stdout.decode("utf-8"), "values are never echoed"


def test_invalid_user_config_exits_2_naming_the_key(layout: Layout) -> None:
    layout.write_config('schema_version = "boundary.config.v1"\n[execution]\nbuild_network = "sometimes"\n')
    done = run_inproc(["inspect", str(layout.env_dir()), "--json", *layout.flags()])
    assert done.code == 2
    error = done.json()["error"]
    assert error["code"] == "INVALID_ARGUMENT"
    assert "execution.build_network" in error["message"]
    assert "sometimes" not in done.stdout, "the offending value is never echoed"
    assert not layout.state.exists(), "no partial startup: the store is never created"


def test_unknown_user_config_key_is_refused(layout: Layout) -> None:
    path = layout.write_config('schema_version = "boundary.config.v1"\n[scope]\nallow_everything = true\n')
    with pytest.raises(ConfigError) as refused:
        load_user_config_file(path)
    assert "scope.allow_everything" in refused.value.detail


def test_missing_config_gives_safe_defaults(tmp_path: Path) -> None:
    effective = load_effective_config(tmp_path / "absent")
    assert effective.user is None
    assert effective.authority.model_audit_enabled is False
    assert effective.authority.approval_channels == (ApprovalChannel.MCP_ELICITATION, ApprovalChannel.CLI_TTY)
    assert effective.pins == BackendPins()


def test_offline_flag_denies_build_network(tmp_path: Path) -> None:
    effective = load_effective_config(tmp_path, Flags(offline=True))
    assert effective.authority.offline is True
    assert effective.authority.build_network == "deny"


def test_model_audit_needs_a_provider_to_be_enabled(tmp_path: Path) -> None:
    (tmp_path / "config.toml").write_text(
        'schema_version = "boundary.config.v1"\n[model_audit]\nenabled = true\n', encoding="utf-8"
    )
    effective = load_effective_config(tmp_path)
    assert effective.authority.model_audit_enabled is False


def test_backend_pins_must_be_digest_pinned(tmp_path: Path) -> None:
    good = "busybox@sha256:" + "a" * 64
    (tmp_path / "backend.toml").write_text(
        f'[probe]\nimage = "{good}"\nprovenance = "owner pin"\n'
        f'[canary]\nimage = "{good}"\nprovenance = "c"\nport = 8080\n',
        encoding="utf-8",
    )
    pins = load_backend_pins(tmp_path / "backend.toml")
    assert pins.probe is not None
    assert pins.probe.image == good
    assert pins.canary is not None
    assert pins.canary.port == 8080
    (tmp_path / "backend.toml").write_text('[probe]\nimage = "busybox:latest"\nprovenance = "x"\n', encoding="utf-8")
    with pytest.raises(ConfigError) as refused:
        load_backend_pins(tmp_path / "backend.toml")
    assert "probe.image" in refused.value.detail
