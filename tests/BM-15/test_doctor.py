"""``boundary doctor`` reports capabilities without secrets (CLI-DOCTOR-001)."""

from __future__ import annotations

import json
import secrets
from pathlib import Path

import pytest
from bm15_env import Layout, run_cli, write_evidence

KEY_VARIABLE = "BND_DOCTOR_TEST_API_KEY"


@pytest.mark.case("CLI-DOCTOR-001")
def test_doctor_reports_capabilities_without_secrets(layout: Layout, evidence_dir: Path | None) -> None:
    secret = "sk-test-" + secrets.token_hex(24)
    layout.write_config(
        'schema_version = "boundary.config.v1"\n'
        "[model_audit]\nenabled = false\n"
        f'[providers.openai_compatible]\nbase_url = "http://127.0.0.1:9/v1"\napi_key_env = "{KEY_VARIABLE}"\n'
    )
    env = {KEY_VARIABLE: secret}
    machine = run_cli(layout, "doctor", "--json", *layout.flags(), env=env)
    human = run_cli(layout, "doctor", *layout.flags(), env=env)
    for done in (machine, human):
        assert done.returncode == 0, done.stderr.decode()
        everything = done.stdout + done.stderr
        assert secret.encode() not in everything, "the key value never appears"
    report = json.loads(machine.stdout.decode("utf-8"))
    assert report["python"].count(".") == 2
    assert report["mcp_sdk"]
    assert report["boundary_version"]
    assert report["docker"]["available"] is False
    assert report["docker"]["reason"]
    assert report["store"]["healthy"] is True
    assert report["store_key_present"] is True
    provider = report["providers"][0]
    assert provider["name"] == "openai_compatible"
    assert provider["api_key_env"] == KEY_VARIABLE
    assert provider["api_key_present"] is True
    assert report["backend_pins"]["probe_image"] is None
    assert "openai_compatible" in report["plugins"]["ontral_boundary.model_providers"]
    assert "harbor" in report["plugins"]["ontral_boundary.adapters"]
    assert KEY_VARIABLE in human.stdout.decode("utf-8")
    write_evidence(evidence_dir, "CLI-DOCTOR-001.json", report)
    write_evidence(
        evidence_dir, "CLI-DOCTOR-001.grep.txt", f"key value found in output: {secret.encode() in machine.stdout}"
    )


def test_doctor_without_the_variable_reports_absence(layout: Layout) -> None:
    layout.write_config(
        f'schema_version = "boundary.config.v1"\n[providers.openai_compatible]\napi_key_env = "{KEY_VARIABLE}"\n'
    )
    done = run_cli(layout, "doctor", "--json", *layout.flags())
    assert done.returncode == 0, done.stderr.decode()
    assert json.loads(done.stdout)["providers"][0]["api_key_present"] is False


def test_prepare_refuses_unpinned_images_and_reports_missing_docker(layout: Layout) -> None:
    images = layout.base / "IMAGES.toml"
    images.write_text(
        'schema_version = "x"\n[[images]]\nref = "python:3.12-slim"\n[[images]]\n'
        'ref = "python:3.12-slim@sha256:' + "b" * 64 + '"\n',
        encoding="utf-8",
    )
    done = run_cli(layout, "doctor", "--json", "--prepare", str(images), *layout.flags())
    assert done.returncode == 2
    results = json.loads(done.stdout)["prepare"]
    assert any(r["result"] == "refused" for r in results)
    assert any(r["result"] == "docker unavailable" for r in results)
