"""OCR-BM16-2: the hosted ``remote-http (Linux)`` job implements BM-16's REMOTE-E2E-001 contract.

The job runs only on GitHub, so these tests pin its structure (trust gate, permissions, events,
step order, the exact test-step environment the E2E test reads) and run its shell logic where it
can run locally: the Keycloak first-run pin rule (with a fake ``docker``) and the report check.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm00_children import child_python

REPO = Path(__file__).resolve().parents[2]
CI = REPO / ".github" / "workflows" / "ci.yml"
E2E_TEST = REPO / "tests" / "BM-16" / "test_e2e_remote.py"
JOB = "remote-http"
SECRET_NAMES = ("BM16_E2E_CLIENT_SECRET", "BM16_E2E_OTHER_CLIENT_SECRET")
STEP_ORDER = (
    "Trust gate (same-repository code only)",
    "checkout",
    "Install uv",
    "uv sync --all-extras --locked --python 3.11",
    "Pinned images (fixtures, Reservation Lab base, Keycloak)",
    "TLS material and per-run client secrets",
    "Keycloak (realm import, TLS)",
    "Boundary layout and user config",
    "Start Boundary (boundary mcp serve --http)",
    "REMOTE-E2E-001 (BM-16 E2E test against the served Boundary)",
    "Shutdown, logs and versions (always)",
    "Redact the evidence (always)",
    "Upload remote-http evidence",
)
TEST_ENV = {
    "BM16_E2E_URL": "https://localhost:8443/mcp",
    "BM16_E2E_ISSUER": "https://localhost:8444/realms/boundary-e2e",
    "BM16_E2E_CA_FILE": "${{ runner.temp }}/bm16-tls/tls-cert.pem",
    "BM16_E2E_ENVIRONMENT": "${{ runner.temp }}/bm16-boundary/root/reservation-lab",
    "BM16_E2E_ROOT": "${{ runner.temp }}/bm16-boundary/root",
    "BM16_E2E_STATE_DIR": "${{ runner.temp }}/bm16-boundary/state",
    "BM16_E2E_CONFIG_DIR": "${{ runner.temp }}/bm16-boundary/config",
    "BM16_E2E_SERVER_LOG": "${{ github.workspace }}/remote-evidence/server.log",
    "BOUNDARY_BM05_DOCKER_AUTHORIZED": "1",
}
PYTEST_COMMAND = (
    "uv run --frozen --no-sync pytest tests/BM-16/test_e2e_remote.py -m remote_http -p no:cacheprovider "
    "--evidence-profiles=remote_http --evidence-report remote-evidence/report.json "
    "--evidence-dir remote-evidence/artifacts"
)
SERVE_COMMAND = (
    "env -u BM16_E2E_CLIENT_SECRET -u BM16_E2E_OTHER_CLIENT_SECRET "
    '.venv/bin/boundary mcp serve --http 127.0.0.1:8443 --root "$B/root" '
    '--state-dir "$B/state" --config-dir "$B/config" > remote-evidence/server.log 2>&1 &'
)
KEYCLOAK_PIN = "sha256:9409c59bdfb65dbffa20b11e6f18b8abb9281d480c7ca402f51ed3d5977e6007"
"""Keycloak 26.4's OCI index digest (resolved by the orchestrator; includes linux/amd64)."""


def _workflow() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(CI.read_text(encoding="utf-8"))
    return data


def _job() -> dict[str, Any]:
    job: dict[str, Any] = _workflow()["jobs"][JOB]
    return job


def _step(name: str) -> dict[str, Any]:
    return next(s for s in _job()["steps"] if s.get("name") == name)


def _one_line(script: str) -> str:
    """The script with backslash line continuations joined and runs of blanks collapsed."""
    return re.sub(r"[ \t]+", " ", script.replace("\\\n", " "))


def test_the_job_is_one_cheap_trusted_runner_that_is_never_required() -> None:
    workflow = _workflow()
    jobs = workflow["jobs"]
    job = jobs[JOB]
    assert job["name"] == "remote-http (Linux)"
    assert job["runs-on"] == "ubuntu-latest"
    assert "strategy" not in job
    assert "matrix" not in json.dumps(job)
    assert job["if"] == jobs["docker-tests"]["if"] == "github.event_name != 'schedule'"
    assert job["timeout-minutes"] == 45
    assert job["permissions"] == {"contents": "read"}
    assert workflow["permissions"] == {"contents": "read"}
    text = json.dumps(job)
    assert "secrets." not in text
    assert "continue-on-error" not in text
    for other, spec in jobs.items():
        needs = spec.get("needs", [])
        assert JOB not in ([needs] if isinstance(needs, str) else needs), other
    assert "remote-http" not in json.dumps(jobs["docker"])


def test_the_steps_follow_ocr_bm16_2_in_order() -> None:
    names = [
        s.get("name") or ("checkout" if "checkout" in s.get("uses", "") else s.get("run")) for s in _job()["steps"]
    ]
    assert tuple(names) == STEP_ORDER
    steps = _job()["steps"]
    checkout = steps[1]
    assert checkout["uses"] == next(s for s in _workflow()["jobs"]["docker-tests"]["steps"] if "uses" in s)["uses"]
    assert checkout["with"]["ref"] == "${{ github.event.pull_request.head.sha || github.sha }}"
    assert checkout["with"]["persist-credentials"] is False
    for step in steps[-3:]:
        assert step["if"] == "always()", step["name"]
    for step in steps[:-3]:
        assert "if" not in step, step.get("name")


def test_the_trust_gate_is_docker_tests_gate() -> None:
    ours = _step("Trust gate (same-repository code only)")
    theirs = next(s for s in _workflow()["jobs"]["docker-tests"]["steps"] if s.get("name") == ours["name"])
    assert ours["env"] == theirs["env"]
    condition = 'if [ "$EVENT_NAME" = "pull_request" ] && [ "$HEAD_REPO" != "$BASE_REPO" ]; then'
    assert condition in ours["run"]
    assert condition in theirs["run"]
    assert "exit 1" in ours["run"]


def test_the_pinned_images_are_docker_tests_pins() -> None:
    env, theirs = _job()["env"], _workflow()["jobs"]["docker-tests"]["env"]
    for name in ("BM00_FIXTURE_BUSYBOX", "BM00_FIXTURE_BUSYBOX_TAG", "BM00_CANARY_PIN"):
        assert env[name] == theirs[name], name
    assert env["BM00_KEYCLOAK_REPOSITORY"] == "quay.io/keycloak/keycloak"
    assert re.fullmatch(r"26\.[0-9]+", env["BM00_KEYCLOAK_TAG"])
    assert env["BM00_KEYCLOAK_PIN"] == KEYCLOAK_PIN
    script = _step("Pinned images (fixtures, Reservation Lab base, Keycloak)")["run"]
    for line in (
        'require_digest "$BM00_FIXTURE_BUSYBOX" "$BM00_FIXTURE_BUSYBOX"',
        'require_digest "$BM00_FIXTURE_BUSYBOX_TAG" "$BM00_FIXTURE_BUSYBOX"',
        'require_digest "$base" "python@${base#*@}"',
        'require_digest "$BM00_CANARY_PIN" "$BM00_CANARY_PIN"',
        'kc_ref="$BM00_KEYCLOAK_REPOSITORY@$BM00_KEYCLOAK_PIN"',
        'docker pull "$kc_ref"',
    ):
        assert line in script, line
    assert ":$BM00_KEYCLOAK_TAG" not in script
    assert "first-run" not in script
    job_text = json.dumps(_job())
    assert job_text.count("docker pull") == script.count("docker pull") == 4


def test_tls_secrets_realm_and_keycloak_follow_the_contract() -> None:
    tls = _one_line(_step("TLS material and per-run client secrets")["run"])
    assert (
        'openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext "subjectAltName=DNS:localhost,'
        'IP:127.0.0.1" -keyout "$d/tls-key.pem" -out "$d/tls-cert.pem"'
    ) in tls
    assert 'chmod 0644 "$d/tls-key.pem" "$d/tls-cert.pem"' in tls
    assert "for name in BM16_E2E_CLIENT_SECRET BM16_E2E_OTHER_CLIENT_SECRET; do" in tls
    assert tls.index('echo "::add-mask::$s"') < tls.index('echo "$name=$s" >> "$GITHUB_ENV"')
    kc = _one_line(_step("Keycloak (realm import, TLS)")["run"])
    assert "envsubst '${BM16_E2E_CLIENT_SECRET} ${BM16_E2E_OTHER_CLIENT_SECRET}'" in kc
    assert "tests/BM-16/fixtures/keycloak/boundary-e2e-realm.json" in kc
    assert kc.index('echo "::add-mask::$admin_password"') < kc.index("docker run -d --name bm16-kc")
    for flag in (
        "-p 127.0.0.1:8444:8443",
        "-e KC_BOOTSTRAP_ADMIN_USERNAME=bm16admin",
        "-e KC_HTTPS_CERTIFICATE_FILE=/opt/tls/tls-cert.pem -e KC_HTTPS_CERTIFICATE_KEY_FILE=/opt/tls/tls-key.pem",
        "-e KC_HTTP_ENABLED=false -e KC_HOSTNAME=https://localhost:8444",
        '-v "$T/bm16-tls:/opt/tls:ro" -v "$T/bm16-realm:/opt/keycloak/data/import:ro"',
        '"$KEYCLOAK_REF" start-dev --import-realm',
        "for _ in $(seq 1 90); do",
        "sleep 2",
        "https://localhost:8444/realms/boundary-e2e/.well-known/openid-configuration",
    ):
        assert flag in kc, flag
    keycloak = _step("Keycloak (realm import, TLS)")
    assert keycloak["env"] == {"KEYCLOAK_REF": "${{ steps.images.outputs.keycloak_ref }}"}


def test_the_layout_and_config_are_exactly_the_contracts() -> None:
    script = _step("Boundary layout and user config")["run"]
    assert 'mkdir -p "$B/root" "$B/state" "$B/config"' in script
    assert 'cp -r examples/reservation-lab "$B/root/reservation-lab"' in script
    body = script.split('cat > "$B/config/config.toml" <<EOF\n', 1)[1].split("\nEOF\n", 1)[0]
    assert body == (
        'schema_version = "boundary.config.v1"\n\n[remote]\ncanonical_uri = "https://localhost:8443/mcp"\n'
        'bind = "127.0.0.1:8443"\nissuer = "https://localhost:8444/realms/boundary-e2e"\n'
        'jwks_uri = "https://localhost:8444/realms/boundary-e2e/protocol/openid-connect/certs"\n'
        'jwks_ca_file = "$T/bm16-tls/tls-cert.pem"\ntls_cert = "$T/bm16-tls/tls-cert.pem"\n'
        'tls_key = "$T/bm16-tls/tls-key.pem"\n\n'
        '[remote.principals."6f1c2a3b-4d5e-4f60-8a71-92b3c4d5e6f7"]\n'
        'roots = ["$T/bm16-boundary/root/reservation-lab"]\nmax_concurrency = 2'
    )


def test_the_server_is_bm15s_cli_with_the_docker_switch() -> None:
    step = _step("Start Boundary (boundary mcp serve --http)")
    assert step["env"] == {"BOUNDARY_BM05_DOCKER_AUTHORIZED": "1"}
    script = _one_line(step["run"])
    assert SERVE_COMMAND in script
    assert 'echo $! > "$B/server.pid"' in script
    assert "uv run" not in script.split("echo $!")[0], "$! must be the server's own PID"
    assert "for _ in $(seq 1 120); do" in script
    assert "https://localhost:8443/.well-known/oauth-protected-resource/mcp" in script
    assert "grep -q 'server ready; startup_ms=' remote-evidence/server.log" in script


def _required_by_the_e2e_test() -> tuple[str, ...]:
    """``REQUIRED`` of BM-16's test, read from its source (BM-16 owns it; never imported here)."""
    tree = ast.parse(E2E_TEST.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "REQUIRED":
            assert node.value is not None
            value = ast.literal_eval(node.value)
            assert isinstance(value, tuple)
            return tuple(str(v) for v in value)
    raise AssertionError("tests/BM-16/test_e2e_remote.py has no REQUIRED tuple")


def test_the_test_step_sets_exactly_what_the_e2e_test_requires() -> None:
    step = _step("REMOTE-E2E-001 (BM-16 E2E test against the served Boundary)")
    assert step["timeout-minutes"] == 20
    assert step["env"] == TEST_ENV
    provided = set(step["env"]) | set(SECRET_NAMES)
    assert set(_required_by_the_e2e_test()) == provided
    assert not set(SECRET_NAMES) & set(step["env"])
    assert PYTEST_COMMAND in _one_line(step["run"])


def _report_check_code() -> str:
    script = _step("REMOTE-E2E-001 (BM-16 E2E test against the served Boundary)")["run"]
    match = re.search(r"/usr/bin/python3 -I -S -c '(.*?)' remote-evidence/report\.json", script, re.S)
    assert match is not None
    return match.group(1)


@pytest.mark.parametrize(
    ("cases", "passes"),
    [
        ({"REMOTE-E2E-001": {"result": "PASS"}}, True),
        ({"REMOTE-E2E-001": {"result": "NOT_RUN"}}, False),
        ({"REMOTE-E2E-001": {"result": "FAIL"}}, False),
        ({}, False),
    ],
    ids=["pass", "not-run", "fail", "absent"],
)
def test_a_skipped_or_absent_case_never_passes_the_step(tmp_path: Path, cases: dict[str, Any], passes: bool) -> None:
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"cases": cases}), encoding="utf-8")
    result = subprocess.run(
        [*child_python("-I", "-S"), "-c", _report_check_code(), str(report)],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert (result.returncode == 0) is passes, result.stdout + result.stderr


def test_shutdown_and_evidence_follow_the_contract() -> None:
    shutdown = _one_line(_step("Shutdown, logs and versions (always)")["run"])
    for line in (
        'kill -TERM "$pid"',
        "for _ in $(seq 1 60); do",
        'kill -9 "$pid"',
        "docker logs bm16-kc > remote-evidence/keycloak.log 2>&1",
        "docker rm -f bm16-kc",
        "print('mcp', m.version('mcp'))",
        "docker version --format '{{json .}}'; } >> remote-evidence/versions.txt",
    ):
        assert line in shutdown, line
    redact = _step("Redact the evidence (always)")["run"]
    assert "for name in BM16_E2E_CLIENT_SECRET BM16_E2E_OTHER_CLIENT_SECRET; do" in redact
    assert "[REDACTED:JWT]" in redact
    upload = _step("Upload remote-http evidence")
    docker_upload = next(
        s for s in _workflow()["jobs"]["docker-tests"]["steps"] if s.get("name") == "Upload Docker evidence"
    )
    assert upload["uses"] == docker_upload["uses"]
    assert re.fullmatch(r"actions/upload-artifact@[0-9a-f]{40}", upload["uses"])
    assert upload["with"]["name"] == "remote-http-evidence"
    assert upload["with"]["path"] == "remote-evidence/"
    uploaded = json.dumps(_job())
    for never in ("path: $RUNNER_TEMP", "bm16-tls/", "bm16-realm/"):
        assert f'"path": "{never}' not in uploaded


# --------------------------------------------------------------------------------------------
# The Keycloak first-run pin rule, run with a fake docker
# --------------------------------------------------------------------------------------------
FAKE_DIGEST = "sha256:" + "ab" * 32
FAKE_DOCKER = r"""
docker() {
  local sub="$1"; shift
  case "$sub" in
    pull|tag) echo "$sub $*" >> "$FAKE_DOCKER_LOG"; return 0 ;;
    image) shift ;;
    inspect) ;;
    *) echo "fake docker: unexpected $sub" >&2; return 2 ;;
  esac
  local format="$2" ref="$3" digest
  case "$ref" in
    busybox*) digest="$BM00_FIXTURE_BUSYBOX" ;;
    python:*) digest="python@${ref#*@}" ;;
    traefik/*) digest="$ref" ;;
    quay.io/keycloak/keycloak@*) digest="quay.io/keycloak/keycloak@$FAKE_KC_DIGEST" ;;
    *) echo "fake docker: unknown image $ref" >&2; return 2 ;;
  esac
  case "$format" in
    '{{json .RepoDigests}}') echo "[\"$digest\"]" ;;
    '{{index .RepoDigests 0}}') echo "$digest" ;;
    '{{range .RepoDigests}}{{println .}}{{end}}') printf '%s\n\n' "$digest" ;;
    *) echo "fake docker: unexpected format $format" >&2; return 2 ;;
  esac
}
"""


def _posix_bash() -> str:
    found = shutil.which("bash")
    if found is None or (os.name == "nt" and "system32" in found.lower()):
        git = shutil.which("git")
        candidate = Path(git).resolve().parents[1] / "bin" / "bash.exe" if git else None
        if candidate is None or not candidate.is_file():
            pytest.skip("no POSIX bash on this host (the job itself runs on ubuntu-latest)")
        return str(candidate)
    return found


def _run_images_step(
    tmp_path: Path, pin: str, *, registry: str = FAKE_DIGEST
) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    work = tmp_path / "work"
    dockerfile = work / "examples" / "reservation-lab" / "environment" / "Dockerfile"
    dockerfile.parent.mkdir(parents=True)
    shutil.copyfile(REPO / "examples" / "reservation-lab" / "environment" / "Dockerfile", dockerfile)
    script = tmp_path / "images.sh"
    script.write_bytes(_step("Pinned images (fixtures, Reservation Lab base, Keycloak)")["run"].encode("utf-8"))
    shim = tmp_path / "fake_docker.sh"
    shim.write_bytes(FAKE_DOCKER.encode("utf-8"))
    output = tmp_path / "github_output"
    output.write_bytes(b"")
    env = {**os.environ, **{k: str(v) for k, v in _job()["env"].items()}}
    env.update(
        BM00_KEYCLOAK_PIN=pin,
        BASH_ENV=shim.as_posix(),
        GITHUB_OUTPUT=output.as_posix(),
        FAKE_DOCKER_LOG=(tmp_path / "docker.log").as_posix(),
        FAKE_KC_DIGEST=registry,
    )
    result = subprocess.run(
        [_posix_bash(), script.as_posix()],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    return result, work / "remote-evidence" / "versions.txt", output


def test_an_unset_pin_fails_the_job_and_no_tag_is_ever_pulled(tmp_path: Path) -> None:
    """The trust-on-first-use fallback is gone: an unset pin is a failure, never a warning."""
    result, _, output = _run_images_step(tmp_path, "")
    assert result.returncode != 0
    assert "::error title=keycloak pin::BM00_KEYCLOAK_PIN is ''" in result.stdout
    assert "keycloak_ref=" not in output.read_text(encoding="utf-8")
    pulls = (tmp_path / "docker.log").read_text(encoding="utf-8")
    assert "keycloak" not in pulls


def test_the_committed_pin_pulls_by_digest_and_runs_by_that_digest(tmp_path: Path) -> None:
    result, versions, output = _run_images_step(tmp_path, KEYCLOAK_PIN, registry=KEYCLOAK_PIN)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "(release line 26.4, pulled by digest)" in versions.read_text(encoding="utf-8")
    assert output.read_text(encoding="utf-8").strip() == f"keycloak_ref=quay.io/keycloak/keycloak@{KEYCLOAK_PIN}"
    pulls = (tmp_path / "docker.log").read_text(encoding="utf-8")
    assert f"pull quay.io/keycloak/keycloak@{KEYCLOAK_PIN}" in pulls
    assert "keycloak/keycloak:" not in pulls


def test_a_configured_pin_that_matches_runs_by_that_digest(tmp_path: Path) -> None:
    result, versions, output = _run_images_step(tmp_path, FAKE_DIGEST)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "pulled by digest" in versions.read_text(encoding="utf-8")
    assert output.read_text(encoding="utf-8").strip() == f"keycloak_ref=quay.io/keycloak/keycloak@{FAKE_DIGEST}"


@pytest.mark.parametrize("pin", ["sha256:" + "cd" * 32, "26.4", "sha256:abc"], ids=["differs", "tag", "short"])
def test_a_configured_pin_that_differs_or_is_malformed_fails_the_job(tmp_path: Path, pin: str) -> None:
    result, _, output = _run_images_step(tmp_path, pin)
    assert result.returncode != 0
    assert "::error title=keycloak pin::" in result.stdout
    assert "keycloak_ref=" not in output.read_text(encoding="utf-8")
