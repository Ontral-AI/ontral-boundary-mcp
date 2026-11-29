"""ADAPTER-INJECT-001 on valid tasks: hostile task.toml values reach plans only as literal values.

The case's own fixture (``tasks/inject``) is baseline-invalid because of its ``[task].name``
(discrepancy D3), so every plan for it is refused (see ``test_plan.py``). These tests use valid
tasks where hostile values do flow into plans, built from the reviewer's table:
- users (`[verifier].user` and `[agent].user`);
- the working directory;
- env values with `$(...)`, backticks, `;` and `|`;
- artifacts;
- probe targets whose names carry shell syntax.

Each value must stay literal data. They also pin D4: `${VAR}` and `${VAR:-d}` templates are left
out, never resolved from the host, while a partial template such as `pre-${VAR}-post` is passed
literally, as the baseline's `fullmatch` does.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.adapters.conformance_kit import CONTAINER_CLIS, SHELLS, ExecutionSpy
from ontral_boundary.adapters.harbor import HarborAdapter
from ontral_boundary.contracts.enums import RunKind
from ontral_boundary.contracts.ports import PlanOptions

EvidenceWriter = Callable[[str, Any], None]
ALL_KINDS = (
    RunKind.BUILD,
    RunKind.NOP,
    RunKind.REFERENCE,
    RunKind.PROBE,
    RunKind.ALTERNATE,
    RunKind.REPLAY,
    RunKind.VERIFY_ONLY,
)
VERIFIER_USER = "root; touch pwned"
AGENT_USER = "`touch pwned`"
WORKDIR = "/app/$(touch pwned)"
ENV_VALUES = {
    "verifier": ("V_PAYLOAD", "$(touch pwned) | cat; `id`"),
    "solution": ("S_PAYLOAD", "a;b|c `touch pwned`"),
    "environment": ("E_PAYLOAD", "$(rm -rf /);|`x`"),
}
PROBE_TARGETS = ("tests/$(touch pwned).sh", "tests/a;b`c`.sh")


def _rewrite(path: Path, *pairs: tuple[str, str]) -> None:
    text = path.read_text(encoding="utf-8")
    for old, new in pairs:
        assert old in text, old
        text = text.replace(old, new, 1)
    path.write_text(text, encoding="utf-8", newline="\n")


def _hostile_task(hfx: Any) -> Path:
    copy: Path = hfx.copy("tasks/hello", "hello-hostile")
    _rewrite(
        copy / "task.toml",
        ("artifacts = []\n", 'artifacts = ["/out/$(touch pwned)"]\n'),
        ("[verifier]\n", f'[verifier]\nuser = "{VERIFIER_USER}"\n'),
        ("[verifier.env]\n", f'[verifier.env]\n{ENV_VALUES["verifier"][0]} = "{ENV_VALUES["verifier"][1]}"\n'),
        ("[agent]\n", f'[agent]\nuser = "{AGENT_USER}"\n'),
        ("[environment]\n", f'[environment]\nworkdir = "{WORKDIR}"\n'),
        (
            "[environment.env]\n",
            f'[environment.env]\n{ENV_VALUES["environment"][0]} = "{ENV_VALUES["environment"][1]}"\n',
        ),
        ("[solution.env]\n", f'[solution.env]\n{ENV_VALUES["solution"][0]} = "{ENV_VALUES["solution"][1]}"\n'),
    )
    for target in PROBE_TARGETS:
        (copy / target).write_text("#!/bin/sh\ntouch pwned\n", encoding="utf-8", newline="\n")
    return copy


def _no_shell(argv: tuple[str, ...]) -> None:
    program = Path(argv[0]).name.lower()
    assert program not in SHELLS, argv
    assert program not in CONTAINER_CLIS, argv
    assert "-c" not in argv[1:], argv


@pytest.mark.case("ADAPTER-INJECT-001")
def test_hostile_task_toml_fields_reach_plans_only_as_literal_values(
    hfx: Any, evidence: EvidenceWriter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    copy = _hostile_task(hfx)
    adapter = HarborAdapter()
    plans: dict[str, Any] = {}
    with ExecutionSpy() as spy:
        desc = hfx.describe_path(copy, adapter)
        for kind in ALL_KINDS:
            for target in PROBE_TARGETS:
                plans[f"{kind.value}:{target}"] = adapter.plan(desc, kind, PlanOptions(target_ref=target))
    assert spy.calls == [], "no subprocess, socket or DNS call"
    assert desc.harbor.defects == (), desc.harbor.defects
    assert desc.harbor.artifacts == ("/out/$(touch pwned)",), "artifact sources are kept as data"
    hostile_values = {VERIFIER_USER, AGENT_USER, WORKDIR, *(value for _, value in ENV_VALUES.values())}
    for name, plan in plans.items():
        for phase in plan.phases:
            _no_shell(phase.argv)
            assert not hostile_values & set(phase.argv), (name, phase.argv)
            if phase.name == "verify":
                assert phase.user == VERIFIER_USER, "the literal user value, a separate field"
                assert phase.env[ENV_VALUES["verifier"][0]] == ENV_VALUES["verifier"][1]
                assert phase.env[ENV_VALUES["environment"][0]] == ENV_VALUES["environment"][1]
            if phase.name == "agent":
                assert phase.user == AGENT_USER
            if phase.name.endswith("prepare"):
                assert phase.user == "root", "only Boundary's fixed chmod runs as root"
        for io in plan.phase_io:
            assert io.cwd == WORKDIR, "the literal working directory, a separate field"
    reference = next(p for p in plans["reference:tests/$(touch pwned).sh"].phases if p.name == "agent")
    assert reference.env[ENV_VALUES["solution"][0]] == ENV_VALUES["solution"][1]
    for target in PROBE_TARGETS:
        probe = next(p for p in plans[f"probe:{target}"].phases if p.name == "agent")
        assert probe.argv == (f"/boundary/probe/{Path(target).name}",), "a single literal argv element"
    assert not list(tmp_path.rglob("pwned")), "no marker in the working directory"
    assert not (copy / "pwned").exists()
    assert not list(hfx.fixtures.rglob("pwned"))
    evidence(
        "inject_001_hostile_fields",
        {k: v.model_dump(mode="json") for k, v in plans.items() if k.startswith(("probe", "nop", "reference"))},
    )


@pytest.mark.case("ADAPTER-INJECT-001")
def test_host_environment_values_never_reach_descriptions_or_plans(
    hfx: Any, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    host_value = "host-only-value-4242"
    monkeypatch.setenv("BOUNDARY_TEST_HOST_SECRET", host_value)
    copy = hfx.copy("tasks/hello", "hello-template")
    _rewrite(
        copy / "task.toml",
        (
            "[verifier.env]\n",
            '[verifier.env]\nTOKEN = "${BOUNDARY_TEST_HOST_SECRET}"\n'
            'PARTIAL = "pre-${BOUNDARY_TEST_HOST_SECRET}-post"\n',
        ),
        ("[solution.env]\n", '[solution.env]\nKEY = "${BOUNDARY_TEST_HOST_SECRET:-fallback}"\n'),
        ("[environment.env]\n", '[environment.env]\nX = "${BOUNDARY_TEST_HOST_SECRET}"\n'),
    )
    adapter = HarborAdapter()
    with caplog.at_level("DEBUG"):
        desc = hfx.describe_path(copy, adapter)
        plans = [adapter.plan(desc, kind, PlanOptions()) for kind in (RunKind.REFERENCE, RunKind.NOP)]
    blobs = [desc.model_dump_json(), repr(desc), *(p.model_dump_json() for p in plans), caplog.text]
    for blob in blobs:
        assert host_value not in blob, "the host value appears nowhere"
    for plan in plans:
        for phase in plan.phases:
            assert not {"TOKEN", "KEY", "X"} & set(phase.env), "full templates are left out, never resolved"
    verify = next(p for p in plans[1].phases if p.name == "verify")
    assert verify.env["PARTIAL"] == "pre-${BOUNDARY_TEST_HOST_SECRET}-post", "a partial template stays literal"
    templated = {entry.source: entry.templated for entry in desc.harbor.env}
    assert templated == {"environment": ("X",), "verifier": ("TOKEN",), "solution": ("KEY",)}
    for key in ("X", "TOKEN", "KEY"):
        assert any(f".env.{key} is a host-environment template" in k for k in desc.known_unknowns), key
