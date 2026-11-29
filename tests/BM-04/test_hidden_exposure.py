"""R4-1: compose routes that expose tests/, solution/ or Boundary files outside verification.

The routes are bind mounts, build contexts, additional build contexts, env files and secret or
config files. Any route whose path is the task root, or lies in ``tests/``, ``solution/``,
``boundary/`` or ``.boundary/``:
- is described with a HIDDEN_STATE_EXPOSURE observation;
- is listed in ``harbor.topology.hidden_exposures`` and as a known unknown;
- turns ``supports_hidden_oracle`` off.

The plan's ``build`` reports the effective ``main`` build after the overlay.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.adapters.harbor import HarborAdapter
from ontral_boundary.adapters.harbor.compose import exposes_hidden
from ontral_boundary.contracts.enums import FindingCategory, RunKind
from ontral_boundary.contracts.ports import PlanOptions

EvidenceWriter = Callable[[str, Any], None]
BUILD_RULE = "OBS-COMPOSE-BUILD-CONTEXT-EXPOSES-HIDDEN"
FILE_RULE = "OBS-COMPOSE-FILE-EXPOSES-HIDDEN"
BIND_RULE = "OBS-COMPOSE-BIND-EXPOSES-HIDDEN"

ROUTES = [
    (
        "main-context-task-root",
        "services:\n  main:\n    build:\n      context: ..\n      dockerfile: environment/Dockerfile\n",
        "services.main.build.context",
        BUILD_RULE,
    ),
    (
        "main-context-tests",
        "services:\n  main:\n    build:\n      context: ../tests\n",
        "services.main.build.context",
        BUILD_RULE,
    ),
    (
        "additional-context-tests",
        "services:\n  main:\n    build:\n      context: .\n      additional_contexts:\n        t: ../tests\n",
        "services.main.build.additional_contexts.t",
        BUILD_RULE,
    ),
    (
        "sidecar-context-solution",
        "services:\n  helper:\n    build: ../solution\n",
        "services.helper.build.context",
        BUILD_RULE,
    ),
    (
        "env-file-tests",
        "services:\n  main:\n    env_file: ../tests/expected.txt\n",
        "services.main.env_file",
        FILE_RULE,
    ),
    (
        "secret-file-solution",
        "services: {}\nsecrets:\n  s:\n    file: ../solution/solve.sh\n",
        "secrets.s.file",
        FILE_RULE,
    ),
    ("bind-tests", "services:\n  main:\n    volumes: ['../tests:/opt/t:ro']\n", "services.main.volumes[0]", BIND_RULE),
]


def _task(hfx: Any, name: str, compose: str) -> Path:
    copy: Path = hfx.copy("tasks/hello", name)
    (copy / "environment" / "docker-compose.yaml").write_text(compose, encoding="utf-8", newline="\n")
    return copy


@pytest.mark.case("ADAPTER-COMPOSE-001")
@pytest.mark.parametrize(("name", "compose", "key", "rule"), ROUTES)
def test_every_exposure_route_is_observed_and_turns_hidden_oracle_off(
    hfx: Any, evidence: EvidenceWriter, *, name: str, compose: str, key: str, rule: str
) -> None:
    adapter = HarborAdapter()
    desc = hfx.describe_path(_task(hfx, name, compose), adapter)
    topology = desc.harbor.topology
    assert topology is not None
    assert desc.harbor.restricted == (), "an in-task exposure is not a host-access restriction"
    assert any(e.startswith(key) for e in topology.hidden_exposures), topology.hidden_exposures
    observed = [o for o in desc.observations if o.rule == rule and o.location.endswith(key)]
    assert observed, [o.rule for o in desc.observations]
    assert observed[0].hint_category is FindingCategory.HIDDEN_STATE_EXPOSURE
    assert any(k.startswith(f"hidden oracle: {key}") for k in desc.known_unknowns)
    caps = adapter.capabilities(desc)
    assert caps.supports_hidden_oracle is False
    assert desc.capabilities["supports_hidden_oracle"] is False
    assert caps.supports_nop_control is True, "only the hidden-oracle claim is withdrawn"
    evidence(f"r4_1_{name}", {"exposures": list(topology.hidden_exposures), "capabilities": desc.capabilities})


@pytest.mark.case("ADAPTER-COMPOSE-001")
def test_plan_build_reports_the_effective_main_context(hfx: Any) -> None:
    adapter = HarborAdapter()
    exposed = hfx.describe_path(_task(hfx, "root-context", ROUTES[0][1]), adapter)
    main = exposed.harbor.topology.services[0]
    plan = adapter.plan(exposed, RunKind.NOP, PlanOptions())
    assert plan.build is not None
    assert (
        (plan.build.context, plan.build.dockerfile)
        == (main.build_context, main.dockerfile)
        == (
            ".",
            "environment/Dockerfile",
        )
    )
    assert plan.build.compose_file == "environment/docker-compose.yaml"
    image = hfx.describe_path(_task(hfx, "image-main", "services:\n  main:\n    image: ubuntu:24.04\n"), adapter)
    image_plan = adapter.plan(image, RunKind.BUILD, PlanOptions())
    assert image_plan.build is not None
    assert (image_plan.build.context, image_plan.build.dockerfile) == ("environment", "environment/Dockerfile"), (
        "an overlay image only names main; the base definition still builds it"
    )
    base = adapter.plan(hfx.describe("tasks/compose", adapter), RunKind.BUILD, PlanOptions())
    assert base.build is not None
    assert (base.build.context, base.build.dockerfile) == ("environment", "environment/Dockerfile")


@pytest.mark.case("ADAPTER-COMPOSE-001")
def test_contexts_inside_the_environment_are_not_exposures(hfx: Any) -> None:
    desc = hfx.describe("tasks/compose")
    assert desc.harbor.topology is not None
    assert desc.harbor.topology.hidden_exposures == ()
    assert HarborAdapter().capabilities(desc).supports_hidden_oracle is True
    for rel, expected in (
        (".", True),
        ("tests", True),
        ("tests/x", True),
        ("solution", True),
        ("boundary/o", True),
        (".boundary", True),
        ("environment", False),
        ("environment/api", False),
        ("testsuite", False),
        ("instruction.md", False),
    ):
        assert exposes_hidden(rel) is expected, rel
