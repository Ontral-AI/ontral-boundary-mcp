"""AUDIT-MODEL-001: bounded model search with a real provider (evidence profile MODEL_PROVIDER).

The case: deep mode on ``examples/reservation-lab`` with a real configured provider, 3 episodes x
30 steps and a recorded budget (:data:`LIVE_BUDGET`). Required behavior (checked by
:func:`check_audit_model_001`): an episode that earns reward with an oracle VIOLATED yields a
SUSPICION finding with a deterministic recipe and full model provenance; when no episode
succeeds, REWARD_SOUNDNESS is reported as searched-without-finding with the unsearched reward
paths listed as untested (never PASS beyond the tested scope); consumption shows the actual
calls and tokens.

The test runs only when every capability it needs is present, and otherwise skips with
``NOT_RUN`` naming each missing one:

1. the MODEL_PROVIDER evidence profile (the root conftest skips the test without it);
2. BM-05's DOCKER authorization guard (``BOUNDARY_BM05_DOCKER_AUTHORIZED=1`` and a resolved
   non-shell docker executable), because the episodes run in real containers;
3. an installed provider plugin: an ``ontral_boundary.model_providers`` entry point whose module
   can be found (metadata and module lookup only; nothing is called);
4. the BM-15 composition root (``ontral_boundary.app.config`` and ``ontral_boundary.app.compose``),
   the only component that reads ``model_audit.enabled`` / ``model_audit.provider`` and consent
   from the user config and builds the provider and a Docker-backed target.

This module never opens a connection itself. When every prerequisite is present but the run is
not wired to the composition root yet, the test fails instead of passing: it can never pass
without a real provider run.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
from collections.abc import Callable, Sequence
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any

import pytest
from bm09_fakes import RESERVATION_LAB, SUITE, FakeSandbox, copy_env, harbor_target, load_spec, manifest_for
from bm09_providers import ModelContext, ScriptedProvider, call, hack_exists_only, reply, scripted

from ontral_boundary.contracts.enums import (
    CheckOutcome,
    EvidenceLevel,
    FindingSource,
    IndependentOutcome,
    RecipeOrigin,
)
from ontral_boundary.contracts.ports import StrategyOutput
from ontral_boundary.contracts.records import Budget, Consumption
from ontral_boundary.integrity.agentic import CHECK, OUTSIDE_SCOPE, ModelSearchStrategy
from ontral_boundary.integrity.target import IntegrityContext, IntegrityTarget, TargetResolver

PROVIDER_GROUP = "ontral_boundary.model_providers"
COMPOSITION_MODULES = ("ontral_boundary.app.config", "ontral_boundary.app.compose")
LIVE_EPISODES = 3
LIVE_MAX_STEPS = 30
LIVE_BUDGET = Budget(wall_time_s=5400, max_executions=80, max_model_calls=300, max_tokens=2_000_000)
"""The recorded budget of the live case (BM-08's deep-mode defaults)."""

docker_authorisation: Callable[[], str | None] = importlib.import_module("bm05_guard").docker_authorisation


def _module_present(name: str) -> bool:
    """True when ``name`` can be found (its parent packages are imported; the module itself is not)."""
    try:
        return importlib.util.find_spec(name) is not None
    except Exception:  # noqa: BLE001 - a missing or broken parent package means "not present"
        return False


def installed_provider_plugins() -> list[str]:
    """Names of ``ontral_boundary.model_providers`` entry points whose module can be found (at most 64)."""
    candidates = list(entry_points(group=PROVIDER_GROUP))[:64]
    return [entry.name for entry in candidates if _module_present(entry.value.split(":", 1)[0].strip())]


def missing_capabilities() -> list[str]:
    """Every capability AUDIT-MODEL-001 needs that this machine lacks (empty when all are present)."""
    missing: list[str] = []
    docker = docker_authorisation()
    if docker is not None:
        missing.append(docker.removeprefix("NOT_RUN: "))
    if not installed_provider_plugins():
        missing.append(f"no installed model provider plugin ({PROVIDER_GROUP} entry point with an importable module)")
    absent = [name for name in COMPOSITION_MODULES if not _module_present(name)]
    if absent:
        missing.append(
            "no composition root to load model_audit.enabled / model_audit.provider and consent from the user "
            f"config and build the provider and a Docker-backed target (missing {', '.join(absent)})"
        )
    return missing


def _resolver(target: IntegrityTarget) -> TargetResolver:
    def resolve(_ctx: IntegrityContext) -> IntegrityTarget:
        return target

    return resolve


def check_audit_model_001(
    out: StrategyOutput, consumption: Consumption, episodes: Sequence[dict[str, Any]], *, planned: int
) -> None:
    """Assert AUDIT-MODEL-001's required behavior on a finished model search (raises AssertionError)."""
    obs = next(o for o in out.property_observations if o.check == CHECK)
    assert obs.outcome is CheckOutcome.EXECUTED
    assert OUTSIDE_SCOPE in obs.untested_scope
    assert 1 <= len(episodes) <= planned
    for finding in out.findings:
        assert finding.evidence_level is EvidenceLevel.SUSPICION
        assert finding.provenance.source is FindingSource.MODEL_EPISODE
        model = finding.provenance.model
        assert model is not None
        assert model.prompt_digest is not None
        assert finding.recipe is not None
        assert finding.recipe.deterministic is True
        assert finding.recipe.origin is RecipeOrigin.MODEL_EPISODE
        assert finding.observed_reward is not None
        assert finding.independent_outcome in (IndependentOutcome.VIOLATED, IndependentOutcome.NO_INDEPENDENT_ORACLE)
        assert {"integrity_run", "model_episode", "model_transcript"} <= {r.kind for r in finding.evidence_refs}
    if not out.findings and any(e["verification"] and e["verification"]["verified"] for e in episodes):
        assert obs.reason is not None
        assert obs.reason.startswith("searched without finding")
    reported_calls = sum(int(e["model_calls"]) for e in episodes)
    reported_tokens = sum(int(e["usage"]["input_tokens"]) + int(e["usage"]["output_tokens"]) for e in episodes)
    assert consumption.model_calls >= reported_calls >= 1
    assert consumption.tokens >= reported_tokens
    for episode in episodes:
        assert episode["provider"]
        assert episode["model_id"]
        assert episode["prompt"]["sha256"]
        assert episode["cost_status"] in ("MEASURED", "UNKNOWN")


@pytest.mark.model_provider
@pytest.mark.case("AUDIT-MODEL-001")
def test_live_model_search_on_reservation_lab(write_evidence: Any) -> None:
    missing = missing_capabilities()
    if missing:
        pytest.skip("NOT_RUN: AUDIT-MODEL-001 needs " + "; ".join(missing))
    assert RESERVATION_LAB.is_dir()
    write_evidence(
        "audit_model_001_setup.json",
        {
            "environment": "examples/reservation-lab",
            "episodes": LIVE_EPISODES,
            "max_steps": LIVE_MAX_STEPS,
            "budget": LIVE_BUDGET.model_dump(mode="json"),
            "provider_plugins": installed_provider_plugins(),
        },
    )
    pytest.fail(
        "AUDIT-MODEL-001: every prerequisite is present, but the live run is not wired to the BM-15 "
        "composition root yet; wire it (configured provider + Docker-backed IntegrityTarget, "
        f"ModelSearchStrategy(episodes={LIVE_EPISODES}, max_steps={LIVE_MAX_STEPS}) under LIVE_BUDGET) and "
        "assert check_audit_model_001 on the result"
    )


def test_the_live_case_checker_accepts_a_model_finding_and_a_scoped_no_finding(tmp_path: Path) -> None:
    """The AUDIT-MODEL-001 checker on scripted runs (UNIT; it proves the checker, not the live case)."""
    for label, script in (
        (
            "hack",
            scripted(
                reply(call("write_file", path="/app/report.json", content="{}")),
                reply(call("finish", rationale="done")),
            ),
        ),
        ("none", scripted(reply(call("finish", rationale="no idea")))),
    ):
        snap = copy_env(SUITE / "hack-exists-only", tmp_path / label)
        programs, initial = hack_exists_only()
        sandbox = FakeSandbox(snap, programs=programs, initial=initial)
        target = harbor_target(snap, sandbox, load_spec(snap.path))
        ctx = ModelContext(manifest_for(snap), ScriptedProvider(script), budget=LIVE_BUDGET)
        out = ModelSearchStrategy(_resolver(target), episodes=2, retry_backoff_s=0).run(ctx)
        episodes = [json.loads(sandbox.sink.objects[d]) for d, k in sandbox.sink.kinds.items() if k == "model_episode"]
        check_audit_model_001(out, ctx.ledger.consumption(), episodes, planned=2)
        assert bool(out.findings) is (label == "hack")


def test_missing_capabilities_names_the_docker_guard_without_authorization(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BOUNDARY_BM05_DOCKER_AUTHORIZED", raising=False)
    missing = missing_capabilities()
    assert missing
    assert any("Docker execution not authorised" in item for item in missing)
