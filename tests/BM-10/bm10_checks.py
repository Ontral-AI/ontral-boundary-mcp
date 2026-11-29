"""Assertion helpers shared by the BM-10 FIXTURE tests (contract re-validation and verdicts)."""

from __future__ import annotations

import json
from typing import Any

from ontral_boundary.conformance import ConformanceLedger
from ontral_boundary.contracts.enums import Property
from ontral_boundary.contracts.ports import StrategyOutput
from ontral_boundary.contracts.records import PropertyResult
from ontral_boundary.contracts.verdicts import derive_property_verdict


def revalidated(out: StrategyOutput) -> StrategyOutput:
    """Round-trip through BM-00 exactly as BM-08's ``_validate`` does (JSON dump, then validate)."""
    return StrategyOutput.model_validate(json.loads(out.model_dump_json()))


def verdict(out: StrategyOutput, prop: Property) -> PropertyResult:
    """The property verdict BM-00 derives from this output alone."""
    checked = revalidated(out)
    observations = [o for o in checked.property_observations if o.property is prop]
    return derive_property_verdict(prop, observations, checked.findings)


def dumped(out: StrategyOutput) -> str:
    return out.model_dump_json()


def records(ledger: ConformanceLedger, audit_id: str) -> list[Any]:
    """The audit's check records, round-tripped through JSON (they must be JSON-ready, no extra types)."""
    return [json.loads(json.dumps(record)) for record in ledger.records(audit_id)]


def repeat_markers(record: Any) -> list[Any]:
    """Markers written by persistence repeat runs (started with a ``repeat_`` role), from ``data["markers"]``."""
    repeat_runs = {
        e["run_id"]
        for e in record["timeline"]
        if e.get("event") == "run_started" and str(e.get("role", "")).startswith("repeat_")
    }
    return [m for m in record["data"]["markers"] if m["run_id"] in repeat_runs]
