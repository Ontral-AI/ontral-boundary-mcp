"""Performance: a diff of two 10,000-file manifests takes well under a second (CPU time).

How it is measured (the accepted M3 pattern, docs in tests/BM-00/test_redaction_quoted.py):

- CPU time (``time.process_time``), not wall time, so a busy scheduler is not counted;
- in a fresh ``python -I`` child that coverage does not trace (the tracer adds about 2.6x, which is
  harness overhead, not the property under test). The exclusion is deliberate; the child reports
  ``sys.gettrace()`` and the test asserts it is unset;
- the child pins itself to the logical processor it starts on (hybrid CPU: an efficiency core costs
  about 1.7x);
- bytecode stays beneath ROOT: the child gets ``-X pycache_prefix=<the parent's sys.pycache_prefix>``
  (``-I`` ignores ``PYTHONPYCACHEPREFIX``) and ``-B`` when the parent does not write bytecode.

What is timed: the in-memory diff on prepared manifests (``changes.compute``, one decision per
evidence item, the plan, masking every changed path with BM-00 ``mask_credentials``, the validated
``BoundaryDiff`` and its content-derived ``diff_id``). Loading and persistence (BM-02, BM-06) are
not part of it. Measured on the build machine: about 0.05 s with 1,000 of 10,000 files changed and
about 0.44 s with all 10,000 changed (masking 10,000 paths is about 0.25 s of that).
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from typing import Any

import pytest

EvidenceWriter = Callable[[str, Any], None]
FILES = 10_000
BUDGET_PARTIAL_S = 0.25
"""1,000 of 10,000 files changed."""
BUDGET_ALL_S = 0.75
"""All 10,000 files changed, so all 10,000 paths are masked (the worst case)."""
RUNS = 3
CHILD_TIMEOUT_S = 240

_CHILD = """
import json, os, sys, time

from ontral_boundary.contracts.enums import AuditMode, ComponentClass, Property
from ontral_boundary.contracts.ids import IdentityFile, derive_component_digests
from ontral_boundary.contracts.records import EvidenceDecision, EvidenceItem
from ontral_boundary.diff._display import Shown
from ontral_boundary.diff.changes import FileRow, RuntimeInputs, compute
from ontral_boundary.diff.decide import decide
from ontral_boundary.diff.dependencies import RULES, effective_dependencies
from ontral_boundary.diff.plan import rerun
from ontral_boundary.diff.service import build_record, finalize


def pin():
    try:
        if sys.platform == "win32":
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            kernel32.SetProcessAffinityMask.argtypes = [wintypes.HANDLE, ctypes.c_size_t]
            cpu = kernel32.GetCurrentProcessorNumber()
            return bool(kernel32.SetProcessAffinityMask(kernel32.GetCurrentProcess(), 1 << cpu))
        if hasattr(os, "sched_setaffinity"):
            os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
            return True
    except (OSError, AttributeError, ValueError):
        pass
    return False


CLASSES = [ComponentClass.RUNTIME_IMAGE, ComponentClass.TESTS, ComponentClass.ORACLE, ComponentClass.DATA]


def manifests(files, changed):
    base, target = {}, {}
    for i in range(files):
        cls = CLASSES[i % len(CLASSES)]
        path = f"environment/data/part_{i // 100:03d}/file_{i:05d}.csv"
        base[path] = FileRow(path, cls, "sha256:" + format(i, "064x"), 100 + i % 7)
        edited = FileRow(path, cls, "sha256:" + format(i + 10**6, "064x"), 100 + i % 7)
        target[path] = edited if i < changed else base[path]
    return base, target


def components(rows):
    return derive_component_digests([IdentityFile(r.path, r.component_class, r.sha256, r.size) for r in rows.values()])


def items(comps):
    out = []
    for prop in Property:
        deps = [{"class": c.value, "digest": comps[c], "role": r} for c, r in RULES[prop.value].items() if c in comps]
        out.append(EvidenceItem.model_validate({"evidence_id": f"ev_{prop.value}", "kind": "property_result",
                                                "property": prop.value, "depends_on": deps, "tracking": "COMPLETE"}))
    return out


class Version:
    def __init__(self, kind, env):
        self.kind, self.ref_id, self.environment_id = kind, env, env


def one_diff(base, target, base_comps, target_comps, evidence):
    changeset = compute(base, target, RuntimeInputs.for_adapters("harbor", "harbor"),
                        base_components=base_comps, target_components=target_comps)
    shown = Shown()
    decisions = []
    for item in evidence:
        decision, reason = decide(item, changeset, True, image_note="base images pinned by digest")
        labels = tuple(d.label() for d in effective_dependencies(item, changeset))
        decisions.append(EvidenceDecision(evidence_id=item.evidence_id, property=item.property, decision=decision,
                                          reason=reason, depends_on=labels))
    plan = rerun(decisions, AuditMode.STANDARD)
    for change in changeset.changes:
        shown.path(change.path)
    before = Version("environment", "env_0123456789abcdef")
    after = Version("environment", "env_fedcba9876543210")
    record = build_record(before, after, changeset, decisions, plan=plan, shown=shown, limitations=("counted",))
    return finalize(record)


files, changed, runs, budget = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
pinned = pin()
base, target = manifests(files, changed)
base_comps, target_comps = components(base), components(target)
evidence = items(base_comps)
times = []
for _ in range(runs):
    start = time.process_time()
    record = one_diff(base, target, base_comps, target_comps, evidence)
    times.append(time.process_time() - start)
    if min(times) < budget or min(times) > 3 * budget:
        break
traced = sys.gettrace() is not None
print(json.dumps({"times": times, "pinned": pinned, "changed": len(record.changed), "traced": traced}))
"""


def child_argv(*args: object) -> list[str]:
    """``python -I`` that keeps bytecode where the parent keeps it (never beside shared interpreters)."""
    argv = [sys.executable, "-I"]
    if sys.pycache_prefix:
        argv += ["-X", f"pycache_prefix={sys.pycache_prefix}"]
    if sys.dont_write_bytecode:
        argv.append("-B")
    return [*argv, "-c", _CHILD, *map(str, args)]


def _measure(changed: int, budget: float) -> dict[str, Any]:
    run = subprocess.run(
        child_argv(FILES, changed, RUNS, budget),
        capture_output=True,
        timeout=CHILD_TIMEOUT_S,
        check=False,
    )
    assert run.returncode == 0, run.stderr.decode("utf-8", "replace")[-2000:]
    result: dict[str, Any] = json.loads(run.stdout)
    return result


def test_the_child_keeps_bytecode_beneath_the_parent_prefix() -> None:
    argv = child_argv()
    if sys.pycache_prefix:
        assert argv[2:4] == ["-X", f"pycache_prefix={sys.pycache_prefix}"]
    probe = [*argv[: argv.index("-c")], "-c", "import sys; print(sys.pycache_prefix)"]
    out = subprocess.run(probe, capture_output=True, text=True, timeout=60, check=True).stdout.strip()
    assert out == str(sys.pycache_prefix)


@pytest.mark.parametrize(("changed", "budget"), [(1_000, BUDGET_PARTIAL_S), (FILES, BUDGET_ALL_S)])
def test_a_diff_of_two_10000_file_manifests_is_well_under_a_second(
    changed: int, budget: float, evidence: EvidenceWriter
) -> None:
    measured = _measure(changed, budget)
    evidence(f"perf.10000_files_{changed}_changed.json", {**measured, "budget_cpu_s": budget, "files": FILES})
    assert measured["traced"] is False
    assert measured["changed"] == changed
    assert min(measured["times"]) < budget, measured
