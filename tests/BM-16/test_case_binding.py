"""A composition-dependent case passes only through its composition tests (review 2, finding 6; ``bm16_cases``).

* the binding, statically: every required composition test exists and is bound to its case; the
  only other tests bound to such a case are named engine-free unit tests; the facade seam tests are
  bound to no case;
* :func:`bm16_cases.composition_gaps` on its own;
* the real wiring, through BM-00's evidence plugin in subprocess runs: a facade test that passes
  alone, a unit test selected without its case's composition tests, and a composition test selected
  without its sibling all leave the case NOT_RUN, never PASS. So does the cache provider's ``--lf``,
  which deselects the composition tests only after every plain ``pytest_collection_modifyitems``
  (review 3, finding 1).

Not bound to any case (it is a control of the binding itself).
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Final

import pytest
from bm16_cases import COMPOSITION_REQUIRED, composition_gaps, short_id

HERE: Final = Path(__file__).resolve().parent
REPO: Final = HERE.parents[1]
ENGINE_FREE_UNITS: Final = frozenset(
    {
        "test_plugin_units.py::test_query_tokens_are_refused_whatever_the_separator",
        "test_plugin_units.py::test_queries_without_a_token_parameter_pass",
        "test_scopes_http.py::test_unknown_methods_and_tools_require_every_scope",
    }
)
"""Tests bound to a composition-dependent case that use no engine at all (BM-16's own pure code)."""
FACADE_SEAM_TESTS: Final = frozenset(
    {
        "test_principals_http.py::test_principal_b_gets_not_found_for_everything_of_principal_a",
        "test_principals_http.py::test_roots_come_only_from_server_config",
        "test_principals_http.py::test_concurrency_quota_is_per_principal",
        "test_principals_http.py::test_closing_the_response_stream_stops_waiting_not_the_audit",
        "test_principals_http.py::test_client_tokens_are_never_passed_through",
        "test_scopes_http.py::test_read_only_token_cannot_start_an_audit",
        "test_scopes_http.py::test_audit_token_cannot_approve_a_spec",
        "test_scopes_http.py::test_read_tools_resources_and_prompts_succeed_with_read_only_token",
        "test_scopes_http.py::test_audit_scope_does_not_imply_read",
        "test_scopes_http.py::test_ambiguous_bodies_are_refused_before_dispatch",
        "test_replicas.py::test_replicas_sharing_a_store_serve_the_same_handles_without_affinity",
    }
)


# --------------------------------------------------------------------------------------------- static binding
def _case_args(node: ast.expr) -> list[str]:
    """Case IDs of ``pytest.mark.case("X")`` expressions in ``node`` (a decorator or a pytestmark value)."""
    return [
        str(call.args[0].value)
        for call in ast.walk(node)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "case"
        and call.args
        and isinstance(call.args[0], ast.Constant)
    ]


def _bindings() -> dict[str, list[str]]:
    """``<file>::<test>`` -> its case IDs, for every test function in tests/BM-16 (from the source)."""
    bound: dict[str, list[str]] = {}
    for path in sorted(HERE.glob("test_*.py")):
        module = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        module_cases = [
            case
            for node in module.body
            if isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in node.targets)
            for case in _case_args(node.value)
        ]
        for node in module.body:
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                own = [case for decorator in node.decorator_list for case in _case_args(decorator)]
                bound[short_id(path.name, node.name)] = sorted({*module_cases, *own})
    return bound


def test_only_composition_tests_and_named_units_are_bound_to_composition_cases() -> None:
    bound = _bindings()
    for case, required in COMPOSITION_REQUIRED.items():
        for test in required:
            assert test in bound, f"{case}: the required composition test {test} does not exist"
            assert case in bound[test], f"{case}: {test} is not bound to it"
    allowed = {test for tests in COMPOSITION_REQUIRED.values() for test in tests} | ENGINE_FREE_UNITS
    stray = {
        test: sorted(set(cases) & COMPOSITION_REQUIRED.keys())
        for test, cases in bound.items()
        if set(cases) & COMPOSITION_REQUIRED.keys() and test not in allowed
    }
    assert stray == {}, f"bound to a composition-dependent case without being its composition test: {stray}"
    for test in FACADE_SEAM_TESTS:
        assert test in bound, f"the seam test {test} is gone (rename this list, never drop the test)"
        assert bound[test] == [], f"the facade seam test {test} is bound to {bound[test]}"


# --------------------------------------------------------------------------------------------- the rule
def test_composition_gaps_marks_a_case_whose_composition_tests_are_not_all_selected() -> None:
    scope_a, scope_b = sorted(COMPOSITION_REQUIRED["REMOTE-SCOPE-001"])
    (handle,) = COMPOSITION_REQUIRED["REMOTE-HANDLE-001"]
    unit = "test_scopes_http.py::test_unknown_methods_and_tools_require_every_scope"
    everything = [(test, [case]) for case, tests in COMPOSITION_REQUIRED.items() for test in tests]
    assert composition_gaps([*everything, (unit, ["REMOTE-SCOPE-001"])]) == {}, "a complete selection is untouched"
    partial = composition_gaps(
        [(scope_a, ["REMOTE-SCOPE-001"]), (unit, ["REMOTE-SCOPE-001"]), (handle, ["REMOTE-HANDLE-001"])]
    )
    assert set(partial) == {scope_a, unit}, partial
    assert all(
        scope_b in reason and reason.startswith("NOT_RUN: REMOTE-SCOPE-001") for r in partial.values() for reason in r
    )
    alone = composition_gaps(
        [("test_plugin_units.py::test_queries_without_a_token_parameter_pass", ["REMOTE-PASSTHRU-001"])]
    )
    assert len(alone) == 1, alone
    assert (
        composition_gaps([("test_prm.py::test_x", ["REMOTE-PRM-001"]), ("test_e2e_remote.py::t", ["REMOTE-E2E-001"])])
        == {}
    )


# --------------------------------------------------------------------------------------------- through the plugin
def _run(tmp_path: Path, name: str, *selection: str, cache_dir: Path | None = None) -> dict[str, Any]:
    """One subprocess pytest over ``selection`` with BM-00's evidence report; returns the report.

    The cache provider is off unless ``cache_dir`` is given; then it is on, with that directory.
    """
    report = tmp_path / f"{name}.json"
    cache = ["-p", "no:cacheprovider"] if cache_dir is None else ["-o", f"cache_dir={cache_dir.as_posix()}"]
    env = {k: v for k, v in os.environ.items() if k != "BOUNDARY_EVIDENCE_PROFILES"}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = subprocess.run(  # this interpreter, this repository's own tests
        [
            sys.executable,
            "-m",
            "pytest",
            *selection,
            *cache,
            "-q",
            "--basetemp",
            str(tmp_path / f"bt-{name}"),
            "--evidence-report",
            str(report),
        ],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert report.is_file(), completed.stdout[-3000:] + completed.stderr[-3000:]
    data: dict[str, Any] = json.loads(report.read_text(encoding="utf-8"))
    data["stdout"] = completed.stdout
    return data


def _outcomes(report: dict[str, Any]) -> dict[str, tuple[str, list[str], str]]:
    return {t["nodeid"].split("/")[-1]: (t["outcome"], t["cases"], t["reason"]) for t in report["tests"]}


def test_a_facade_test_passing_alone_never_passes_its_case(tmp_path: Path) -> None:
    report = _run(
        tmp_path,
        "facade",
        "tests/BM-16/test_scopes_http.py",
        "-k",
        "read_only_token_cannot_start_an_audit or unknown_methods_and_tools_require_every_scope",
    )
    outcomes = _outcomes(report)
    facade = outcomes["test_scopes_http.py::test_read_only_token_cannot_start_an_audit"]
    unit = outcomes["test_scopes_http.py::test_unknown_methods_and_tools_require_every_scope"]
    assert facade[:2] == ("passed", []), facade
    assert unit[0] == "skipped", unit
    assert unit[2].startswith("NOT_RUN: REMOTE-SCOPE-001 is composition-dependent"), unit
    assert report["cases"]["REMOTE-SCOPE-001"]["result"] == "NOT_RUN", report["cases"]


def test_a_unit_test_without_its_cases_composition_tests_leaves_the_case_not_run(tmp_path: Path) -> None:
    report = _run(tmp_path, "units", "tests/BM-16/test_plugin_units.py")
    assert report["cases"]["REMOTE-PASSTHRU-001"]["result"] == "NOT_RUN", report["cases"]
    bound = [t for t in report["tests"] if "REMOTE-PASSTHRU-001" in t["cases"]]
    assert bound, "the query-token unit tests are still bound"
    assert all(t["outcome"] == "skipped" and "composition-dependent" in t["reason"] for t in bound), bound
    unbound = [t for t in report["tests"] if not t["cases"]]
    assert unbound, "the plugin's other unit tests still run"
    assert all(t["outcome"] == "passed" for t in unbound), unbound


def test_deselecting_one_composition_test_leaves_the_case_not_run(tmp_path: Path) -> None:
    report = _run(
        tmp_path,
        "partial",
        "tests/BM-16/test_composed_http.py",
        "-k",
        "boundary_approve_gets_the_documented_refusal",
    )
    (test,) = report["tests"]
    assert test["outcome"] == "skipped", test
    assert "test_missing_scopes_are_403_and_reach_nothing" in test["reason"], test["reason"]
    assert report["cases"] == {"REMOTE-SCOPE-001": report["cases"]["REMOTE-SCOPE-001"]}
    assert report["cases"]["REMOTE-SCOPE-001"]["result"] == "NOT_RUN", report["cases"]


def test_last_failed_deselection_of_the_composition_tests_leaves_the_case_not_run(tmp_path: Path) -> None:
    """``--lf`` deselects late, in a tryfirst wrapper; the check still sees the final selection.

    The last-failed set holds REMOTE-SCOPE-001's engine-free unit test and one test of the composed
    module, so the composed module is collected in full and its SCOPE composition tests are dropped
    only by the cache provider's deselection (the review's reproduction).
    """
    unit = "test_scopes_http.py::test_unknown_methods_and_tools_require_every_scope"
    roots = "test_composed_http.py::test_roots_come_from_server_config_only"
    cache_dir = tmp_path / "lf-cache"
    (cache_dir / "v" / "cache").mkdir(parents=True)
    last_failed = {f"tests/BM-16/{unit}": True, f"tests/BM-16/{roots}": True}
    (cache_dir / "v" / "cache" / "lastfailed").write_text(json.dumps(last_failed), encoding="utf-8")
    files = ("tests/BM-16/test_scopes_http.py", "tests/BM-16/test_composed_http.py")
    report = _run(tmp_path, "last-failed", *files, "--lf", cache_dir=cache_dir)
    assert "deselected" in report["stdout"], report["stdout"][-3000:]
    outcomes = _outcomes(report)
    assert set(outcomes) == {unit, roots}, sorted(outcomes)
    skipped = outcomes[unit]
    assert skipped[0] == "skipped", skipped
    assert skipped[2].startswith("NOT_RUN: REMOTE-SCOPE-001 is composition-dependent"), skipped
    assert "test_missing_scopes_are_403_and_reach_nothing" in skipped[2], skipped
    assert "test_boundary_approve_gets_the_documented_refusal_and_records_nothing" in skipped[2], skipped
    assert report["cases"]["REMOTE-SCOPE-001"]["result"] == "NOT_RUN", report["cases"]
    assert outcomes[roots][:2] == ("passed", ["REMOTE-ROOTS-001"]), outcomes
    assert report["cases"]["REMOTE-ROOTS-001"]["result"] == "PASS", report["cases"]


@pytest.mark.parametrize("case", sorted(COMPOSITION_REQUIRED))
def test_every_composition_case_names_its_composition_tests(case: str) -> None:
    required = COMPOSITION_REQUIRED[case]
    assert required, case
    assert all(test.split("::")[0] in {"test_composed_http.py", "test_replicas.py"} for test in required), required
