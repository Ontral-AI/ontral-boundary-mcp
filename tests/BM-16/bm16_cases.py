"""Which composition tests each composition-dependent case needs (review 2, finding 6; the owner's rule).

A composition-dependent case may report PASS **only** when its composition tests ran and passed in
the same session. BM-00's evidence plugin (``tests/conftest.py``) reports a case PASS when every
bound test *that ran* passed, so on its own a partial selection could pass a case on whatever was
selected. Two things close that inside BM-16's paths:

* **The facade seam tests are bound to no case.** ``test_principals_http.py``, ``test_scopes_http.py``
  (except its scope-map unit test) and the lab test of ``test_replicas.py`` run against
  ``bm16_lab.LabEngine``, a FakeEngine subclass. They stay as seam tests and never count.
* **The composition tests are required per case.** BM-16's conftest calls :func:`composition_gaps`
  on the final selection, in ``pytest_collection_finish``, which runs after every deselection
  (the cache provider's ``--lf`` included). When a required composition test of a case is not
  selected (deselected with ``-k``, ``-m``, ``--deselect`` or ``--lf``, or not collected because
  only some files were given), every selected test
  bound to that case is marked skipped with a ``NOT_RUN`` reason, so the plugin reports the case
  NOT_RUN. With nothing else selected the case is absent from the report: never PASS.

``test_case_binding.py`` proves both through the real plugin, in subprocess runs.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Final

COMPOSED: Final = "test_composed_http.py"
COMPOSITION_REQUIRED: Final[Mapping[str, frozenset[str]]] = {
    "REMOTE-HANDLE-001": frozenset(
        {f"{COMPOSED}::test_foreign_ids_equal_random_ids_over_every_tool_and_resource_kind"}
    ),
    "REMOTE-ROOTS-001": frozenset({f"{COMPOSED}::test_roots_come_from_server_config_only"}),
    "REMOTE-QUOTA-001": frozenset({f"{COMPOSED}::test_a_principals_concurrency_quota_never_blocks_another"}),
    "REMOTE-CANCEL-001": frozenset({f"{COMPOSED}::test_closing_the_response_stream_cancels_the_wait_not_the_audit"}),
    "REMOTE-SCOPE-001": frozenset(
        {
            f"{COMPOSED}::test_missing_scopes_are_403_and_reach_nothing",
            f"{COMPOSED}::test_boundary_approve_gets_the_documented_refusal_and_records_nothing",
        }
    ),
    "REMOTE-PASSTHRU-001": frozenset(
        {
            f"{COMPOSED}::test_tokens_never_reach_bm05s_cli_the_store_or_the_logs",
            f"{COMPOSED}::test_the_deep_mode_leg_binds_consent_to_the_principal_and_no_token_reaches_the_provider",
        }
    ),
    "MCP-STATELESS-HTTP-001": frozenset(
        {"test_replicas.py::test_composed_replicas_serve_the_same_handles_without_affinity"}
    ),
}
"""Case ID -> the ``<file>::<test function>`` IDs of its composition tests (all of them required)."""

NOT_RUN_REASON: Final = (
    "NOT_RUN: {case} is composition-dependent and its composition test(s) {missing} were not selected in "
    "this run; a seam test or a partial selection never counts as the case (bm16_cases)"
)


def short_id(file_name: str, function: str) -> str:
    """``<file>::<function>``: a test's identity independent of parametrisation and rootdir."""
    return f"{file_name}::{function}"


def composition_gaps(selected: Iterable[tuple[str, Iterable[str]]]) -> dict[str, list[str]]:
    """For ``(short_id, cases)`` of every selected test: the NOT_RUN reasons, per short ID, to apply.

    A test bound to a composition-dependent case whose required composition tests are not all
    selected gets that case's reason; other tests get nothing.
    """
    tests = [(test, frozenset(cases)) for test, cases in selected]
    chosen = {test for test, _ in tests}
    reasons: dict[str, list[str]] = {}
    for test, cases in tests:
        for case in sorted(cases & COMPOSITION_REQUIRED.keys()):
            missing = sorted(COMPOSITION_REQUIRED[case] - chosen)
            if missing:
                reasons.setdefault(test, []).append(NOT_RUN_REASON.format(case=case, missing=", ".join(missing)))
    return reasons


__all__ = ["COMPOSITION_REQUIRED", "NOT_RUN_REASON", "composition_gaps", "short_id"]
