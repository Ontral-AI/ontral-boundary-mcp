"""RV-01 R5: the daemon's exact network-not-found answer is verified absence; nothing looser is (fakes only).

Fixtures are the recorded RV-01 Stage B run 4 (44345447709, attempt 1) P07 answers: ``docker inspect
--type network <ref>`` after ``network rm`` exited 1 with stdout ``[]`` and stderr ``Error response
from daemon: network <ref> not found``. No real engine runs here.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from bm05_fakes import RecordedCli, result

from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.execution.cleanup import Ledger, observe, remove_verified
from ontral_boundary.execution.docker_cli import CliResult
from ontral_boundary.execution.ownership import Entry, Kind
from ontral_boundary.execution.plan import LABEL_AUDIT, LABEL_EXECUTION, LABEL_INSTANCE, LABEL_OWNER

NET_ID = "a3e1091791f1b53f227bea1435189f0cc04df4d799f0922d0534f4055f02dd22"
NET_NAME = "rv01-smoke-r44345447709a1_p07-35a2e17cbfe8c845512d405_default"
OTHER_ID = "b" * 64
AUDIT = "aud_01JCDE3FGHJKMNPQRSTVWXYZ01"
INSTANCE = "a" * 32
EXECUTION = "e" * 32
IDENTITY = {LABEL_INSTANCE: INSTANCE, LABEL_OWNER: "bnd-test", LABEL_AUDIT: AUDIT, LABEL_EXECUTION: EXECUTION}


def _daemon_missing(ref: str, **kw: Any) -> CliResult:
    """The recorded run 4 answer, byte for byte (stdout ``[]\\n``, one stderr line)."""
    return result("[]\n", f"Error response from daemon: network {ref} not found\n", exit_code=1, **kw)


RUN4_BY_ID = _daemon_missing(NET_ID)
RUN4_BY_NAME = _daemon_missing(NET_NAME)


def _cli(*answers: CliResult) -> RecordedCli:
    queue = iter(answers)
    return RecordedCli().on(["inspect"], lambda _args: next(queue)).on(["network", "rm"], result(f"{NET_ID}\n"))


def _observe(answer: CliResult, ref: str = NET_ID, kind: Kind = "network") -> str:
    return observe(_cli(answer), kind, ref, 5).state


def _present(labels: dict[str, str] | None = None) -> CliResult:
    obj = {"Name": NET_NAME, "Id": NET_ID, "Driver": "bridge", "Internal": True, "Labels": labels or IDENTITY}
    return result(json.dumps([obj], indent=4) + "\n")


def _entry() -> Entry:
    return Entry(
        seq=1,
        kind="network",
        name=NET_NAME,
        instance=INSTANCE,
        owner="bnd-test",
        audit=AUDIT,
        run="run_sweep_1",
        execution=EXECUTION,
        scope=None,
        state="created",
        object_id=NET_ID,
    )


# 1-4: definitive not-found answers ------------------------------------------------------------
def test_the_recorded_network_not_found_by_id_is_absent() -> None:
    assert _observe(RUN4_BY_ID, NET_ID) == "absent"


def test_the_recorded_network_not_found_by_name_is_absent() -> None:
    assert _observe(RUN4_BY_NAME, NET_NAME) == "absent"


@pytest.mark.parametrize("ending", ["", "\n", "\r\n"], ids=["no-newline", "lf", "crlf"])
@pytest.mark.parametrize("ref", [NET_ID, NET_NAME], ids=["by-id", "by-name"])
def test_the_exact_line_with_no_lf_or_one_crlf_ending_is_absent(ref: str, ending: str) -> None:
    answer = result("[]\n", f"Error response from daemon: network {ref} not found{ending}", exit_code=1)
    assert _observe(answer, ref) == "absent"


@pytest.mark.parametrize("ending", ["", "\n", "\r\n"], ids=["no-newline", "lf", "crlf"])
@pytest.mark.parametrize(
    "said", [NET_NAME + "x", "x" + NET_NAME, NET_NAME[:-1], NET_ID], ids=["suffixed", "prefixed", "short", "the-id"]
)
def test_a_wrong_network_name_is_unknown(said: str, ending: str) -> None:
    answer = result("[]\n", f"Error response from daemon: network {said} not found{ending}", exit_code=1)
    assert _observe(answer, NET_NAME) == "unknown"


@pytest.mark.parametrize(
    ("kind", "stderr"),
    [
        ("container", "Error: No such container: " + "c" * 64),
        ("container", "Error: No such object: " + "c" * 64),
        ("image", "Error: No such image: sha256:" + "d" * 64),
        ("tag", "Error: No such image: bnd-x:latest"),
        ("volume", "Error: No such volume: bnd-vol"),
        ("network", "Error: No such network: " + NET_ID),
    ],
)
def test_existing_no_such_answers_stay_absent(kind: Kind, stderr: str) -> None:
    assert _observe(result("[]\n", stderr, exit_code=1), "ref", kind) == "absent"


# 5-12: everything else stays unknown ----------------------------------------------------------
UNKNOWN = {
    "other-id": _daemon_missing(OTHER_ID),
    "id-prefix": _daemon_missing(NET_ID[:12]),
    "id-suffixed": _daemon_missing(NET_ID + "x"),
    "name-for-id": _daemon_missing(NET_NAME),
    "permission-denied": result(
        "",
        "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock: "
        'Get "http://%2Fvar%2Frun%2Fdocker.sock/v1.47/networks/x": dial unix /var/run/docker.sock: '
        "connect: permission denied",
        exit_code=1,
    ),
    "cannot-connect": result(
        "",
        "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
        exit_code=1,
    ),
    "timeout": _daemon_missing(NET_ID, timed_out=True),
    "cancelled": _daemon_missing(NET_ID, cancelled=True),
    "exit-2": result("[]\n", f"Error response from daemon: network {NET_ID} not found\n", exit_code=2),
    "exit-125": result("", f"Error response from daemon: network {NET_ID} not found\n", exit_code=125),
    "object-printed": result("[{}]\n", f"Error response from daemon: network {NET_ID} not found\n", exit_code=1),
    "other-stdout": result("null\n", f"Error response from daemon: network {NET_ID} not found\n", exit_code=1),
    "generic-not-found": result("[]\n", "Error: not found", exit_code=1),
    "embedded": result("[]\n", f"proxy: Error response from daemon: network {NET_ID} not found\n", exit_code=1),
    "trailing-text": result("[]\n", f"Error response from daemon: network {NET_ID} not found: retry\n", exit_code=1),
    "second-line": result(
        "[]\n",
        f"Error response from daemon: network {NET_ID} not found\nError response from daemon: EOF\n",
        exit_code=1,
    ),
    "other-case": result("[]\n", f"Error response from daemon: Network {NET_ID} not found\n", exit_code=1),
    "other-kind-word": result("[]\n", f"Error response from daemon: volume {NET_ID} not found\n", exit_code=1),
    "daemon-error": result("[]\n", "Error response from daemon: i/o timeout\n", exit_code=1),
    # R5A: only the exact line, optionally ending in one LF or one CRLF, is absence.
    "leading-space": result("[]\n", f" Error response from daemon: network {NET_ID} not found\n", exit_code=1),
    "leading-newline": result("[]\n", f"\nError response from daemon: network {NET_ID} not found\n", exit_code=1),
    "trailing-space": result("[]\n", f"Error response from daemon: network {NET_ID} not found \n", exit_code=1),
    "trailing-space-no-lf": result("[]\n", f"Error response from daemon: network {NET_ID} not found ", exit_code=1),
    "two-lf": result("[]\n", f"Error response from daemon: network {NET_ID} not found\n\n", exit_code=1),
    "two-crlf": result("[]\n", f"Error response from daemon: network {NET_ID} not found\r\n\r\n", exit_code=1),
    "lone-cr": result("[]\n", f"Error response from daemon: network {NET_ID} not found\r", exit_code=1),
    "tab-ended": result("[]\n", f"Error response from daemon: network {NET_ID} not found\t", exit_code=1),
    "warning-before": result(
        "[]\n",
        f"WARNING: daemon is degraded\nError response from daemon: network {NET_ID} not found\n",
        exit_code=1,
    ),
    "warning-after": result(
        "[]\n",
        f"Error response from daemon: network {NET_ID} not found\nWARNING: daemon is degraded\n",
        exit_code=1,
    ),
}


@pytest.mark.parametrize("answer", list(UNKNOWN.values()), ids=list(UNKNOWN))
def test_anything_but_the_exact_answer_for_the_inspected_network_is_unknown(answer: CliResult) -> None:
    assert _observe(answer, NET_ID) == "unknown"


def test_exit_zero_with_the_not_found_text_is_not_absent() -> None:
    answer = result("[]\n", f"Error response from daemon: network {NET_ID} not found\n", exit_code=0)
    assert _observe(answer, NET_ID) != "absent"


@pytest.mark.parametrize("kind", ["container", "image", "tag", "volume"])
def test_the_network_wording_is_only_accepted_for_a_network(kind: Kind) -> None:
    assert _observe(_daemon_missing(NET_ID), NET_ID, kind) == "unknown"


# 13: a real inspect is present ----------------------------------------------------------------
def test_a_successful_network_inspect_is_present() -> None:
    seen = observe(_cli(_present()), "network", NET_ID, 5)
    assert seen.state == "present"
    assert seen.obj is not None
    assert seen.obj["Id"] == NET_ID


# 14-15: removal stays verified; unknown never authorises a delete -----------------------------
def test_the_run4_sequence_is_removed_and_verified_gone() -> None:
    cli = _cli(_present(), RUN4_BY_ID)
    outcome = remove_verified(cli, _entry(), 5)
    assert (outcome.outcome, outcome.object_id) == ("removed", NET_ID)
    assert cli.commands() == [
        ("inspect", "--type", "network", NET_ID),
        ("network", "rm", NET_ID),
        ("inspect", "--type", "network", NET_ID),
    ]


def test_a_network_already_gone_is_gone_without_a_delete() -> None:
    cli = _cli(RUN4_BY_ID)
    assert remove_verified(cli, _entry(), 5).outcome == "gone"
    assert not [c for c in cli.commands() if c[:2] == ("network", "rm")]


@pytest.mark.parametrize("answer", [UNKNOWN["other-id"], UNKNOWN["cannot-connect"], UNKNOWN["timeout"]])
def test_an_unknown_network_inspect_never_authorises_its_deletion(answer: CliResult) -> None:
    cli = _cli(answer)
    outcome = remove_verified(cli, _entry(), 5)
    assert outcome.outcome == "left"
    assert "not verified" in outcome.reason
    assert not [c for c in cli.commands() if c[:2] == ("network", "rm")]


@pytest.mark.parametrize("answer", [UNKNOWN["other-id"], UNKNOWN["permission-denied"], UNKNOWN["second-line"]])
def test_an_unknown_answer_after_the_delete_is_residual_never_clean(answer: CliResult) -> None:
    outcome = remove_verified(_cli(_present(), answer), _entry(), 5)
    assert outcome.outcome == "left"
    assert "not verified" in outcome.reason


def test_a_network_without_this_entrys_identity_is_never_removed_even_if_later_missing() -> None:
    cli = _cli(_present({**IDENTITY, LABEL_EXECUTION: "f" * 32}), RUN4_BY_ID)
    outcome = remove_verified(cli, _entry(), 5)
    assert outcome.outcome == "left"
    assert "left in place" in outcome.reason
    assert not [c for c in cli.commands() if c[:2] == ("network", "rm")]


def test_a_free_network_name_is_confirmed_free_and_an_unknown_one_is_refused() -> None:
    ledger: Any = Ledger.__new__(Ledger)
    ledger.timeout_s = 5
    ledger.ensure_absent(_cli(RUN4_BY_NAME), "network", NET_NAME)
    with pytest.raises(BoundaryError):
        ledger.ensure_absent(_cli(_daemon_missing(NET_NAME + "x")), "network", NET_NAME)
