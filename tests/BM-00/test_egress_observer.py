"""tools/egress_observer.py: ruleset, counters, controls, record bounds and the observe flow (FIXTURE).

The observer itself needs a Linux runner with root, nftables and Docker; its real counters and
controls are PENDING_HOSTED_CI. These tests drive the same code through ``FakeHost``.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
from bm00_children import child_python
from bm00_observer_fakes import (
    IFACE,
    OBSERVER_PATH,
    OBSERVER_SHA256,
    REPORT_BYTES,
    FakeHost,
    _load,
    active_record,
    config,
    obs,
)

JUDGE = _load("bm00_judge_for_observer", OBSERVER_PATH.parent / "check_docker_evidence.py")


# ------------------------------------------------------------------ the ruleset


def _chain(text: str, name: str) -> list[str]:
    body = text.split(f"\tchain {name} {{\n", 1)[1].split("\n\t}\n", 1)[0]
    return [line.strip() for line in body.splitlines()]


def test_the_ruleset_counts_and_drops_bridge_egress_and_excludes_exactly_the_local_destinations() -> None:
    text = obs.build_ruleset(control_iface=IFACE, daemon_cgroups=obs.DAEMON_CGROUPS)
    assert text.startswith("table inet bnd_egress_obs {\n")
    assert "type filter hook forward priority -10; policy accept;" in text
    assert "type filter hook output priority -10; policy accept;" in text
    assert 'iifname "docker0" jump from_bridge' in text
    assert 'iifname "br-*" jump from_bridge' in text
    # Local destinations (design 3.1), and nothing else, are excluded.
    v4 = "10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32"
    assert "elements = { " + v4 + " }" in text
    assert "elements = { ::1/128, fc00::/7, fe80::/10, ff00::/8 }" in text
    assert _chain(text, "from_bridge") == [
        "ip daddr @local_v4 jump to_local",
        "ip6 daddr @local_v6 jump to_local",
        'counter name "fwd_external_total"',
        "update @fwd_external { iifname counter }",
        "drop",
    ]
    assert "set fwd_external { type ifname; size 4096; flags dynamic; }" in text


def test_the_ruleset_holds_the_three_control_rules_and_the_daemon_rule() -> None:
    text = obs.build_ruleset(control_iface=IFACE, daemon_cgroups=obs.DAEMON_CGROUPS)
    assert _chain(text, "to_local") == [
        f'iifname "{IFACE}" ip daddr {obs.EXCLUSION_CONTROL_DEST} counter name "ctl_excluded" drop',
        "accept",
    ]
    assert 'socket cgroupv2 level 2 "system.slice/system-bndegressobs.slice" jump control_out' in text
    assert 'socket cgroupv2 level 2 "system.slice/docker.service" jump daemon_out' in text
    assert 'socket cgroupv2 level 2 "system.slice/containerd.service" jump daemon_out' in text
    daemon = _chain(text, "daemon_out")  # the daemon is counted, never blocked
    assert daemon == ["ip daddr @local_v4 accept", "ip6 daddr @local_v6 accept", 'counter name "daemon_external"']
    assert _chain(text, "control_out") == [*daemon[:2], 'counter name "ctl_output" drop']
    for name in obs.COUNTERS:
        assert f"counter {name} {{ }}" in text
    # TEST-NET-1 and a private address are the only addresses in the controls.
    assert obs.FORWARD_CONTROL_DEST == obs.OUTPUT_CONTROL_DEST == "192.0.2.1"
    assert obs.EXCLUSION_CONTROL_DEST.startswith("10.")


def test_the_ruleset_is_deterministic_and_only_the_present_daemon_cgroups_are_matched() -> None:
    one = obs.build_ruleset(control_iface=IFACE, daemon_cgroups=["system.slice/docker.service"])
    assert one == obs.build_ruleset(control_iface=IFACE, daemon_cgroups=["system.slice/docker.service"])
    assert "containerd.service" not in one


@pytest.mark.parametrize("bad", ["", 'br-x"; flush ruleset', "br x", "a" * 65, "br-{x}"])
def test_an_unsafe_identifier_is_refused_not_quoted(bad: str) -> None:
    with pytest.raises(ValueError, match="unsafe nft identifier"):
        obs.build_ruleset(control_iface=bad, daemon_cgroups=obs.DAEMON_CGROUPS)


def test_the_ruleset_command_prints_it_without_privilege(capsys: pytest.CaptureFixture[str]) -> None:
    assert obs.main(["ruleset", "--control-iface", IFACE]) == 0
    assert capsys.readouterr().out == obs.build_ruleset(control_iface=IFACE, daemon_cgroups=obs.DAEMON_CGROUPS)


# ------------------------------------------------------------------ counters


def test_counters_parse_from_nft_json_and_deltas_are_per_window() -> None:
    host = FakeHost()
    host.table = True
    host.bump(IFACE, 2)
    host.bump("br-aaaaaaaaaaaa", 1)
    host.named["daemon_external"] = 4
    first = obs.parse_counters(host.listing_json())
    assert first.per_iface == {IFACE: 2, "br-aaaaaaaaaaaa": 1}
    assert first.named == {"fwd_external_total": 3, "ctl_excluded": 0, "ctl_output": 0, "daemon_external": 4}
    host.bump("br-bbbbbbbbbbbb", 5)
    second = obs.parse_counters(host.listing_json())
    window = obs.delta(first, second)
    assert window.per_iface == {IFACE: 0, "br-aaaaaaaaaaaa": 0, "br-bbbbbbbbbbbb": 5}
    assert window.named["fwd_external_total"] == 5
    assert window.named["daemon_external"] == 0


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("not json", "not JSON"),
        ("{}", "no 'nftables' list"),
        ('{"nftables": []}', "lacks the observation counters"),
        (
            json.dumps({"nftables": [{"set": {"table": "bnd_egress_obs", "name": "fwd_external", "elem": ["br-x"]}}]}),
            "without an interface and a counter",
        ),
    ],
)
def test_unrecognised_counter_output_fails_closed(text: str, message: str) -> None:
    with pytest.raises(obs.StepFailedError, match=message):
        obs.parse_counters(text)


def test_a_counter_going_backwards_fails_closed() -> None:
    before = obs.Counters({IFACE: 3}, dict.fromkeys(obs.COUNTERS, 1))
    with pytest.raises(obs.StepFailedError, match="went backwards"):
        obs.delta(before, obs.Counters({IFACE: 2}, dict.fromkeys(obs.COUNTERS, 1)))
    with pytest.raises(obs.StepFailedError, match="went backwards"):
        obs.delta(before, obs.Counters({IFACE: 3}, dict.fromkeys(obs.COUNTERS, 0)))


# ------------------------------------------------------------------ controls, record and bounds


def test_the_controls_must_all_be_live() -> None:
    good = {
        "forward_positive": {"count": 1},
        "exclusion": {"excluded_count": 1, "external_count": 0},
        "output_positive": {"count": 1},
    }
    assert obs.evaluate_controls(good) == []
    bad = {
        "forward_positive": {"count": 0},
        "exclusion": {"excluded_count": 0, "external_count": 1},
        "output_positive": {"count": None},
    }
    reasons = obs.evaluate_controls(bad)
    assert len(reasons) == 4
    assert any("forward positive control counted 0" in r for r in reasons)
    assert any("exclusion control was counted as external" in r for r in reasons)
    assert any("output positive control counted 0" in r for r in reasons)


def test_the_record_is_capped_at_64_kib_and_an_oversized_one_becomes_failed() -> None:
    record, _, _ = active_record()
    assert record["status"] == "ACTIVE"
    data = obs.encode_record(record)
    assert len(data) <= obs.RECORD_MAX_BYTES
    assert json.loads(data) == record
    record["counts"]["forward_external"] = {f"br-{i:012x}": 0 for i in range(3000)}
    capped = obs.encode_record(record)
    assert len(capped) <= obs.RECORD_MAX_BYTES
    out = json.loads(capped)
    assert out["status"] == "FAILED"
    assert out["counts"]["forward_external"] == {}
    assert "record exceeded 64 KiB; per-interface counts dropped" in out["reasons"]


def test_reasons_are_bounded_and_status_follows_them() -> None:
    record = obs.empty_record(OBSERVER_SHA256)
    record["reasons"] = ["x" * 1000] * 50
    done = obs.finalize(record)
    assert done["status"] == "FAILED"
    assert len(done["reasons"]) == obs.MAX_REASONS
    assert all(len(r) <= obs.MAX_TEXT for r in done["reasons"])
    assert done["reasons"][-1] == "31 further reason(s) omitted"
    assert obs.finalize(obs.empty_record(OBSERVER_SHA256))["status"] == "ACTIVE"
    unsupported = obs.empty_record(OBSERVER_SHA256)
    unsupported.update(unsupported=True, reasons=["UNSUPPORTED: x"])
    assert obs.finalize(unsupported)["status"] == "UNSUPPORTED"


def test_the_record_stores_no_address_beyond_the_documented_control_addresses() -> None:
    record, _, _ = active_record(child_effect=lambda h: h.bump("br-aaaaaaaaaaaa", 0))
    text = obs.encode_record(record).decode("utf-8")
    addresses = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text))
    assert addresses == {obs.FORWARD_CONTROL_DEST, obs.EXCLUSION_CONTROL_DEST}


# ------------------------------------------------------------------ the observe flow


def test_an_active_observation_runs_every_step_in_order_and_always_deletes_the_table() -> None:
    record, code, host = active_record()
    assert code == 0
    assert record["status"] == "ACTIVE", record["reasons"]
    assert record["reasons"] == []
    assert host.child_saw_table is True  # the table was active while the child ran
    assert host.table is False  # and was deleted afterwards
    assert host.networks == set()  # the control network was removed
    assert host.slice_active is False
    assert record["table"] == {
        "name": "inet bnd_egress_obs",
        "loaded": True,
        "active_before_child": True,
        "deleted": True,
    }
    assert record["controls"]["interface"] == IFACE
    assert record["controls"]["forward_positive"]["count"] == 1
    assert record["controls"]["exclusion"] == {
        "destination": "10.255.255.254",
        "excluded_count": 1,
        "external_count": 0,
    }
    assert record["controls"]["output_positive"]["count"] == 1
    assert record["counts"] == {
        "window": "child",
        "forward_external": {IFACE: 0},
        "forward_external_total": 0,
        "daemon_external": 0,
    }
    assert record["observed_report"]["sha256"] == hashlib.sha256(REPORT_BYTES).hexdigest()
    assert record["observer_sha256"] == OBSERVER_SHA256
    assert record["ruleset_sha256"] == hashlib.sha256(host.ruleset.encode("utf-8")).hexdigest()
    assert record["environment"]["nft_version"].startswith("nftables v1.0.9")
    assert record["environment"]["daemon_cgroups"] == list(obs.DAEMON_CGROUPS)
    stamps = [record["window"][k] for k in JUDGE.OBSERVATION_WINDOW]
    assert stamps == sorted(stamps)
    order = [" ".join(c[2:5]) for c in host.calls if c[:3] == [obs.SUDO, "-n", "nft"]]
    last_delete = len(order) - 1 - order[::-1].index("nft delete table")
    assert order.index("nft -f -") < order.index("nft list table") < last_delete
    # The record the observer writes is exactly what the judge accepts (consumer check).
    assert (
        JUDGE.check_observation_record(
            record,
            kind="host_egress",
            observed_report_sha256=hashlib.sha256(REPORT_BYTES).hexdigest(),
            observer_sha256=OBSERVER_SHA256,
        )
        == []
    )


def test_leftovers_of_a_cancelled_run_are_removed_before_the_controls_are_created() -> None:
    host = FakeHost()
    host.networks.add("f" * 64)
    host.table = True  # a table left by a cancelled run
    record, code = obs.observe(host, config())
    assert (code, record["status"]) == (0, "ACTIVE"), record["reasons"]
    calls = [" ".join(c) for c in host.calls]
    first_create = next(i for i, c in enumerate(calls) if "network create" in c)
    assert any("network rm " + "f" * 64 in c for c in calls[:first_create])
    assert any("systemctl stop bnd-egress-obs-hold.service" in c for c in calls[:first_create])
    hold = next(c for c in host.calls if "--unit=bnd-egress-obs-hold" in c)
    assert "--collect" in hold
    assert "--slice=system-bndegressobs.slice" in hold
    assert host.networks == set()
    assert host.table is False


def test_child_window_counts_exclude_the_controls_and_record_external_packets() -> None:
    def leak(host: FakeHost) -> None:
        host.bump("br-aaaaaaaaaaaa", 3)
        host.named["daemon_external"] += 2

    record, code, _ = active_record(child_effect=leak)
    assert code == 0
    assert record["status"] == "ACTIVE"  # the observation worked; the judge fails on the counts
    assert record["counts"]["forward_external"] == {IFACE: 0, "br-aaaaaaaaaaaa": 3}
    assert record["counts"]["forward_external_total"] == 3
    assert record["counts"]["daemon_external"] == 2


@pytest.mark.parametrize(
    ("host_kw", "status", "message"),
    [
        ({"linux": False}, "UNSUPPORTED", "runs only on a Linux runner"),
        ({"tools": False}, "UNSUPPORTED", "is not installed"),
        ({"nft_version_rc": 1}, "UNSUPPORTED", "sudo -n nft --version failed"),
        ({"system_slice": False}, "UNSUPPORTED", "no unified cgroup v2 hierarchy"),
        ({"daemon_cgroups": ()}, "UNSUPPORTED", "not in the cgroup system.slice/docker.service"),
        ({"hold_rc": 1}, "UNSUPPORTED", "cannot create the control slice"),
        ({"load_rc": 1, "load_err": "Error: cgroupv2 path fails"}, "UNSUPPORTED", "cannot load the cgroup-matched"),
        ({"load_rc": 1, "load_err": "Error: syntax error"}, "FAILED", "sudo -n nft -f failed"),
        ({"fwd": 0}, "FAILED", "forward positive control counted 0"),
        ({"excl_external": 1}, "FAILED", "exclusion control was counted as external"),
        ({"excl_seen": 0}, "FAILED", "exclusion control was not seen"),
        ({"out": 0}, "FAILED", "output positive control counted 0"),
        ({"listing": lambda h: "garbage"}, "FAILED", "nft -j output is not JSON"),
        ({"drop_table_before_child": False, "delete_rc": 1}, "FAILED", "could not be deleted"),
    ],
)
def test_every_setup_failure_is_unsupported_or_failed_with_a_reason(
    host_kw: dict[str, Any], status: str, message: str
) -> None:
    record, code, host = active_record(**host_kw)
    assert record["status"] == status
    assert any(message in r for r in record["reasons"]), record["reasons"]
    if "delete_rc" not in host_kw:
        assert code == obs.EXIT_NOT_ESTABLISHED
        assert host.child_argv == []  # the observed tests never run unobserved
        assert record["child"]["ran"] is False
        assert host.table is False  # cleanup still ran
    assert host.networks == set()


def test_a_table_missing_before_the_child_stops_the_observation() -> None:
    host = FakeHost()
    original = host._nft

    def vanish(rest: list[str], stdin: str | None) -> Any:
        if rest[:2] == ["list", "table"] and host.named["ctl_output"]:
            host.table = False
        return original(rest, stdin)

    host._nft = vanish  # type: ignore[method-assign]
    record, code = obs.observe(host, config())
    assert code == obs.EXIT_NOT_ESTABLISHED
    assert record["status"] == "FAILED"
    assert "the observation table is not active before the observed child" in record["reasons"]
    assert host.child_argv == []


@pytest.mark.parametrize(
    ("child", "code", "message"),
    [
        (obs.ChildResult(124, True, False), obs.EXIT_TIMEOUT, "exceeded 720 s"),
        (obs.ChildResult(-2, False, True), obs.EXIT_CANCELLED, "was cancelled"),
        (obs.ChildResult(None, False, False), obs.EXIT_CHILD_NOT_STARTED, "could not be started"),
    ],
)
def test_a_timed_out_cancelled_or_unstarted_child_still_deletes_the_table(child: Any, code: int, message: str) -> None:
    record, exit_code, host = active_record(child=child)
    assert exit_code == code
    assert record["status"] == "FAILED"
    assert any(message in r for r in record["reasons"])
    assert host.table is False
    assert record["table"]["deleted"] is True


@pytest.mark.parametrize(
    ("child", "code", "ran"),
    [
        (obs.ChildResult(None, False, True), obs.EXIT_CANCELLED, False),  # refused after a cancellation
        (obs.ChildResult(None, False, False), obs.EXIT_CHILD_NOT_STARTED, False),  # Popen could not start it
        (obs.ChildResult(-2, False, True), obs.EXIT_CANCELLED, True),  # started, then cancelled
        (obs.ChildResult(1, False, False), 1, True),
    ],
)
def test_child_ran_is_true_only_for_a_child_that_started(child: Any, code: int, ran: bool) -> None:
    record, exit_code, _ = active_record(child=child)
    assert record["child"]["ran"] is ran
    assert exit_code == code
    assert exit_code not in (0, 5, obs.EXIT_NOT_ESTABLISHED) or code == 1  # never a code the CI step accepts
    if not ran:
        assert record["observed_report"]["sha256"] is None
        assert any("the observed child was not run (refused" in r for r in record["reasons"])


@pytest.mark.parametrize(
    "fault",
    [
        lambda h: setattr(h, "listing", lambda _h: "garbage"),  # the post-child nft -j list read fails
        lambda h: h.per_iface.update({IFACE: 0}),  # a counter goes backwards (the control counted 1)
    ],
)
@pytest.mark.parametrize("child_exit", [0, 1])
def test_a_failure_after_the_child_ran_exits_71_not_69(fault: Any, child_exit: int) -> None:
    record, code, host = active_record(child=obs.ChildResult(child_exit, False, False), child_effect=fault)
    assert code == obs.EXIT_AFTER_CHILD_FAILED == 71
    assert code not in (0, 5, obs.EXIT_NOT_ESTABLISHED)  # the observed step accepts only 0, 5 and 69
    assert record["status"] == "FAILED"
    assert record["child"]["ran"] is True
    assert record["child"]["exit_code"] == child_exit
    assert record["counts"]["daemon_external"] is None
    assert host.table is False  # teardown still ran


def test_the_childs_exit_code_passes_through_and_a_missing_report_is_a_reason() -> None:
    record, code, _ = active_record(child=obs.ChildResult(5, False, False), report=None)
    assert code == 5
    assert record["child"]["exit_code"] == 5
    assert record["observed_report"]["sha256"] is None
    assert any("was not written" in r for r in record["reasons"])


def test_an_unexpected_exception_is_a_failed_record_and_cleanup_still_runs() -> None:
    def boom(host: FakeHost) -> None:
        raise RuntimeError("synthetic")

    record, code, host = active_record(child_effect=boom)
    assert record["status"] == "FAILED"
    assert any("internal error RuntimeError: synthetic" in r for r in record["reasons"])
    assert host.table is False
    # FU-BM00-3: run_child raised after child_started_at, so 71 (not 69, which the step accepts)
    assert code == obs.EXIT_AFTER_CHILD_FAILED
    assert record["child"]["ran"] is False
    assert "the observed child's outcome is unknown: the observer failed while running it" in record["reasons"]


def test_the_cli_writes_the_bounded_record_and_refuses_an_unbounded_child(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BM00_FIXTURE_BUSYBOX", "busybox@sha256:" + "7" * 64)
    out = tmp_path / "ev" / "egress-observation.json"
    argv = ["observe", "--record", str(out), "--observed-report", "r.json", "--", "uv", "run", "pytest"]
    host = FakeHost()
    assert obs.main(argv, host=host) == 0
    record = json.loads(out.read_text(encoding="utf-8"))
    assert record["schema"] == "boundary.egress-observation.v1"
    assert record["kind"] == "host_egress"
    assert host.child_argv == ["uv", "run", "pytest"]
    assert record["observer_sha256"] == OBSERVER_SHA256
    for bad in (["--child-timeout-s", "841"], ["--child-timeout-s", "0"]):
        with pytest.raises(SystemExit):
            obs.main(["observe", "--record", str(out), "--observed-report", "r", *bad, "--", "x"], host=FakeHost())
    with pytest.raises(SystemExit):
        obs.main(["observe", "--record", str(out), "--observed-report", "r", "--"], host=FakeHost())


def test_the_system_host_passes_exit_codes_through_bounds_the_child_and_honours_cancellation() -> None:
    host = obs.SystemHost()
    assert host.run_child([*child_python("-I", "-S"), "-c", "raise SystemExit(3)"], 60) == obs.ChildResult(
        3, False, False
    )
    slow = host.run_child([*child_python("-I", "-S"), "-c", "import time; time.sleep(120)"], 1)
    assert slow.timed_out is True
    assert slow.cancelled is False
    assert slow.exit_code is not None
    assert slow.exit_code != 0
    host.cancelled = True  # a signal arrived while the observation was being set up
    assert host.run_child([*child_python("-I", "-S"), "-c", "pass"], 60) == obs.ChildResult(None, False, True)
    assert host.run(["bnd-no-such-command-for-the-observer-test"]).returncode == 127


def test_the_observer_is_standard_library_only_and_runs_isolated() -> None:
    tree = ast.parse(OBSERVER_PATH.read_text(encoding="utf-8"))
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert imported <= {
        "__future__",
        "argparse",
        "contextlib",
        "hashlib",
        "json",
        "os",
        "platform",
        "shutil",
        "signal",
        "subprocess",
        "sys",
        "time",
        "collections",
        "dataclasses",
        "datetime",
        "pathlib",
        "typing",
    }
    done = subprocess.run(
        [*child_python("-I", "-S"), str(OBSERVER_PATH), "ruleset", "--control-iface", IFACE],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.startswith("table inet bnd_egress_obs {")
