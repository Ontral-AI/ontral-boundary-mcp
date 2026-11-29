"""CLI-OFFLINE-001's daemon-side evidence, exercised without Docker (review round 2, BLOCKING 2).

The DOCKER test takes ``t0`` after ``doctor --prepare`` returned and streams ``docker events --since
t0 --filter type=image`` live, from before the audit child starts until after it exits. These tests
use a stand-in for the docker executable (a Python child printing event lines) and synthetic events:

* the filter keeps a pull at or after ``t0`` (it is reported) and drops one before ``t0`` (the
  setup's own pull, which the old ``int(time.time()) - 1`` window admitted);
* a subscription that keeps streaming is observed alive at stop and collects an event that is
  emitted only after the test saw the subscription live (its first line) and released the stand-in;
* a subscription that ends on its own is reported (``alive_at_stop`` False): it did not observe the
  window.

No assertion depends on how fast the stand-in interpreter starts: every wait polls for an observed
line or exit, bounded by ``WAIT_S`` (60 s), which a correct run never needs.

They prove the evidence code, not Docker's behaviour, so they bind no acceptance case.
"""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from bm15_offline import EventStream, events_argv, image_events, pulls, since_argument

T0_NS = 1_764_200_000_123_456_789


def _event(action: str, offset_ns: int, image: str = "busybox@sha256:" + "a" * 64) -> str:
    stamp = T0_NS + offset_ns
    return json.dumps({"Type": "image", "Action": action, "id": image, "time": stamp // 10**9, "timeNano": stamp})


def test_since_is_exact_and_the_subscription_streams() -> None:
    assert since_argument(T0_NS) == "1764200000.123456789"
    argv = events_argv(["/usr/bin/docker"], T0_NS)
    assert argv[:2] == ["/usr/bin/docker", "events"]
    assert "--until" not in argv, "a live subscription, not a query of the daemon's buffer"
    assert argv[argv.index("--since") + 1] == "1764200000.123456789"
    assert argv[argv.index("--filter") + 1] == "type=image"


def test_the_filter_reports_a_pull_at_or_after_t0_and_ignores_one_before() -> None:
    lines = [
        _event("pull", -400_000_000),  # prepare's last pull, 0.4 s before t0: inside the old window
        _event("pull", 0),  # at t0: reported
        _event("tag", 5_000_000_000),  # an image event that is no pull
        _event("pull", 9_000_000_000),  # during the audit: reported
        "not json",
        "",
    ]
    events, malformed = image_events(lines, T0_NS)
    assert [e["timeNano"] for e in events] == [T0_NS, T0_NS + 5_000_000_000, T0_NS + 9_000_000_000]
    assert malformed == 1
    assert [e["timeNano"] for e in pulls(events)] == [T0_NS, T0_NS + 9_000_000_000]
    before_only, _ = image_events([_event("pull", -1)], T0_NS)
    assert pulls(before_only) == [], "a pull one nanosecond before t0 belongs to the setup"


WAIT_S = 60.0  # generous upper bound for every wait below; a correct run never needs it


def _wait_for(condition: Callable[[], bool], what: str) -> None:
    """Poll ``condition`` until it holds (at most WAIT_S); the tests time nothing before it does."""
    deadline = time.monotonic() + WAIT_S
    while not condition():
        assert time.monotonic() < deadline, f"timed out after {WAIT_S} s waiting for {what}"
        time.sleep(0.05)


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8", errors="replace").splitlines() if path.is_file() else []


def _fake_docker(first: str, *, trigger: Path | None, later: str | None, keep_streaming: bool) -> list[str]:
    """A stand-in for ``docker events``: prints ``first`` (its readiness signal), then, once ``trigger``
    exists, ``later``; then streams on (sleeps) or exits. Nothing depends on how fast it starts."""
    lines = ["import os, sys, time", f"print({first!r}, flush=True)", "deadline = time.monotonic() + 120"]
    if trigger is not None:
        lines += [
            f"while not os.path.exists({str(trigger)!r}) and time.monotonic() < deadline:",
            "    time.sleep(0.05)",
        ]
    if later is not None:
        lines.append(f"print({later!r}, flush=True)")
    if keep_streaming:
        lines.append("time.sleep(120)")
    return [sys.executable, "-I", "-c", chr(10).join(lines) + chr(10)]


def test_a_live_subscription_collects_events_that_arrive_after_it_started(tmp_path: Path) -> None:
    out, trigger = tmp_path / "events.jsonl", tmp_path / "audit-started"
    later = _event("pull", 2_000_000_000)
    stream = EventStream(_fake_docker(_event("pull", -1), trigger=trigger, later=later, keep_streaming=True), None, out)
    stream.start()
    _wait_for(lambda: len(_lines(out)) >= 1, "the subscription's first line (it is live)")
    trigger.write_text("", encoding="utf-8")  # the "audit" starts only now, after the subscription is live
    _wait_for(lambda: later in _lines(out), "the event emitted after the subscription started")
    lines = stream.stop(quiet_s=1.0, settle_s=WAIT_S)
    assert stream.alive_at_stop, "the subscription was still streaming when the window closed"
    events, malformed = image_events(lines, T0_NS)
    assert malformed == 0
    found: list[Any] = pulls(events)
    assert [e["timeNano"] for e in found] == [T0_NS + 2_000_000_000], "the later pull is caught, the earlier is not"


def test_a_subscription_that_ended_on_its_own_is_reported(tmp_path: Path) -> None:
    out = tmp_path / "events.jsonl"
    stream = EventStream(_fake_docker(_event("tag", 0), trigger=None, later=None, keep_streaming=False), None, out)
    stream.start()
    _wait_for(lambda: len(_lines(out)) >= 1, "the subscription's only line")
    _wait_for(lambda: not stream.running(), "the subscription to end on its own")
    stream.stop(quiet_s=0.5, settle_s=WAIT_S)
    assert stream.alive_at_stop is False, "an ended subscription cannot vouch for the window"
    assert stream.exit_code == 0
