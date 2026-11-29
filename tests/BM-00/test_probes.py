"""``contracts.probes``: the capability probe and the shell's command-not-found report (owner ruling 3).

TASK_UNSOLVABLE is confirmable only with a recorded deterministic cause. These tests pin the probe's
exact bytes and digests, the one recipe step that records a cause, and every refusal of ``nominate``.
"""

from __future__ import annotations

import hashlib

import pytest

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.enums import Phase, RecipeOrigin, RecipeStepKind
from ontral_boundary.contracts.probes import (
    CAPABILITY_PROBE_ARG0,
    CAPABILITY_PROBE_SCRIPT,
    OUTPUT_TAIL_MAX_BYTES,
    PROBE_NO,
    PROBE_NO_DIGEST,
    PROBE_YES,
    PROBE_YES_DIGEST,
    CommandNotFound,
    capability_probe_argv,
    capability_probe_step,
    capability_probe_subject,
    is_executable_path,
    nominate,
    probe_answer,
    recorded_cause,
)
from ontral_boundary.contracts.records import RecipeBody, RecipeStep

D1_STDERR = b"/solution/solve.sh: line 3: zstd: command not found\n"


def _recipe(*steps: RecipeStep) -> RecipeBody:
    return RecipeBody(recipe_id="rcp_1", origin=RecipeOrigin.REFERENCE, runs=2, steps=steps, deterministic=True)


REFERENCE_STEP = RecipeStep(run=1, phase=Phase.AGENT, kind=RecipeStepKind.EXEC, argv=("/solution/solve.sh",))


def test_the_probe_bytes_and_digests_are_pinned() -> None:
    assert PROBE_YES == b"boundary-probe:yes"
    assert PROBE_NO == b"boundary-probe:no"
    assert PROBE_YES_DIGEST == "sha256:97b75bab70db92abcc0a6c0de8a860d27afd73319d5ff5ac04f41f041d669d41"
    assert PROBE_NO_DIGEST == "sha256:b378973cabe485e72df53e3624f559bbb566ddc28bac14f4c009cd5f4b5f29ff"
    assert digest_bytes(PROBE_YES) == PROBE_YES_DIGEST
    assert digest_bytes(PROBE_NO) == PROBE_NO_DIGEST
    assert CAPABILITY_PROBE_SCRIPT == (
        'if case "$1" in /*) [ -f "$1" ] && [ -x "$1" ];; *) command -v "$1" >/dev/null 2>&1;; '
        "esac; then printf %s boundary-probe:yes; else printf %s boundary-probe:no; fi"
    )
    assert hashlib.sha256(CAPABILITY_PROBE_SCRIPT.encode()).hexdigest() == (
        hashlib.sha256(
            b'if case "$1" in /*) [ -f "$1" ] && [ -x "$1" ];; *) command -v "$1" >/dev/null 2>&1;; '
            b"esac; then printf %s boundary-probe:yes; else printf %s boundary-probe:no; fi"
        ).hexdigest()
    )
    assert CAPABILITY_PROBE_ARG0 == "bnd-capability"
    assert OUTPUT_TAIL_MAX_BYTES == 65536


def test_the_probe_argv_passes_the_word_as_an_argument() -> None:
    assert capability_probe_argv("zstd") == ("sh", "-c", CAPABILITY_PROBE_SCRIPT, "bnd-capability", "zstd")
    assert capability_probe_argv("/bin/bash")[-1] == "/bin/bash"
    for bad in ("", "a b", "$(id)", "x;y", "../x", "/a/../b", "/a/./b", "-e", "a\n", "/", "x" * 65):
        with pytest.raises(ValueError, match="capability probe"):
            capability_probe_argv(bad)


def test_the_recorded_cause_step_is_exact() -> None:
    step = capability_probe_step("zstd", service="main")
    assert step.run == 1
    assert step.phase is Phase.AGENT
    assert step.kind is RecipeStepKind.EXEC
    assert step.service == "main"
    assert step.timeout_s == 30
    assert step.argv == capability_probe_argv("zstd")
    assert capability_probe_subject(step) == "zstd"
    for bad in ("sh", "/usr/bin/zstd", "", "a b"):
        with pytest.raises(ValueError, match="recorded cause"):
            capability_probe_step(bad)


def test_recorded_cause_needs_exactly_one_canonical_probe() -> None:
    probe = capability_probe_step("zstd")
    assert recorded_cause(_recipe(REFERENCE_STEP, probe)) == "zstd"
    # Repeated reference failure alone (the D1 recipe without a probe step) records no cause.
    assert recorded_cause(_recipe(REFERENCE_STEP)) is None
    assert recorded_cause(_recipe(REFERENCE_STEP, REFERENCE_STEP, REFERENCE_STEP)) is None
    assert recorded_cause(None) is None
    # Two probes, even for the same name, are not one recorded cause.
    assert recorded_cause(_recipe(REFERENCE_STEP, probe, probe)) is None
    assert recorded_cause(_recipe(probe, capability_probe_step("xz"))) is None
    # A probe step that is not exactly the canonical step records nothing.
    malformed = [
        probe.model_copy(update={"phase": Phase.VERIFY}),
        probe.model_copy(update={"timeout_s": 31}),
        probe.model_copy(update={"run": 2}),
        probe.model_copy(update={"argv": (*probe.argv, "extra")}),
        probe.model_copy(update={"argv": (*probe.argv[:4], "sh")}),
        probe.model_copy(update={"argv": (*probe.argv[:4], "/usr/bin/zstd")}),
        probe.model_copy(update={"argv": (*probe.argv[:4], "a b")}),
        probe.model_copy(update={"path": "/x"}),
    ]
    for step in malformed:
        assert recorded_cause(_recipe(REFERENCE_STEP, step)) is None
        assert capability_probe_subject(step) is None
    # A malformed probe next to a good one still makes two probes.
    assert recorded_cause(_recipe(probe, malformed[0])) is None


def test_probe_answers_are_decided_only_by_the_exact_digest() -> None:
    assert probe_answer(0, PROBE_YES_DIGEST) is True
    assert probe_answer(0, PROBE_NO_DIGEST) is False
    assert probe_answer(0, digest_bytes(b"boundary-probe:yes\n")) is None
    assert probe_answer(0, digest_bytes(b"yes")) is None
    assert probe_answer(0, digest_bytes(b"")) is None
    for exit_code in (None, 1, 4, 126, 127):
        assert probe_answer(exit_code, PROBE_YES_DIGEST) is None
    assert probe_answer(0, PROBE_YES_DIGEST, timed_out=True) is None
    assert probe_answer(0, PROBE_NO_DIGEST, truncated=True) is None


def test_nominate_reads_the_d1_report() -> None:
    assert nominate(D1_STDERR) == CommandNotFound("/solution/solve.sh", 3, "zstd")
    assert nominate(D1_STDERR.rstrip(b"\n")) == CommandNotFound("/solution/solve.sh", 3, "zstd")
    assert nominate(b"/solution/solve.sh: 3: zstd: not found\n") == CommandNotFound("/solution/solve.sh", 3, "zstd")
    assert nominate(b"earlier output\n" + D1_STDERR + b"\n\n") == CommandNotFound("/solution/solve.sh", 3, "zstd")
    assert nominate(b"/opt/t/run-1.sh: line 120: python3.12: command not found") == CommandNotFound(
        "/opt/t/run-1.sh", 120, "python3.12"
    )


def test_nominate_reads_a_tail_that_starts_inside_a_multibyte_character() -> None:
    euro = "€".encode()
    body = (euro * 30000)[1:]  # starts inside a multibyte character: not valid UTF-8 as a whole
    tail = (body + b"\n" + D1_STDERR)[-OUTPUT_TAIL_MAX_BYTES:]
    assert len(tail) == OUTPUT_TAIL_MAX_BYTES
    with pytest.raises(UnicodeDecodeError):
        tail.decode("utf-8")
    assert nominate(tail) == CommandNotFound("/solution/solve.sh", 3, "zstd")
    assert nominate(b"x" + tail) is None  # longer than 64 KiB


NOT_A_REPORT = [
    ("empty", b""),
    ("blank lines", b"\n\n\n"),
    ("CRLF", b"/solution/solve.sh: line 3: zstd: command not found\r\n"),
    ("CR inside", b"/solution/solve.sh: line 3: zs\rtd: command not found\n"),
    ("trailing output", D1_STDERR + b"done\n"),
    ("report on the first line only", D1_STDERR + b"/solution/solve.sh: line 4: other output\n"),
    ("sh", b"/solution/solve.sh: line 3: sh: command not found\n"),
    ("relative script", b"solve.sh: line 3: zstd: command not found\n"),
    ("dot component", b"/solution/./solve.sh: line 3: zstd: command not found\n"),
    ("dotdot component", b"/solution/../solve.sh: line 3: zstd: command not found\n"),
    ("line 0", b"/solution/solve.sh: line 0: zstd: command not found\n"),
    ("leading zero", b"/solution/solve.sh: line 03: zstd: command not found\n"),
    ("metacharacter name", b"/solution/solve.sh: line 3: $(zstd): command not found\n"),
    ("space in name", b"/solution/solve.sh: line 3: zstd x: command not found\n"),
    ("ansi-c quoted", b"/solution/solve.sh: line 3: $'\\r': command not found\n"),
    ("path name", b"/solution/solve.sh: line 3: /usr/bin/zstd: No such file or directory\n"),
    ("OCI error", b'OCI runtime exec failed: exec failed: unable to start container process: exec: "zstd"\n'),
    ("permission denied", b"/solution/solve.sh: line 3: ./zstd: Permission denied\n"),
    ("prefix text", b"x /solution/solve.sh: line 3: zstd: command not found\n"),
    ("suffix text", b"/solution/solve.sh: line 3: zstd: command not found!\n"),
    ("invalid utf-8 last line", b"/solution/solve.sh: line 3: zstd: command not found\xff\n"),
    ("mixed forms", b"/solution/solve.sh: line 3: zstd: not found\n"),
]


@pytest.mark.parametrize(("label", "output"), NOT_A_REPORT, ids=[c[0] for c in NOT_A_REPORT])
def test_nominate_refuses(label: str, output: bytes) -> None:
    assert nominate(output) is None


def test_executable_paths() -> None:
    assert is_executable_path("/solution/solve.sh")
    assert is_executable_path("/usr/bin/env")
    for bad in ("", "/", "solve.sh", "//x", "/a//b", "/a/", "/a/../b", "/./a", "/a b", "/" + "a" * 1024):
        assert not is_executable_path(bad), bad
