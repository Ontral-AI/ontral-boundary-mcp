"""CLI approval needs an interactive TTY and the binding-digest prefix (CLI-APPROVE-001)."""

from __future__ import annotations

import io
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from bm15_env import CLI_CODE, FakeTTY, Layout, child_env, python_flags, run_cli, write_evidence
from bm15_tty import PROMPT_END, ExitDiscardsTerminal, Terminal, converse

from ontral_boundary.app.compose import compose
from ontral_boundary.cli.approve import NOT_A_TTY, digest_prefix, run_approval
from ontral_boundary.contracts.engine import InspectRequest
from ontral_boundary.contracts.enums import ApprovalChannel, SpecStatus


def _inspected(layout: Layout) -> tuple[Any, Any, str]:
    composition = compose(layout.settings())
    ctx = composition.context()
    result = composition.engine.inspect(InspectRequest(path=str(layout.env_dir())), ctx)
    assert result.spec.spec_id is not None
    return composition, ctx, result.spec.spec_id


def _approvals(composition: Any, spec_id: str) -> list[Any]:
    from ontral_boundary.app.wiring import SafeSpecFiles
    from ontral_boundary.spec.service import SpecService

    path = Path(composition.engine.locations.locate(composition.engine.locations.environment_of_spec(spec_id)))
    with composition.engine.sessions.open() as store:
        return list(SpecService(store, SafeSpecFiles(path)).records(spec_id))


def _status(composition: Any, ctx: Any) -> SpecStatus:
    result = composition.engine.inspect(InspectRequest(path=str(composition.scope.roots[0] / "lab")), ctx)
    status: SpecStatus = result.spec.status
    return status


@pytest.mark.case("CLI-APPROVE-001")
def test_pipe_is_refused_wrong_prefix_declines_right_prefix_approves(layout: Layout, evidence_dir: Path | None) -> None:
    composition, ctx, spec_id = _inspected(layout)
    engine = composition.engine
    try:
        # 1. stdin from a pipe: refused with exit 2 and an explanation, nothing recorded.
        piped = run_cli(layout, "spec", "approve", spec_id, *layout.flags(), stdin=b"whatever\n")
        assert piped.returncode == 2, piped.stderr.decode()
        assert "interactive terminal" in piped.stderr.decode("utf-8")
        assert _approvals(composition, spec_id) == []

        request = engine.spec_approval_request(spec_id, None, ctx)
        prefix = digest_prefix(request.binding_digest)

        # 2. A terminal, but the wrong prefix: a decline bound to the same digest.
        wrong = "0" * 8 if prefix != "0" * 8 else "1" * 8
        shown = FakeTTY()
        code, declined = run_approval(
            engine, ctx, spec_id, None, stdin=FakeTTY(wrong + "\n"), stdout=shown, stderr=io.StringIO()
        )
        assert code == 0
        assert declined is not None
        assert declined.status == "DECLINED"
        assert request.text in shown.getvalue(), "the exact, unmasked approval text is shown"
        assert request.binding_digest in shown.getvalue()
        assert _status(composition, ctx) is not SpecStatus.APPROVED

        # 3. The right prefix: an approval recorded with channel cli_tty.
        code, approved = run_approval(
            engine, ctx, spec_id, None, stdin=FakeTTY(prefix + "\n"), stdout=FakeTTY(), stderr=io.StringIO()
        )
        assert code == 0
        assert approved is not None
        assert approved.status == "APPROVED"
        assert approved.channel is ApprovalChannel.CLI_TTY
        assert set(approved.approved_requirements) == set(request.requirement_ids)
        assert _status(composition, ctx) is SpecStatus.APPROVED
        records = _approvals(composition, spec_id)
        assert [r.kind for r in records][-2:] == ["decline", "approval"]
        assert all(getattr(r, "channel", None) is ApprovalChannel.CLI_TTY for r in records)
        write_evidence(
            evidence_dir,
            "CLI-APPROVE-001.json",
            {
                "pipe": {"exit": piped.returncode, "stderr": piped.stderr.decode("utf-8")},
                "declined": declined.model_dump(mode="json"),
                "approved": approved.model_dump(mode="json"),
                "approvals": [repr(r)[:400] for r in records],
            },
        )
    finally:
        engine.close()


def test_a_tty_on_stdin_only_is_not_enough(layout: Layout) -> None:
    composition, ctx, spec_id = _inspected(layout)
    try:
        err = io.StringIO()
        code, result = run_approval(
            composition.engine, ctx, spec_id, None, stdin=FakeTTY("x\n"), stdout=io.StringIO(), stderr=err
        )
        assert code == 2
        assert result is None
        assert NOT_A_TTY in err.getvalue()
    finally:
        composition.engine.close()


def test_a_disabled_cli_channel_refuses_the_decision(layout: Layout) -> None:
    layout.write_config('schema_version = "boundary.config.v1"\n[approval]\nchannels = ["mcp_elicitation"]\n')
    composition, ctx, spec_id = _inspected(layout)
    from ontral_boundary.contracts.errors import BoundaryError

    try:
        request = composition.engine.spec_approval_request(spec_id, None, ctx)
        with pytest.raises(BoundaryError) as refused:
            run_approval(
                composition.engine,
                ctx,
                spec_id,
                None,
                stdin=FakeTTY(digest_prefix(request.binding_digest) + "\n"),
                stdout=FakeTTY(),
                stderr=io.StringIO(),
            )
        assert refused.value.code.value == "AUTHORIZATION_REQUIRED"
    finally:
        composition.engine.close()


def _pty_terminal(master: int, process: subprocess.Popen[bytes]) -> Terminal:
    """``bm15_tty.Terminal`` over a real pseudo-terminal master (an OSError on read is end of file)."""
    import select

    def read(timeout_s: float) -> bytes | None:
        ready, _, _ = select.select([master], [], [], timeout_s)
        if not ready:
            return None
        try:
            return os.read(master, 65536)
        except OSError:
            return b""

    def write(data: bytes) -> None:
        os.write(master, data)

    def wait(timeout_s: float) -> int:
        return process.wait(timeout=timeout_s)

    return Terminal(read=read, write=write, wait=wait)


def _typed(answer: str | None) -> Callable[[bytes], bytes]:
    """The line to type: ``answer``, or the first 8 digest characters shown in the prompt."""

    def line(shown: bytes) -> bytes:
        digest = re.search(rb"Binding digest: sha256:([0-9a-f]{8})", shown)
        assert digest is not None, shown.decode("utf-8", "replace")[-2000:]
        typed = digest.group(1).decode() if answer is None else answer
        return typed.encode() + b"\n"

    return line


def test_the_conversation_reads_the_outcome_before_waiting_for_the_child() -> None:
    """D1 on macOS: output not read before the child exits is lost, so the outcome is read before waiting.

    The stand-in prints its outcome and exits right after; whatever was unread when the reader
    waits for it is discarded, as on macOS. Runs on every OS (no pty needed).
    """
    prompt = b"Binding digest: sha256:0123456789abcdef\r\n" + PROMPT_END
    cases: tuple[tuple[str | None, bytes], ...] = ((None, b"Approved: R1\r\n"), ("zzzzzzzz", b"Declined: \r\n"))
    for answer, expected in cases:

        def outcome(_typed_line: bytes, line: bytes = expected) -> bytes:
            return line

        stand_in = ExitDiscardsTerminal(prompt, outcome)
        code, text = converse(stand_in.terminal(), _typed(answer), timeout_s=60)
        assert code == 0
        assert expected in text, text
        assert stand_in.discarded == b"", "nothing the child printed was left unread at its exit"


@pytest.mark.case("CLI-APPROVE-001")
@pytest.mark.skipif(sys.platform == "win32", reason="NOT_RUN: no pseudo-terminal (pty) on Windows")
def test_real_pseudo_terminal_wrong_then_right_prefix(layout: Layout) -> None:
    import pty

    composition, ctx, spec_id = _inspected(layout)
    composition.engine.close()

    def approve(answer: str | None) -> tuple[int, str]:
        master, slave = pty.openpty()  # type: ignore[attr-defined,unused-ignore]
        process = subprocess.Popen(
            [sys.executable, *python_flags(), "-c", CLI_CODE, "spec", "approve", spec_id, *layout.flags()],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            cwd=layout.base,
            env=child_env(layout),
        )
        os.close(slave)
        try:
            # The outcome line is read before waiting for the child: on macOS a pty's unread output
            # is discarded once the child (the last slave descriptor) exits (run D1).
            code, text = converse(_pty_terminal(master, process), _typed(answer), timeout_s=120)
            return code, text.decode("utf-8", "replace")
        finally:
            os.close(master)
            if process.poll() is None:
                process.kill()

    code, text = approve("zzzzzzzz")
    assert code == 0
    assert "Declined" in text
    code, text = approve(None)
    assert code == 0, text[-2000:]
    assert "Approved" in text, text[-2000:]
    composition, ctx, _ = _inspected(layout)
    try:
        assert _status(composition, ctx) is SpecStatus.APPROVED
    finally:
        composition.engine.close()
