"""``boundary spec approve``: the TTY-only human approval prompt (channel ``cli_tty``).

Rules (CLI-APPROVE-001, BM-03 and BM-14 carried obligations):

* it refuses to run unless both stdin and stdout are an interactive terminal (a pipe, a file or a
  captured stream is refused with exit 2 and an explanation, before anything is recorded);
* it shows ``ApprovalRequest.text`` **exactly and unmasked** (BM-03 does not check ``cli_tty``
  decisions for display safety; this terminal is the trusted local display);
* it shows the binding digest and requires the human to type its first 8 hex characters (after
  ``sha256:``); anything else records a *decline* bound to the same digest;
* the decision goes to BM-03 through ``EngineAPI.spec_approve`` with channel ``cli_tty``; BM-03
  checks the binding, the channel and the current content.

The TTY requirement prevents accidental self-approval by an agent that runs commands through a
pipe. It is not a boundary against a deliberately malicious local process (threat model).
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Final, TextIO

from ontral_boundary.contracts.engine import CallContext, HumanApproval
from ontral_boundary.contracts.enums import ApprovalChannel

PREFIX_CHARS: Final = 8
MAX_ANSWER_CHARS: Final = 128
EXIT_OK: Final = 0
EXIT_USAGE: Final = 2
NOT_A_TTY: Final = (
    "boundary spec approve needs an interactive terminal: stdin and stdout must be a TTY. "
    "Run it yourself in a terminal; approvals cannot be piped, scripted or given by an agent."
)


def digest_prefix(binding_digest: str) -> str:
    """The first 8 hex characters of a ``sha256:<hex>`` binding digest."""
    return binding_digest.split(":", 1)[-1][:PREFIX_CHARS]


def is_interactive(stdin: Any, stdout: Any) -> bool:
    """True only when both streams report a terminal (``isatty``); errors count as not a TTY."""
    try:
        return bool(stdin.isatty()) and bool(stdout.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def run_approval(
    engine: Any,
    ctx: CallContext,
    spec_id: str,
    requirement_ids: Sequence[str] | None,
    *,
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO,
) -> tuple[int, Any | None]:
    """Run the prompt; returns ``(exit code, SpecApproveResult or None)``.

    Exit 2 without a TTY (nothing requested or recorded). Raises ``BoundaryError`` from the engine
    (unknown spec, invalid spec, disabled channel, changed content).
    """
    if not is_interactive(stdin, stdout):
        stderr.write(NOT_A_TTY + "\n")
        stderr.flush()
        return EXIT_USAGE, None
    request = engine.spec_approval_request(spec_id, list(requirement_ids) if requirement_ids else None, ctx)
    prefix = digest_prefix(request.binding_digest)
    stdout.write("You are asked to approve these BoundarySpec requirements, exactly as shown:\n\n")
    stdout.write(request.text)
    if not request.text.endswith("\n"):
        stdout.write("\n")
    stdout.write(f"\nBinding digest: {request.binding_digest}\n")
    stdout.write(f"Type the first {PREFIX_CHARS} characters of the binding digest to approve, anything else declines: ")
    stdout.flush()
    answer = stdin.readline(MAX_ANSWER_CHARS + 1)[:MAX_ANSWER_CHARS].strip().lower()
    approve = answer == prefix.lower()
    approval = HumanApproval(
        spec_id=request.spec_id,
        binding_digest=request.binding_digest,
        decision="approve" if approve else "decline",
        approved_requirement_ids=tuple(request.requirement_ids) if approve else (),
        channel=ApprovalChannel.CLI_TTY,
        principal=ctx.principal,
        client=None,
        decided_at=datetime.now(UTC),
    )
    result = engine.spec_approve(approval, ctx)
    stdout.write(("Approved: " if approve else "Declined: ") + ", ".join(result.approved_requirements or ()) + "\n")
    stdout.flush()
    return EXIT_OK, result


__all__ = ["NOT_A_TTY", "PREFIX_CHARS", "digest_prefix", "is_interactive", "run_approval"]
