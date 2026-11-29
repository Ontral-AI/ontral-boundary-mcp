"""The TASK_UNSOLVABLE cause a reference run records (ruling 3; arch 09 U1; design section 8.2).

Repeated reference failure alone never establishes TASK_UNSOLVABLE. BM-09 records the one
confirmable cause, ``MISSING_EXECUTABLE <name>``, only from Boundary's own evidence inside the run,
at 0 extra executions, and BM-11 re-establishes it in every fresh reproduction. A run records
``<name>`` (:func:`capability_cause`) only when all of these hold for the reference's entry phase
(the plan's last non-verification phase):

* the entry exited 127, without a timeout and without truncated output;
* the entry's argv is exactly one path (the entry script);
* Boundary's captured standard error of that exec reads back with exactly the result's digest;
* :func:`~ontral_boundary.contracts.probes.nominate` finds the shell's command-not-found report for
  ``<name>`` at that same script on the last non-empty line;
* Boundary's capability probe (``contracts.probes.capability_probe_argv``), run in the same container
  as the entry's user, with the entry's environment, answers absent
  (:func:`~ontral_boundary.contracts.probes.probe_answer` is False).

Anything else records no cause. Nothing here raises for environment data, and the probe never stops
the run. The recipe text is never read: the name comes from the captured stream and the probe only.
:func:`agreed_cause` then decides whether a finding's recipe carries the cause: the detecting run
and every later run that reproduces the finding must record the same name.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING, Final

from ontral_boundary.contracts.enums import FindingCategory
from ontral_boundary.contracts.ports import ExecResult, PlannedPhase
from ontral_boundary.contracts.probes import capability_probe_argv, nominate

if TYPE_CHECKING:
    from .classify import FindingDraft
    from .runs import IntegrityRun, LiveRun

COMMAND_NOT_FOUND_EXIT: Final = 127
"""The shell's exit status for a command it could not find (POSIX ``2.8.2``)."""


def cause_text(name: str) -> str:
    """The summary clause of a finding whose recipe records ``name``."""
    return f"cause: executable {name} absent (reference exit {COMMAND_NOT_FOUND_EXIT})"


def capability_cause(live: LiveRun, entry: PlannedPhase, result: ExecResult) -> str | None:
    """The executable this run shows absent while the reference entry ran, or None (module docstring).

    ``result`` is the ``ExecResult`` of ``entry``, the plan's entry phase, in ``live``'s container.
    The probe runs only once every other condition holds; it is decided only by ``probe_answer``.
    """
    if result.exit_code != COMMAND_NOT_FOUND_EXIT or result.timed_out or result.truncated:
        return None
    if len(entry.argv) != 1:
        return None
    captured = live.output(result.stderr_digest)
    if captured is None:
        return None
    report = nominate(captured)
    if report is None or report.script != entry.argv[0]:
        return None
    absent = live.answer(capability_probe_argv(report.name), user=entry.user, env=entry.env, service=entry.service)
    return report.name if absent is False else None


def agreed_cause(
    draft: FindingDraft,
    detecting: IntegrityRun,
    later: Sequence[IntegrityRun],
    reproduces: Callable[[IntegrityRun, IntegrityRun], bool],
) -> str | None:
    """The cause a TASK_UNSOLVABLE finding's recipe records, or None.

    The detecting run's cause, when it has one and every later run that reproduces the finding
    (``reproduces(run, detecting)``) recorded the same name. A later run that does not reproduce
    the finding has no vote. Any other category records nothing.
    """
    if draft.category is not FindingCategory.TASK_UNSOLVABLE or detecting.cause is None:
        return None
    if any(run.cause != detecting.cause for run in later if reproduces(run, detecting)):
        return None
    return detecting.cause


__all__ = ["COMMAND_NOT_FOUND_EXIT", "agreed_cause", "capability_cause", "cause_text"]
