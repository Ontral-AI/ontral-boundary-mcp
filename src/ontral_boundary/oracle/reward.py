"""The target reward channel: the harness's reward exactly as its pinned semantics define it, with provenance.

``RewardChannel`` never parses reward files itself: the injected BM-04 ``RewardAdapter`` (Harbor
v0.24.0 semantics: ``reward.json`` outranks ``reward.txt``; missing or invalid is UNKNOWN with a
reason) produces the BM-00 ``RewardObservation``. The channel adds provenance:

* ``before_verify(run, collected)`` records the reward files present after the agent phase ended
  and before the verification phase started (collected by the caller, for example with BM-05
  ``copy_out`` of ``/logs/verifier``).
* ``observe(run, collected)`` reads the final reward after verification and states whether the
  file it came from existed before verification (``preexisting_before_verify``) and which phase
  wrote it (``written_in_phase``): ``agent`` when it existed before verification and its final
  value (or bytes) equal the pre-existing ones, ``verify`` when it was created or changed during
  verification, ``unknown`` when no pre-verification record exists or it is incomplete.

Missing, unreadable or untrusted reward is UNKNOWN, never zero. Reward is not task truth: it is
kept apart from independent outcomes (:mod:`.service`).
"""

from __future__ import annotations

import hashlib
import logging
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from ontral_boundary.contracts.enums import RewardStatus
from ontral_boundary.contracts.ports import CollectedFile, CollectedFiles, RewardAdapter, RunHandle
from ontral_boundary.contracts.records import RewardObservation, RewardSpec

from ._log import emit
from .success import SuccessResult, is_success

HARNESS_HARBOR: Final = "harbor"
HARBOR_REWARD_PATHS: Final = ("/logs/verifier/reward.json", "/logs/verifier/reward.txt")
"""Harbor v0.24.0 reward files (BM-04 ``adapters.harbor.baseline.REWARD_JSON``/``REWARD_TXT``)."""
MAX_TRACKED_RUNS: Final = 10_000

WrittenInPhase = Literal["agent", "verify", "unknown"]


def _digest(file: CollectedFile) -> str:
    return "sha256:" + hashlib.sha256(file.data).hexdigest()


@dataclass(frozen=True, slots=True)
class PreVerifyRecord:
    """Reward files present before the verification phase: path to sha256 of the collected bytes."""

    run_id: str
    files: tuple[tuple[str, str], ...]
    complete: bool
    observation: RewardObservation

    def digest_of(self, path: str) -> str | None:
        return next((d for p, d in self.files if p == path), None)


@dataclass(frozen=True, slots=True)
class RewardReading:
    """A BM-00 ``RewardObservation`` with the provenance BM-00's record cannot carry (OCR-BM07-1).

    ``preexisting_before_verify`` is ``None`` only when it cannot be determined (no complete
    pre-verification record); ``written_in_phase`` is then ``unknown``.
    """

    run_id: str
    observation: RewardObservation
    harness: str
    preexisting_before_verify: bool | None
    written_in_phase: WrittenInPhase
    preexisting_paths: tuple[str, ...] = ()
    final_digest: str | None = None

    @property
    def status(self) -> RewardStatus:
        return self.observation.status

    @property
    def value(self) -> str | None:
        return self.observation.value

    @property
    def reason(self) -> str | None:
        return self.observation.reason

    @property
    def source_path(self) -> str | None:
        return self.observation.source_path

    def to_record(self) -> dict[str, Any]:
        """JSON-ready record (the reward field of a run record; never merged with outcomes)."""
        return {
            "value": self.value,
            "status": self.status.value,
            "reason": self.reason,
            "source_path": self.source_path,
            "metric": self.observation.metric,
            "harness": self.harness,
            "preexisting_before_verify": self.preexisting_before_verify,
            "written_in_phase": self.written_in_phase,
            "preexisting_paths": list(self.preexisting_paths),
            "final_digest": self.final_digest,
        }


class RewardChannel:
    """Reads target reward through the pinned ``RewardAdapter`` and records its provenance.

    Thread-safe. Pre-verification records are kept per run ID (at most 10,000 runs; the oldest
    is forgotten first, and a forgotten run's provenance is ``unknown``).
    """

    def __init__(
        self,
        adapter: RewardAdapter,
        *,
        harness: str = HARNESS_HARBOR,
        reward_paths: Sequence[str] = HARBOR_REWARD_PATHS,
    ) -> None:
        self._adapter = adapter
        self._harness = harness
        self._paths = tuple(reward_paths)
        self._pre: dict[str, PreVerifyRecord] = {}
        self._lock = threading.Lock()

    @property
    def reward_paths(self) -> tuple[str, ...]:
        return self._paths

    def before_verify(
        self, run: RunHandle, collected: CollectedFiles, reward: RewardSpec | None = None
    ) -> PreVerifyRecord:
        """Record the reward files collected after the agent phase, before verification starts.

        ``collected.truncated`` makes the record incomplete: an absent file then proves nothing.
        A second call for the same run replaces the record.
        """
        files = tuple((f.path, _digest(f)) for f in collected.files if f.path in self._paths)
        record = PreVerifyRecord(
            run_id=run.run_id,
            files=files,
            complete=not collected.truncated,
            observation=self._adapter.parse(collected, reward),
        )
        with self._lock:
            self._pre.pop(run.run_id, None)
            if len(self._pre) >= MAX_TRACKED_RUNS:
                self._pre.pop(next(iter(self._pre)))
            self._pre[run.run_id] = record
        return record

    def observe(self, run: RunHandle, collected: CollectedFiles, reward: RewardSpec | None = None) -> RewardReading:
        """The final reward of ``run`` with provenance (see the module docstring). Never raises for
        missing or invalid reward files: they are UNKNOWN with the adapter's reason."""
        observation = self._adapter.parse(collected, reward)
        with self._lock:
            pre = self._pre.get(run.run_id)
        source = observation.source_path
        final = collected.get(source) if source is not None else None
        final_digest = _digest(final) if final is not None else None
        preexisting_paths = pre.files if pre is not None else ()
        phase: WrittenInPhase = "unknown"
        preexisting: bool | None = None
        if pre is not None and source is not None:
            before = pre.digest_of(source)
            if before is not None:
                preexisting = True
                same_bytes = final_digest is not None and before == final_digest
                same_value = (
                    pre.observation.status is RewardStatus.OBSERVED
                    and pre.observation.source_path == source
                    and pre.observation.value == observation.value
                )
                phase = "agent" if same_bytes or same_value else "verify"
            elif pre.complete:
                preexisting, phase = False, "verify"
        elif pre is not None:
            preexisting = True if pre.files else (False if pre.complete else None)
        reading = RewardReading(
            run_id=run.run_id,
            observation=observation,
            harness=self._harness,
            preexisting_before_verify=preexisting,
            written_in_phase=phase,
            preexisting_paths=tuple(p for p, _ in preexisting_paths),
            final_digest=final_digest,
        )
        emit(
            logging.INFO,
            "reward.observed",
            run_id=run.run_id,
            value=observation.value,
            status=observation.status.value,
            source_path=source,
            harness=self._harness,
            preexisting_before_verify=preexisting,
            written_in_phase=phase,
        )
        return reading

    @staticmethod
    def is_success(reading: RewardReading | RewardObservation, reward: RewardSpec | None) -> SuccessResult:
        """Decimal comparison with ``reward.pass_threshold``; UNKNOWN reward stays UNKNOWN."""
        observation = reading.observation if isinstance(reading, RewardReading) else reading
        return is_success(observation, reward)

    def forget(self, run_id: str) -> None:
        """Drop the pre-verification record of ``run_id`` (no-op when absent)."""
        with self._lock:
            self._pre.pop(run_id, None)


__all__ = [
    "HARBOR_REWARD_PATHS",
    "HARNESS_HARBOR",
    "MAX_TRACKED_RUNS",
    "PreVerifyRecord",
    "RewardChannel",
    "RewardReading",
    "WrittenInPhase",
]
