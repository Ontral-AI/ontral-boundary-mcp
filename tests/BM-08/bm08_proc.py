"""Child-process entry points for CANCEL-002 (and the DOCKER part of CANCEL-001).

``python bm08_proc.py audit <state> <keyhome> <root> <out>``: process A. Opens its own store,
starts a standard audit whose fake steps block until cancelled, prints one JSON line with the audit
ID once two steps are in flight, waits for the terminal state and writes a JSON summary to <out>.

``python bm08_proc.py cancel <state> <keyhome> <root> <audit_id>``: process B. Opens its own store
and engine (no strategies) and prints the ``CancelResult`` as one JSON line.

Both use the same principal, the Reservation-Lab manifest and fake doubles; nothing here touches
Docker or the network.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from bm08_fakes import FakeBackend, FakeVerifier, LabStrategy, clean_observations, lab_manifest, lab_strategies  # noqa: E402

from ontral_boundary.audit import AuditEngine  # noqa: E402
from ontral_boundary.audit.context import StrategyContext  # noqa: E402
from ontral_boundary.contracts.engine import AuditRequest, AuthorityConfig, CallContext, Principal  # noqa: E402
from ontral_boundary.contracts.enums import AuditMode  # noqa: E402
from ontral_boundary.contracts.ports import StrategyOutput  # noqa: E402
from ontral_boundary.store.mac import FileKeyProvider  # noqa: E402
from ontral_boundary.store.store import Store  # noqa: E402
from ontral_boundary.workspace.scope import RootScope  # noqa: E402

PRINCIPAL = Principal(kind="local", subject="bm08-test")
POLL_S = 0.5


def _ctx(root: Path) -> CallContext:
    return CallContext(principal=PRINCIPAL, roots=RootScope.from_settings([root]), authority=AuthorityConfig())


def _engine(
    state: Path, keyhome: Path, root: Path, strategies: list[LabStrategy], *, grace_s: float = 30.0
) -> AuditEngine:
    def factory() -> Store:
        return Store.open(state, FileKeyProvider(keyhome), approved_roots=[root])

    return AuditEngine(
        store_factory=factory,
        verifier=FakeVerifier(lab_manifest()),
        strategies=strategies,
        backend=FakeBackend(),
        poll_interval_s=POLL_S,
        grace_s=grace_s,
    )


def run_audit(state: Path, keyhome: Path, root: Path, out: Path) -> int:
    entered = threading.Semaphore(0)
    started: list[str] = []

    def blocking(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        started.append(ctx.step_id)
        entered.release()
        if ctx.sleep(120):
            ctx.cancel.raise_if_cancelled()
        return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))

    engine = _engine(state, keyhome, root, lab_strategies(blocking))
    ctx = _ctx(root)
    handle = engine.start(AuditRequest(environment_id=lab_manifest().environment_id, mode=AuditMode.STANDARD), ctx)
    for _ in range(2):
        if not entered.acquire(timeout=60):
            print(json.dumps({"error": "steps did not start"}), flush=True)
            return 2
    print(json.dumps({"audit_id": handle.audit_id, "in_flight": len(started)}), flush=True)
    finished = engine.join(handle.audit_id, 120)
    result = engine.status(handle.audit_id, ctx)
    record = engine.record(handle.audit_id, ctx) if finished else None
    summary = {
        "audit_id": handle.audit_id,
        "finished": finished,
        "finished_at_ms": int(time.time() * 1000),
        "status": result.status.value,
        "overall": result.overall.verdict.value if result.overall else None,
        "properties": {p.property.value: p.verdict.value for p in result.properties},
        "steps": {s.step_id: s.state for s in record.steps} if record else {},
        "strategies_started": started,
        "poll_interval_s": POLL_S,
    }
    out.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    engine.close(5)
    return 0


def run_stuck(state: Path, keyhome: Path, root: Path) -> int:
    """A step that ignores cancellation: the audit must still end and the process must still exit."""
    never = threading.Event()

    def ignores_cancel(strategy: LabStrategy, ctx: StrategyContext) -> StrategyOutput:
        never.wait(600)
        return StrategyOutput(property_observations=clean_observations(strategy.properties, strategy.name))

    engine = _engine(state, keyhome, root, lab_strategies(ignores_cancel), grace_s=0.5)
    ctx = _ctx(root)
    handle = engine.start(AuditRequest(environment_id=lab_manifest().environment_id, mode=AuditMode.QUICK), ctx)
    result = engine.cancel(handle.audit_id, "stuck step", ctx)
    print(json.dumps({"cancel": result.status, "status": engine.status(handle.audit_id, ctx).status.value}), flush=True)
    return 0


def run_cancel(state: Path, keyhome: Path, root: Path, audit_id: str) -> int:
    engine = _engine(state, keyhome, root, [])
    result = engine.cancel(audit_id, "boundary cancel from process B", _ctx(root))
    print(json.dumps(result.model_dump(mode="json")), flush=True)
    return 0


def main(argv: list[str]) -> int:
    if argv[1] == "stuck":
        return run_stuck(Path(argv[2]), Path(argv[3]), Path(argv[4]))
    command, state, keyhome, root, last = argv[1:6]
    if command == "audit":
        return run_audit(Path(state), Path(keyhome), Path(root), Path(last))
    if command == "cancel":
        return run_cancel(Path(state), Path(keyhome), Path(root), last)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
