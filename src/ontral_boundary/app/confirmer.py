"""BM-11's ``ConfirmationService`` as the composition hands it to BM-08 and BM-11 (BM15C8).

BM-11 runs a confirmation on a thread of its own (``ConfirmationRuns._drive``), and BM-08 hands
in-audit confirmations to BM-11 on its driver thread. Neither thread inherits the caller's location
view (Python 3.11 threads start with an empty context), and both resolve the finding's environment
again inside ``run``/``replay`` (``EnvironmentResolver.current``).

:class:`RunScopedConfirmer` changes only *where* those resolutions look: it delegates every call to
BM-11's own ``ConfirmationService`` and runs ``confirm``, ``run`` and ``replay`` inside
:meth:`LocationIndex.run_scope` for the run's key (``ctx.audit_id``). A remote principal's run
resolves in that principal's own view, a local run in the shared table, and a run with a missing
binding in an empty view (fail closed). The run's principal is bound before its thread starts:

* a BM-11 confirmation run: BM-15's ``ConfirmationStoreAdapter.create_audit`` binds the run ID on the
  caller's thread (BM-11 writes the QUEUED record before it starts the thread);
* a BM-08 audit: BM-08 binds the audit handle to the caller before its driver thread starts, and the
  index resolves the key through that binding (``owner_check``).

Nothing else changes: the backend stays BM-05's own object inside BM-11's service (every port
visible to BM-11's ``isinstance`` checks), and every confirmation rule stays BM-11's.
"""

from __future__ import annotations

from typing import Any

from .locations import LocationIndex


def _run_key(ctx: Any) -> str | None:
    audit_id = getattr(ctx, "audit_id", None)
    return str(audit_id) if audit_id else None


class RunScopedConfirmer:
    """BM-11's ``ConfirmationService``, its environment resolutions made in the run's principal context."""

    def __init__(self, service: Any, locations: LocationIndex) -> None:
        self.service = service
        self._locations = locations

    def confirm(self, finding: Any, policy: Any, ctx: Any) -> Any:
        """BM-00 ``Confirmer.confirm`` (BM-08's in-audit hand-off, on BM-08's driver thread)."""
        with self._locations.run_scope(_run_key(ctx), finding.scope.environment_id):
            return self.service.confirm(finding, policy, ctx)

    def run(self, finding: Any, policy: Any, ctx: Any, **kwargs: Any) -> Any:
        """BM-11 ``ConfirmationRuns``' confirmation of a finding (on BM-11's run thread)."""
        with self._locations.run_scope(_run_key(ctx), finding.scope.environment_id):
            return self.service.run(finding, policy, ctx, **kwargs)

    def replay(self, bundle: Any, against: Any, ctx: Any, **kwargs: Any) -> Any:
        """BM-11 ``ConfirmationRuns``' witness replay (on BM-11's run thread)."""
        with self._locations.run_scope(_run_key(ctx), bundle.witness.subject.environment_id):
            return self.service.replay(bundle, against, ctx, **kwargs)

    def end_audit(self, audit_id: str) -> Any:
        return self.service.end_audit(audit_id)

    def backend_name(self) -> str:
        name: str = self.service.backend_name()
        return name

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__") or name in ("service", "_locations"):
            raise AttributeError(name)
        return getattr(self.service, name)


__all__ = ["RunScopedConfirmer"]
