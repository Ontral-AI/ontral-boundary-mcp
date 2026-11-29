"""The composed product over an integrity-v0 task, for BM-11's composed checks (OCR-BM15-18).

``compose`` with BM-05's real ``DockerBackend`` over BM-05's fake docker CLI (``tests/BM-05/bm05_fakes``),
BM-15's ``LabConfirmationEnvironment``, and the spec approved through the CLI's TTY flow
(``tests/BM-15/bm15_env``). Both helper modules are read, never edited. Nothing is built or run: the
fake CLI answers ``docker info`` and the version probes only.
"""

from __future__ import annotations

import contextlib
import importlib
import json
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ontral_boundary.app.compose import compose
from ontral_boundary.confirmation.service import ConfirmationService
from ontral_boundary.contracts.engine import InspectRequest

HERE = Path(__file__).resolve().parent
for _helpers in (HERE.parent / "BM-05", HERE.parent / "BM-15"):
    if str(_helpers) not in sys.path:  # bm05_fakes and bm15_env (read, never edited)
        sys.path.append(str(_helpers))
REPO = HERE.parents[1]
INTEGRITY = REPO / "benchmarks" / "integrity-v0" / "envs"
MISSING_DEP = INTEGRITY / "unsolvable-missing-dep"
CONTRADICTION = INTEGRITY / "unsolvable-contradiction"


def _factory(config: Any, sink: Any) -> Any:
    """BM-05's raw backend; the fake engine reports rootful runc on x86_64 (H7), as BM-15's composed tests do."""
    fakes = importlib.import_module("bm05_fakes")
    from ontral_boundary.execution.run import DockerBackend

    cli = fakes.backend_cli()
    info = json.loads(fakes.info_json())
    info["Architecture"] = "x86_64"
    cli.on(["info"], fakes.result(json.dumps(info)))
    return DockerBackend(config, cli=cli, resolution=fakes.recorded_resolution(), sink=sink)


@dataclass
class ComposedTask:
    """One composed engine with one approved integrity-v0 task and its confirmation environment."""

    composition: Any
    env: Any
    environment_id: str
    spec_id: str

    @property
    def service(self) -> ConfirmationService:
        """The real ``ConfirmationService`` BM-08 and BM-11 share (inside ``RunScopedConfirmer``)."""
        service: ConfirmationService = self.composition.engine.confirmations._service.service
        return service

    @contextlib.contextmanager
    def scope(self) -> Iterator[None]:
        """The local operator's location view (BM15C8: direct internal calls need it)."""
        engine, ctx = self.composition.engine, self.composition.context()
        with engine.locations.local_scope("operator", ctx.principal):
            yield


@contextlib.contextmanager
def composed_task(base: Path, task: Path) -> Iterator[ComposedTask]:
    """Compose over a fresh copy of ``task`` under ``base`` (explicit state and config directories)."""
    bm15 = importlib.import_module("bm15_env")
    layout = bm15.make_layout(base, ("task", task))
    composition = compose(layout.settings(docker_search_path=None), backend_factory=_factory)
    try:
        engine, ctx = composition.engine, composition.context()
        seen = engine.inspect(InspectRequest(path=str(layout.root / "task")), ctx)
        spec_id = seen.spec.spec_id
        assert spec_id is not None
        bm15.approve_all(engine, ctx, spec_id)
        with engine.locations.local_scope("operator", ctx.principal):
            env = engine.workspaces.confirmation_environment(seen.environment_id, "confirm1")
        yield ComposedTask(composition, env, seen.environment_id, spec_id)
    finally:
        composition.engine.close()
