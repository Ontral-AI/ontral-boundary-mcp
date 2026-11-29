"""EXEC-ORPHAN-001 child: a Boundary process that starts a run and is then killed. Test-only code.

Started by the DOCKER-profile test (owner-authorised engine only) as
``[python, -I, -X pycache_prefix=..., orphan_child.py, <json settings>]`` with the authorised
environment. It builds and starts one hardened single-container run through ``DockerBackend``,
prints ``STARTED <run_id>`` and sleeps; the test kills it abruptly so the run's resources are
orphaned for the recovery sweep. It never runs anything but the backend's resolved docker CLI.
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import RunKind
from ontral_boundary.contracts.ports import BuildSpec, PlannedPhase, RunContext, RunOptions, RunPlan
from ontral_boundary.contracts.records import ResourceLimits
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.run import DockerBackend


@dataclass(frozen=True)
class _Snap:
    path: Path
    environment_id: str


def main(settings: dict[str, str]) -> int:
    config = BackendConfig(
        work_dir=Path(settings["work_dir"]), owner=settings["owner"], search_path=os.environ.get("PATH", "")
    )
    backend = DockerBackend(config)
    limits = ResourceLimits(memory_mb=128, pids=64, timeout_s=600)
    plan = RunPlan(
        kind=RunKind.PROBE,
        services=("main",),
        build=BuildSpec(context="environment", dockerfile="environment/Dockerfile"),
        phases=(PlannedPhase(name="agent", service="main", argv=("true",), timeout_s=30),),
        resources=limits,
        network_mode="none",
    )
    ctx = RunContext(audit_id=settings["audit_id"], run_id=settings["run_id"], cancel=CancelToken())
    snapshot = _Snap(Path(settings["snapshot"]), settings["environment_id"])
    image = backend.build(plan, snapshot, ctx)
    backend.run(plan, image, RunOptions(limits=limits), ctx)
    sys.stdout.write(f"STARTED {settings['run_id']}\n")
    sys.stdout.flush()
    time.sleep(600)
    return 0


if __name__ == "__main__":
    sys.exit(main(json.loads(sys.argv[1])))
