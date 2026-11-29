"""The owner-authorisation guard for BM-05 DOCKER-profile tests (used by ``conftest.py``).

``BOUNDARY_BM05_DOCKER_AUTHORIZED`` must be exactly ``1``; it is absent in Phase E (and
``nodocker_env.sh`` unsets it). The switch is checked first, so without it nothing is resolved.
With it, the docker executable must come from the backend's own resolution on this process's PATH:
absolute entries only, never the current directory, never a shell or script type.
"""

from __future__ import annotations

import os
from collections.abc import Mapping

from ontral_boundary.execution.docker_cli import resolve_docker

DOCKER_SWITCH = "BOUNDARY_BM05_DOCKER_AUTHORIZED"
NOT_AUTHORISED = "NOT_RUN: Docker execution not authorised (Phase E)"


def docker_authorisation(environ: Mapping[str, str] | None = None) -> str | None:
    """``None`` when DOCKER tests may run; otherwise their NOT_RUN reason."""
    env = os.environ if environ is None else environ
    if env.get(DOCKER_SWITCH) != "1":
        return NOT_AUTHORISED
    resolution = resolve_docker(None, search_path=env.get("PATH", ""))
    if resolution.executable is None:
        return f"NOT_RUN: authorised, but no non-shell docker executable resolved ({resolution.reason})"
    return None
