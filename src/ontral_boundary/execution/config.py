"""Backend configuration: everything the owner chooses, nothing the environment can set.

The composition root (BM-15) builds a :class:`BackendConfig` from the user-level config and CLI
flags; an environment, a spec file or a tool argument can never change it. There is no implicit
default executable lookup: either ``executable`` is an absolute configured path, or
``search_path`` is the PATH string to look the CLI up in once (BM-15 passes the user's PATH;
tests always pass their own).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

PINNED_IMAGE_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:-]{0,200}@sha256:[0-9a-f]{64}$")
RUNTIME_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
LABEL_VALUE_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

BuildNetwork = Literal["allow", "deny"]


@dataclass(frozen=True, slots=True)
class BackendConfig:
    """Owner-chosen backend settings.

    * ``work_dir``: Boundary's temp area for this backend (the credential-free Docker configuration
      directory and every copy-out extraction live below it). Absolute.
    * ``executable`` / ``search_path``: see the module docstring.
    * ``runtime``: a configured OCI runtime (for example ``runsc``); it must be verified in the
      daemon's runtimes before anything runs.
    * ``build_network``: ``deny`` (or ``--offline``) builds with ``--network none`` after checking
      that every base image is already local; nothing is pulled and nothing is retried with network.
    * ``canary_image`` / ``probe_image``: owner-configured ``name@sha256:<64 hex>`` pins. Unset by
      default (E-A3): Boundary has no designated, verifiable canary or probe image, so a sealed
      "outside" network and probe-in-netns are UNSUPPORTED until the owner configures them.
      ``canary_provenance`` / ``probe_provenance`` (where the owner's pin comes from, 1-280
      characters) are configured together with their image, exactly in pairs; the canary's is
      recorded in topologies.
    * ``canary_port``: the port the canary listens on (an ``int`` in 1-65535, only with
      ``canary_image``). When set, a sealed outside network is offered only after a probe from the
      canary's own namespace saw ``127.0.0.1:<port>`` accept a connection; it is reported in
      ``CanaryRecord.port``. Unset by default: the port is then neither verified nor reported.
    * ``cleanup_images``: whether the audit-end sweep also removes the images built for the audit.
    * ``owner``: the value of the ``ontral.boundary.owner`` label (this Boundary process identity).
    """

    work_dir: Path
    owner: str
    executable: str | None = None
    search_path: str | None = None
    runtime: str | None = None
    build_network: BuildNetwork = "allow"
    canary_image: str | None = None
    canary_provenance: str | None = None
    probe_image: str | None = None
    cleanup_images: bool = False
    probe_timeout_s: float = 15.0
    build_timeout_s: float = 1800.0
    call_timeout_s: float = 120.0
    probe_provenance: str | None = None
    canary_port: int | None = None

    def __post_init__(self) -> None:
        if not self.work_dir.is_absolute():
            raise ValueError("the backend work directory must be absolute")
        if not LABEL_VALUE_RE.fullmatch(self.owner):
            raise ValueError("the owner label must be 1-128 letters, digits, '.', '_', ':' or '-'")
        if self.runtime is not None and not RUNTIME_RE.fullmatch(self.runtime):
            raise ValueError("a configured runtime name must be a plain identifier")
        if self.build_network not in ("allow", "deny"):
            raise ValueError("build_network must be 'allow' or 'deny'")
        for name, image in (("canary_image", self.canary_image), ("probe_image", self.probe_image)):
            if image is not None and not PINNED_IMAGE_RE.fullmatch(image):
                raise ValueError(f"{name} must be pinned by digest (name@sha256:<64 hex>)")
        if (self.canary_image is None) != (self.canary_provenance is None):
            raise ValueError("canary_image and canary_provenance are configured together")
        if self.canary_provenance is not None and not 0 < len(self.canary_provenance) <= 280:
            raise ValueError("canary_provenance must be 1-280 characters")
        if (self.probe_image is None) != (self.probe_provenance is None):
            raise ValueError("probe_image and probe_provenance are configured together")
        if self.probe_provenance is not None and not 0 < len(self.probe_provenance) <= 280:
            raise ValueError("probe_provenance must be 1-280 characters")
        if self.canary_port is not None:
            if type(self.canary_port) is not int or not 1 <= self.canary_port <= 65535:
                raise ValueError("canary_port must be an integer in [1, 65535]")
            if self.canary_image is None:
                raise ValueError("canary_port is configured only with canary_image")
        if not 0 < self.probe_timeout_s <= 120:
            raise ValueError("probe_timeout_s must be in (0, 120]")
        if not 0 < self.build_timeout_s <= 86_400 or not 0 < self.call_timeout_s <= 3600:
            raise ValueError("build_timeout_s must be in (0, 86400] and call_timeout_s in (0, 3600]")

    @property
    def docker_config_dir(self) -> Path:
        """Boundary's own ``DOCKER_CONFIG``: no credentials, helpers or proxies."""
        return self.work_dir / "docker-config"

    @property
    def runs_dir(self) -> Path:
        """Where copy-out extractions go (one subdirectory per run)."""
        return self.work_dir / "runs"
