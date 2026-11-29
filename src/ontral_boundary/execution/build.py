"""Image builds from verified snapshots only, with labels, a build network policy and no invented digests.

* **Context.** The build context and Dockerfile are paths *inside the BM-01 snapshot*
  (``Snapshot.path``), resolved and contained before use; the live environment tree is never a
  build context and nothing is bind-mounted.
* **Labels.** Every image carries ``ontral.boundary.audit``/``run``/``owner``.
* **Offline** (``ctx.offline`` or ``build_network = "deny"``): ``--network none`` for every ``RUN``
  instruction. The pack's ``--pull=never`` is **not** passed (a recorded deviation, OCR-BM05-6):
  ``never`` is a ``docker run``/``create`` pull policy, ``docker build --pull`` is understood to be a
  boolean, and neither could be checked against the CLI reference in Phase E (no network, and the
  docker binary is never executed), so no pull syntax is guessed. Instead, before building, every
  base image named by a literal ``FROM`` must already be local (``docker image inspect``). A
  dynamic ``FROM`` (``$ARG``) or a missing image makes the build UNSUPPORTED with ``offline build
  requires local images``, and so does any offline build failure. **There is never a retry with
  network.** "An offline build never pulls" is on the must-prove-on-engine list in
  ``docs/modules/BM-05.md``.
* **Digest.** The image ID comes only from ``--iidfile``, written by docker itself, and must be
  ``sha256:<64 hex>``; without it the build failed and no digest is ever made up.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

from .plan import IMAGE_ID_RE, label_args

OFFLINE_REASON: Final = "offline build requires local images"
MAX_DOCKERFILE_BYTES: Final = 1024 * 1024
_FROM_RE: Final = re.compile(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*$", re.IGNORECASE)
IMAGE_REF_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")


def _inside(root: Path, path: Path) -> bool:
    try:
        Path(os.path.realpath(path)).relative_to(os.path.realpath(root))
    except ValueError:
        return False
    return True


@dataclass(frozen=True, slots=True)
class BuildInputs:
    """The resolved, contained build context and Dockerfile inside one snapshot."""

    context: Path
    dockerfile: Path | None


def build_inputs(snapshot_root: Path, context: str, dockerfile: str | None) -> BuildInputs:
    """Resolve ``context`` and ``dockerfile`` inside ``snapshot_root``.

    Both are relative POSIX paths from the snapshot root (BM-00 ``BuildSpec``, as BM-04 plans
    them: ``environment`` and ``environment/Dockerfile``).

    SCOPE_VIOLATION when either resolves outside the snapshot; INVALID_ARGUMENT when the context is
    not a directory or the Dockerfile not a regular file.
    """
    root = Path(os.path.realpath(snapshot_root))
    ctx = root.joinpath(*context.split("/"))
    if not _inside(root, ctx):
        raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "the build context resolves outside the snapshot")
    if not ctx.is_dir():
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the build context is not a directory in the snapshot")
    file: Path | None = None
    if dockerfile is not None:
        file = root.joinpath(*dockerfile.split("/"))
        if not _inside(root, file):
            raise BoundaryError(ErrorCode.SCOPE_VIOLATION, "the Dockerfile resolves outside the snapshot")
        if not file.is_file() or file.is_symlink():
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the Dockerfile is not a regular file in the snapshot")
    return BuildInputs(Path(os.path.realpath(ctx)), Path(os.path.realpath(file)) if file else None)


def base_images(text: str) -> tuple[str, ...] | None:
    """The external base images a Dockerfile's literal ``FROM`` lines name; ``None`` if not static.

    Stage aliases and ``scratch`` are not images. A ``FROM`` with ``$`` (an ``ARG``) or an
    implausible reference makes the answer unknown (``None``), never a guess.
    """
    joined = re.sub(r"\\\r?\n", " ", text)
    stages: set[str] = set()
    refs: list[str] = []
    for raw in joined.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _FROM_RE.match(line)
        if match is None:
            if line.upper().startswith("FROM"):
                return None
            continue
        ref, alias = match.group(1), match.group(2)
        if "$" in ref or not IMAGE_REF_RE.fullmatch(ref):
            return None
        if ref.casefold() not in stages and ref.casefold() != "scratch":
            refs.append(ref)
        if alias:
            stages.add(alias.casefold())
    return tuple(dict.fromkeys(refs))


def read_dockerfile(inputs: BuildInputs) -> str | None:
    """The Dockerfile text (bounded); ``None`` when it cannot be read within the bound."""
    path = inputs.dockerfile or inputs.context / "Dockerfile"
    try:
        if not path.is_file() or path.stat().st_size > MAX_DOCKERFILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def build_argv(
    *, inputs: BuildInputs, labels: Mapping[str, str], iidfile: Path, offline: bool, no_cache: bool = False
) -> list[str]:
    """``docker build`` with labels, the image-ID file, ``--no-cache`` when set (harness fidelity: no layer
    of an earlier build is reused) and, offline, ``--network none``."""
    argv = ["build", "--iidfile", str(iidfile), *label_args(labels)]
    if no_cache:
        argv.append("--no-cache")
    if offline:
        argv += ["--network", "none"]
    if inputs.dockerfile is not None:
        argv += ["--file", str(inputs.dockerfile)]
    return [*argv, str(inputs.context)]


def inspect_argv(ref: str) -> list[str]:
    """``docker image inspect`` of a base image reference (validated; never an option)."""
    if not IMAGE_REF_RE.fullmatch(ref):
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "invalid image reference")
    return ["image", "inspect", "--format", "{{.Id}}", ref]


def read_image_id(iidfile: Path) -> str | None:
    """The image ID docker wrote to ``iidfile``; ``None`` unless it is exactly ``sha256:<64 hex>``."""
    try:
        text = iidfile.read_text(encoding="ascii", errors="strict").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return text if IMAGE_ID_RE.fullmatch(text) else None
