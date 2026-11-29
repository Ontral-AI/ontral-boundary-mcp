"""``boundary doctor``: the support report (no secrets) and ``--prepare`` image pulls.

The report lists Python and SDK versions, the docker CLI and engine (or why it is unavailable),
compose, the configured runtime, store health (BM-02 ``Store.doctor``), the store key's presence,
providers (configured name and the *name* of the environment variable holding the key, plus
whether it is set; never the value), the backend pins (BM-05 probe and canary, OCR-BM05-14),
installed plugins (entry points listed by name, never imported) and ignored configuration.

``--prepare [IMAGES_TOML]`` pulls the digest-pinned images an ``IMAGES.toml`` lists (default: the
Reservation Lab's) plus the configured probe and canary pins, through BM-05's validated docker
executable and sanitized environment, so ``boundary audit --offline`` can run from local images.
Only ``name@sha256:<64 hex>`` references are pulled. It is the only command that uses the network
(registry pulls the user asked for); ``--offline`` audits never pull.

``--rekey`` creates a new store key only when none exists (BM-02 ``Store.open(rekey=True)``).
"""

from __future__ import annotations

import argparse
import importlib.metadata
import os
import platform
import re
import tomllib
from pathlib import Path
from typing import Any, Final

from ontral_boundary import __version__

PINNED: Final = re.compile(r"^[a-z0-9][a-z0-9._/:-]{0,254}@sha256:[0-9a-f]{64}$")
DEFAULT_IMAGES: Final = ("examples/reservation-lab/IMAGES.toml", "examples/reservation-lab-repaired/IMAGES.toml")
PULL_TIMEOUT_S: Final = 1800.0
MAX_IMAGES_BYTES: Final = 256 * 1024


def _version(dist: str) -> str | None:
    try:
        return importlib.metadata.version(dist)
    except importlib.metadata.PackageNotFoundError:
        return None


def _plugins() -> dict[str, list[str]]:
    groups = ("ontral_boundary.adapters", "ontral_boundary.model_providers", "ontral_boundary.transports")
    found: dict[str, list[str]] = {}
    for group in groups:
        found[group] = sorted({ep.name for ep in importlib.metadata.entry_points(group=group)})
    return found


def _backend_report(composition: Any) -> dict[str, Any]:
    backend = composition.engine.backend
    try:
        report = backend.capability_report()
    except Exception as exc:  # noqa: BLE001 - doctor reports, it never fails for one probe
        return {"available": False, "reason": f"capability probe failed ({type(exc).__name__})"}
    caps = report.capabilities
    return {
        "available": caps.available,
        "reason": caps.reason or ("; ".join(report.reasons) if report.reasons else None),
        "name": caps.name,
        "version": caps.version,
        "compose": caps.compose,
        "compose_version": report.compose_version,
        "rootless": caps.rootless,
        "runtime": caps.runtime,
        "probe_in_netns": report.probe_in_netns,
        "code": str(report.code),
    }


def _providers(config: Any) -> list[dict[str, Any]]:
    user = config.user
    out: list[dict[str, Any]] = []
    providers = (user.providers or {}) if user is not None else {}
    enabled = config.authority.model_provider
    for name, entry in sorted(providers.items()):
        variable = entry.api_key_env
        out.append(
            {
                "name": name,
                "enabled_for_model_audit": name == enabled,
                "api_key_env": variable,
                "api_key_present": bool(variable and os.environ.get(variable)),
                "base_url_configured": entry.base_url is not None,
            }
        )
    return out


def build_report(composition: Any) -> dict[str, Any]:
    """The doctor report as JSON-ready data (paths masked by BM-02's ``DoctorReport.to_json``)."""
    from ontral_boundary.store.mac import FileKeyProvider  # noqa: PLC0415

    config = composition.config
    with composition.engine.sessions.open() as store:
        store_report = store.doctor(verify_objects=True)
    key_path = FileKeyProvider(composition.config_dir).location()
    pins = config.pins
    user = config.user
    evidence = user.evidence if user is not None else None
    return {
        "boundary_version": __version__,
        "python": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}",
        "mcp_sdk": _version("mcp"),
        "docker": _backend_report(composition),
        "execution_runtime": user.execution.runtime if user is not None and user.execution is not None else None,
        "build_network": config.authority.build_network,
        "store": {"healthy": store_report.healthy, **store_report.to_json()},
        "store_key_present": key_path.exists(),
        "config_present": user is not None,
        "approval_channels": [c.value for c in config.authority.approval_channels],
        "model_audit_enabled": config.authority.model_audit_enabled,
        "providers": _providers(config),
        "signing_key_configured": bool(evidence and evidence.signing_key),
        "trusted_keys": len(evidence.trusted_keys) if evidence else 0,
        "backend_pins": {
            "probe_image": pins.probe.image if pins.probe else None,
            "probe_provenance": pins.probe.provenance if pins.probe else None,
            "canary_image": pins.canary.image if pins.canary else None,
            "canary_port": pins.canary.port if pins.canary else None,
            "note": None if pins.probe else "no probe pin: reachability checks are UNSUPPORTED (backend.toml [probe])",
        },
        "plugins": _plugins(),
        "warnings": list(config.warnings),
    }


def images_to_prepare(files: list[str], config: Any) -> tuple[list[str], list[str]]:
    """Pinned image references from ``files`` and the configured pins; and the refused entries."""
    refs: list[str] = []
    refused: list[str] = []
    for name in files:
        path = Path(name)
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_IMAGES_BYTES:
                refused.append(f"{name}: not a regular file of at most 256 KiB")
                continue
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            refused.append(f"{name}: not valid UTF-8 TOML")
            continue
        for entry in data.get("images", []) if isinstance(data.get("images"), list) else []:
            ref = entry.get("ref") if isinstance(entry, dict) else None
            if isinstance(ref, str) and PINNED.fullmatch(ref):
                refs.append(ref)
            else:
                refused.append(f"{name}: an image is not pinned by digest")
    refs.extend(pin.image for pin in (config.pins.probe, config.pins.canary) if pin is not None)
    return list(dict.fromkeys(refs)), refused


def prepare(composition: Any, files: list[str], out: Any) -> tuple[bool, list[dict[str, Any]]]:
    """Pull every pinned image through BM-05's validated docker CLI; True when all succeeded."""
    from ontral_boundary.execution.docker_cli import DockerCli, resolve_docker, sanitized_environment  # noqa: PLC0415

    refs, refused = images_to_prepare(files, composition.config)
    results: list[dict[str, Any]] = [{"ref": r, "result": "refused"} for r in refused]
    backend_config = composition.backend_config
    resolution = resolve_docker(None, search_path=os.environ.get("PATH", ""))
    if resolution.executable is None or backend_config is None:
        return False, [*results, *({"ref": r, "result": "docker unavailable"} for r in refs)]
    environment = sanitized_environment(
        os.environ, docker_config_dir=backend_config.docker_config_dir, executable=resolution.executable
    )
    cli = DockerCli(resolution.executable, environment, cwd=backend_config.work_dir)
    ok = not refused
    for ref in refs:
        out.note(f"pulling {ref}")
        result = cli.run(("pull", ref), timeout_s=PULL_TIMEOUT_S)
        success = getattr(result, "exit_code", 1) == 0
        ok = ok and success
        results.append({"ref": ref, "result": "pulled" if success else f"failed (exit {result.exit_code})"})
    return ok, results


def run_doctor(args: argparse.Namespace, out: Any) -> int:
    """``boundary doctor`` (exit 0 for a report; 2 for a failed ``--prepare`` or ``--rekey``)."""
    from .main import EXIT_OK, EXIT_USAGE, Session  # noqa: PLC0415

    if args.rekey:
        from ontral_boundary.app.config import resolve_config_dir  # noqa: PLC0415
        from ontral_boundary.store.layout import resolve_state_dir  # noqa: PLC0415
        from ontral_boundary.store.mac import FileKeyProvider  # noqa: PLC0415
        from ontral_boundary.store.store import Store  # noqa: PLC0415

        roots = list(args.root or ["."])
        state = resolve_state_dir(args.state_dir, roots[0])
        Store.open(
            state,
            FileKeyProvider(resolve_config_dir(args.config_dir)),
            approved_roots=[Path(os.path.abspath(r)) for r in roots],
            rekey=True,
        ).close()
        out.note("a new store key was created")
    session = Session(args)
    try:
        report = build_report(session.composition)
        code = EXIT_OK
        if args.prepare is not None:
            files = [f for f in args.prepare if f] or [f for f in DEFAULT_IMAGES if Path(f).exists()]
            ok, pulled = prepare(session.composition, files, out)
            report["prepare"] = pulled
            code = EXIT_OK if ok else EXIT_USAGE
        if out.as_json:
            out.emit(report)
        else:
            render = out.renderer()
            for key, value in report.items():
                render.line(f"{key}: {value}")
        return code
    finally:
        session.close()


__all__ = ["build_report", "images_to_prepare", "prepare", "run_doctor"]
