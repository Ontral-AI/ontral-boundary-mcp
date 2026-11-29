"""``boundary mcp serve`` and ``ontral-boundary-mcp``: the same engine behind BM-14's server.

* ``--stdio`` (the default): ``build_server(engine, ServerSettings(...))`` and BM-14's
  ``serve_stdio``. Protocol messages only on stdout; logs go to stderr. This path never loads the
  transport entry point and never imports ``ontral_boundary.remote``.
* ``--http [HOST:PORT]`` (hidden: not in ``--help`` until REMOTE_MODE_READY; OCR-BM16-4): the
  object registered under the entry-point group ``ontral_boundary.transports`` with the name
  ``http`` (BM-16's ``TRANSPORT``) is loaded, and only then. The stdio ``ServerSettings`` is the
  template, plus a request-state key and nonce store shared by every replica on the same state
  directory (:mod:`ontral_boundary.app.request_state`). Then ``TRANSPORT.build(engine,
  user_config.remote, template)`` and ``TRANSPORT.serve(app)``. ``[remote]`` comes only from the
  user config file (CONFIG-AUTHORITY-001); ``HOST:PORT``, when given, replaces its ``bind``.

Failures exit non-zero with exactly one line on stderr and an ERROR entry in the local log
(``cli.main.log_locally``), never a traceback: a missing or unloadable plugin is exit 2 ("remote
mode is not installed in this version"); a missing ``[remote]`` table or one the plugin refuses is
exit 2.

Remote principals never inherit the operator's deep-mode consent waiver: the remote template's
authority always has ``model_consent = "per_audit"``, and BM-08 starts a remote deep audit only on
the requesting principal's own consent, recorded through BM-14's MRTR form (BM15C8).

When stdin closes (the host exited) or the HTTP server stops, serving ends and every audit this
server process started and that is still running is cancelled (CANCELLED, partial evidence kept);
then the process exits. Startup time (compose plus server build) is reported on stderr as
``startup_ms``.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import logging
import time
from typing import Any, Final

REMOTE_MISSING: Final = "remote mode is not installed in this version"
REMOTE_UNCONFIGURED: Final = "remote mode needs a [remote] table in the user config file"
TRANSPORT_GROUP: Final = "ontral_boundary.transports"
_LOG: Final = logging.getLogger("ontral_boundary.cli.serve")


def _transport(name: str) -> Any | None:
    for entry in importlib.metadata.entry_points(group=TRANSPORT_GROUP):
        if entry.name == name:
            return entry
    return None


def load_transport(name: str = "http") -> Any | None:
    """The loaded transport object, or ``None`` when it is not installed or does not load.

    An object without callable ``build`` and ``serve`` counts as not installed (fail closed).
    """
    entry = _transport(name)
    if entry is None:
        return None
    from .main import log_locally  # noqa: PLC0415

    try:
        loaded = entry.load()
    except Exception as exc:  # noqa: BLE001 - an unloadable plugin is "not installed", never a traceback
        log_locally(_LOG.name, f"transport {name} did not load: {type(exc).__name__}")
        return None
    if not callable(getattr(loaded, "build", None)) or not callable(getattr(loaded, "serve", None)):
        log_locally(_LOG.name, f"transport {name} has no build/serve interface")
        return None
    return loaded


def _refuse(out: Any, message: str) -> int:
    from .main import EXIT_USAGE, log_locally  # noqa: PLC0415

    log_locally(_LOG.name, f"boundary mcp serve --http refused to start: {message}")
    out.note(f"error: {message}")
    return EXIT_USAGE


def _remote_table(composition: Any, bind: str) -> dict[str, Any] | None:
    raw = composition.config.remote
    if raw is None:
        return None
    table = dict(raw)
    if bind:
        table["bind"] = bind
    return table


def serve(args: argparse.Namespace, out: Any) -> int:
    """Serve MCP; returns the exit code (0 after a clean stop, 2 when remote mode cannot start)."""
    from .main import EXIT_OK, Session  # noqa: PLC0415

    transport = None
    if args.http is not None:
        transport = load_transport("http")
        if transport is None:
            return _refuse(out, REMOTE_MISSING)
    started = time.monotonic()
    from ontral_boundary.contracts.enums import Surface  # noqa: PLC0415
    from ontral_boundary.mcp_server import build_server, serve_stdio  # noqa: PLC0415

    session = Session(args)
    composition = session.composition
    settings = server_settings(composition)
    try:
        if transport is not None:
            code = _serve_http(transport, session, settings, str(args.http), out, started)
            if code != EXIT_OK:
                return code
        else:
            server = build_server(session.engine, settings)
            _ready(out, composition, started)
            import anyio  # noqa: PLC0415

            anyio.run(serve_stdio, server)
    finally:
        _shutdown(session, out, Surface.MCP, per_owner=transport is not None)
    return EXIT_OK


def server_settings(composition: Any) -> Any:
    """BM-14's ``ServerSettings`` for the composed engine (the stdio settings; the ``--http`` template's base).

    ``clock`` is the engine's own (OCR-BM00-6, BM-14's item 3): BM-14 dates a consent decision with
    it right after the engine issued the request, and ``record_deep_consent`` requires the decision
    to lie inside that request's lifetime, so both sides read one clock.
    """
    from ontral_boundary.mcp_server import ServerSettings  # noqa: PLC0415

    return ServerSettings(
        roots=composition.scope,
        authority=composition.config.authority,
        principal=composition.principal,
        clock=composition.engine.clock,
    )


def _ready(out: Any, composition: Any, started: float) -> None:
    startup_ms = int((time.monotonic() - started) * 1000)
    out.note(f"ontral-boundary {composition.principal.kind} server ready; startup_ms={startup_ms}")


def _serve_http(transport: Any, session: Any, template: Any, bind: str, out: Any, started: float) -> int:  # noqa: PLR0917
    """Build and serve the remote app (see the module docstring); returns 0 or the refusal's exit code."""
    import dataclasses  # noqa: PLC0415

    from ontral_boundary.app.request_state import StateNonceStore, request_state_key  # noqa: PLC0415
    from ontral_boundary.contracts.errors import BoundaryError  # noqa: PLC0415

    composition = session.composition
    table = _remote_table(composition, bind)
    if table is None:
        return _refuse(out, f"{REMOTE_UNCONFIGURED} ({composition.config.config_path})")
    shared = dataclasses.replace(
        template,
        authority=remote_authority(template.authority),
        request_state_key=request_state_key(composition.config_dir, composition.state_dir),
        nonce_store=StateNonceStore(composition.state_dir),
    )
    try:
        app = transport.build(session.engine, table, shared)
    except (ValueError, TypeError, BoundaryError) as exc:  # RemoteConfigError is a ValueError
        return _refuse(out, f"invalid [remote] configuration: {_reason(exc)}")
    _ready(out, composition, started)
    try:
        transport.serve(app)
    except ValueError as exc:  # the plugin's startup refusal rules (TLS files, bind)
        return _refuse(out, f"remote mode refused to start: {_reason(exc)}")
    except OSError as exc:
        return _refuse(out, f"remote mode could not listen: {type(exc).__name__}")
    return 0


def remote_authority(authority: Any) -> Any:
    """The base authority for remote principals: the operator's, minus any deep-mode consent waiver.

    BM-16 derives each principal's authority from this template, so ``require_consent = "waived"``
    in the operator's user config never reaches a remote caller (invariant: remote deep mode needs
    the requesting principal's own consent).
    """
    return authority.model_copy(update={"model_consent": "per_audit"})


def _reason(exc: BaseException) -> str:
    from ontral_boundary.contracts.redaction import mask_credentials  # noqa: PLC0415

    text = getattr(exc, "message", None) or str(exc) or type(exc).__name__
    return mask_credentials(str(text)[:400]).text


def _shutdown(session: Any, out: Any, surface: Any, *, per_owner: bool = False) -> None:
    """Cancel and settle the audits this process started, then close the session.

    ``per_owner`` (HTTP): each audit is cancelled under the context it was started with (its remote
    principal), through ``Engine.shutdown_owned``; stdio's audits all belong to the OS user.
    """
    from ontral_boundary.app.signals import settle_terminal  # noqa: PLC0415

    if per_owner:
        for audit_id in session.engine.shutdown_owned("the remote MCP server is stopping"):
            out.note(f"warning: {audit_id} was not terminal at shutdown; the next startup's recovery ends it")
        session.close()
        return
    composition = session.composition
    ctx = composition.context(surface)
    owned = session.engine.owned_running(ctx)
    for audit_id in owned:
        try:
            session.engine.cancel(audit_id, "the MCP host closed the connection", ctx)
        except Exception:  # noqa: BLE001 - shutdown cancels what it can; recovery sweeps the rest
            out.note(f"warning: could not cancel {audit_id} at shutdown")
    for audit_id in settle_terminal(session.engine, owned, ctx):
        out.note(f"warning: {audit_id} was not terminal at shutdown; the next startup's recovery ends it")
    session.close()


__all__ = ["REMOTE_MISSING", "REMOTE_UNCONFIGURED", "TRANSPORT_GROUP", "load_transport", "remote_authority", "serve"]
