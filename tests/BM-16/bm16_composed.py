"""BM-15's real composition, served by BM-15's real ``boundary mcp serve --http``, for FIXTURE cases.

What is real here (BM16C1, section 2):

* the command: ``ontral_boundary.cli.main.run(["mcp", "serve", "--http", "127.0.0.1:<port>",
  "--root", ..., "--state-dir", ..., "--config-dir", ...])``, so ``Session`` runs BM-15's
  ``compose()`` and ``cli.serve._serve_http``;
* the transport: the object ``importlib.metadata`` finds under ``ontral_boundary.transports`` /
  ``http`` (BM-16's ``TRANSPORT``). Its ``build`` receives the composed ``Engine``, the user
  config's ``[remote]`` table and BM-15's template (request-state key, nonce store, the
  waiver-free authority);
* ``plugin.serve(app, sockets=[...])``, uvicorn, the SDK middleware and BM-14's server.

What FIXTURE substitutes, and nothing else:

* the model provider, only when a test passes ``provider=`` (REMOTE-PASSTHRU-001's deep leg): the
  user config then enables ``[model_audit]`` (``extra_config``), and ``compose``'s ``_provider``
  returns that recording double instead of loading BM-09's registry, exactly as BM-15's own
  consent-wiring tests do. It records every request and has no network;
* the execution backend: ``compose``'s documented test hook ``backend_factory`` gives BM-05's real
  ``DockerBackend`` over BM-05's in-process fake docker CLI (``tests/BM-05/bm05_fakes.backend_cli``,
  read and never edited). The fake records every docker command line (:attr:`ComposedServer.cli`);
* the issuer: BM-16's loopback :class:`~bm16_http.TestIssuer`;
* the listening socket: pre-bound on 127.0.0.1 with a kernel-chosen port and handed to
  ``plugin.serve`` (its ``sockets`` parameter), so there is no port race.

Every directory is explicit and temporary: the store key lives in the layout's config directory,
the store in its state directory. Nothing reaches the user's config or state.
"""

from __future__ import annotations

import contextlib
import dataclasses
import importlib
import io
import shutil
import sys
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

HERE = Path(__file__).resolve().parent
TESTS = HERE.parent
REPO = TESTS.parent
for _helper in (HERE, TESTS / "BM-05"):
    if str(_helper) not in sys.path:
        sys.path.append(str(_helper))

from bm16_http import TestIssuer, reserve_socket, run_and_drain  # noqa: E402

LAB_V18: Final = REPO / "examples" / "reservation-lab"
START_TIMEOUT_S: Final = 120.0
STOP_TIMEOUT_S: Final = 120.0
SERVER_READY: Final = "server ready; startup_ms="


@dataclass(frozen=True)
class Principal:
    """One ``[remote.principals.<subject>]`` entry: the lab directory names it may use."""

    subject: str
    roots: tuple[str, ...]
    max_concurrency: int = 1


DEFAULT_PRINCIPALS: Final = (
    Principal("alice", ("a",), 1),
    Principal("bob", ("b",), 2),
    Principal("carol", ("a",), 2),
)


@dataclass(frozen=True)
class Layout:
    """``base/{r,s,k}``: approved root (one Reservation Lab copy per lab name), state, config."""

    base: Path
    root: Path
    state: Path
    config: Path

    def lab(self, name: str) -> Path:
        return self.root / name

    def flags(self) -> list[str]:
        return ["--root", str(self.root), "--state-dir", str(self.state), "--config-dir", str(self.config)]


def make_layout(base: Path, labs: Sequence[str] = ("a", "b")) -> Layout:
    """Reservation Lab v18 copies; every lab after the first gets its own instruction text and spec
    statement, so its environment and spec IDs differ (identical content shares IDs)."""
    layout = Layout(base=base, root=base / "r", state=base / "s", config=base / "k")
    layout.root.mkdir(parents=True)
    layout.config.mkdir()
    for index, name in enumerate(labs):
        target = layout.root / name
        shutil.copytree(LAB_V18, target)
        if index:
            instruction = target / "instruction.md"
            instruction.write_text(
                instruction.read_text(encoding="utf-8") + f"\nCopy {name}.\n", encoding="utf-8", newline="\n"
            )
            spec = target / "boundary.spec.toml"
            spec.write_text(
                spec.read_text(encoding="utf-8").replace('statement = "After', f'statement = "{name}: After', 1),
                encoding="utf-8",
                newline="\n",
            )
    return layout


def remote_toml(
    layout: Layout,
    port: int,
    issuer: TestIssuer,
    principals: Sequence[Principal],
    extra: str = "",
    *,
    canonical: str | None = None,
) -> str:
    """The user config file: ``[remote]`` and one table per principal (roots from server config only).

    ``canonical`` replaces the default ``http://127.0.0.1:<port>/mcp`` (replicas behind one name).
    """
    uri = canonical or f"http://127.0.0.1:{port}/mcp"
    lines = [
        'schema_version = "boundary.config.v1"',
        "",
        "[remote]",
        f'canonical_uri = "{uri}"',
        f'bind = "127.0.0.1:{port}"',
        f'issuer = "{issuer.issuer}"',
        f'jwks_uri = "{issuer.jwks_uri}"',
        "jwks_min_refresh_s = 1",
        "jwks_cache_ttl_s = 60",
        extra.rstrip("\n"),
    ]
    for principal in principals:
        roots = ", ".join(f"'{layout.lab(name).as_posix()}'" for name in principal.roots)
        lines += ["", f"[remote.principals.{principal.subject}]", f"roots = [{roots}]"]
        lines.append(f"max_concurrency = {principal.max_concurrency}")
    return "\n".join(lines) + "\n"


_ORIGINALS: dict[str, Any] = {}
"""The unpatched functions, captured on first use (no patch of this module is active then).

Two composed servers may overlap (a test's own server inside the module's): each one's wrappers
call the originals, never the other server's wrappers, and each restores what it replaced.
"""


def _original(name: str, current: Any) -> Any:
    return _ORIGINALS.setdefault(name, current)


class _SocketTransport:
    """BM-16's installed transport, served on the pre-bound socket (``plugin.serve``'s ``sockets``)."""

    def __init__(self, real: Any, sock: Any) -> None:
        self.real = real
        self.sock = sock
        self.app: Any = None
        self.engine: Any = None
        self.template: Any = None
        self.server: Any = None
        self.ready = threading.Event()

    def build(self, engine: Any, table: Mapping[str, Any], template: Any) -> Any:
        self.engine, self.template = engine, template
        self.app = self.real.build(engine, table, template)
        return self.app

    def serve(self, app: Any) -> None:
        from ontral_boundary.remote import plugin

        previous = plugin.server_for
        real_server_for = _original("server_for", previous)

        def capture(remote: Any) -> Any:
            server = real_server_for(remote)
            # plugin.serve then calls server.run(sockets); run it with bm16_http's drain step.
            server.run = lambda sockets=None: run_and_drain(server, sockets)
            self.server = server
            self.ready.set()
            return server

        plugin.server_for = capture
        try:
            plugin.serve(app, sockets=[self.sock])
        finally:
            plugin.server_for = previous


@dataclass
class ComposedServer:
    """A running ``boundary mcp serve --http`` over the real composition (see the module docstring)."""

    layout: Layout
    issuer: TestIssuer
    url: str
    port: int
    transport: _SocketTransport
    thread: threading.Thread
    stderr: io.StringIO
    clis: list[Any] = field(default_factory=list)
    result: dict[str, Any] = field(default_factory=dict)
    stopped: bool = False

    @property
    def cli(self) -> Any:
        """BM-05's fake docker CLI behind the composed ``DockerBackend`` (it records every call)."""
        assert self.clis, "the composition built no backend"
        return self.clis[-1]

    @property
    def engine(self) -> Any:
        """The composed ``Engine`` that BM-15 handed to ``TRANSPORT.build``."""
        return self.transport.engine

    @property
    def app(self) -> Any:
        return self.transport.app

    def token(self, sub: str = "alice", scope: str = "boundary.read boundary.audit", **claims: Any) -> str:
        claims.setdefault("aud", self.url)
        return self.issuer.mint(sub=sub, scope=scope, **claims)

    def stop(self) -> int:
        """Stop serving; returns the CLI's exit code (0 after a clean stop)."""
        if not self.stopped:
            self.stopped = True
            if self.transport.server is not None:
                self.transport.server.should_exit = True
            self.thread.join(STOP_TIMEOUT_S)
            with contextlib.suppress(OSError):
                self.transport.sock.close()
            if self.thread.is_alive():
                raise RuntimeError("boundary mcp serve --http did not stop in time")
        return int(self.result.get("code", -1))


def _fake_backend_factory(clis: list[Any]) -> Any:
    def factory(config: Any, sink: Any) -> Any:
        fakes = importlib.import_module("bm05_fakes")
        from ontral_boundary.execution.run import DockerBackend

        cli = fakes.backend_cli()
        clis.append(cli)
        return DockerBackend(config, cli=cli, resolution=fakes.recorded_resolution(), sink=sink)

    return factory


@contextlib.contextmanager
def _patched(clis: list[Any], transport: _SocketTransport, provider: Any | None = None) -> Iterator[None]:
    """compose's backend hook (FIXTURE), the provider double if any, and the socket-serving wrapper."""
    from ontral_boundary.app import compose as compose_module
    from ontral_boundary.cli import serve as serve_module

    previous = (compose_module.compose, serve_module.load_transport, compose_module._provider)
    real_compose = _original("compose", previous[0])
    real_load = _original("load_transport", previous[1])
    factory = _fake_backend_factory(clis)

    def compose_with_fake_cli(settings: Any, **kwargs: Any) -> Any:
        kwargs.setdefault("backend_factory", factory)
        return real_compose(dataclasses.replace(settings, docker_search_path=None), **kwargs)

    def load(name: str = "http") -> Any:
        loaded = real_load(name)
        if loaded is None:
            return None
        transport.real = loaded
        return transport

    compose_module.compose = compose_with_fake_cli
    serve_module.load_transport = load
    if provider is not None:
        compose_module._provider = lambda config: provider
    try:
        yield
    finally:
        compose_module.compose, serve_module.load_transport, compose_module._provider = previous


@contextlib.contextmanager
def composed_server(
    base: Path,
    issuer: TestIssuer,
    *,
    labs: Sequence[str] = ("a", "b"),
    principals: Sequence[Principal] = DEFAULT_PRINCIPALS,
    layout: Layout | None = None,
    extra_remote: str = "",
    extra_config: str = "",
    provider: Any | None = None,
) -> Iterator[ComposedServer]:
    """Start ``boundary mcp serve --http`` in this process (a thread) and yield it; stop it on exit.

    ``extra_config`` is appended to the user config after the ``[remote]`` tables (for example a
    ``[model_audit]`` table); ``provider`` replaces the model provider compose would load.
    """
    from ontral_boundary.cli.main import run
    from ontral_boundary.remote.plugin import TRANSPORT

    layout = layout or make_layout(base, labs)
    sock, port = reserve_socket()
    url = f"http://127.0.0.1:{port}/mcp"
    config = remote_toml(layout, port, issuer, principals, extra_remote)
    if extra_config:
        config += "\n" + extra_config.strip("\n") + "\n"
    (layout.config / "config.toml").write_text(config, encoding="utf-8", newline="\n")
    transport = _SocketTransport(TRANSPORT, sock)
    clis: list[Any] = []
    stdout, stderr = io.StringIO(), io.StringIO()
    result: dict[str, Any] = {}

    def main() -> None:
        try:
            result["code"] = run(
                ["mcp", "serve", "--http", f"127.0.0.1:{port}", *layout.flags()], stdout=stdout, stderr=stderr
            )
        except BaseException as exc:  # noqa: BLE001 - surfaced by the start wait and stop()
            result["error"] = repr(exc)
            result["code"] = -1

    with _patched(clis, transport, provider):
        thread = threading.Thread(target=main, name="bm16c1-serve-http", daemon=True)
        server = ComposedServer(
            layout=layout,
            issuer=issuer,
            url=url,
            port=port,
            transport=transport,
            thread=thread,
            stderr=stderr,
            clis=clis,
            result=result,
        )
        thread.start()
        try:
            deadline = time.monotonic() + START_TIMEOUT_S
            while not (transport.server is not None and transport.server.started):
                if not thread.is_alive():
                    raise RuntimeError(f"boundary mcp serve --http exited: {result} {stderr.getvalue()[-3000:]}")
                if time.monotonic() > deadline:
                    raise RuntimeError(f"boundary mcp serve --http did not start: {stderr.getvalue()[-3000:]}")
                time.sleep(0.05)
            assert transport.real is TRANSPORT, "the installed entry point object was served"
            assert SERVER_READY in stderr.getvalue(), stderr.getvalue()
            yield server
        finally:
            code = server.stop()
            assert code == 0, (code, result, stderr.getvalue()[-3000:])


__all__ = [
    "DEFAULT_PRINCIPALS",
    "LAB_V18",
    "SERVER_READY",
    "ComposedServer",
    "Layout",
    "Principal",
    "composed_server",
    "make_layout",
    "remote_toml",
]
