"""One replica of BM-15's real ``boundary mcp serve --http`` for MCP-STATELESS-HTTP-001 on the composition.

Usage: ``python bm16_composed_replica.py <config.json>`` (started by the test, never by hand). The
config names the shared layout (``root``, ``state``, ``config``; the user config file with
``[remote]`` is already written there) and a ``ready`` file. The process runs
``ontral_boundary.cli.main.run(["mcp", "serve", "--http", "127.0.0.1:<port>", ...])`` with exactly
the FIXTURE substitutions of :mod:`bm16_composed` (BM-05's fake docker CLI behind the real
``DockerBackend``; the installed transport served on a socket this process pre-binds), and writes
``{"port": N}`` to ``ready`` once it listens. It serves until the test terminates it.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from bm16_composed import Layout, _patched, _SocketTransport  # noqa: E402
from bm16_http import reserve_socket  # noqa: E402
from bm16_replica import announce_when_started  # noqa: E402


class _Announcing(_SocketTransport):
    def __init__(self, real: object, sock: object, ready: Path, port: int) -> None:
        super().__init__(real, sock)
        self.ready_file, self.port = ready, port

    def serve(self, app: object) -> None:
        from ontral_boundary.remote import plugin

        real_server_for = plugin.server_for

        def capture(remote: object) -> object:
            server = real_server_for(remote)  # type: ignore[arg-type]
            announce_when_started(server, self.ready_file, self.port)
            return server

        plugin.server_for = capture  # type: ignore[assignment]
        try:
            plugin.serve(app, sockets=[self.sock])  # type: ignore[arg-type]
        finally:
            plugin.server_for = real_server_for


def main() -> int:
    from ontral_boundary.cli.main import run
    from ontral_boundary.remote.plugin import TRANSPORT

    config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    layout = Layout(
        base=Path(config["root"]).parent,
        root=Path(config["root"]),
        state=Path(config["state"]),
        config=Path(config["config"]),
    )
    sock, port = reserve_socket()
    transport = _Announcing(TRANSPORT, sock, Path(config["ready"]), port)
    clis: list[object] = []
    with _patched(clis, transport):
        return run(["mcp", "serve", "--http", f"127.0.0.1:{port}", *layout.flags()])


if __name__ == "__main__":
    raise SystemExit(main())
