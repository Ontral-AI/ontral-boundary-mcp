"""BM-16's test servers close every socket they accept (the whole-suite "unclosed socket", item 7 of BM16C2).

``bm16_http.run_and_drain`` runs every BM-16 test server's loop. On Windows' proactor loop a
connection can be accepted after uvicorn has closed the asyncio ``Server``; the transport built for
it then cannot attach, and the accepted socket was left for the garbage collector (tracemalloc's
allocation site: ``IocpProactor.accept``). ``closing_late_accepts`` closes such a socket at once.
These tests pin both halves on the real proactor loop, under the repository's ``error`` warning
filter, so an unclosed socket here fails the test. Not bound to any case (harness hygiene).
"""

from __future__ import annotations

import asyncio
import socket
import sys
from typing import Any

import pytest
from bm16_http import close_stragglers, closing_late_accepts, reserve_socket

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows' proactor loop only")
PROACTOR: Any = getattr(asyncio, "ProactorEventLoop", None)
"""``asyncio.ProactorEventLoop`` (Windows only; ``None`` elsewhere, where these tests are skipped)."""


def _proactor() -> Any:
    factory = closing_late_accepts(PROACTOR)
    assert factory is not None
    loop = factory()
    assert isinstance(loop, PROACTOR)
    return loop


def test_a_connection_accepted_after_the_server_closed_is_closed_at_once() -> None:
    loop = _proactor()
    accepted, peer = socket.socketpair()
    try:

        async def scenario() -> Any:
            listener, _ = reserve_socket()
            server = await asyncio.get_running_loop().create_server(asyncio.Protocol, sock=listener)
            server.close()
            await server.wait_closed()
            return loop._make_socket_transport(accepted, asyncio.Protocol(), server=server)

        transport = loop.run_until_complete(scenario())
        assert transport is None, "no transport for a server that no longer serves"
        assert accepted.fileno() == -1, "the late connection's socket is closed at once"
    finally:
        peer.close()
        accepted.close()
        loop.close()


def test_a_connection_accepted_while_serving_gets_its_transport() -> None:
    loop = _proactor()
    accepted, peer = socket.socketpair()
    try:

        async def scenario() -> bool:
            listener, _ = reserve_socket()
            server = await asyncio.get_running_loop().create_server(asyncio.Protocol, sock=listener)
            try:
                transport = loop._make_socket_transport(accepted, asyncio.Protocol(), server=server)
                assert transport is not None, "a serving server's connection gets its transport"
                transport.close()
                await asyncio.sleep(0)
                await asyncio.sleep(0)
                return True
            finally:
                server.close()
                await server.wait_closed()

        assert loop.run_until_complete(scenario())
    finally:
        peer.close()
        accepted.close()
        loop.close()


def test_close_stragglers_closes_every_socket_the_loop_built_before_the_loop_ends() -> None:
    """The drain's guarantee: no transport the loop built keeps its socket past ``close_stragglers``.

    The whole-suite leak was a server transport in "closing" whose socket was still open when the
    loop ended (``close()`` called, ``connection_lost`` never run). Here one transport is in exactly
    that state (closed, no loop turn since) and one was never closed; both sockets end closed.
    """
    loop = _proactor()
    pairs = [socket.socketpair(), socket.socketpair()]
    try:

        async def scenario() -> tuple[list[bool], list[bool], list[str]]:
            listener, _ = reserve_socket()
            server = await asyncio.get_running_loop().create_server(asyncio.Protocol, sock=listener)
            try:
                closing, never_closed = (
                    loop._make_socket_transport(accepted, asyncio.Protocol(), server=server) for accepted, _ in pairs
                )
                await asyncio.sleep(0)  # both transports are connected
                closing.close()  # no loop turn after: "closing", socket still open
                before = [closing._sock is not None, never_closed._sock is not None]
                aborted = await close_stragglers(asyncio.get_running_loop())
                after = [closing._sock is None, never_closed._sock is None]
                return before, after, aborted
            finally:
                server.close()
                await server.wait_closed()

        before, after, aborted = loop.run_until_complete(scenario())
        assert before == [True, True], "both sockets open: the state that leaked"
        assert after == [True, True], "close_stragglers closed both sockets before the loop ends"
        assert len(aborted) == 2, aborted
    finally:
        for accepted, peer in pairs:
            peer.close()
            accepted.close()
        loop.close()


def test_other_loops_and_platforms_are_unchanged() -> None:
    assert closing_late_accepts(None) is None
    factory = closing_late_accepts(asyncio.SelectorEventLoop)
    assert factory is not None
    loop = factory()
    try:
        assert isinstance(loop, asyncio.SelectorEventLoop)
        assert "_make_socket_transport" not in vars(loop), "a selector loop is not wrapped"
    finally:
        loop.close()
