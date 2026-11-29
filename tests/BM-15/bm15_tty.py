"""The terminal conversation of ``boundary spec approve`` (CLI-APPROVE-001), shared by the real pty test and a stand-in.

:func:`converse` reads the prompt, types the answer, and reads **the outcome line** ("Approved: …" or
"Declined: …") **before** it waits for the child. The order matters on macOS: a pseudo-terminal's
unread output is discarded once the last slave descriptor closes. The child prints its outcome and
exits at once, so a reader that stops at the echoed answer and then waits loses the outcome. That
was run D1's failure on every macOS job; Linux keeps the output. Every read has a generous bound
(``timeout_s``), never needed on a correct run.

:class:`ExitDiscardsTerminal` is an in-process stand-in with macOS's behaviour: its child echoes the
answer, prints the outcome and exits right after printing, and whatever was not read by the time the
reader waits for it is gone. It lets the ordering be tested on every OS, Windows included.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

PROMPT_END = b"anything else declines: "
OUTCOMES = (b"Approved: ", b"Declined: ")


@dataclass
class Terminal:
    """``read(timeout) -> chunk`` (``b""`` at end of file, ``None`` when nothing arrived), ``write``, ``wait``."""

    read: Callable[[float], bytes | None]
    write: Callable[[bytes], None]
    wait: Callable[[float], int]


def read_until(term: Terminal, done: Callable[[bytes], bool], timeout_s: float) -> bytes:
    """Read until ``done(data)`` holds, the terminal reaches end of file, or ``timeout_s`` passes."""
    data = b""
    deadline = time.monotonic() + timeout_s
    while not done(data):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        chunk = term.read(min(0.5, remaining))
        if chunk is None:
            continue
        if not chunk:
            break
        data += chunk
    return data


def outcome_seen(data: bytes) -> bool:
    """True once an outcome marker and the end of its line have arrived."""
    for marker in OUTCOMES:
        at = data.find(marker)
        if at >= 0 and b"\n" in data[at:]:
            return True
    return False


def converse(term: Terminal, answer: Callable[[bytes], bytes], timeout_s: float = 120.0) -> tuple[int, bytes]:
    """Prompt, answer, outcome line, then the exit code; returns ``(exit code, everything read)``."""
    shown = read_until(term, lambda data: PROMPT_END in data, timeout_s)
    term.write(answer(shown))
    rest = read_until(term, outcome_seen, timeout_s)  # before wait(): macOS drops unread output at exit
    code = term.wait(timeout_s)
    return code, shown + rest


class ExitDiscardsTerminal:
    """A stand-in child on a macOS-like terminal: it prints, exits right after, and unread output is gone.

    The child shows ``prompt``. When the answer is typed, it echoes it, prints ``outcome(answer)``
    and exits. Its exit is observed when the reader waits for it, and from then on nothing is
    readable: the output the reader had not read yet is discarded, as macOS does when the last
    slave descriptor closes.
    """

    def __init__(self, prompt: bytes, outcome: Callable[[bytes], bytes]) -> None:
        self._pending = [prompt]
        self._outcome = outcome
        self._exited = False
        self.discarded = b""

    def read(self, timeout_s: float) -> bytes | None:
        if self._exited:
            return b""
        if self._pending:
            return self._pending.pop(0)
        time.sleep(min(timeout_s, 0.01))
        return None

    def write(self, data: bytes) -> None:
        self._pending += [data.replace(b"\n", b"\r\n"), self._outcome(data)]

    def wait(self, timeout_s: float) -> int:
        self._exited = True
        self.discarded = b"".join(self._pending)
        self._pending.clear()
        return 0

    def terminal(self) -> Terminal:
        return Terminal(read=self.read, write=self.write, wait=self.wait)


__all__ = ["OUTCOMES", "PROMPT_END", "ExitDiscardsTerminal", "Terminal", "converse", "outcome_seen", "read_until"]
