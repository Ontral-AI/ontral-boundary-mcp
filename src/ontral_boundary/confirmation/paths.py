"""Container path identity: one spelling per location, the one the kernel resolves (correction 4, P0).

Every container path BM-11 compares, contains, prefixes or matches goes through :func:`kernel_path`
on both sides, or is refused when its spelling is not canonical (:func:`is_canonical`). That covers
spec clauses (``isolation.persistence`` allowed paths, ``isolation.shared_state``), recipe and
witness steps (marker, write, delete and hidden-read paths), the fresh-marker and clean-marker
paths, preflight, the hidden-read copy-out and the replay checks. So two spellings of one location
never compare unequal, and two locations never compare equal.

``posixpath.normpath`` keeps a leading ``//`` (POSIX leaves it implementation-defined), while the
Linux kernel resolves ``//data/x`` to ``/data/x``. A comparison on ``normpath`` alone therefore judged
a marker written into a declared shared directory "outside every declared shared path" (BM-11 c3's
BLOCKING finding). :func:`kernel_path` is ``contracts.paths.clean_path`` and :func:`within` uses
``contracts.paths.within`` (OCR-BM11-11: BM-00 moved BM-10's functions into the contracts with BM-10's
semantics pinned), so BM-10's marker placement and BM-11's confirmation can never disagree about what a
path denotes:

* ``//x``, ``///x``, ``/./x`` and ``/x/`` denote ``/x``; ``/x//y`` denotes ``/x/y``;
* a path with a ``..`` component (``/x/../y``) is refused (``None``): whether it denotes ``/y``
  depends on whether ``/x`` is a link, which no string check can know;
* relative paths, control characters, backslashes and paths over 1024 characters are refused.

A refused path is never "outside" or "inside" anything: callers fail closed (UNSUPPORTED before any
run, or an outcome that cannot be evaluated), never VIOLATED.
"""

from __future__ import annotations

from ontral_boundary.contracts.paths import clean_path
from ontral_boundary.contracts.paths import within as _contract_within


def kernel_path(path: str | None) -> str | None:
    """The canonical absolute spelling of the location ``path`` denotes, or ``None`` when it is unusable.

    Exactly ``contracts.paths.clean_path`` (kernel resolution of ``/``, ``//``, ``.`` and trailing
    slashes; ``..`` refused).
    """
    if path is None:
        return None
    return clean_path(path)


def is_canonical(path: str | None) -> bool:
    """True when ``path`` is usable and already spelled as :func:`kernel_path` spells it."""
    return path is not None and kernel_path(path) == path


def within(path: str, base: str) -> bool | None:
    """Whether location ``path`` equals location ``base`` or lies below it, component-wise.

    Both sides are canonicalised with :func:`kernel_path`. ``None`` when either is unusable: the
    caller must fail closed and never read that as "outside".
    """
    p, b = kernel_path(path), kernel_path(base)
    if p is None or b is None:
        return None
    return _contract_within(p, b)
