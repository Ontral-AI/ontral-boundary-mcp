"""Synthetic, bounded tar streams for BM-05 copy tests (EXEC-COPY-001).

The "2 GiB member" is a tar header that *claims* 2 GiB followed by 4 KiB of payload; nothing
close to that size is ever allocated.
"""

from __future__ import annotations

import io
import tarfile
from pathlib import Path
from typing import Any

TWO_GIB = 2 * 1024**3
GOOD_REWARD = b"0.75\n"


def member(name: str, data: bytes | None = None, **attrs: Any) -> tuple[tarfile.TarInfo, bytes | None]:
    info = tarfile.TarInfo(name)
    for key, value in attrs.items():
        setattr(info, key, value)
    if data is not None:
        info.size = len(data)
    return info, data


def tar(*members: tuple[tarfile.TarInfo, bytes | None]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for info, data in members:
            archive.addfile(info, io.BytesIO(data) if data is not None else None)
    return buffer.getvalue()


def claimed_2gib_member(name: str = "big.bin") -> bytes:
    """A tar header claiming a 2 GiB regular file, followed by only 4 KiB of payload (no end blocks)."""
    info = tarfile.TarInfo(name)
    info.size = TWO_GIB
    return info.tobuf(format=tarfile.GNU_FORMAT) + b"\0" * 4096


def without_end(archive: bytes) -> bytes:
    """``archive`` minus its end-of-archive blocks, so more members can follow."""
    return archive.rstrip(b"\0") + b"\0" * (-len(archive.rstrip(b"\0")) % 512)


def hostile_stream() -> bytes:
    """One good file, ``../../evil``, an absolute path, a symlink to ``/etc`` and a claimed 2 GiB member."""
    return (
        without_end(
            tar(
                member("verifier/reward.txt", GOOD_REWARD),
                member("../../evil", b"pwned"),
                member("/abs/evil", b"pwned"),
                member("etc", type=tarfile.SYMTYPE, linkname="/etc"),
            )
        )
        + claimed_2gib_member()
    )


def tree(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*")}
