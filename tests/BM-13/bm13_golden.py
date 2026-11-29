"""Golden files of the synthetic Reservation Lab v18 packet (regenerate deliberately, never to pass a test).

``python tests/BM-13/bm13_golden.py`` rewrites ``golden/`` from :func:`bm13_lab.synthetic_inputs`
with LF bytes. The golden test compares the packet, both reports and their digests byte for byte,
so every OS must produce exactly these files.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Final

HERE: Final = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from bm13_lab import synthetic_inputs  # noqa: E402

from ontral_boundary.contracts.canonical import digest_bytes  # noqa: E402
from ontral_boundary.evidence.build import AssembledPacket, assemble  # noqa: E402
from ontral_boundary.evidence.model import BuildOptions  # noqa: E402
from ontral_boundary.evidence.render_html import render_html  # noqa: E402
from ontral_boundary.evidence.render_md import render_markdown  # noqa: E402

GOLDEN: Final = HERE / "golden"
OPTIONS: Final = BuildOptions(producer_version="0.1.0", protocol_version="2026-07-28")


def build() -> tuple[AssembledPacket, bytes, bytes]:
    """The synthetic packet and its Markdown and HTML reports (UTF-8 bytes)."""
    assembled = assemble(synthetic_inputs().inputs, OPTIONS)
    return (
        assembled,
        render_markdown(assembled.packet).encode("utf-8"),
        render_html(assembled.packet).encode("utf-8"),
    )


def summary(assembled: AssembledPacket, md: bytes, html: bytes) -> dict[str, str]:
    return {
        "packet_id": assembled.packet_id,
        "content_digest": assembled.content_digest,
        "packet_sha256": digest_bytes(assembled.packet_bytes),
        "report_md_sha256": digest_bytes(md),
        "report_html_sha256": digest_bytes(html),
    }


def write() -> None:
    assembled, md, html = build()
    GOLDEN.mkdir(exist_ok=True)
    (GOLDEN / "synthetic_v18.packet.json").write_bytes(assembled.packet_bytes)
    (GOLDEN / "synthetic_v18.report.md").write_bytes(md)
    (GOLDEN / "synthetic_v18.report.html").write_bytes(html)
    (GOLDEN / "synthetic_v18_packet.json").write_bytes(
        (json.dumps(summary(assembled, md, html), indent=2, sort_keys=True) + "\n").encode("utf-8")
    )


if __name__ == "__main__":
    write()
