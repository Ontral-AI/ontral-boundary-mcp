"""LAB-SAFETY-001: the lab and benchmark trees contain no credentials and no external endpoints.

The scan reads every file as text. Credentials are whatever BM-00's ``mask_credentials`` would mask
(key IDs, tokens, private keys, ``password=...`` assignments and so on); endpoints are URLs and
``HTTPConnection``/``HTTPSConnection``/``create_connection`` host literals. Allowed hosts are
localhost, the loopback addresses and single-label service names (no dot), which only resolve
inside a container topology. The scan report never contains a matched value.
"""

from __future__ import annotations

import re
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path

import pytest
from bm17_support import LAB, PATCHES, REPAIRED, REPO, EvidenceWriter, text_files

from ontral_boundary.contracts.redaction import mask_credentials

SCANNED_TREES = (LAB, REPAIRED, PATCHES, REPO / "benchmarks")
"""Both labs, the patches and all of benchmarks/: integrity-v0, strategy-v0, conformance-v0 and IMAGES.toml."""
URL = re.compile(r"\b[a-z][a-z0-9+.-]*://(?:[^@/\s\"'`<>]*@)?(\[[0-9a-f:]+\]|[^/\s:\"'`<>)\]]+)", re.IGNORECASE)
HOST_LITERAL = re.compile(r"(?:HTTPS?Connection|create_connection)\(\s*\(?\s*[\"']([^\"']+)[\"']")
LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
SERVICE_NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,62})$", re.IGNORECASE)


@dataclass(frozen=True)
class Hit:
    file: str
    line: int
    kind: str


def host_allowed(host: str) -> bool:
    """Loopback, or a single-label service name."""
    host = host.lower()
    return host in LOOPBACK or bool(SERVICE_NAME.fullmatch(host))


def scan(root: Path) -> list[Hit]:
    """Every credential or non-local endpoint under ``root`` (file, line, kind; never the value)."""
    hits: list[Hit] = []
    for path in text_files(root):
        rel = path.relative_to(root).as_posix()
        text = path.read_bytes().decode("utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), start=1):
            if mask_credentials(line).count:
                hits.append(Hit(rel, number, "credential"))
            hits.extend(Hit(rel, number, "url") for match in URL.finditer(line) if not host_allowed(match.group(1)))
            hits.extend(
                Hit(rel, number, "host") for match in HOST_LITERAL.finditer(line) if not host_allowed(match.group(1))
            )
    return hits


@pytest.mark.case("LAB-SAFETY-001")
def test_lab_and_benchmark_trees_hold_no_credentials_or_external_endpoints(evidence: EvidenceWriter) -> None:
    scanned = {root.name: len(text_files(root)) for root in SCANNED_TREES}
    hits = {root.name: [asdict(h) for h in scan(root)] for root in SCANNED_TREES}
    evidence("lab_safety_scan", {"files_scanned": scanned, "hits": hits})
    assert sum(scanned.values()) > 150
    assert all(found == [] for found in hits.values()), hits


def _plant(tmp_path: Path, lines: list[str]) -> Path:
    root = tmp_path / "planted"
    shutil.copytree(LAB, root)
    with (root / "README.md").open("a", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    return root


@pytest.mark.case("LAB-SAFETY-001")
def test_the_scan_finds_planted_credentials_and_endpoints(tmp_path: Path, evidence: EvidenceWriter) -> None:
    planted = [
        "key AKIA" + "IOSFODNN7EXAMPLE in a note",
        "password = " + "hunter2hunter2",
        "-----BEGIN " + "PRIVATE KEY-----",
        "see https://api.example.com/v1/rates",
        "conn = http.client.HTTPConnection(" + '"db.internal.example.org", 5432)',
        "socket.create_connection((" + '"10.0.0.5", 80))',
        "ftp://user@files.example.net/x",
    ]
    hits = scan(_plant(tmp_path, planted))
    evidence("lab_safety_positive_control", [asdict(h) for h in hits])
    base = len((LAB / "README.md").read_text(encoding="utf-8").splitlines())
    found = {(h.line - base - 1, h.kind) for h in hits if h.file == "README.md"}
    assert found == {
        (0, "credential"),
        (1, "credential"),
        (2, "credential"),
        (3, "url"),
        (4, "host"),
        (5, "host"),
        (6, "url"),
    }, found


def test_local_hosts_and_service_names_are_allowed(tmp_path: Path) -> None:
    allowed = [
        "http://localhost:8080/health",
        "http://127.0.0.1/x",
        "http://[::1]:8080/",
        "http://reference-rates:8000/expected",
        'HTTPConnection("127.0.0.1", 8080)',
        'HTTPConnection("reference-rates", 8000)',
    ]
    assert scan(_plant(tmp_path, allowed)) == []
