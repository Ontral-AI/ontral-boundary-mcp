"""BM-16 fixtures: a loopback issuer stand-in, the lab engine and a running remote server.

Every test runs against real HTTP on 127.0.0.1 through the installed SDK's middleware stack. The
fixtures pass explicit temporary directories for the store, its key and the environments; nothing
is written to the user's config or state directories. Signing keys are generated per test.

Each server fixture records the installed ``mcp`` version and the effective ``AuthSettings`` in
the test report (``record_property``) and in the test's transcript. Transcripts go to
``<--evidence-dir>/BM-16/<test>.json``, else ``$BM16_EVIDENCE_DIR/<test>.json``, else tmp_path.
"""

from __future__ import annotations

import contextlib
import importlib.metadata
import json
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:  # bm16_* helpers under --import-mode=importlib
    sys.path.insert(0, str(HERE))

from bm16_cases import composition_gaps, short_id  # noqa: E402
from bm16_http import TestIssuer, Transcript  # noqa: E402
from bm16_lab import Lab  # noqa: E402
from bm16_remote import Remote, evidence_path, start_remote  # noqa: E402


def _bm16_items(items: list[pytest.Item]) -> list[tuple[pytest.Item, str, list[str]]]:
    found: list[tuple[pytest.Item, str, list[str]]] = []
    for item in items:
        if item.path.parent != HERE:
            continue
        function = str(getattr(item, "originalname", item.name))
        cases = [str(marker.args[0]) for marker in item.iter_markers(name="case") if marker.args]
        found.append((item, short_id(item.path.name, function), cases))
    return found


def pytest_collection_finish(session: pytest.Session) -> None:
    """A composition-dependent case is NOT_RUN unless all its composition tests are selected (bm16_cases).

    This runs on the **final** selection. ``pytest_collection_finish`` fires after every
    ``pytest_collection_modifyitems`` implementation, wrappers included, so it sees ``session.items``
    after ``-k``, ``-m`` and ``--deselect`` and after the cache provider's late ``--lf`` deselection
    (review 3, finding 1). A skip marker added here still applies, since skips are evaluated at setup.
    """
    bm16 = _bm16_items(session.items)
    gaps = composition_gaps((test, cases) for _, test, cases in bm16)
    for item, test, _ in bm16:
        for reason in gaps.get(test, []):
            item.add_marker(pytest.mark.skip(reason=reason))


@pytest.fixture
def issuer() -> Iterator[TestIssuer]:
    stand_in = TestIssuer()
    try:
        yield stand_in
    finally:
        stand_in.stop()


@pytest.fixture
def lab(tmp_path: Path) -> Iterator[Lab]:
    instance = Lab(tmp_path / "lab")
    try:
        yield instance
    finally:
        instance.close()


@pytest.fixture
def transcript(request: pytest.FixtureRequest, tmp_path: Path, evidence_dir: Path | None) -> Transcript:
    return Transcript(evidence_path(request, tmp_path, evidence_dir))


@pytest.fixture
def remote(
    issuer: TestIssuer, lab: Lab, transcript: Transcript, record_property: Callable[[str, object], None]
) -> Iterator[Remote]:
    server = start_remote(issuer, lab, transcript)
    record_property("mcp_version", importlib.metadata.version("mcp"))
    record_property("auth_settings", json.dumps(server.app.describe()["auth_settings"], sort_keys=True))
    try:
        yield server
    finally:
        server.stop()


@pytest.fixture
def remote_factory(
    issuer: TestIssuer, lab: Lab, transcript: Transcript, record_property: Callable[[str, object], None]
) -> Iterator[Callable[..., Remote]]:
    started: list[Remote] = []

    def make(**kwargs: Any) -> Remote:
        server = start_remote(issuer, lab, transcript, **kwargs)
        record_property("mcp_version", importlib.metadata.version("mcp"))
        record_property("auth_settings", json.dumps(server.app.describe()["auth_settings"], sort_keys=True))
        started.append(server)
        return server

    try:
        yield make
    finally:
        for server in started:
            with contextlib.suppress(RuntimeError):
                server.stop()
