"""R5-1: BM-05's own compose loader is bounded before construction, and every construction failure is typed.

PyYAML's resolvers are never changed: ``22:22`` is still the sexagesimal int 1342. The bound
applies only to scalars the loader itself would construct as a YAML 1.1 sexagesimal int or float
with more than 16 colon groups (construction cost grows quadratically with the groups). Timing
is measured as CPU time in a pinned, untraced ``-I`` child (the repository's timing convention).
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml
from bm05_children import FAKE_DOCKER, child_python
from bm05_fakes import backend_cli, recorded_resolution

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.enums import ReceiptStatus, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import BuildSpec, PlannedPhase, RunContext, RunOptions, RunPlan
from ontral_boundary.contracts.records import ResourceLimits
from ontral_boundary.execution import compose_override
from ontral_boundary.execution.compose_override import analyse, load_compose
from ontral_boundary.execution.config import BackendConfig
from ontral_boundary.execution.lifecycle import RunState
from ontral_boundary.execution.run import DockerBackend

COMPOSE = "environment/docker-compose.yaml"
BODY = "services:\n  main:\n    image: alpine:3.20\n"
MEASURE = FAKE_DOCKER.parent / "measure_compose.py"
AUDIT = "aud_01JCDE3FGHJKMNPQRSTVWXYZ01"
LIMITS = ResourceLimits(memory_mb=256, pids=64, timeout_s=60)


def _root(tmp_path: Path, text: str) -> Path:
    env = tmp_path / "snapshot" / "environment"
    env.mkdir(parents=True, exist_ok=True)
    (env / "docker-compose.yaml").write_text(text, encoding="utf-8", newline="\n")
    return tmp_path / "snapshot"


def _error(call: Any) -> BoundaryError:
    with pytest.raises(BoundaryError) as caught:
        call()
    return caught.value


def _never_construct(monkeypatch: pytest.MonkeyPatch) -> None:
    def construct(*_: Any, **__: Any) -> Any:
        raise AssertionError("the document was constructed; the pre-construction bound did not hold")

    monkeypatch.setattr(yaml, "load", construct)


def _groups(count: int, tail: str = "") -> str:
    return "1" + ":1" * (count - 1) + tail


# --------------------------------------------------------------------------------------------
# Typed construction failures
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("extra", "kind"),
    [
        ("x-ts: 2024-13-45\n", "ValueError"),  # month out of range
        ("x-big: 1" + "0" * 4300 + "\n", "ValueError"),  # past the int string-conversion limit
    ],
)
def test_values_that_cannot_be_constructed_are_a_typed_error(tmp_path: Path, extra: str, kind: str) -> None:
    error = _error(lambda: analyse(_root(tmp_path, BODY + extra), COMPOSE, ("main",)))
    assert type(error) is BoundaryError
    assert error.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    assert "cannot be constructed" in error.detail
    assert kind in error.detail
    assert "2024-13-45" not in error.detail, "content is never echoed"


def test_construction_overflow_and_recursion_are_typed_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _root(tmp_path, BODY)
    for failure in (OverflowError("x"), RecursionError("x")):

        def construct(*_: Any, exc: BaseException = failure, **__: Any) -> Any:
            raise exc

        monkeypatch.setattr(yaml, "load", construct)
        error = _error(lambda: load_compose(root, COMPOSE))
        assert error.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
        assert type(failure).__name__ in error.detail


# --------------------------------------------------------------------------------------------
# The sexagesimal bound (before construction, with the loader's own resolvers)
# --------------------------------------------------------------------------------------------
def test_the_bound_is_sixteen_groups_and_realistic_values_keep_their_reading(tmp_path: Path) -> None:
    assert getattr(compose_override, "MAX_SEXAGESIMAL_GROUPS", None) == 16
    at_bound = f"x-s: {_groups(16)}\nx-f: {_groups(16, '.5')}\nx-p: 22:22\nx-t: 12:00:00\nx-q: '8080:80'\n"
    _, document = load_compose(_root(tmp_path, BODY + at_bound), COMPOSE)
    assert isinstance(document["x-s"], int)
    assert isinstance(document["x-f"], float)
    assert document["x-p"] == 1342, "PyYAML's YAML 1.1 reading of 22:22 is unchanged"
    assert document["x-t"] == 43200
    assert document["x-q"] == "8080:80"


@pytest.mark.parametrize(
    "scalar",
    [
        _groups(17),
        _groups(17, ".5"),
        "-" + _groups(17),
        "+" + _groups(40),
        "!!int " + _groups(17),
        "!!float " + _groups(17, ".25"),
        "1_000" + ":1" * 16,
        "! " + _groups(17),  # the non-specific tag: PyYAML resolves it through the implicit resolvers (R5-5)
        '! "' + _groups(17) + '"',  # ... even when the scalar is quoted
    ],
)
def test_more_than_sixteen_groups_are_refused_before_construction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scalar: str
) -> None:
    root = _root(tmp_path, BODY + f"x-s: {scalar}\n")
    _never_construct(monkeypatch)
    error = _error(lambda: load_compose(root, COMPOSE))
    assert error.code is ErrorCode.INPUT_TOO_LARGE
    assert "sexagesimal" in error.detail
    assert scalar not in error.detail


@pytest.mark.parametrize(
    "scalar",
    [f"'{_groups(17)}'", f'"{_groups(40)}"', f"!!str {_groups(17)}", "a" + ":1" * 20, _groups(17, "x")],
)
def test_colon_strings_that_are_not_numbers_are_left_alone(tmp_path: Path, scalar: str) -> None:
    _, document = load_compose(_root(tmp_path, BODY + f"x-s: {scalar}\n"), COMPOSE)
    assert isinstance(document["x-s"], str)


# --------------------------------------------------------------------------------------------
# Size, depth, aliases and documents (before construction)
# --------------------------------------------------------------------------------------------
BOMB_LINES = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"] + [
    f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}, *a{i - 1}, *a{i - 1}, *a{i - 1}]" for i in range(1, 12)
]


@pytest.mark.parametrize(
    ("text", "code", "fragment"),
    [
        ("x-bomb:\n" + "\n".join("  " + line for line in BOMB_LINES) + "\n" + BODY, ErrorCode.INPUT_TOO_LARGE, "nodes"),
        ("x-d: " + "[" * 40 + "]" * 40 + "\n" + BODY, ErrorCode.INPUT_TOO_LARGE, "deeper"),
        ("x-l: [" + "1, " * 60_000 + "]\n" + BODY, ErrorCode.INPUT_TOO_LARGE, "nodes"),
        ("x-a: &a 1\nx-b: [" + "*a, " * 1_001 + "]\n" + BODY, ErrorCode.INPUT_TOO_LARGE, "aliases"),
        ("x-u: *nowhere\n" + BODY, ErrorCode.UNSUPPORTED_ENVIRONMENT, "undefined anchor"),
        (BODY + "---\n" + BODY, ErrorCode.UNSUPPORTED_ENVIRONMENT, "more than one YAML document"),
        ("x-s: [unclosed\n" + BODY, ErrorCode.UNSUPPORTED_ENVIRONMENT, "not valid YAML"),
    ],
)
def test_the_document_is_bounded_before_anything_is_constructed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str, code: ErrorCode, fragment: str
) -> None:
    root = _root(tmp_path, text)
    _never_construct(monkeypatch)
    error = _error(lambda: load_compose(root, COMPOSE))
    assert error.code is code
    assert fragment in error.detail


def _nested(levels: int) -> str:
    """A document whose deepest node is ``levels`` collections down (the root mapping is level 1)."""
    inner = levels - 1
    return "x-d: " + "[" * inner + "]" * inner + "\n" + BODY


def test_the_nesting_bound_is_exactly_thirty_two_levels(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """N-5a: the documented bound itself, at the edge (32 accepted, 33 refused before construction)."""
    assert getattr(compose_override, "MAX_DEPTH", None) == 32
    analyse(_root(tmp_path / "at-bound", _nested(32)), COMPOSE, ("main",))
    over = _root(tmp_path / "over", _nested(33))
    _never_construct(monkeypatch)
    error = _error(lambda: load_compose(over, COMPOSE))
    assert error.code is ErrorCode.INPUT_TOO_LARGE
    assert "deeper than 32" in error.detail


# --------------------------------------------------------------------------------------------
# Through the backend (R's reproducer shape) and the worst case at 1 MiB
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Snap:
    path: Path
    environment_id: str = "env_0123456789abcdef"


@pytest.mark.parametrize("extra", ["x-ts: 2024-13-45\n", "x-big: 1" + "0" * 4300 + "\n", f"x-s: {_groups(100_000)}\n"])
def test_a_bad_compose_value_fails_the_run_typed_and_never_reports_done(tmp_path: Path, extra: str) -> None:
    root = _root(tmp_path, "services:\n  main:\n    image: alpine:3.20\n  db:\n    image: postgres:16\n" + extra)
    plan = RunPlan(
        kind=RunKind.REFERENCE,
        services=("main", "db"),
        build=BuildSpec(context="environment", compose_file=COMPOSE),
        phases=(PlannedPhase(name="agent", service="main", argv=("true",), timeout_s=30),),
        resources=LIMITS,
        network_mode="internal",
    )
    cli = backend_cli()
    backend = DockerBackend(
        BackendConfig(work_dir=tmp_path / "work", owner="bnd-test"), cli=cli, resolution=recorded_resolution()
    )
    ctx = RunContext(audit_id=AUDIT, run_id="run_r5_1", cancel=CancelToken())
    outcome = backend.execute(plan, Snap(root), RunOptions(limits=LIMITS, network="internal"), ctx)

    assert outcome.state is RunState.FAILED
    assert outcome.receipt.status is ReceiptStatus.FAILED
    assert backend.outcome("run_r5_1").state is RunState.FAILED
    assert any("UNSUPPORTED_ENVIRONMENT" in n or "INPUT_TOO_LARGE" in n for n in outcome.notes)
    assert not any(c[:1] == ("compose",) and "--file" in c for c in cli.commands()), "nothing was built or started"
    assert [p.exit_code for p in outcome.receipt.phases] == [None], "the planned phase is recorded as not executed"


def test_the_worst_case_at_one_mebibyte_is_refused_well_under_a_second(tmp_path: Path) -> None:
    """A single sexagesimal scalar just under 1 MiB (524,260 groups) costs about 60 s to construct unbounded."""
    completed = subprocess.run(
        [*child_python("-I"), str(MEASURE), str(tmp_path), "single", "524260"],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr[-2000:]
    record = json.loads(completed.stdout.strip().splitlines()[-1])
    assert record["traced"] is False
    assert record["bytes"] > 1_000_000
    assert record["outcome"].startswith("INPUT_TOO_LARGE"), record
    assert "sexagesimal" in record["outcome"], "refused by the group bound, not by the file size"
    assert record["cpu_s"] < 1.0, record
