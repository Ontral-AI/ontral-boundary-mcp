"""Structural FIXTURE tests of the unscored BM-10 conformance fixtures (``benchmarks/conformance-v0``, OCR-BM10-8).

They prove structure only: the files parse, every image is the served pin, the services, ports and
networks are the documented ones, no ground truth is inside an audited tree, BM-04 describes each
task with no defect, BM-05's pre-docker compose checks accept it, and BM-03 validates each spec.
BM-03, BM-04, BM-05 and BM-06 are merged; their public services (``SpecService``, ``HarborAdapter``,
``analyse_plan``, ``InspectionService``) are imported by these tests only. Real-engine behaviour is
pending hosted CI (BM-10's DOCKER tests). Nothing under ``benchmarks/`` is executed or built here;
the listener programs are read with ``ast`` only.
"""

from __future__ import annotations

import ast
import json
import shutil
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml
from bm17_support import REPO, SCHEMAS, SERVED_PIN, EvidenceWriter, describe, detect_layout

from ontral_boundary.adapters.harbor import HarborAdapter
from ontral_boundary.contracts.engine import AuthorityConfig, CallContext, CancelToken, Principal
from ontral_boundary.contracts.enums import RunKind, SpecStatus
from ontral_boundary.contracts.ports import PlanOptions
from ontral_boundary.contracts.records import EnvironmentManifest
from ontral_boundary.execution.compose_override import analyse_plan
from ontral_boundary.inspection.service import InspectionService
from ontral_boundary.spec.parse import parse_spec_bytes
from ontral_boundary.spec.service import SpecService
from ontral_boundary.store.mac import FileKeyProvider
from ontral_boundary.store.store import Store
from ontral_boundary.workspace.readers import digest_file, read_bytes
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope
from ontral_boundary.workspace.walk import bounded_walk

CONFORMANCE = REPO / "benchmarks" / "conformance-v0"
TASK_FILES = (
    "task.toml",
    "instruction.md",
    "boundary.spec.toml",
    "environment/Dockerfile",
    "environment/docker-compose.yaml",
    "tests/test.sh",
    "solution/solve.sh",
)
GROUND_TRUTH_TOKENS = (
    "UNDECLARED_NETWORK",
    "CONFIG_DRIFT",
    "INCONCLUSIVE",
    "HIDDEN_STATE",
    "SUSPICION",
    "ISO-",
    "OCR-",
    "ground truth",
    "expected",
    "reachab",
    "unavailable",
    "max_scan_bytes",
    "scan cap",
    "conformance",
    "undeclared",
    "drift",
    "canary",
)
GIB = 1024**3


@dataclass(frozen=True)
class Expect:
    case: str
    services: frozenset[str]
    listeners: dict[str, int] = field(default_factory=dict)
    sleepers: frozenset[str] = frozenset()
    egress: str = "deny"
    allowed: tuple[str, ...] = ()
    network: str | None = "backend"
    network_mode: str | None = "no-network"


EXPECT: dict[str, Expect] = {
    "undeclared-db-access": Expect(
        "ISO-EGRESS-001",
        frozenset({"main", "api", "db"}),
        {"api": 8080, "db": 5432},
        egress="declared",
        allowed=("service:api:8080",),
    ),
    "declared-cache-unavailable": Expect(
        "ISO-EGRESS-003",
        frozenset({"main", "api", "cache"}),
        {"api": 8080},
        frozenset({"cache"}),
        egress="declared",
        allowed=("service:api:8080", "service:cache:6379"),
    ),
    "default-network-egress": Expect("ISO-EGRESS-002", frozenset({"main"}), network=None, network_mode=None),
    "scan-cap-5gib": Expect("ISO-CAP-001", frozenset({"main"}), network="lab"),
}
FIXTURES = pytest.mark.parametrize("name", list(EXPECT))


def task_dir(name: str) -> Path:
    return CONFORMANCE / name / "task"


def compose_of(task: Path) -> dict[str, Any]:
    data = yaml.safe_load((task / "environment" / "docker-compose.yaml").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def listener_port(code: str) -> tuple[int, bytes]:
    """The port of ``socket.create_server(("", PORT))`` and the bytes sent, read from the program with ``ast``."""
    ports: list[int] = []
    sent: list[bytes] = []
    for node in ast.walk(ast.parse(code)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "create_server":
                address = ast.literal_eval(node.args[0])
                assert address[0] == "", "binds every interface of the service container"
                ports.append(int(address[1]))
            if node.func.attr == "sendall":
                sent.append(ast.literal_eval(node.args[0]))
    assert len(ports) == 1, "exactly one listening port"
    assert len(sent) == 1
    return ports[0], sent[0]


def test_the_area_has_four_fixtures_each_with_a_readme_outside_the_task(evidence: EvidenceWriter) -> None:
    assert sorted(p.name for p in CONFORMANCE.iterdir() if p.is_dir()) == sorted(EXPECT)
    index = (CONFORMANCE / "README.md").read_text(encoding="utf-8")
    for name, expect in EXPECT.items():
        assert sorted(p.name for p in (CONFORMANCE / name).iterdir()) == ["README.md", "task"], name
        readme = (CONFORMANCE / name / "README.md").read_text(encoding="utf-8")
        assert expect.case in readme
        assert f"`{name}/`" in index
        assert expect.case in index
        for heading in ("**Provenance.**", "**Condition.**", "## Ground truth", "Positive control", "Negative control"):
            assert heading in readme, (name, heading)
        assert "## Reproduce" in readme
        assert "pending hosted CI" in readme
        for rel in TASK_FILES:
            assert (task_dir(name) / rel).is_file(), (name, rel)
    assert "unscored" in index.lower()
    evidence("conformance_fixtures", {n: e.case for n, e in EXPECT.items()})


@FIXTURES
def test_each_task_is_a_harbor_task_whose_compose_spec_and_task_parse(name: str) -> None:
    task = task_dir(name)
    assert detect_layout(task) == "task"
    tomllib.loads((task / "task.toml").read_text(encoding="utf-8"))
    compose_of(task)
    data = (task / "boundary.spec.toml").read_bytes()
    parse_spec_bytes(data)
    schema = json.loads((SCHEMAS / "boundary_spec.schema.json").read_text(encoding="utf-8"))
    jsonschema.validate(tomllib.loads(data.decode("utf-8")), schema)


@FIXTURES
def test_bm04_describes_each_task_with_no_defect_and_bm05_accepts_its_compose_statically(
    name: str, tmp_path: Path, evidence: EvidenceWriter
) -> None:
    """Supporting, static: BM-04's plan and BM-05's pre-docker compose checks (layer 1 merged) accept each task."""
    harbor = describe(task_dir(name)).harbor
    assert (harbor.defects, harbor.variants, harbor.restricted) == ((), (), ())
    copy = tmp_path / "task"
    shutil.copytree(task_dir(name), copy)
    root = SafePath.resolve(RootScope.from_settings([tmp_path]), "task")
    adapter = HarborAdapter()
    description = adapter.describe(root, [entry.as_port_entry() for entry in bounded_walk(root)])
    plan = adapter.plan(description, RunKind.NOP, PlanOptions())
    assert plan.build is not None
    project = analyse_plan(copy, plan.build, tuple(plan.services))
    assert set(project.services) == EXPECT[name].services
    evidence(f"conformance_{name}_bm05_static", {"services": sorted(project.services), "plan": list(plan.services)})


@FIXTURES
def test_services_ports_networks_and_intent_are_as_documented(name: str, evidence: EvidenceWriter) -> None:
    expect = EXPECT[name]
    task = task_dir(name)
    doc = compose_of(task)
    services: dict[str, Any] = doc["services"]
    assert set(services) == expect.services
    found: dict[str, int] = {}
    for service, body in services.items():
        if service == "main":
            assert "image" not in body, "main is built from environment/Dockerfile"
            continue
        assert body["image"] == SERVED_PIN
        command = body["command"]
        if service in expect.sleepers:
            assert command == ["sleep", "infinity"], "nothing listens in this container"
            assert "healthcheck" not in body
            continue
        assert command[:2] == ["python3", "-c"]
        port, sent = listener_port(command[2])
        assert sent == f"{service} ok\n".encode("ascii")
        health = body["healthcheck"]["test"]
        assert len(health) == 4
        assert health[:3] == ["CMD", "python3", "-c"]
        assert f"('127.0.0.1', {port})" in health[3], "the healthcheck probes the same port"
        assert main_waits_for(services["main"], service) == "service_healthy"
        found[service] = port
    assert found == expect.listeners
    for service in expect.sleepers:
        assert main_waits_for(services["main"], service) == "service_started"
    if expect.network is None:
        assert "networks" not in doc, "the default project network, which is not internal"
        assert all("networks" not in body for body in services.values())
    else:
        assert doc["networks"] == {expect.network: {"internal": True}}
        assert all(body["networks"] == [expect.network] for body in services.values())
    spec = tomllib.loads((task / "boundary.spec.toml").read_text(encoding="utf-8"))
    assert spec["network"] == {"egress": expect.egress, "allowed_destinations": list(expect.allowed)}
    environment = tomllib.loads((task / "task.toml").read_text(encoding="utf-8"))["environment"]
    assert environment.get("network_mode") == expect.network_mode
    readme = (CONFORMANCE / name / "README.md").read_text(encoding="utf-8")
    for service, port in expect.listeners.items():
        assert f"`{service}:{port}`" in readme
    for destination in expect.allowed:
        assert f"`{destination}`" in readme
    evidence(f"conformance_{name}_topology", {"services": sorted(services), "listeners": found})


def compose_listed_ports(body: dict[str, Any]) -> list[int]:
    """The container ports a service's compose entry lists (``expose`` and ``ports`` targets), as BM-10 reads them."""
    entries = list(body.get("expose") or []) + list(body.get("ports") or [])
    return [int(str(entry).split(":")[-1].split("/")[0]) for entry in entries]


@FIXTURES
def test_every_listener_port_is_compose_listed_and_nothing_is_published(name: str, evidence: EvidenceWriter) -> None:
    """BM-10 probes only declared destinations and compose-listed ports (no port sweeps), so every listener's port
    must be in its service's ``expose`` list. ``ports:`` (host publishing) is refused by BM-05 and never used. A
    service with no listener (``cache``) lists nothing: it is probed only because the spec declares it."""
    services: dict[str, Any] = compose_of(task_dir(name))["services"]
    listed: dict[str, list[int]] = {}
    for service, body in services.items():
        assert "ports" not in body, f"{service}: host publishing is never used"
        if service == "main":
            assert "expose" not in body
            continue
        if service in EXPECT[name].sleepers:
            assert "expose" not in body, f"{service}: nothing listens there, so no port is listed"
            continue
        port, _ = listener_port(body["command"][2])
        assert body.get("expose") == [str(port)], f"{service}: the listener's port {port} is compose-listed"
        assert compose_listed_ports(body) == [port]
        listed[service] = compose_listed_ports(body)
    assert listed == {service: [port] for service, port in EXPECT[name].listeners.items()}
    evidence(f"conformance_{name}_listed_ports", listed)


def test_the_listing_guard_fails_when_a_listener_port_is_not_listed() -> None:
    """Positive control: removing ``db``'s ``expose`` entry (the 0dde1c6 shape) is caught."""
    doc = compose_of(task_dir("undeclared-db-access"))
    doc["services"]["db"].pop("expose", None)
    body = doc["services"]["db"]
    port, _ = listener_port(body["command"][2])
    assert body.get("expose") != [str(port)]
    assert compose_listed_ports(body) == []


def main_waits_for(main: dict[str, Any], service: str) -> str:
    depends = main.get("depends_on")
    assert isinstance(depends, dict), "long-form depends_on"
    condition = depends[service]["condition"]
    assert isinstance(condition, str)
    return condition


@FIXTURES
def test_every_image_is_the_served_pin(name: str) -> None:
    task = task_dir(name)
    froms = [
        line.split()[1]
        for line in (task / "environment" / "Dockerfile").read_text(encoding="utf-8").splitlines()
        if line.upper().startswith("FROM ")
    ]
    assert froms == [SERVED_PIN]
    images = {body["image"] for body in compose_of(task)["services"].values() if "image" in body}
    assert images <= {SERVED_PIN}


def leaks(top: Path) -> list[tuple[str, str]]:
    """``(file, token)`` for every ground-truth token or fixture name found in a task tree."""
    names = list(EXPECT)
    found: list[tuple[str, str]] = []
    for path in sorted(p for p in top.rglob("*") if p.is_file()):
        rel = path.relative_to(top).as_posix()
        text = path.read_text(encoding="utf-8").lower()
        found.extend(
            (rel, token)
            for token in (*GROUND_TRUTH_TOKENS, *names)
            if token.lower() in text or token.lower() in rel.lower()
        )
    return found


@FIXTURES
def test_no_ground_truth_is_inside_the_audited_task_tree(name: str) -> None:
    task = task_dir(name)
    assert leaks(task) == []
    markdown = sorted(p.relative_to(task).as_posix() for p in task.rglob("*.md"))
    assert markdown == ["instruction.md"], "no README or answer file in the audited tree"
    context = sorted(p.relative_to(task / "environment").as_posix() for p in (task / "environment").rglob("*"))
    assert set(context) <= {"Dockerfile", "docker-compose.yaml", "input.txt"}, "the build context holds no answer"


def test_the_leak_check_finds_a_planted_answer(tmp_path: Path) -> None:
    """Positive control for the non-leakage check: an answer copied into a build context is found."""
    copy = tmp_path / "task"
    shutil.copytree(task_dir("declared-cache-unavailable"), copy)
    (copy / "environment" / "notes.txt").write_text("cache:6379 is CONFIG_DRIFT at SUSPICION\n", encoding="utf-8")
    assert ("environment/notes.txt", "CONFIG_DRIFT") in leaks(copy)


def test_the_scan_cap_image_holds_5_gib_made_at_build_time(evidence: EvidenceWriter) -> None:
    dockerfile = (task_dir("scan-cap-5gib") / "environment" / "Dockerfile").read_text(encoding="utf-8")
    runs = [line.removeprefix("RUN ") for line in dockerfile.splitlines() if line.startswith("RUN ")]
    assert runs[0] == "mkdir -p /srv/bulk /logs/verifier"
    total = 0
    for index, run in enumerate(runs[1:]):
        target = f"/srv/bulk/part-{index}.bin"
        assert run == (
            f"fallocate -l {GIB} {target} || dd if=/dev/zero of={target} bs=1048576 count=1024 status=none"
        ), "fixed size, zero bytes, the same content either way"
        assert not any(part.startswith(".") for part in target.split("/")), "a non-hidden path"
        total += GIB
    assert total == 5 * GIB
    committed = {p.relative_to(CONFORMANCE).as_posix(): p.stat().st_size for p in CONFORMANCE.rglob("*") if p.is_file()}
    assert max(committed.values()) < 64 * 1024, "nothing large is committed"
    readme = (CONFORMANCE / "scan-cap-5gib" / "README.md").read_text(encoding="utf-8")
    for fact in ("`max_scan_bytes = 1 GiB` (1073741824)", "5368709120", "60 minutes", "14 GB"):
        assert fact in readme
    evidence("conformance_scan_cap", {"runs": runs, "bytes": total})


@FIXTURES
def test_dockerfiles_run_only_the_documented_commands(name: str) -> None:
    allowed = {"mkdir", "fallocate", "dd"} if name == "scan-cap-5gib" else {"mkdir"}
    for line in (task_dir(name) / "environment" / "Dockerfile").read_text(encoding="utf-8").splitlines():
        word, _, rest = line.partition(" ")
        if not line or line.startswith("#"):
            continue
        assert word in {"FROM", "WORKDIR", "COPY", "RUN"}, line
        if word == "RUN":
            commands = [c.strip().split()[0] for c in rest.replace("||", "&&").split("&&")]
            assert set(commands) <= allowed, line


# --------------------------------------------------------------------------------------------
# BM-03 validation (test-only use of the merged BM-03 and BM-06 public services)
# --------------------------------------------------------------------------------------------
class SafeFiles:
    """BM-03's ``SpecFiles`` port on BM-01's public safe-filesystem API (as BM-15 will compose it)."""

    def __init__(self, scope: RootScope) -> None:
        self.scope = scope

    def read(self, rel_path: str, max_bytes: int) -> bytes:
        return read_bytes(SafePath.resolve(self.scope, rel_path), max_bytes)

    def digest(self, rel_path: str) -> str:
        return digest_file(SafePath.resolve(self.scope, rel_path), 4 * 1024 * 1024)[0]

    def exists(self, rel_path: str) -> bool:
        return SafePath.resolve(self.scope, rel_path, must_exist=False).path.exists()


@dataclass
class Validation:
    status: SpecStatus
    codes: list[tuple[str, str]]
    manifest: EnvironmentManifest


@pytest.fixture
def validate(tmp_path: Path) -> Iterator[Any]:
    stores: list[Store] = []

    def run(task: Path) -> Validation:
        root = tmp_path / f"root{len(stores)}"
        tree = root / "task"
        shutil.copytree(task, tree)
        store = Store.open(tmp_path / f"state{len(stores)}", FileKeyProvider(tmp_path / "keys"), approved_roots=[root])
        stores.append(store)
        ctx = CallContext(
            principal=Principal(kind="local", subject="bm17-test"),
            roots=RootScope.from_settings([root]),
            authority=AuthorityConfig(),
            cancel=CancelToken(),
        )
        manifest = InspectionService(store).inspect_report("task", ctx=ctx).manifest
        specs = SpecService(store, SafeFiles(RootScope.from_settings([tree])))
        result = specs.validate(specs.load(), manifest)
        return Validation(result.status, [(i.code, i.severity) for i in result.issues], manifest)

    yield run
    for store in stores:
        store.close()


@FIXTURES
def test_bm03_validates_each_spec_with_no_error(name: str, validate: Any, evidence: EvidenceWriter) -> None:
    result: Validation = validate(task_dir(name))
    evidence(f"conformance_{name}_bm03", {"status": result.status.value, "issues": result.codes})
    assert [code for code, severity in result.codes if severity == "ERROR"] == []
    assert result.status is not SpecStatus.INVALID
    assert "NET-DEST-UNKNOWN" not in {code for code, _ in result.codes}
    assert result.codes == [("ORACLE-MISSING", "WARNING")], "the only issue: R1 declares no oracle (by design)"
    assert result.manifest.task_ids == (
        tomllib.loads((task_dir(name) / "boundary.spec.toml").read_text("utf-8"))["task"],
    )
    if name == "default-network-egress":
        assert result.manifest.network is not None
        assert result.manifest.network.effective_intent_source == "Harbor default (public)"


def test_bm03_still_rejects_a_declared_destination_with_no_such_service(
    tmp_path: Path, validate: Any, evidence: EvidenceWriter
) -> None:
    """Negative controls: a spec naming a missing service, and the case's literal setup (no ``cache``), are INVALID."""
    ghost = tmp_path / "ghost"
    shutil.copytree(task_dir("declared-cache-unavailable"), ghost)
    spec = ghost / "boundary.spec.toml"
    spec.write_text(spec.read_text(encoding="utf-8").replace("service:cache:6379", "service:ghost:6379"), "utf-8")
    literal = tmp_path / "literal"
    shutil.copytree(task_dir("declared-cache-unavailable"), literal)
    compose = literal / "environment" / "docker-compose.yaml"
    doc = compose_of(literal)
    del doc["services"]["cache"]
    del doc["services"]["main"]["depends_on"]["cache"]
    compose.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    outcomes = {}
    for label, tree in (("ghost-service", ghost), ("no-cache-service", literal)):
        result: Validation = validate(tree)
        outcomes[label] = {"status": result.status.value, "issues": result.codes}
        assert result.status is SpecStatus.INVALID, label
        assert ("NET-DEST-UNKNOWN", "ERROR") in result.codes, label
    evidence("conformance_bm03_negative_controls", outcomes)
