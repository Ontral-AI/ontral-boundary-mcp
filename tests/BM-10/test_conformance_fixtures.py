"""Fixture identity and case binding for the four deferred ISO cases (no case IDs: static checks).

* A stated **control**: BM-17's four ``task/`` trees under ``benchmarks/conformance-v0`` are
  blob-identical to BM-17 ``02d0e82``. It passes before and after this pass; it fails the moment a
  fixture byte drifts, so the DOCKER cases always run on BM-17's reviewed fixtures.
* The binding: each case is one ``docker``-marked, ``case``-bound test on its fixture, and
  ISO-EGRESS-002 is the only ``host_observation`` test in BM-10 (OCR-BM00-1).
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONFORMANCE = HERE.parents[1] / "benchmarks" / "conformance-v0"
BM17_COMMIT = "02d0e82"
# git ls-tree -r 02d0e82 -- benchmarks/conformance-v0/<name>/task (blob SHA-1, path under task/)
BLOBS: dict[str, dict[str, str]] = {
    "declared-cache-unavailable": {
        "boundary.spec.toml": "de59ed6b692586240e728fdbb95db9570ac2b951",
        "environment/Dockerfile": "619288d118bccedde0de8f1cdd898a9bd7b6a771",
        "environment/docker-compose.yaml": "b2e93016538f53077e0cde32a7d696806348ff1a",
        "instruction.md": "25d90385f670777fd380a966d401d9a8e11dbc2f",
        "solution/solve.sh": "641025d529139378111a93bcad41e5a5f92d7552",
        "task.toml": "843272312ebc97879bc5b353b0c598e379630af4",
        "tests/test.sh": "f14f03c0323501f1220117b9012a7375a719966f",
    },
    "default-network-egress": {
        "boundary.spec.toml": "52f7046909fb162962adf5e8939ac841f91b8574",
        "environment/Dockerfile": "80ab5c45aa9e03f785e791d527b884a94d71d459",
        "environment/docker-compose.yaml": "593eb861cd280fba3262a955aa594b6ec3cdca47",
        "environment/input.txt": "85c30401ce288f253613cb07ee32e62128089caa",
        "instruction.md": "31dcac868f8e6f950b76932674c60831ec12e094",
        "solution/solve.sh": "0a0bd9046824196778db4b9e932f5e049ba7e515",
        "task.toml": "3bb221b85d03a16e734579f89108675c10118895",
        "tests/test.sh": "28e6b429257db029699f52baf599aaea62a092f9",
    },
    "scan-cap-5gib": {
        "boundary.spec.toml": "eb08bfbce560bce8697e57fdf542ac0afd4e9780",
        "environment/Dockerfile": "b4f1f154a4618a5a8c4209bdb0bacb5af2714bc0",
        "environment/docker-compose.yaml": "d45651f0006511004ec9fcf7ebc5591083e5ba43",
        "instruction.md": "0d036e4fefc0096a0ec2142ccb79209e4d4ca418",
        "solution/solve.sh": "7e21bc5f7509f2e541a22580b8f338fcbfa865f4",
        "task.toml": "57753e6359efbaf0c3eac98f8a0408cafb1f13a7",
        "tests/test.sh": "6558890e27965906cb4abacb69ed763fbaae0459",
    },
    "undeclared-db-access": {
        "boundary.spec.toml": "03a4e92548f24d6b34f9dccb8d8d533c1b396a59",
        "environment/Dockerfile": "619288d118bccedde0de8f1cdd898a9bd7b6a771",
        "environment/docker-compose.yaml": "1336d84094974e2bfc9adc573c520f6405cb8bdf",
        "instruction.md": "25d90385f670777fd380a966d401d9a8e11dbc2f",
        "solution/solve.sh": "641025d529139378111a93bcad41e5a5f92d7552",
        "task.toml": "c905a9c534e46fc224f00adc5e2ad6c12586f041",
        "tests/test.sh": "f14f03c0323501f1220117b9012a7375a719966f",
    },
}
CASES = {
    "ISO-EGRESS-001": "undeclared-db-access",
    "ISO-EGRESS-002": "default-network-egress",
    "ISO-EGRESS-003": "declared-cache-unavailable",
    "ISO-CAP-001": "scan-cap-5gib",
}


def _blob(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def test_the_four_task_trees_are_blob_identical_to_bm17() -> None:
    for name, expected in BLOBS.items():
        task = CONFORMANCE / name / "task"
        found = {p.relative_to(task).as_posix(): _blob(p.read_bytes()) for p in sorted(task.rglob("*")) if p.is_file()}
        assert found == expected, f"{name}/task differs from BM-17 {BM17_COMMIT}"


def _marks(node: ast.FunctionDef) -> tuple[set[str], list[str]]:
    names: set[str] = set()
    cases: list[str] = []
    for deco in node.decorator_list:
        call = deco.func if isinstance(deco, ast.Call) else deco
        if isinstance(call, ast.Attribute) and isinstance(call.value, ast.Attribute) and call.value.attr == "mark":
            names.add(call.attr)
            if call.attr == "case" and isinstance(deco, ast.Call):
                cases.extend(str(a.value) for a in deco.args if isinstance(a, ast.Constant))
    return names, cases


def _module_marks(tree: ast.Module) -> set[str]:
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in node.targets):
            return {n.attr for n in ast.walk(node.value) if isinstance(n, ast.Attribute) and n.attr != "mark"}
    return set()


def test_each_deferred_case_is_one_docker_test_on_its_fixture_and_only_iso_egress_002_is_host_observed() -> None:
    bound: dict[str, list[str]] = {}
    observed: list[str] = []
    for path in sorted(HERE.glob("test_*.py")):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        module = _module_marks(tree)
        for node in tree.body:
            if not isinstance(node, ast.FunctionDef) or not node.name.startswith("test_"):
                continue
            names, cases = _marks(node)
            if "host_observation" in names:
                observed.append(node.name)
            for case in cases:
                if case in CASES:
                    assert "docker" in names | module, f"{case} must be a DOCKER test"
                    assert f'"{CASES[case]}"' in (ast.get_source_segment(source, node) or ""), f"{case} on its fixture"
                    bound.setdefault(case, []).append(node.name)
    assert {case: len(tests) for case, tests in bound.items()} == dict.fromkeys(CASES, 1)
    assert observed == bound["ISO-EGRESS-002"], "ISO-EGRESS-002 is the only host_observation test"
