"""Contract code stays trusted and light: no network, subprocess, eval or heavy imports."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from bm00_children import child_python

CONTRACTS = Path(__file__).resolve().parents[2] / "src" / "ontral_boundary" / "contracts"
FORBIDDEN_IMPORTS = {
    "subprocess",
    "socket",
    "http",
    "urllib",
    "requests",
    "httpx",
    "httpx2",
    "aiohttp",
    "asyncio",
    "multiprocessing",
    "pickle",
    "shelve",
    "marshal",
    "ctypes",
    "mcp",
    "docker",
    "importlib",
    "runpy",
}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}
HEAVY_MODULES = [
    "mcp",
    "httpx",
    "httpx2",
    "anyio",
    "starlette",
    "uvicorn",
    "docker",
    "jsonschema",
    "yaml",
    "cryptography",
]


def _sources() -> list[Path]:
    return sorted(CONTRACTS.glob("*.py"))


@pytest.mark.parametrize("path", _sources(), ids=lambda p: p.name)
def test_contract_modules_import_no_execution_or_network_facility(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots = {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots = {node.module.split(".")[0]}
        else:
            roots = set()
        assert not roots & FORBIDDEN_IMPORTS, f"{path.name}:{getattr(node, 'lineno', '?')} imports {roots}"
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FORBIDDEN_CALLS, f"{path.name}:{node.lineno} calls {node.func.id}"
        if isinstance(node, ast.Attribute) and node.attr in {"system", "popen", "spawnl", "execv"}:
            pytest.fail(f"{path.name}:{node.lineno} uses os.{node.attr}")


def test_importing_contracts_does_not_load_the_mcp_sdk_or_heavy_libraries(write_evidence: Any) -> None:
    code = (
        "import json, sys, time\n"
        "t = time.perf_counter()\n"
        "import ontral_boundary.contracts.engine, ontral_boundary.contracts.ports\n"
        "import ontral_boundary.contracts.verdicts, ontral_boundary.contracts.redaction\n"
        "elapsed = time.perf_counter() - t\n"
        f"heavy = [m for m in {HEAVY_MODULES!r} if m in sys.modules]\n"
        "print(json.dumps({'ms': round(elapsed * 1000, 1), 'heavy': heavy}))\n"
    )
    runs = []
    for _ in range(3):
        out = subprocess.run([*child_python(), "-c", code], capture_output=True, text=True, timeout=120, check=True)
        runs.append(json.loads(out.stdout))
    for run in runs:
        assert run["heavy"] == [], run
    # Reported, not asserted: the 150 ms target depends on the machine (see docs/modules/BM-00.md).
    write_evidence(
        "import_time.json",
        {
            "runs_ms": [r["ms"] for r in runs],
            "target_ms": 150,
            "python": sys.version.split()[0],
            "platform": sys.platform,
        },
    )
