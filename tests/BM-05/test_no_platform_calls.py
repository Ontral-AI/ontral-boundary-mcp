"""E-A7: BM-05 production code never uses the ``platform`` module, and importing it starts no process.

On Windows CPython 3.11, ``platform.uname``/``system``/``node``/``release``/``version``/
``machine``/``platform``/``processor``/``win32_ver`` may run ``cmd /c ver`` with ``shell=True``.
``src/ontral_boundary/execution`` therefore uses ``sys.platform``, ``os.name`` or
``sys.getwindowsversion()`` instead. The AST scan fails on any import of ``platform`` (plain, from,
aliased or through ``importlib``/``__import__``) and on any ``platform.<name>`` attribute use; the
child-process check imports every execution module under an audit hook and requires that no
process was started.
"""

from __future__ import annotations

import ast
import json
import subprocess
from pathlib import Path

from bm05_children import child_python

PACKAGE = Path(__file__).resolve().parents[2] / "src" / "ontral_boundary" / "execution"
FORBIDDEN_MODULE = "platform"


def _violations(source: str, filename: str) -> list[str]:
    found: list[str] = []
    for node in ast.walk(ast.parse(source, filename=filename)):
        where = f"{filename}:{getattr(node, 'lineno', 0)}"
        if isinstance(node, ast.Import):
            found += [f"{where} import {a.name}" for a in node.names if a.name.split(".")[0] == FORBIDDEN_MODULE]
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] == FORBIDDEN_MODULE:
                found.append(f"{where} from {node.module} import ...")
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id == FORBIDDEN_MODULE:
                found.append(f"{where} {FORBIDDEN_MODULE}.{node.attr}")
        elif isinstance(node, ast.Call) and _dynamic_import(node):
            found.append(f"{where} dynamic import of {FORBIDDEN_MODULE!r}")
    return found


def _dynamic_import(call: ast.Call) -> bool:
    """``importlib.import_module("platform")``, ``import_module(...)`` or ``__import__(...)`` of it."""
    func = call.func
    name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
    if name not in ("import_module", "__import__") or not call.args:
        return False
    first = call.args[0]
    return isinstance(first, ast.Constant) and str(first.value).split(".")[0] == FORBIDDEN_MODULE


def test_the_scanner_catches_every_form_of_platform_use() -> None:
    sample = "\n".join(
        [
            "import platform",
            "import platform as p",
            "from platform import uname",
            "import importlib",
            "importlib.import_module('platform')",
            "__import__('platform.x')",
            "keys = {'platform', 'image'}",
            "x = platform.system()",
            "import sys",
            "y = sys.platform",
        ]
    )
    found = _violations(sample, "sample.py")
    assert len(found) == 6, found
    assert not any("keys" in f for f in found)
    assert not any("sys.platform" in f for f in found)


def test_execution_code_never_uses_the_platform_module() -> None:
    files = sorted(PACKAGE.rglob("*.py"))
    assert len(files) >= 10, "the scan covers the whole execution package"
    found = [v for path in files for v in _violations(path.read_text(encoding="utf-8"), path.name)]
    assert found == []


AUDIT_CHILD = """
import importlib, json, pkgutil, sys
events = []
WATCH = ("subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.startfile",
         "_winapi.CreateProcess", "os.fork")
def hook(event, args):
    if event in WATCH:
        events.append(event)
sys.addaudithook(hook)
import ontral_boundary.execution as package
for info in pkgutil.iter_modules(package.__path__):
    importlib.import_module(f"ontral_boundary.execution.{info.name}")
print(json.dumps({"events": events, "package": package.__file__}))
"""


def test_importing_every_execution_module_starts_no_process() -> None:
    completed = subprocess.run(
        [*child_python("-I"), "-c", AUDIT_CHILD],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr[-2000:]
    report = json.loads(completed.stdout.strip().splitlines()[-1])
    assert Path(report["package"]).resolve().parent == PACKAGE.resolve(), "the child imported this tree"
    assert report["events"] == [], "importing BM-05 started a process"
