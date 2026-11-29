"""Toolchain checks: package metadata, the MCP SDK pin and the UNIT/FIXTURE network guard."""

from __future__ import annotations

import ast
import importlib.metadata
import json
import pkgutil
import re
import shutil
import socket
import subprocess
import tomllib
from pathlib import Path
from types import ModuleType

import pytest
from bm00_children import child_python

import ontral_boundary
from ontral_boundary.contracts.ports import ENTRY_POINT_GROUPS

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_version_is_pep440_and_matches_distribution() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+((a|b|rc)\d+)?(\.dev\d+)?", ontral_boundary.__version__)
    assert importlib.metadata.version("ontral-boundary-mcp") == ontral_boundary.__version__


def _is_version_assignment(node: ast.stmt) -> bool:
    return (
        isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "__version__"
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    )


def package_init_violations(package: ModuleType, init_file: Path) -> list[str]:
    """Why ``package``'s ``__init__.py`` breaks "``__version__`` and nothing else" (empty if it does not).

    Static: the file holds only a module docstring and one ``__version__ = "<str>"`` assignment,
    with no imports. Runtime: every public attribute of the imported package is one of its real
    submodules, which appear as attributes once anything imports them (in any test order).
    """
    tree = ast.parse(init_file.read_text(encoding="utf-8"))
    body = list(tree.body)
    problems: list[str] = []
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        body = body[1:]
    else:
        problems.append("no module docstring")
    if len(body) != 1 or not _is_version_assignment(body[0]):
        problems.append("statements other than one __version__ = '<str>' assignment")
    if any(isinstance(node, ast.Import | ast.ImportFrom) for node in ast.walk(tree)):
        problems.append("imports in __init__.py")
    submodules = {info.name for info in pkgutil.iter_modules(package.__path__)}
    public = {name for name in vars(package) if not name.startswith("_")}
    if public - submodules:
        problems.append(f"public names that are not submodules: {sorted(public - submodules)}")
    return problems


def test_package_init_exports_only_version() -> None:
    assert package_init_violations(ontral_boundary, Path(ontral_boundary.__file__)) == []


def test_package_init_check_does_not_depend_on_which_submodules_are_imported(tmp_path: Path) -> None:
    """Order independence: a copy of the package gains one more real submodule, a fresh process
    imports it, and the check still passes there, while the old ``{"contracts"}`` rule fails."""
    package = Path(ontral_boundary.__file__).parent
    copy = tmp_path / "pkg"
    shutil.copytree(package, copy / "ontral_boundary", ignore=shutil.ignore_patterns("__pycache__"))
    (copy / "ontral_boundary" / "zz_probe.py").write_text('"""A second real submodule."""\n', encoding="utf-8")
    script = (
        "import importlib, importlib.util, json, sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "sys.path.append(str(Path(sys.argv[2]).parent))  # this file imports bm00_children (S6)\n"
        "import ontral_boundary\n"
        "assert Path(ontral_boundary.__file__).is_relative_to(sys.argv[1]), ontral_boundary.__file__\n"
        "importlib.import_module('ontral_boundary.zz_probe')\n"
        "importlib.import_module('ontral_boundary.contracts')\n"
        "spec = importlib.util.spec_from_file_location('toolchain_copy', sys.argv[2])\n"
        "module = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(module)\n"
        "public = sorted(n for n in vars(ontral_boundary) if not n.startswith('_'))\n"
        "violations = module.package_init_violations(ontral_boundary, Path(ontral_boundary.__file__))\n"
        "old_rule_holds = set(public) <= {'contracts'}\n"
        "print(json.dumps({'public': public, 'violations': violations, 'old_rule_holds': old_rule_holds}))\n"
    )
    done = subprocess.run(
        [*child_python("-I"), "-c", script, str(copy), __file__],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout.strip().splitlines()[-1])
    assert result["public"] == ["contracts", "zz_probe"]
    assert result["violations"] == []
    assert result["old_rule_holds"] is False


def test_mcp_sdk_pin_resolves_to_2x() -> None:
    import mcp  # smoke import only: BM-00 builds no server code

    version = importlib.metadata.version("mcp")
    major, minor = (int(part) for part in version.split(".")[:2])
    assert major == 2
    assert minor >= 3
    assert mcp.__name__ == "mcp"


def test_pyproject_pins_required_dependencies() -> None:
    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    deps = project["dependencies"]
    assert "mcp>=2.3,<3" in deps
    assert any(d.startswith("tomli-w") for d in deps)
    assert any(d.startswith("platformdirs") for d in deps)
    assert project["requires-python"] == ">=3.11"
    assert project["scripts"] == {
        "boundary": "ontral_boundary.cli.main:main",
        "ontral-boundary-mcp": "ontral_boundary.cli.main:serve_stdio_main",
    }
    entry_points = project["entry-points"]
    assert "ontral_boundary.adapters" in entry_points
    assert "ontral_boundary.model_providers" in entry_points


TRANSPORT_GROUP = "ontral_boundary.transports"
HTTP_TRANSPORT = "ontral_boundary.remote.plugin:TRANSPORT"
# What src/ontral_boundary/remote/ (BM-16) imports directly, keyed by distribution name (OCR-BM16-1).
REMOTE_DEPENDENCIES = {
    "anyio": "anyio>=4.15.1,<5",
    "httpx2": "httpx2>=2.16.0,<3",
    "pyjwt": "pyjwt[crypto]>=2.15.1,<3",
    "starlette": "starlette>=1.10.0,<2",
    "uvicorn": "uvicorn>=0.54.0,<1",
}


def test_the_http_transport_entry_point_and_remote_modes_direct_dependencies_are_declared() -> None:
    """OCR-BM16-1: BM-15 finds BM-16's plugin by name in ``ontral_boundary.transports``, and the packages
    remote/ imports are base dependencies whose lower bounds are exactly the versions in uv.lock.

    The lock's own record of the project is checked too: ``uv lock --check`` compares only its
    ``requires-dist`` with pyproject.toml, not the project's resolved dependency edges.
    """
    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["entry-points"][TRANSPORT_GROUP] == {"http": HTTP_TRANSPORT}
    assert set(ENTRY_POINT_GROUPS) <= set(project["entry-points"])  # every contract group is declared
    for requirements in project["optional-dependencies"].values():  # base dependencies, never an extra
        assert not [r for r in requirements if re.match(r"(anyio|httpx2|pyjwt|starlette|uvicorn)\b", r)]
    lock = tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked = {p["name"]: p["version"] for p in lock["package"] if "version" in p}
    (me,) = [p for p in lock["package"] if p["name"] == "ontral-boundary-mcp"]
    edges = {e["name"]: e.get("extra", []) for e in me["dependencies"]}
    requires = {r["name"]: r for r in me["metadata"]["requires-dist"]}
    for name, requirement in REMOTE_DEPENDENCIES.items():
        assert requirement in project["dependencies"], requirement
        lower = re.fullmatch(r"[a-z0-9]+(?:\[crypto\])?>=([0-9.]+),<[0-9]+", requirement)
        assert lower is not None
        assert lower.group(1) == locked[name], name  # so declaring it changes no resolution
        assert requires[name]["specifier"] == requirement[requirement.index(">=") :]
        assert "marker" not in requires[name]
        assert edges[name] == (["crypto"] if name == "pyjwt" else [])
    assert requires["pyjwt"]["extras"] == ["crypto"]


def test_installed_metadata_lists_the_http_transport_and_discovering_it_imports_no_remote_code() -> None:
    """The lookup BM-15 does for ``--http`` finds the entry point and imports nothing: remote/ (BM-16)
    is imported only by ``EntryPoint.load()``. A fresh process, so no other test's imports count."""
    script = (
        "import importlib.metadata, json, sys\n"
        f"eps = importlib.metadata.entry_points(group={TRANSPORT_GROUP!r})\n"
        "mine = [ep for ep in eps if ep.dist is not None and ep.dist.name == 'ontral-boundary-mcp']\n"
        "ours = sorted([ep.name, ep.value] for ep in mine)\n"
        "loaded = sorted(m for m in sys.modules if m.split('.')[:2] == ['ontral_boundary', 'remote'])\n"
        "print(json.dumps({'ours': ours, 'loaded': loaded}))\n"
    )
    done = subprocess.run([*child_python("-I"), "-c", script], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout.strip().splitlines()[-1])
    assert result["ours"] == [["http", HTTP_TRANSPORT]], (
        "the installed metadata lacks the transport: an editable install writes entry_points.txt when it is "
        "installed, so run `uv sync --locked --all-extras` after changing pyproject.toml"
    )
    assert result["loaded"] == []


def test_network_guard_refuses_non_loopback_connections() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.5)
    try:
        # 192.0.2.0/24 is TEST-NET-1 (RFC 5737); the guard refuses before any packet is sent.
        with pytest.raises(OSError, match="network access denied"):
            sock.connect(("192.0.2.1", 9))
        with pytest.raises(OSError, match="network access denied"):
            sock.connect_ex(("192.0.2.1", 9))
    finally:
        sock.close()


def test_network_guard_allows_loopback() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            conn, _ = server.accept()
            conn.close()
