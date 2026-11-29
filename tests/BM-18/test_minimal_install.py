"""REL-MINIMAL-001: the base install has no heavyweight requirements.

The resolved base install is the transitive closure, in ``uv.lock``, of ``ontral-boundary-mcp``'s
non-optional dependencies (every platform marker included, so the check is the same on every OS).
It must contain no Docker SDK, database-server driver, Kubernetes client, GPU library, cloud SDK
or vendor model SDK. Vendor SDKs may appear only in a ``providers-*`` extra.
"""

from __future__ import annotations

import copy
import re
import tomllib
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
PACKAGE = "ontral-boundary-mcp"

FORBIDDEN_EXACT = {
    # Docker SDKs (Boundary drives the docker CLI through BM-05's backend)
    "docker", "docker-py", "aiodocker", "python-on-whales",
    # database-server drivers (the store is SQLite from the standard library)
    "psycopg", "psycopg2", "psycopg2-binary", "asyncpg", "pymysql", "mysqlclient",
    "mysql-connector-python", "pymongo", "motor", "redis", "cassandra-driver",
    # Kubernetes clients
    "kubernetes", "kubernetes-asyncio", "kr8s", "pykube-ng",
    # GPU and ML frameworks
    "torch", "tensorflow", "jax", "jaxlib", "triton", "onnxruntime-gpu", "cupy",
    # vendor model SDKs and cloud SDKs
    "anthropic", "openai", "google-generativeai", "google-genai", "cohere", "mistralai", "groq",
    "together", "litellm", "boto3", "botocore",
}  # fmt: skip
FORBIDDEN_PREFIXES = ("nvidia-", "cupy-", "azure-", "google-cloud-", "langchain", "tensorflow-")


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def load_lock(repo: Path = REPO) -> dict[str, Any]:
    data: dict[str, Any] = tomllib.loads((repo / "uv.lock").read_text(encoding="utf-8"))
    return data


def base_closure(lock: dict[str, Any], package: str = PACKAGE) -> dict[str, list[str]]:
    """Every package in the base install mapped to the packages that pull it in."""
    by_name = {normalise(p["name"]): p for p in lock["package"]}
    root = by_name[normalise(package)]
    parents: dict[str, list[str]] = {}
    frontier = [(normalise(d["name"]), normalise(package)) for d in root.get("dependencies", [])]
    while frontier:
        name, parent = frontier.pop()
        seen = name in parents
        parents.setdefault(name, []).append(parent)
        if seen:
            continue
        entry = by_name.get(name)
        assert entry is not None, f"{name} is a dependency but has no [[package]] entry in uv.lock"
        frontier += [(normalise(d["name"]), name) for d in entry.get("dependencies", [])]
    return parents


def forbidden(names: list[str]) -> list[str]:
    return sorted(n for n in names if n in FORBIDDEN_EXACT or n.startswith(FORBIDDEN_PREFIXES))


@pytest.mark.case("REL-MINIMAL-001")
def test_base_install_has_no_heavyweight_requirement() -> None:
    closure = base_closure(load_lock())
    assert "mcp" in closure, "the closure walk found no mcp: the lock layout changed"
    bad = forbidden(list(closure))
    assert bad == [], {name: closure[name] for name in bad}


@pytest.mark.case("REL-MINIMAL-001")
def test_vendor_sdks_appear_only_in_provider_extras() -> None:
    pyproject = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    base = [normalise(re.split(r"[<>=!~;\[ ]", d, maxsplit=1)[0]) for d in pyproject["project"]["dependencies"]]
    assert forbidden(base) == []
    for extra, deps in pyproject["project"].get("optional-dependencies", {}).items():
        names = [normalise(re.split(r"[<>=!~;\[ ]", d, maxsplit=1)[0]) for d in deps]
        if not extra.startswith("providers-"):
            vendor = [n for n in names if n in {"anthropic", "openai", "cohere", "mistralai", "google-genai"}]
            assert vendor == [], f"vendor SDK outside a providers-* extra: {extra}: {vendor}"


@pytest.mark.case("REL-MINIMAL-001")
@pytest.mark.parametrize(
    "intruder", ["docker", "kubernetes", "torch", "anthropic", "psycopg2-binary", "nvidia-cudnn-cu12"]
)
def test_a_heavyweight_transitive_dependency_is_caught(intruder: str) -> None:
    lock = copy.deepcopy(load_lock())
    mcp = next(p for p in lock["package"] if normalise(p["name"]) == "mcp")
    mcp.setdefault("dependencies", []).append({"name": intruder})
    lock["package"].append({"name": intruder, "version": "1.0.0", "dependencies": []})
    closure = base_closure(lock)
    assert forbidden(list(closure)) == [normalise(intruder)]
    assert closure[normalise(intruder)] == ["mcp"]
