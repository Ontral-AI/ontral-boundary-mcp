"""REL-REGISTRY-001: server.json is valid and consistent with pyproject.toml and README.md.

The JSON Schema check needs a pinned copy of the official 2025-12-11 registry schema at
``tests/BM-18/registry/server.schema.2025-12-11.json``. Builders work without network access, so
the copy is committed by the release owner (with its SHA-256 recorded in ``registry/PINNED.txt``);
until then that test is NOT_RUN, never PASS. The field rules below come from
``docs/pack/release/REGISTRY_DISTRIBUTION.md`` and hold regardless of the schema file.
"""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
SCHEMA_URL = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
PINNED_SCHEMA = Path(__file__).parent / "registry" / "server.schema.2025-12-11.json"
PINNED_DIGEST = Path(__file__).parent / "registry" / "PINNED.txt"
SERVER_NAME = "io.github.Ontral-AI/boundary-mcp"
MARKER = f"<!-- mcp-name: {SERVER_NAME} -->"


def server_json(repo: Path = REPO) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((repo / "server.json").read_text(encoding="utf-8"))
    return data


def project_metadata(repo: Path = REPO) -> tuple[str, str]:
    """``(name, version)``: the name from ``[project]``, the version from the hatch version file."""
    pyproject = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))
    name = pyproject["project"]["name"]
    version_file = repo / pyproject["tool"]["hatch"]["version"]["path"]
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', version_file.read_text(encoding="utf-8"), re.MULTILINE)
    assert match, f"no __version__ in {version_file}"
    return str(name), match.group(1)


def consistency_problems(server: dict[str, Any], name: str, version: str, readme: str) -> list[str]:
    """Every mismatch between server.json, the package metadata and the README marker."""
    problems: list[str] = []
    if server.get("$schema") != SCHEMA_URL:
        problems.append(f"$schema is {server.get('$schema')!r}, expected the pinned 2025-12-11 URL")
    if server.get("name") != SERVER_NAME:
        problems.append(f"name is {server.get('name')!r}, expected {SERVER_NAME!r}")
    if server.get("version") != version:
        problems.append(f"server.json version {server.get('version')!r} != package version {version!r}")
    packages = server.get("packages") or []
    if not packages:
        problems.append("packages is empty")
    else:
        pkg = packages[0]
        expected = {"registryType": "pypi", "identifier": name, "version": version, "runtimeHint": "uvx"}
        problems += [
            f"packages[0].{k} is {pkg.get(k)!r}, expected {v!r}" for k, v in expected.items() if pkg.get(k) != v
        ]
        if (pkg.get("transport") or {}).get("type") != "stdio":
            problems.append("packages[0].transport.type must be stdio")
    repo_url = (server.get("repository") or {}).get("url", "")
    org = SERVER_NAME.removeprefix("io.github.").split("/", 1)[0]
    if not repo_url.startswith(f"https://github.com/{org}/"):
        problems.append(f"repository.url {repo_url!r} is not under the namespace's GitHub organization {org!r}")
    if "remotes" in server:
        problems.append("server.json declares remotes; Boundary has no public hosted endpoint")
    if MARKER not in readme:
        problems.append(f"README.md lacks the ownership marker {MARKER}")
    return problems


@pytest.mark.case("REL-REGISTRY-001")
def test_server_json_matches_pyproject_and_readme() -> None:
    name, version = project_metadata()
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert consistency_problems(server_json(), name, version, readme) == []


@pytest.mark.case("REL-REGISTRY-001")
def test_server_json_validates_against_the_pinned_registry_schema() -> None:
    if not PINNED_SCHEMA.is_file():
        pytest.skip(
            "NOT_RUN: no pinned copy of the 2025-12-11 registry schema is committed "
            f"({PINNED_SCHEMA.relative_to(REPO).as_posix()}); the release owner adds it with its SHA-256"
        )
    import jsonschema

    raw = PINNED_SCHEMA.read_bytes()
    recorded = PINNED_DIGEST.read_text(encoding="utf-8").split()[0] if PINNED_DIGEST.is_file() else ""
    assert hashlib.sha256(raw).hexdigest() == recorded, "pinned schema bytes differ from registry/PINNED.txt"
    schema = json.loads(raw)
    jsonschema.validate(server_json(), schema)


@pytest.mark.case("REL-REGISTRY-001")
@pytest.mark.parametrize(
    ("mutate", "fragment"),
    [
        (lambda s: s.update(version="9.9.9"), "server.json version"),
        (lambda s: s["packages"][0].update(identifier="other-package"), "packages[0].identifier"),
        (lambda s: s["packages"][0].update(transport={"type": "streamable-http"}), "transport.type"),
        (lambda s: s.update(name="io.github.someone/boundary-mcp"), "name is"),
    ],
)
def test_inconsistent_metadata_is_reported(mutate: Any, fragment: str) -> None:
    name, version = project_metadata()
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    changed = server_json()
    mutate(changed)
    problems = consistency_problems(changed, name, version, readme)
    assert any(fragment in p for p in problems), problems


@pytest.mark.case("REL-REGISTRY-001")
def test_missing_readme_marker_is_reported() -> None:
    name, version = project_metadata()
    readme = (REPO / "README.md").read_text(encoding="utf-8").replace(MARKER, "")
    assert any("ownership marker" in p for p in consistency_problems(server_json(), name, version, readme))
