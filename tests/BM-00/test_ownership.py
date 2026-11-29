"""CONTRACT-OWNERSHIP-001 (FIXTURE): the ownership check rejects edits outside a module's paths."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from bm00_children import child_python

REPO = Path(__file__).resolve().parents[2]
TOOL = REPO / "tools" / "check_ownership.py"
READY = REPO / "tools" / "ready_set.py"

Git = Callable[..., str]


def _env(tmp: Path) -> dict[str, str]:
    """Isolated git environment: no global or system config, no hooks, fixed identity."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    gitconfig = tmp / "gitconfig"
    gitconfig.write_text(
        "[user]\n\tname = Fixture\n\temail = fixture@example.invalid\n[init]\n\tdefaultBranch = integration\n"
        "[core]\n\tautocrlf = false\n",
        encoding="utf-8",
    )
    env.update(
        {
            "GIT_CONFIG_GLOBAL": str(gitconfig),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GRAPHIFY_SKIP_HOOK": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return env


@pytest.fixture
def fixture_repo(tmp_path: Path) -> tuple[Path, dict[str, str], Git]:
    repo = tmp_path / "repo"
    repo.mkdir()
    env = _env(tmp_path)

    def git(*args: str) -> str:
        proc = subprocess.run(
            ["git", "-C", str(repo), *args], capture_output=True, text=True, env=env, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        return proc.stdout

    def write(rel: str, text: str) -> None:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")

    git("init", "-q", "-b", "integration")
    git("config", "core.hooksPath", str(tmp_path / "no-hooks"))
    (repo / "orchestration").mkdir()
    shutil.copyfile(REPO / "orchestration" / "dag.json", repo / "orchestration" / "dag.json")
    write("src/ontral_boundary/store/db.py", "# BM-02 store\n")
    write("src/ontral_boundary/adapters/__init__.py", "")
    write(".gitignore", "*.pyc\n")
    git("add", "-A")
    git("commit", "-q", "-m", "chore: fixture base")

    git("checkout", "-q", "-b", "bm-04-adapters")
    write("src/ontral_boundary/adapters/harbor.py", "# BM-04\n")
    write("src/ontral_boundary/store/db.py", "# BM-02 store, edited by BM-04\n")
    git("commit", "-q", "-am", "BM-04 edits the store")
    git("add", "-A")
    git("commit", "-q", "-m", "BM-04 adapter")

    git("checkout", "-q", "integration")
    git("checkout", "-q", "-b", "bm-04-adapters-clean")
    write("src/ontral_boundary/adapters/harbor.py", "# BM-04\n")
    write("tests/BM-04/test_harbor.py", "def test_x() -> None:\n    pass\n")
    write("docs/modules/BM-04.md", "# BM-04\n")
    git("add", "-A")
    git("commit", "-q", "-m", "BM-04: harbor adapter")
    git("checkout", "-q", "integration")
    return repo, env, git


def _run(tool: Path, env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*child_python(), str(tool), *args], capture_output=True, text=True, env=env, timeout=120, check=False
    )


@pytest.mark.case("CONTRACT-OWNERSHIP-001")
def test_branch_touching_another_modules_path_fails_naming_the_owner(
    fixture_repo: tuple[Path, dict[str, str], Git], write_evidence: Any
) -> None:
    repo, env, _ = fixture_repo
    result = _run(TOOL, env, "--repo", str(repo), "--branch", "bm-04-adapters", "--base", "integration")
    write_evidence("ownership_bm-04-adapters.txt", f"exit={result.returncode}\n{result.stdout}{result.stderr}")
    assert result.returncode == 1
    assert "src/ontral_boundary/store/db.py" in result.stderr
    assert "owned by BM-02" in result.stderr
    assert "src/ontral_boundary/adapters/harbor.py" not in result.stderr


@pytest.mark.case("CONTRACT-OWNERSHIP-001")
def test_branch_touching_only_its_own_paths_passes(
    fixture_repo: tuple[Path, dict[str, str], Git], write_evidence: Any
) -> None:
    repo, env, _ = fixture_repo
    result = _run(TOOL, env, "--repo", str(repo), "--branch", "bm-04-adapters-clean", "--base", "integration")
    write_evidence("ownership_bm-04-adapters-clean.txt", f"exit={result.returncode}\n{result.stdout}{result.stderr}")
    assert result.returncode == 0, result.stderr
    assert "ownership ok: BM-04" in result.stdout
    assert "3 path(s)" in result.stdout


@pytest.mark.case("CONTRACT-OWNERSHIP-001")
def test_editing_the_dag_cannot_grant_a_branch_new_paths(fixture_repo: tuple[Path, dict[str, str], Git]) -> None:
    repo, env, git = fixture_repo
    git("checkout", "-q", "-b", "bm-04-greedy")
    dag = repo / "orchestration" / "dag.json"
    dag.write_text(
        dag.read_text(encoding="utf-8").replace(
            '"src/ontral_boundary/adapters/",', '"src/ontral_boundary/adapters/", "src/",', 1
        ),
        encoding="utf-8",
        newline="\n",
    )
    (repo / "src" / "ontral_boundary" / "store" / "db.py").write_text("# grabbed\n", encoding="utf-8")
    git("commit", "-q", "-am", "BM-04 grants itself src/")
    result = _run(TOOL, env, "--repo", str(repo), "--branch", "bm-04-greedy", "--base", "integration")
    assert result.returncode == 1
    assert "orchestration/dag.json  (owned by BM-00)" in result.stderr
    assert "src/ontral_boundary/store/db.py  (owned by BM-02)" in result.stderr


@pytest.mark.case("CONTRACT-OWNERSHIP-001")
def test_a_copy_of_the_tool_outside_the_repository_gives_the_same_verdict(
    fixture_repo: tuple[Path, dict[str, str], Git], tmp_path: Path
) -> None:
    """CI runs the base revision's copy from a temporary directory (R-3); it must behave the same."""
    repo, env, _ = fixture_repo
    elsewhere = tmp_path / "runner-temp" / "check_ownership_base.py"
    elsewhere.parent.mkdir()
    shutil.copyfile(TOOL, elsewhere)
    bad = _run(
        elsewhere,
        env,
        "--repo",
        str(repo),
        "--base",
        "integration",
        "--branch",
        "HEAD",
        "--branch-name",
        "bm-04-adapters",
    )
    assert bad.returncode == 0, "HEAD of the fixture is integration, which changes nothing"
    bad = _run(elsewhere, env, "--repo", str(repo), "--base", "integration", "--branch", "bm-04-adapters")
    assert bad.returncode == 1
    assert "owned by BM-02" in bad.stderr
    good = _run(elsewhere, env, "--repo", str(repo), "--base", "integration", "--branch", "bm-04-adapters-clean")
    assert good.returncode == 0, good.stderr


def test_renames_and_unowned_paths_are_violations(fixture_repo: tuple[Path, dict[str, str], Git]) -> None:
    repo, env, git = fixture_repo
    git("checkout", "-q", "-b", "bm-04-rename")
    git("mv", "src/ontral_boundary/store/db.py", "src/ontral_boundary/adapters/db.py")
    (repo / ".gitignore").write_text("*.pyc\n*.log\n", encoding="utf-8")
    git("commit", "-q", "-am", "BM-04 moves a store file and edits .gitignore")
    result = _run(TOOL, env, "--repo", str(repo), "--branch", "bm-04-rename", "--base", "integration")
    assert result.returncode == 1
    assert "src/ontral_boundary/store/db.py  (owned by BM-02)" in result.stderr
    assert ".gitignore  (unowned: no module owns this path)" in result.stderr
    assert "src/ontral_boundary/adapters/db.py" not in result.stderr


def test_usage_errors_exit_2(fixture_repo: tuple[Path, dict[str, str], Git]) -> None:
    repo, env, _ = fixture_repo
    no_module = _run(TOOL, env, "--repo", str(repo), "--branch", "integration", "--base", "integration")
    assert no_module.returncode == 2
    assert "cannot infer the module" in no_module.stderr
    bad_base = _run(TOOL, env, "--repo", str(repo), "--branch", "bm-04-adapters", "--base", "no-such-ref")
    assert bad_base.returncode == 2
    unknown = _run(TOOL, env, "--repo", str(repo), "--branch", "bm-04-adapters", "--module", "BM-99")
    assert unknown.returncode == 2


def test_ready_set_reads_merged_modules(fixture_repo: tuple[Path, dict[str, str], Git]) -> None:
    repo, env, git = fixture_repo
    before = _run(READY, env, "--repo", str(repo), "--dag", str(repo / "orchestration" / "dag.json"))
    assert before.returncode == 0
    assert "merged: 0/19" in before.stdout
    assert "READY  BM-00" in before.stdout
    git("commit", "-q", "--allow-empty", "-m", "BM-00: contracts")
    after = _run(READY, env, "--repo", str(repo), "--dag", str(repo / "orchestration" / "dag.json"))
    assert "merged: 1/19 (BM-00)" in after.stdout
    for module in ("BM-01", "BM-02"):
        assert f"READY  {module}" in after.stdout
    assert "READY  BM-03" not in after.stdout  # BM-03 also needs BM-02
    git("merge", "-q", "--no-ff", "-m", "Merge branch 'bm-04-adapters-clean' into integration", "bm-04-adapters-clean")
    merged = _run(READY, env, "--repo", str(repo), "--dag", str(repo / "orchestration" / "dag.json"))
    assert "BM-04" in merged.stdout.splitlines()[0]
