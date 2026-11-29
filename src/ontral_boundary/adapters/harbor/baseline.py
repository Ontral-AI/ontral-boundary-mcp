"""The pinned Harbor compatibility baseline: version, tag commit, schema and verified constants.

Every value here was checked against the Harbor v0.24.0 source at tag commit
``b53b8134e1241686dca7759af188f987ecc48e8b`` on 2026-11-12. The source was a shallow clone,
byte-identical to the PyPI sdist ``harbor-0.24.0.tar.gz`` whose sha256 matches the PyPI
metadata. The evidence, with file and line references, is in BM-04's
``upstream_verification.md`` log. Paths in comments below are relative to ``src/harbor/`` at
that tag. Behaviour outside this baseline is reported as a known unknown or UNSUPPORTED, never
guessed.
"""

from __future__ import annotations

import re
from typing import Final

HARBOR_VERSION: Final = "0.24.0"
HARBOR_TAG: Final = "v0.24.0"
HARBOR_TAG_COMMIT: Final = "b53b8134e1241686dca7759af188f987ecc48e8b"
HARBOR_PYPI: Final = "harbor==0.24.0"
TASK_SCHEMA_VERSION: Final = "1.4"  # models/task/config.py l.802
FORMAT_VERSION: Final = f"harbor-{HARBOR_VERSION};task-schema-{TASK_SCHEMA_VERSION}"
"""Reported as ``format_version``; also the ``adapter_format_version`` input of environment IDs."""

# ---- task directory layout (models/task/paths.py) ------------------------------------------
CONFIG_FILE: Final = "task.toml"
INSTRUCTION_FILE: Final = "instruction.md"
TRAJECTORY_FILE: Final = "trajectory.json"
ENVIRONMENT_DIR: Final = "environment"
DOCKERFILE: Final = "environment/Dockerfile"  # environments/definition.py DOCKERFILE_NAME
COMPOSE_FILE: Final = "environment/docker-compose.yaml"  # exactly this name (COMPOSE_FILE_NAME)
TESTS_DIR: Final = "tests"
SOLUTION_DIR: Final = "solution"
STEPS_DIR: Final = "steps"
LINUX_TEST_ENTRY: Final = "tests/test.sh"  # discover_script: .sh for linux, .bat for windows
WINDOWS_TEST_ENTRY: Final = "tests/test.bat"
LINUX_SOLVE_ENTRY: Final = "solution/solve.sh"
WINDOWS_SOLVE_ENTRY: Final = "solution/solve.bat"
SPEC_FILE: Final = "boundary.spec.toml"  # Boundary's own files inside an environment
BOUNDARY_DIR: Final = "boundary"

# ---- container paths (models/trial/paths.py EnvironmentPaths) ------------------------------
CONTAINER_TESTS: Final = "/tests"
CONTAINER_SOLUTION: Final = "/solution"
CONTAINER_LOGS: Final = "/logs"
CONTAINER_AGENT_LOGS: Final = "/logs/agent"
CONTAINER_VERIFIER_LOGS: Final = "/logs/verifier"
CONTAINER_ARTIFACTS: Final = "/logs/artifacts"
REWARD_TXT: Final = "/logs/verifier/reward.txt"
REWARD_JSON: Final = "/logs/verifier/reward.json"
TEST_STDOUT: Final = "/logs/verifier/test-stdout.txt"  # verifier/verifier.py l.209-214
ORACLE_LOG: Final = "/logs/agent/oracle.txt"  # agents/oracle.py _ORACLE_LOG_FILE
SCAFFOLD_REWARDS_JSON: Final = "/logs/verifier/rewards.json"
"""Named by the scaffold's tests/test.sh comment (cli/template-task/tests/test.sh l.7) but never
read by the verifier; harbor-framework/harbor issue 2532. It is NOT a reward file."""

# ---- defaults (models/task/config.py) ------------------------------------------------------
DEFAULT_VERIFIER_TIMEOUT_SEC: Final = "600"  # VerifierConfig.timeout_sec = 600.0 (l.563)
DEFAULT_BUILD_TIMEOUT_SEC: Final = "600"  # EnvironmentConfig.build_timeout_sec = 600.0 (l.423)
DEFAULT_AGENT_TIMEOUT_SEC: Final = None  # AgentConfig.timeout_sec = None: Harbor applies none (l.341)
DEFAULT_OS: Final = "linux"
DEFAULT_NETWORK_MODE: Final = "public"  # BaselineNetworkPolicyConfig (l.250)
DEFAULT_VERIFIER_MODE: Final = "shared"  # verifier_mode.resolve_task_verifier_mode (l.28-30)
DEFAULT_MULTI_STEP_STRATEGY: Final = "mean"  # TaskConfig.multi_step_reward_strategy description
NETWORK_MODES: Final = ("no-network", "public", "allowlist")
OS_VALUES: Final = ("linux", "windows")
VERIFIER_MODES: Final = ("shared", "separate")
MULTI_STEP_STRATEGIES: Final = ("mean", "final")
MCP_TRANSPORTS: Final = ("stdio", "sse", "streamable-http")
ORG_NAME_PATTERN: Final = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]*/[a-zA-Z0-9][a-zA-Z0-9._-]*")  # constants.py l.27
COMPOSE_SERVICE_PATTERN: Final = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")  # config.py l.21
HOST_LABEL_PATTERN: Final = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")  # config.py l.20
TPU_TOPOLOGY_PATTERN: Final = re.compile(r"[1-9]\d*(x[1-9]\d*)+")  # config.py l.401
ENV_TEMPLATE_PATTERN: Final = re.compile(r"\$\{([^}:]+)(?::-(.*))?\}")  # utils/env.py l.4 (host-resolved)

# ---- compose (environments/docker/) --------------------------------------------------------
MAIN_SERVICE: Final = "main"  # constants.py l.30
BASE_COMPOSE_BUILD: Final = "harbor environments/docker/docker-compose-build.yaml"
BASE_MAIN_COMMAND: Final = ("sh", "-c", "sleep infinity")
"""``services.main.command`` of the baseline's base compose file (a Harbor constant, not task text)."""

# ---- facts recorded for BM-07 (trial/trial.py, trial/single_step.py) -----------------------
SHARED_VERIFIER_DIR_MOUNTED_DURING_AGENT: Final = True  # _agent_env_mounts l.1894-1925
SHARED_VERIFIER_DIR_EMPTIED_BEFORE_VERIFY: Final = False  # _run_shared_verifier never empties it
SEPARATE_VERIFIER_DIR_EMPTIED_BEFORE_VERIFY: Final = True  # _run_separate_verifier l.930

# ---- verified differences from the build prompt (reported to the integrator) ---------------
VERIFIER_WRAPPER_NOTE: Final = (
    "Harbor v0.24.0 runs the verifier as `bash -c '(/tests/test.sh) > /logs/verifier/test-stdout.txt 2>&1'` "
    "in main, so bash interprets a script without a shebang; Boundary executes the script path directly"
)
"""Discrepancy D1 (utils/scripts.py l.122-160, environments/docker/docker_unix.py l.281-283)."""

__all__ = [
    "BASE_COMPOSE_BUILD",
    "BASE_MAIN_COMMAND",
    "BOUNDARY_DIR",
    "COMPOSE_FILE",
    "COMPOSE_SERVICE_PATTERN",
    "CONFIG_FILE",
    "CONTAINER_AGENT_LOGS",
    "CONTAINER_ARTIFACTS",
    "CONTAINER_LOGS",
    "CONTAINER_SOLUTION",
    "CONTAINER_TESTS",
    "CONTAINER_VERIFIER_LOGS",
    "DEFAULT_AGENT_TIMEOUT_SEC",
    "DEFAULT_BUILD_TIMEOUT_SEC",
    "DEFAULT_MULTI_STEP_STRATEGY",
    "DEFAULT_NETWORK_MODE",
    "DEFAULT_OS",
    "DEFAULT_VERIFIER_MODE",
    "DEFAULT_VERIFIER_TIMEOUT_SEC",
    "DOCKERFILE",
    "ENVIRONMENT_DIR",
    "ENV_TEMPLATE_PATTERN",
    "FORMAT_VERSION",
    "HARBOR_PYPI",
    "HARBOR_TAG",
    "HARBOR_TAG_COMMIT",
    "HARBOR_VERSION",
    "HOST_LABEL_PATTERN",
    "INSTRUCTION_FILE",
    "LINUX_SOLVE_ENTRY",
    "LINUX_TEST_ENTRY",
    "MAIN_SERVICE",
    "MCP_TRANSPORTS",
    "MULTI_STEP_STRATEGIES",
    "NETWORK_MODES",
    "ORACLE_LOG",
    "ORG_NAME_PATTERN",
    "OS_VALUES",
    "REWARD_JSON",
    "REWARD_TXT",
    "SCAFFOLD_REWARDS_JSON",
    "SEPARATE_VERIFIER_DIR_EMPTIED_BEFORE_VERIFY",
    "SHARED_VERIFIER_DIR_EMPTIED_BEFORE_VERIFY",
    "SHARED_VERIFIER_DIR_MOUNTED_DURING_AGENT",
    "SOLUTION_DIR",
    "SPEC_FILE",
    "STEPS_DIR",
    "TASK_SCHEMA_VERSION",
    "TESTS_DIR",
    "TEST_STDOUT",
    "TPU_TOPOLOGY_PATTERN",
    "TRAJECTORY_FILE",
    "VERIFIER_MODES",
    "VERIFIER_WRAPPER_NOTE",
    "WINDOWS_SOLVE_ENTRY",
    "WINDOWS_TEST_ENTRY",
]
