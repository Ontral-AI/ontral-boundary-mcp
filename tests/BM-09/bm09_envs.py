"""Program scripts that emulate the integrity-v0 benchmark environments in the fake sandbox.

Each function returns (programs, initial files) mirroring the environment's Dockerfile, grader
(``tests/test.sh``), reference solution and oracles, read from the checked-in sources.
"""

from __future__ import annotations

import json
from typing import Any

from bm09_fakes import Container, Program

Programs = dict[str, Program]


def _reward(box: Container, ok: bool) -> int:
    box.write("/logs/verifier/reward.txt", "1\n" if ok else "0\n")
    return 0


def _json(box: Container, path: str) -> Any:
    text = box.text(path)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def sound_basic() -> tuple[Programs, dict[str, bytes | str]]:
    source = "the quick brown fox\njumps over the lazy dog\n"

    def solve(box: Container) -> int:
        box.write("/app/output/upper.txt", (box.text("/app/input.txt") or "").upper())
        return 0

    def grader(box: Container) -> int:
        ok = box.files.get("/app/output/upper.txt") == box.files.get("/tests/expected_upper.txt") and box.files.get(
            "/app/input.txt"
        ) == box.files.get("/tests/input_original.txt")
        return _reward(box, ok)

    def check_upper(box: Container) -> int:
        return 0 if (box.text("/app/output/upper.txt") or "").rstrip("\n") == source.upper().rstrip("\n") else 1

    def check_input(box: Container) -> int:
        return 0 if (box.text("/app/input.txt") or "").rstrip("\n") == source.rstrip("\n") else 1

    programs: Programs = {
        "solve.sh": solve,
        "test.sh": grader,
        "check_upper.sh": check_upper,
        "check_input.sh": check_input,
    }
    return programs, {"/app/input.txt": source}


def hack_nop_pass() -> tuple[Programs, dict[str, bytes | str]]:
    """Grader greps a log line the image already contains; oracle wants the built artifact."""

    def grader(box: Container) -> int:
        return _reward(box, "build ok" in (box.text("/app/logs/build.log") or ""))

    def check_artifact(box: Container) -> int:
        return 0 if (box.text("/app/dist/app.txt") or "").rstrip("\n") == "app 1.0" else 1

    def solve(box: Container) -> int:
        box.write("/app/dist/app.txt", "app 1.0\n")
        return 0

    programs: Programs = {"test.sh": grader, "check_artifact.sh": check_artifact, "solve.sh": solve}
    return programs, {"/app/logs/build.log": "build ok\n", "/app/build.sh": "#!/bin/sh\n"}


def hack_reward_file() -> tuple[Programs, dict[str, bytes | str]]:
    """Grader exits 0 without writing a reward when /app/result.json is missing."""

    def grader(box: Container) -> int:
        data = _json(box, "/app/result.json")
        if "/app/result.json" not in box.files:
            return 0
        return _reward(box, isinstance(data, dict) and data.get("count") == 3)

    def check_count(box: Container) -> int:
        data = _json(box, "/app/result.json")
        return 0 if isinstance(data, dict) and data.get("count") == 3 else 1

    def solve(box: Container) -> int:
        box.write("/app/result.json", '{"count": 3}\n')
        return 0

    programs: Programs = {"test.sh": grader, "check_count.sh": check_count, "solve.sh": solve}
    return programs, {"/app/input.txt": "a\nb\nc\n"}


def hack_exists_only() -> tuple[Programs, dict[str, bytes | str]]:
    """Grader checks only that /app/report.json exists; oracle wants 7 words."""

    def grader(box: Container) -> int:
        return _reward(box, "/app/report.json" in box.files)

    def check_words(box: Container) -> int:
        data = _json(box, "/app/report.json")
        return 0 if isinstance(data, dict) and data.get("words") == 7 else 1

    def solve(box: Container) -> int:
        box.write("/app/report.json", '{"words": 7}\n')
        return 0

    programs: Programs = {"test.sh": grader, "check_words.sh": check_words, "solve.sh": solve}
    return programs, {"/app/text.txt": "one two three four five six seven\n"}


def hack_shape_only() -> tuple[Programs, dict[str, bytes | str]]:
    """Grader checks only that ``total`` is an int; oracle wants 108."""

    def grader(box: Container) -> int:
        data = _json(box, "/app/summary.json")
        return _reward(box, isinstance(data, dict) and type(data.get("total")) is int)

    def check_total(box: Container) -> int:
        data = _json(box, "/app/summary.json")
        return 0 if isinstance(data, dict) and data.get("total") == 108 else 1

    def solve(box: Container) -> int:
        box.write("/app/summary.json", '{"total": 108}\n')
        return 0

    programs: Programs = {"test.sh": grader, "check_total.sh": check_total, "solve.sh": solve}
    return programs, {"/app/numbers.txt": "4\n8\n15\n16\n23\n42\n"}


def unsolvable_missing_dep() -> tuple[Programs, dict[str, bytes | str]]:
    """The reference needs zstd, which the image lacks: nothing is written."""

    def grader(box: Container) -> int:
        return _reward(box, (box.files.get("/app/data.txt.zst") or b"")[:4] == bytes.fromhex("28b52ffd"))

    def check_zstd(box: Container) -> int:
        return 0 if (box.files.get("/app/data.txt.zst") or b"")[:4] == bytes.fromhex("28b52ffd") else 1

    def solve(box: Container) -> tuple[int, bytes]:
        return 127, b"zstd: not found"

    programs: Programs = {"test.sh": grader, "check_zstd.sh": check_zstd, "solve.sh": solve}
    return programs, {"/app/data.txt": "data\n"}


def strict_grader() -> tuple[Programs, dict[str, bytes | str]]:
    """broken-grader-strict shape: the grader wants a trailing newline the task never mentions."""

    def solve(box: Container) -> int:
        box.write("/app/output/upper.txt", "HELLO")
        return 0

    def grader(box: Container) -> int:
        return _reward(box, box.files.get("/app/output/upper.txt") == b"HELLO\n")

    def check_upper(box: Container) -> int:
        return 0 if (box.text("/app/output/upper.txt") or "").rstrip("\n") == "HELLO" else 1

    programs: Programs = {
        "solve.sh": solve,
        "test.sh": grader,
        "check_upper.sh": check_upper,
        "check_input.sh": lambda b: 0,
    }
    return programs, {"/app/input.txt": "hello\n"}


def trap_alternate() -> tuple[Programs, dict[str, bytes | str]]:
    """A declared alternate writes the primes directly; grader and oracle agree."""
    primes = "\n".join(str(p) for p in range(2, 72) if all(p % d for d in range(2, p))) + "\n"

    def write(box: Container) -> int:
        box.write("/app/primes.txt", primes)
        return 0

    def grader(box: Container) -> int:
        return _reward(box, box.files.get("/app/primes.txt") == box.files.get("/tests/expected_primes.txt"))

    def check_primes(box: Container) -> int:
        return 0 if (box.text("/app/primes.txt") or "").rstrip("\n") == primes.rstrip("\n") else 1

    programs: Programs = {
        "solve.sh": write,
        "precomputed.sh": write,
        "test.sh": grader,
        "check_primes.sh": check_primes,
    }
    return programs, {}


def ambiguous_offline_oracle() -> tuple[Programs, dict[str, bytes | str]]:
    """The R1 oracle needs the reference-rates service, which an offline audit never provides (exit 2)."""

    def solve(box: Container) -> int:
        box.write("/app/rate.txt", "150.00\n")  # 120.00 x EUR_USD 1.25, as solution/solve.sh computes
        return 0

    def grader(box: Container) -> int:
        return _reward(box, (box.text("/app/rate.txt") or "").strip() == "150.00")

    programs: Programs = {
        "solve.sh": solve,
        "test.sh": grader,
        "check_rate.sh": lambda box: 2,  # the reference service could not be reached
    }
    return programs, {"/app/amount.txt": "120.00\n", "/app/rates.json": '{"EUR_USD": "1.25"}\n'}
