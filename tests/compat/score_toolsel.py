"""Score a TOOLSEL-001 run directory offline (written by ``run_codex.py toolsel``).

Usage: ``python tests/compat/score_toolsel.py <run dir>``. Writes ``<run dir>/scenario_report.json``
and prints the scenario table. Exit 0 when the pass rule holds, 1 otherwise.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from toolsel import calls_from_events, load_corpus, score_scenario, summarise


def main(argv: list[str] | None = None) -> int:
    """Score every scenario that has an events file; a scenario without one is NOT RUN and fails the run."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        sys.stderr.write("usage: score_toolsel.py RUN_DIR\n")
        return 2
    run = Path(args[0])
    corpus = load_corpus()
    scores = []
    lines_out = [
        "| Scenario | Expected | First Boundary call | Match | Violations |",
        "| --- | --- | --- | --- | --- |",
    ]
    for scenario in corpus:
        events = run / f"{scenario['id']}.events.jsonl"
        if not events.is_file():  # never scored: summarise() then fails the run
            lines_out.append(f"| {scenario['id']} | {scenario.get('expected_first_tool')} | NOT RUN | no | - |")
            continue
        text = events.read_text(encoding="utf-8", errors="replace").splitlines()
        score = score_scenario(scenario, calls_from_events(text))
        scores.append(score)
        lines_out.append(
            f"| {score.scenario_id} | {scenario.get('expected_first_tool')} | {score.first} | "
            f"{'yes' if score.matched else 'no'} | {'; '.join(score.violations) or '-'} |"
        )
    report = summarise(scores, len(corpus))
    (run / "scenario_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    sys.stdout.write(
        "\n".join(lines_out)
        + "\n"
        + json.dumps({k: report[k] for k in ("first_tool_matches", "required_matches", "result")})
        + "\n"
    )
    return 0 if report["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
