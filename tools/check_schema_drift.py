"""Fail when the committed JSON Schemas differ from those generated from the pydantic contracts.

Usage (from the repository root)::

    python tools/check_schema_drift.py            # check; exit 1 on any drift
    python tools/check_schema_drift.py --write    # regenerate schemas/ from the models

Exit codes: 0 no drift, 1 drift (each finding names the schema file and the field), 2 usage
or generation error. The comparison is byte-for-byte; the report adds a structural diff so
the offending field is named. Only ``schemas/`` is read or written.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

MAX_FINDINGS_PER_FILE = 50


def _describe_path(path: tuple[str, ...]) -> str:
    return ".".join(path) if path else "(root)"


def structural_diff(committed: Any, generated: Any, path: tuple[str, ...] = ()) -> Iterator[str]:
    """Yield human-readable differences; property additions and removals name the field."""
    if isinstance(committed, dict) and isinstance(generated, dict):
        keys = sorted(set(committed) | set(generated))
        for key in keys:
            sub = (*path, key)
            in_committed, in_generated = key in committed, key in generated
            is_property = bool(path) and path[-1] == "properties"
            where = _describe_path(sub)
            if in_generated and not in_committed:
                if is_property:
                    yield f"field '{key}' exists in the pydantic models but not in the committed schema (at {where})"
                else:
                    yield f"'{key}' added by the models at {where}"
            elif in_committed and not in_generated:
                if is_property:
                    yield f"field '{key}' is in the committed schema but no longer in the pydantic models (at {where})"
                else:
                    yield f"'{key}' removed by the models at {where}"
            else:
                yield from structural_diff(committed[key], generated[key], sub)
    elif isinstance(committed, list) and isinstance(generated, list):
        if committed != generated:
            if all(not isinstance(x, (dict, list)) for x in [*committed, *generated]):
                added = [x for x in generated if x not in committed]
                removed = [x for x in committed if x not in generated]
                yield f"list at {_describe_path(path)} differs (added {added}, removed {removed})"
            elif len(committed) != len(generated):
                where = _describe_path(path)
                yield f"list at {where} has {len(generated)} items in the models, {len(committed)} committed"
            else:
                for index, (a, b) in enumerate(zip(committed, generated, strict=True)):
                    yield from structural_diff(a, b, (*path, f"[{index}]"))
    elif committed != generated:
        yield f"value at {_describe_path(path)} differs (models: {generated!r}, committed: {committed!r})"


def check(schemas_dir: Path, generated: dict[str, str]) -> list[str]:
    """Return drift findings for ``schemas_dir`` against ``generated`` (empty when in sync)."""
    committed_files = {p.relative_to(schemas_dir).as_posix() for p in schemas_dir.rglob("*.json")}
    findings = [
        f"schemas/{name}: missing (generated from the models but not committed)"
        for name in sorted(set(generated) - committed_files)
    ]
    findings.extend(
        f"schemas/{name}: committed but no pydantic model generates it"
        for name in sorted(committed_files - set(generated))
    )
    for name in sorted(set(generated) & committed_files):
        raw = (schemas_dir / name).read_bytes()
        expected = generated[name].encode("utf-8")
        if raw == expected:
            continue
        try:
            committed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            findings.append(f"schemas/{name}: committed file is not valid UTF-8 JSON")
            continue
        details = list(structural_diff(committed, json.loads(generated[name])))
        if not details:
            details = ["formatting or line endings differ (regenerate with --write)"]
        findings.extend(f"schemas/{name}: {detail}" for detail in details[:MAX_FINDINGS_PER_FILE])
        if len(details) > MAX_FINDINGS_PER_FILE:
            findings.append(f"schemas/{name}: ... {len(details) - MAX_FINDINGS_PER_FILE} more differences")
    return findings


def write(schemas_dir: Path, generated: dict[str, str]) -> list[str]:
    """Write every generated schema and remove committed schema files no model generates."""
    changed: list[str] = []
    for name, text in generated.items():
        target = schemas_dir / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists() or target.read_bytes() != text.encode("utf-8"):
            target.write_text(text, encoding="utf-8", newline="\n")
            changed.append(name)
    for stale in sorted(
        p for p in schemas_dir.rglob("*.json") if p.relative_to(schemas_dir).as_posix() not in generated
    ):
        stale.unlink()
        changed.append(f"{stale.relative_to(schemas_dir).as_posix()} (removed)")
    return changed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--schemas-dir", type=Path, default=REPO_ROOT / "schemas")
    parser.add_argument("--write", action="store_true", help="regenerate the committed schemas from the models")
    args = parser.parse_args(argv)

    try:
        # Imported after sys.path points at this checkout's src/ (see REPO_ROOT above).
        from ontral_boundary.contracts.schemagen import generate_all  # noqa: PLC0415

        generated = generate_all()
    except Exception as exc:  # noqa: BLE001 - report any generation failure as exit 2
        print(f"schema generation failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    schemas_dir: Path = args.schemas_dir
    if args.write:
        for name in write(schemas_dir, generated):
            print(f"wrote schemas/{name}")
        return 0

    if not schemas_dir.is_dir():
        print(f"schema drift: {schemas_dir} does not exist", file=sys.stderr)
        return 1
    findings = check(schemas_dir, generated)
    if findings:
        print(f"schema drift: {len(findings)} difference(s) between the pydantic models and schemas/", file=sys.stderr)
        for finding in findings:
            print(f"  {finding}", file=sys.stderr)
        print("Regenerate with: python tools/check_schema_drift.py --write (and review the diff)", file=sys.stderr)
        return 1
    print(f"schema drift: none ({len(generated)} schema files match the pydantic models)")
    for name in generated:
        print(f"  ok schemas/{name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
