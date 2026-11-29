"""Phase D S4: environment text is credential-masked over its full length before it is cut.

Every value here is synthetic: ``GITHUB_TOKEN`` is a made-up string in GitHub's token shape and
``AWS_KEY`` is AWS's documented example access key ID; neither is a real credential.

A token that straddles a clip boundary must never leave a partial behind: the tests place one so
that the cut falls inside it, for every limit BM-04 cuts environment text at, and check that no
window of eight consecutive token characters appears in the output. Values that a plan executes
(``[environment].workdir``) or that a matching decision compares (environment variable names) stay
exact, and are withheld with a defect (plans refused) instead of being cut.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.adapters.base import (
    WITHHELD,
    KnownUnknowns,
    clip,
    display,
    exact_or_none,
    masked,
    masked_clip,
    masked_display,
    unsupported,
)
from ontral_boundary.adapters.harbor import HarborAdapter
from ontral_boundary.adapters.harbor.reward import HarborReward
from ontral_boundary.contracts.enums import RewardStatus, RunKind
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import CollectedFiles, PlanOptions
from ontral_boundary.contracts.redaction import MAX_TEXT_CHARS

GITHUB_TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"  # synthetic, GitHub token shape
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented example key ID, not a credential
LIMITS = (40, 64, 80, 120, 128, 200, 256, 280, 300, 500, 1024)
"""Every length BM-04 cuts environment-derived text at (``clip``/``display`` call sites)."""


def windows(secret: str, size: int = 8) -> list[str]:
    return [secret[i : i + size] for i in range(len(secret) - size + 1)]


def assert_no_partial(text: str, secret: str = GITHUB_TOKEN) -> None:
    leaked = [w for w in windows(secret) if w in text]
    assert leaked == [], f"partial credential left behind: {leaked[:3]}"


def straddling(limit: int, inside: int, secret: str = GITHUB_TOKEN) -> str:
    """Text whose cut at ``limit`` (``limit - 3`` kept, then ``...``) falls ``inside`` chars into ``secret``.

    A space precedes the secret: BM-00's token patterns need a word boundary (glued tokens are a
    documented BM-00 limit, not a clip question).
    """
    start = limit - 3 - inside
    assert start >= 2
    return "x" * (start - 1) + " " + secret + " tail"


def test_clip_and_display_mask_the_full_text_before_cutting() -> None:
    for limit in LIMITS:
        for inside in (8, 20, len(GITHUB_TOKEN) - 5):
            text = straddling(limit, inside)
            assert GITHUB_TOKEN in text, "precondition: the whole token is in the input"
            cut_raw = text[: limit - 3]
            assert any(w in cut_raw for w in windows(GITHUB_TOKEN)), "precondition: a raw cut leaves a partial"
            assert_no_partial(masked_clip(text, limit))
            assert_no_partial(masked_display(text, limit))
            assert len(masked_clip(text, limit)) <= limit
            assert len(masked_display(text, limit)) <= limit
        aws = "y" * (limit - 3 - 10) + " " + AWS_KEY + " tail"
        assert_no_partial(masked_clip(aws, limit), AWS_KEY)
        assert_no_partial(masked_display(aws, limit), AWS_KEY)
    assert masked_clip("plain text", 64) == "plain text", "text without credentials is unchanged"
    sample = straddling(128, 20)
    assert clip(sample, 128) == sample[:125] + "...", "the raw helper BM-06 relies on is unchanged"
    assert display(sample, 128) == sample[:125] + "...", "the raw helper BM-06 relies on is unchanged"
    assert display("a\\b", 40) == "a\\\\b", "escaping is unchanged"


def test_text_too_long_to_mask_completely_is_withheld() -> None:
    long_text = "z" * MAX_TEXT_CHARS + GITHUB_TOKEN
    assert masked(long_text) == WITHHELD
    assert masked_clip(long_text, 256) == WITHHELD
    assert masked_display(long_text, 80) == WITHHELD
    assert masked("z" * MAX_TEXT_CHARS) == "z" * MAX_TEXT_CHARS, "at the limit the text is still masked and kept"
    known = KnownUnknowns(mask=True)
    known.add(long_text)
    assert known.items() == (WITHHELD,)


def test_exact_values_are_kept_or_withheld_never_cut() -> None:
    assert exact_or_none("/app/" + GITHUB_TOKEN, 1024) == "/app/" + GITHUB_TOKEN, "exact for the plan"
    assert exact_or_none("w" * 1025, 1024) is None
    assert exact_or_none("w" * 1024, 1024) == "w" * 1024


def test_errors_and_known_unknowns_are_masked_as_a_whole() -> None:
    error = unsupported("task is not runnable: " + straddling(400, 20))
    assert error.code is ErrorCode.UNSUPPORTED_ENVIRONMENT
    assert_no_partial(error.detail)
    composed = unsupported("password" + "=" + "hunter2hunter2")
    assert "hunter2hunter2" not in composed.detail, "pieces that are safe alone are masked once joined"
    known = KnownUnknowns(mask=True)
    known.add(straddling(280, 30))
    assert_no_partial(known.items()[0])


# --------------------------------------------------------------------------------------------
# describe() and plan() on tasks that plant straddling tokens in every clipped field
# --------------------------------------------------------------------------------------------
def _toml(hfx: Any, name: str, edit: dict[str, str]) -> Path:
    task: Path = hfx.copy("tasks/hello", name)
    path = task / "task.toml"
    text = path.read_text(encoding="utf-8")
    for old, new in edit.items():
        assert old in text, old
        text = text.replace(old, new, 1)
    path.write_text(text, encoding="utf-8", newline="\n")
    return task


def _blob(desc: Any) -> str:
    """The whole description as JSON (used only where every planted value lands in a clipped field)."""
    return json.dumps(desc.model_dump(mode="json"), ensure_ascii=False)


def test_task_toml_fields_are_masked_before_their_clips(hfx: Any, caplog: pytest.LogCaptureFixture) -> None:
    name = "org/" + "n" * (128 - 3 - 4 - 20 - 1) + "-" + GITHUB_TOKEN
    image = "registry.example.com/team/" + "i" * (256 - 3 - 26 - 15 - 1) + ":" + GITHUB_TOKEN
    schema = "1." + "s" * (64 - 3 - 2 - 10 - 1) + " " + GITHUB_TOKEN
    unknown_key = "k" * 60 + "-" + GITHUB_TOKEN
    task = _toml(
        hfx,
        "straddle",
        {
            'schema_version = "1.4"': f'schema_version = "{schema}"',
            'name = "boundary/hello"': f'name = "{name}"',
            'os = "linux"': f'os = "linux"\ndocker_image = "{image}"\n{unknown_key} = 1',
        },
    )
    for value in (name, image, schema):
        assert GITHUB_TOKEN in value
    with caplog.at_level(logging.INFO, logger="ontral_boundary.adapters"):
        desc = hfx.describe_path(task)
    details = desc.harbor
    assert details.task_name is not None
    for shown in (desc.task_ids[0], details.task_name, details.docker_image or "", details.schema_version or ""):
        assert_no_partial(shown)
    assert_no_partial(_blob(desc))
    assert caplog.records, "precondition: adapter events were logged"
    assert_no_partial("\n".join(r.getMessage() for r in caplog.records))  # log events too


def test_dockerfile_base_image_ref_is_masked_before_its_clip(hfx: Any) -> None:
    task = hfx.copy("tasks/hello", "from-ref")
    ref = "registry.example.com/" + "r" * (256 - 3 - 21 - 12 - 1) + ":" + GITHUB_TOKEN
    (task / "environment" / "Dockerfile").write_text(f"FROM {ref}\nRUN true\n", encoding="utf-8", newline="\n")
    desc = hfx.describe_path(task)
    assert desc.runtime is not None
    refs = [image.ref for image in desc.runtime.base_images]
    assert len(refs) == 1
    assert_no_partial(refs[0])
    assert desc.runtime.base_images[0].pinned_by_digest is False, "decided on the exact ref"


def test_compose_values_are_masked_before_their_clips(hfx: Any) -> None:
    image = "registry.example.com/" + "c" * (256 - 3 - 21 - 12 - 1) + ":" + GITHUB_TOKEN
    network = "n" * (128 - 3 - 12 - 1) + "-" + GITHUB_TOKEN
    external = "e" * (128 - 3 - 12 - 1) + "-" + GITHUB_TOKEN
    container = "k" * (128 - 3 - 12 - 1) + "-" + GITHUB_TOKEN
    compose = "\n".join(
        [
            "services:",
            "  main:",
            f"    container_name: {container}",
            "    networks:",
            f"      - {network}",
            "  db:",
            f"    image: {image}",
            "    volumes:",
            f"      - shared:/data/{'v' * 150}/{GITHUB_TOKEN}",
            "networks:",
            f"  {network}: {{}}",
            "volumes:",
            "  shared:",
            "    external: true",
            f"    name: {external}",
            "",
        ]
    )
    task = hfx.copy("tasks/hello", "compose-straddle")
    (task / "environment" / "docker-compose.yaml").write_text(compose, encoding="utf-8", newline="\n")
    desc = hfx.describe_path(task)
    topology = desc.harbor.topology
    assert topology is not None
    assert topology.status == "described"
    services = {s.name: s for s in topology.services}
    assert services["db"].image is not None
    assert services["main"].container_name is not None
    assert any(v.external_name for v in topology.volumes)
    shown = [
        services["db"].image,
        *services["main"].networks,
        services["main"].container_name,
        *services["db"].volumes,
        *(v.external_name or "" for v in topology.volumes),
        *desc.known_unknowns,
        *(o.detail for o in desc.observations),
    ]
    for text in shown:
        assert_no_partial(text)
    assert all(len(n.name) <= 128 for n in topology.networks), "over-long names are dropped, never cut"


def test_dataset_task_ids_and_errors_are_masked(hfx: Any, tmp_path: Path) -> None:
    dataset = tmp_path / "ds"
    long_name = "t" * (128 - 3 - 10 - 1) + "-" + AWS_KEY  # short enough for Windows MAX_PATH
    source = hfx.fixtures / "datasets" / "three" / "task-a"
    for name in ("task-a", long_name):
        target = dataset / name
        target.mkdir(parents=True)
        for file in ("task.toml", "instruction.md"):
            (target / file).write_bytes((source / file).read_bytes())
    adapter = HarborAdapter()
    root = hfx.tmp_root(dataset)
    desc = adapter.describe(root, hfx.walk(root))
    assert desc.format == "harbor-dataset"
    for text in (*desc.task_ids, *desc.harbor.dataset_tasks, *desc.known_unknowns):
        assert_no_partial(text, AWS_KEY)
    with pytest.raises(BoundaryError) as unknown:
        adapter.select_task(root, "nope")
    assert unknown.value.code is ErrorCode.INVALID_ARGUMENT
    assert_no_partial(unknown.value.detail, AWS_KEY)
    assert adapter.select_task(root, long_name).path.name == long_name, "selection matches the exact name"
    with pytest.raises(BoundaryError) as refused:
        adapter.plan(desc, RunKind.NOP, PlanOptions())
    assert_no_partial(refused.value.detail, AWS_KEY)


def test_a_long_workdir_is_withheld_and_plans_refused_never_cut(hfx: Any) -> None:
    exact = "/app/" + GITHUB_TOKEN
    fits = _toml(hfx, "workdir-ok", {'os = "linux"': f'os = "linux"\nworkdir = "{exact}"'})
    desc = hfx.describe_path(fits)
    assert desc.harbor.workdir == exact, "a value the plan executes stays exact"
    plan = HarborAdapter().plan(desc, RunKind.NOP, PlanOptions())
    assert {io.cwd for io in plan.phase_io} == {exact}, "the plan runs in the exact directory"
    too_long = "/w/" + "w" * 1010 + GITHUB_TOKEN
    over = _toml(hfx, "workdir-long", {'os = "linux"': f'os = "linux"\nworkdir = "{too_long}"'})
    desc_long = hfx.describe_path(over)
    assert desc_long.harbor.workdir is None, "withheld, not cut"
    assert any("workdir" in d.location for d in desc_long.harbor.defects)
    for text in (*desc_long.known_unknowns, *(f"{d.location} {d.problem}" for d in desc_long.harbor.defects)):
        assert_no_partial(text)
    with pytest.raises(BoundaryError) as refused:
        HarborAdapter().plan(desc_long, RunKind.NOP, PlanOptions())
    assert refused.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT


def test_long_environment_variable_names_are_withheld_and_plans_refused(hfx: Any) -> None:
    long_key = "K" * 70
    task = _toml(hfx, "env-key", {"[environment.env]": f'[environment.env]\n{long_key} = "1"\n{AWS_KEY} = "2"'})
    desc = hfx.describe_path(task)
    keys = [k for group in desc.harbor.env for k in group.keys]
    assert AWS_KEY in keys, "names within the limit stay exact (they are matched against the values)"
    assert long_key not in keys
    assert all(len(k) <= 64 for k in keys), "an over-long name is withheld, never cut"
    assert any("env" in d.location for d in desc.harbor.defects)
    with pytest.raises(BoundaryError) as refused:
        HarborAdapter().plan(desc, RunKind.NOP, PlanOptions())
    assert refused.value.code is ErrorCode.UNSUPPORTED_ENVIRONMENT


def test_reward_metric_and_reason_are_masked_before_their_clips() -> None:
    from ontral_boundary.contracts.ports import CollectedFile

    def collected(path: str, data: bytes) -> CollectedFile:
        import hashlib

        return CollectedFile(path=path, sha256="sha256:" + hashlib.sha256(data).hexdigest(), size=len(data), data=data)

    metric = "m" * (128 - 3 - 12 - 1) + "-" + GITHUB_TOKEN
    data = json.dumps({metric: 1}).encode("utf-8")
    observed = HarborReward().parse(CollectedFiles(files=(collected("/logs/verifier/reward.json", data),)))
    assert observed.status is RewardStatus.OBSERVED
    assert observed.metric is not None
    assert_no_partial(observed.metric)
    two = json.dumps({metric: 1, "other": 2}).encode("utf-8")
    unknown = HarborReward().parse(CollectedFiles(files=(collected("/logs/verifier/reward.json", two),)))
    assert unknown.status is RewardStatus.UNKNOWN
    assert_no_partial(json.dumps(unknown.model_dump(mode="json")))


def test_the_conformance_kit_masks_spied_arguments_before_cutting() -> None:
    import subprocess

    from ontral_boundary.adapters.conformance_kit import ExecutionAttemptedError, ExecutionSpy

    argv = ["x" * 104 + " " + GITHUB_TOKEN]
    assert GITHUB_TOKEN[:8] in str(argv)[:117], "precondition: a raw 120-character cut leaves a partial"
    with ExecutionSpy() as spy, pytest.raises(ExecutionAttemptedError):
        subprocess.Popen(argv)  # blocked by the spy before anything starts; nothing is executed
    assert len(spy.calls) == 1
    assert_no_partial(spy.calls[0])


def test_a_long_templated_variable_name_is_withheld_not_a_crash(hfx: Any) -> None:
    """Before Phase D a templated name over 64 characters failed the record's length check."""
    long_key = "T" * 70
    task = _toml(hfx, "env-template", {"[verifier.env]": f'[verifier.env]\n{long_key} = "${{HOST_VALUE}}"'})
    desc = hfx.describe_path(task)
    names = [n for group in desc.harbor.env for n in (*group.keys, *group.templated)]
    assert long_key not in names
    assert any("longer than 64 characters" in d.problem for d in desc.harbor.defects)
