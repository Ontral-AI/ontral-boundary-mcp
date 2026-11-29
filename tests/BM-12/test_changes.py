"""Change sets: kinds, order, classification of runtime inputs, COPY coverage and bounds."""

from __future__ import annotations

import pytest
from bm12_lab import AUDIT_V18, Lab, decisions

from ontral_boundary.contracts.enums import ChangeKind, ComponentClass
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.diff import changes
from ontral_boundary.diff.changes import (
    FileRow,
    RuntimeInputs,
    compute,
    compute_components,
    copy_covered,
    is_image_definition,
)
from ontral_boundary.diff.sources import StoreAudit, TargetPath, specific_runtime_paths
from ontral_boundary.inspection.dockerfile import DockerfileFacts

C = ComponentClass
D0 = "sha256:" + "0" * 64
D1 = "sha256:" + "1" * 64


def _row(path: str, cls: ComponentClass = C.TESTS, digest: str = D0, size: int = 1) -> FileRow:
    return FileRow(path, cls, digest, size)


def test_added_modified_removed_in_utf8_byte_order() -> None:
    base = {p: _row(p) for p in ("b.txt", "c.txt", "Z.txt")}
    target = {
        "b.txt": _row("b.txt", digest=D1),
        "a.txt": _row("a.txt"),
        "Z.txt": _row("Z.txt"),
        "é.txt": _row("é.txt"),
    }
    cs = compute(base, target, RuntimeInputs())
    assert [(c.path, c.change) for c in cs.changes] == [
        ("a.txt", ChangeKind.ADDED),
        ("b.txt", ChangeKind.MODIFIED),
        ("c.txt", ChangeKind.REMOVED),
        ("é.txt", ChangeKind.ADDED),
    ]
    assert cs.granularity == "file"
    assert cs.changed_paths == {"a.txt", "b.txt", "c.txt", "é.txt"}


def test_a_size_or_class_change_is_a_modification_of_every_class_involved() -> None:
    base = {"x": _row("x", C.TESTS), "y": _row("y", C.TESTS)}
    target = {"x": _row("x", C.GRADER), "y": _row("y", C.TESTS, size=2)}
    cs = compute(base, target, RuntimeInputs())
    assert [(c.path, c.change, c.component_class) for c in cs.changes] == [
        ("x", ChangeKind.MODIFIED, C.GRADER),
        ("y", ChangeKind.MODIFIED, C.TESTS),
    ]
    assert cs.changed_classes == {C.GRADER, C.TESTS}


@pytest.mark.parametrize(
    ("path", "cls", "adapter", "status"),
    [
        ("environment/Dockerfile", C.RUNTIME_IMAGE, "harbor", "classified"),
        ("environment/api.Dockerfile", C.RUNTIME_IMAGE, "harbor", "classified"),
        ("environment/Dockerfile.dev", C.RUNTIME_IMAGE, "harbor", "classified"),
        ("environment/.dockerignore", C.RUNTIME_IMAGE, "harbor", "classified"),
        ("environment/vendor/blob.bin", C.RUNTIME_IMAGE, "harbor", "runtime_input"),
        ("steps/a/workdir/x.csv", C.DATA, "harbor", "runtime_input"),
        ("README.md", C.OTHER, "harbor", "unclassified"),
        ("README.md", C.OTHER, "custom", "runtime_input"),
        ("environment/docker-compose.yaml", C.RUNTIME_TOPOLOGY, "harbor", "classified"),
        ("tests/test.sh", C.GRADER, "harbor", "classified"),
    ],
)
def test_runtime_input_classification(path: str, cls: ComponentClass, adapter: str, status: str) -> None:
    rules = RuntimeInputs.for_adapters(adapter, adapter)
    cs = compute({}, {path: _row(path, cls)}, rules)
    assert cs.changes[0].status == status
    assert (path in cs.unclassified) is (status != "classified")
    assert (path in cs.unclassified_runtime) is (status == "runtime_input")
    assert (cls in cs.changed_classes) is (status == "classified")


def test_a_path_is_classified_when_either_version_classifies_it() -> None:
    path = "environment/app/service.sh"
    rules = RuntimeInputs(target_specific=frozenset({path}))
    cs = compute({path: _row(path, C.RUNTIME_IMAGE)}, {path: _row(path, C.RUNTIME_IMAGE, D1)}, rules)
    assert cs.changes[0].status == "classified"
    assert cs.changed_classes == {C.RUNTIME_IMAGE}


def test_image_definition_names() -> None:
    assert is_image_definition("environment/Dockerfile")
    assert is_image_definition("Containerfile")
    assert not is_image_definition("environment/Dockerfile_notes.txt")
    assert not is_image_definition("environment/app/dockerfile.txt")


def test_copy_coverage_rules() -> None:
    paths = [
        "environment/app/service.sh",
        "environment/app/sub/x.json",
        "environment/fixtures/expected.json",
        "environment/vendor/blob.bin",
        "environment/top.txt",
        "tests/test.sh",
    ]
    assert copy_covered(paths, "environment", ["app/"]) == {"environment/app/service.sh", "environment/app/sub/x.json"}
    assert copy_covered(paths, "environment", ["./fixtures"]) == {"environment/fixtures/expected.json"}
    assert copy_covered(paths, "environment", ["*.txt"]) == {"environment/top.txt"}
    assert copy_covered(paths, "environment", ["."]) == {p for p in paths if p.startswith("environment/")}
    for nothing in (["$APP_DIR"], ["https://x.invalid/a"], ["../tests"], ["a\\b"], [""]):
        assert copy_covered(paths, "environment", nothing) == frozenset(), nothing
    many = ["no/such/dir"] * changes.MAX_COPY_PATTERNS + ["app/"]
    assert copy_covered(paths, "environment", many) == frozenset()  # sources past the bound cover nothing


def test_specific_runtime_paths_use_build_context_copies_only() -> None:
    files = {
        p: _row(p, C.RUNTIME_IMAGE)
        for p in ("environment/Dockerfile", "environment/app/a.sh", "environment/gen/b.sh", "environment/x/c.sh")
    }
    facts = DockerfileFacts.model_validate(
        {
            "path": "environment/Dockerfile",
            "parsed": True,
            "copies": [
                {"line": 2, "instruction": "COPY", "stage": 0, "sources": ["app/"], "dest": "/app/"},
                {
                    "line": 3,
                    "instruction": "COPY",
                    "stage": 1,
                    "sources": ["gen/"],
                    "dest": "/g/",
                    "from_stage": "build",
                },
                {"line": 4, "instruction": "COPY", "stage": 0, "sources": ["x/"], "dest": "/x/", "unresolved": True},
            ],
        }
    )
    assert specific_runtime_paths(None, [facts], files) == {"environment/app/a.sh"}
    unparsed = facts.model_copy(update={"parsed": False})
    assert specific_runtime_paths(None, [unparsed], files) == frozenset()


def test_component_change_sets_compare_class_digests() -> None:
    cs = compute_components({C.TESTS: D0, C.SPEC: D0}, {C.TESTS: D1, C.SPEC: D0, C.DATA: D0})
    assert cs.granularity == "component"
    assert cs.changes == ()
    assert cs.changed_classes == {C.TESTS, C.DATA}
    assert cs.files_changed(C.TESTS, D0) is None


def test_manifests_above_the_bound_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(changes, "MAX_FILES", 2)
    rows = {p: _row(p) for p in ("a", "b", "c")}
    with pytest.raises(BoundaryError) as caught:
        compute(rows, {}, RuntimeInputs())
    assert caught.value.code is ErrorCode.INPUT_TOO_LARGE


@pytest.mark.case("DIFF-UNKNOWN-001")
def test_control_a_copy_covered_build_context_file_is_a_classified_change(lab: Lab) -> None:
    """Control for the unclassified blob: once the target's Dockerfile COPYs ``vendor/``, the same added
    file is classified image content, so runtime evidence is INVALID (a definite change), not UNKNOWN."""
    base = lab.copy("lab-v18", "v18")
    packet, artifacts = lab.packet(base)
    lab.store_packet(packet, artifacts)
    target = lab.copy("lab-v18", "v18-vendor-copied")
    lab.overlay(target, "unknown-blob")
    dockerfile = target / "environment" / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8").replace("COPY app/ /app/", "COPY app/ /app/\nCOPY vendor/ /vendor/")
    dockerfile.write_text(text, encoding="utf-8", newline="\n")
    result = lab.service().diff(StoreAudit(AUDIT_V18), TargetPath(lab.rel(target)), lab.ctx())
    assert result.unclassified_changes == ()
    got = decisions(result)
    assert got["ev_persistence"] == "INVALID"
    assert "UNKNOWN" not in got.values()
