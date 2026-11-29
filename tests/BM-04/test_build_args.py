"""OCR-BM12-9 (R12-2), brief amendment E-A1: what each building service's build section says.

``Topology.builds`` has exactly one :class:`ServiceBuild` per topology service that builds
(``main`` always, from Harbor's base definition; overlay services with ``build``). Image-only
services have none. Each build records its context, Dockerfile and target with a kind, and its
build arguments in Compose merge order, classified from the YAML text alone:

* literal (numbers in plain decimal become strings; ``$$`` is a literal ``$``);
* interpolated (``$V``, ``${V}``, ``${V:-d}``, ``${V-d}``, ``${V:?e}``, ``${V?e}``);
* from_environment (``- NAME`` or ``NAME:`` with no value: Compose reads the host at build time);
* unsupported (``${V:+x}``, nested or malformed forms, defaults that interpolate, booleans,
  lists, maps, values over 512 characters, and numbers whose Compose string is not certain).

Exact strings (``value``, ``template``, ``default``) exist in memory only. ``not_fully_available``
lists configuration that can change build inputs but is not statically available. Nothing is
resolved from the host environment, ``.env`` contents are never read, nothing is executed.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ontral_boundary.adapters import harbor as harbor_pkg
from ontral_boundary.adapters.base import masked
from ontral_boundary.adapters.harbor import BuildArg, HarborAdapter, HarborDescription, ServiceBuild
from ontral_boundary.adapters.harbor.compose import analyse_compose, load_compose

EvidenceWriter = Callable[[str, Any], None]
PINNED = "python@sha256:" + "0" * 64
GITHUB_TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"  # synthetic, GitHub token shape
CASE = "ADAPTER-COMPOSE-001"


def _task(hfx: Any, name: str, compose: str | None, *, dockerfile: str | None = None) -> Path:
    copy: Path = hfx.copy("tasks/hello", name)
    if dockerfile is not None:
        (copy / "environment" / "Dockerfile").write_text(dockerfile, encoding="utf-8", newline="\n")
    if compose is not None:
        (copy / "environment" / "docker-compose.yaml").write_text(compose, encoding="utf-8", newline="\n")
    return copy


def _builds(hfx: Any, name: str, compose: str | None, **kw: Any) -> tuple[ServiceBuild, ...]:
    desc = hfx.describe_path(_task(hfx, name, compose, **kw))
    topology = desc.harbor.topology
    assert topology is not None
    builds: tuple[ServiceBuild, ...] = topology.builds
    return builds


def _main_args(hfx: Any, name: str, args_yaml: str) -> ServiceBuild:
    compose = "services:\n  main:\n    build:\n      args:\n" + args_yaml
    builds = _builds(hfx, name, compose)
    assert [b.service for b in builds] == ["main"]
    return builds[0]


def _arg(build: ServiceBuild, name: str) -> BuildArg:
    found = [a for a in build.args if a.name == name]
    assert len(found) == 1, [a.name for a in build.args]
    return found[0]


# --------------------------------------------------------------------------------------------
# Public shape
# --------------------------------------------------------------------------------------------
@pytest.mark.case(CASE)
def test_models_are_exported_from_the_public_harbor_package() -> None:
    assert harbor_pkg.BuildArg is BuildArg
    assert harbor_pkg.ServiceBuild is ServiceBuild
    assert {"BuildArg", "ServiceBuild"} <= set(harbor_pkg.__all__)
    assert set(ServiceBuild.model_fields) == {
        "service",
        "origin",
        "status",
        "context",
        "context_kind",
        "dockerfile",
        "dockerfile_kind",
        "target",
        "target_kind",
        "args",
        "args_complete",
        "not_fully_available",
    }
    assert set(BuildArg.model_fields) == {
        "name",
        "kind",
        "references",
        "has_default",
        "default_when_empty",
        "origin",
        "note",
        "value",
        "template",
        "default",
    }
    for exact in ("value", "template", "default"):
        assert BuildArg.model_fields[exact].exclude is True
        assert BuildArg.model_fields[exact].repr is False


@pytest.mark.case(CASE)
def test_existing_compose_service_and_topology_fields_are_unchanged() -> None:
    """E-A6 (1): the only addition is ``Topology.builds``; ComposeService is exactly as at f576efb9."""
    from ontral_boundary.adapters.harbor.description import ComposeService, Topology

    assert list(ComposeService.model_fields) == [
        "name",
        "origin",
        "image",
        "build_context",
        "dockerfile",
        "ports",
        "networks",
        "volumes",
        "depends_on",
        "network_mode",
        "container_name",
    ]
    assert list(Topology.model_fields) == [
        "status",
        "compose_file",
        "error",
        "services",
        "networks",
        "volumes",
        "main_built_from",
        "bind_mounts",
        "hidden_exposures",
        "builds",
    ]
    old_dump = {"status": "described", "compose_file": "environment/docker-compose.yaml", "services": []}
    assert Topology.model_validate(old_dump).builds == (), "an older dump reloads with no builds (BM-06 fails closed)"


# --------------------------------------------------------------------------------------------
# R12-2: the override of a pinned ARG default is visible
# --------------------------------------------------------------------------------------------
@pytest.mark.case(CASE)
def test_r12_2_compose_override_of_a_pinned_arg_default_is_described(hfx: Any, evidence: EvidenceWriter) -> None:
    compose = "services:\n  main:\n    build:\n      args:\n        BASE: python:3.12-slim\n"
    desc = hfx.describe_path(_task(hfx, "r12-2", compose, dockerfile=f"ARG BASE={PINNED}\nFROM ${{BASE}}\n"))
    topology = desc.harbor.topology
    assert topology is not None
    assert len(topology.builds) == 1
    build = topology.builds[0]
    assert build.service == "main"
    assert build.origin == "harbor_base+task_overlay"
    assert build.status == "described"
    assert (build.context, build.context_kind) == ("environment", "default")
    assert (build.dockerfile, build.dockerfile_kind) == ("environment/Dockerfile", "default")
    assert (build.target, build.target_kind) == (None, "none")
    assert build.args_complete is True
    assert build.not_fully_available == ()
    (arg,) = build.args
    assert (arg.name, arg.kind, arg.origin) == ("BASE", "literal", "task_overlay")
    assert arg.value == "python:3.12-slim", "the exact value is available in memory"
    assert arg.references == ()
    assert (arg.has_default, arg.default_when_empty, arg.template, arg.default) == (False, False, None, None)
    evidence("ocr_bm12_9_r12_2_build", build.model_dump(mode="json"))


@pytest.mark.case(CASE)
def test_main_without_overlay_build_has_the_harbor_base_build(hfx: Any) -> None:
    for name, compose in (("no-compose", None), ("image-only-overlay", "services:\n  main:\n    image: x:1\n")):
        builds = _builds(hfx, name, compose)
        assert len(builds) == 1, name
        build = builds[0]
        assert build.service == "main"
        assert build.origin == "harbor_base"
        assert build.status == "described"
        assert (build.context, build.context_kind) == ("environment", "default")
        assert (build.dockerfile, build.dockerfile_kind) == ("environment/Dockerfile", "default")
        assert (build.target_kind, build.args, build.args_complete) == ("none", (), True)
        assert build.not_fully_available == ()


@pytest.mark.case(CASE)
def test_exactly_one_build_per_building_service_and_none_for_image_only(hfx: Any) -> None:
    desc = hfx.describe("tasks/compose")
    topology = desc.harbor.topology
    assert topology is not None
    assert [s.name for s in topology.services] == ["main", "api", "db"]
    assert [b.service for b in topology.builds] == ["main", "api"], "db is image-only"
    api = topology.builds[1]
    assert api.origin == "task_overlay"
    assert (api.context, api.context_kind) == ("environment/api", "literal")
    assert (api.dockerfile, api.dockerfile_kind) == ("environment/api/Dockerfile", "default")
    by_name = {s.name: s for s in topology.services}
    for build in topology.builds:
        service = by_name[build.service]
        assert (build.context, build.dockerfile) == (service.build_context, service.dockerfile)


@pytest.mark.case(CASE)
def test_topology_unknown_has_no_builds(hfx: Any) -> None:
    desc = hfx.describe_path(_task(hfx, "bad-yaml", "services: [\n"))
    topology = desc.harbor.topology
    assert topology is not None
    assert topology.status == "unknown"
    assert topology.builds == ()


@pytest.mark.case(CASE)
@pytest.mark.parametrize(
    ("label", "build_yaml"),
    [("scalar", "    build: 5\n"), ("list", "    build: [a]\n"), ("args-scalar", "    build:\n      args: 5\n")],
)
def test_an_unanalysable_build_section_is_unknown(hfx: Any, label: str, build_yaml: str) -> None:
    builds = _builds(hfx, f"unknown-{label}", "services:\n  main:\n" + build_yaml)
    assert len(builds) == 1
    build = builds[0]
    assert build.status == "unknown"
    assert build.args == ()
    assert build.args_complete is False
    assert build.not_fully_available, "an unknown build always says why"


# --------------------------------------------------------------------------------------------
# Classification of argument values (mapping form)
# --------------------------------------------------------------------------------------------
LITERALS = [
    ("plain", "python:3.12-slim", "python:3.12-slim"),
    ("escaped-dollar", "'a$$b'", "a$b"),
    ("empty", "''", ""),
    ("int", "3", "3"),
    ("zero", "0", "0"),
    ("negative", "-5", "-5"),
    ("max-length", "'" + "x" * 512 + "'", "x" * 512),
]


@pytest.mark.case(CASE)
@pytest.mark.parametrize(("label", "yaml_value", "exact"), LITERALS)
def test_literal_values(hfx: Any, label: str, yaml_value: str, exact: str) -> None:
    arg = _arg(_main_args(hfx, f"lit-{label}", f"        A: {yaml_value}\n"), "A")
    assert arg.kind == "literal"
    assert arg.value == exact
    assert (arg.template, arg.default, arg.references, arg.has_default) == (None, None, (), False)


INTERPOLATED = [
    # label, value, references, has_default, default_when_empty, default
    ("braced", "'${BASE}'", ("BASE",), False, False, None),
    ("bare", "'$BASE'", ("BASE",), False, False, None),
    ("default-unset-or-empty", "'python:${V:-3.12}-slim'", ("V",), True, True, "python:3.12-slim"),
    ("default-unset", "'${V-x}'", ("V",), True, False, "x"),
    ("default-empty-text", "'${V:-}'", ("V",), True, True, ""),
    ("default-escaped-dollar", "'${V:-a$$b}'", ("V",), True, True, "a$b"),
    ("required-colon", "'${V:?need it}'", ("V",), False, False, None),
    ("required", "'${V?err}'", ("V",), False, False, None),
    ("two-defaults-mixed", "'${A:-a}${B-b}'", ("A", "B"), True, False, "ab"),
    ("one-without-default", "'${A:-a}$B'", ("A", "B"), False, False, None),
    ("repeated", "'$A$A'", ("A",), False, False, None),
]


@pytest.mark.case(CASE)
@pytest.mark.parametrize(("label", "yaml_value", "refs", "has_default", "when_empty", "default"), INTERPOLATED)
def test_interpolated_values(
    hfx: Any,
    *,
    label: str,
    yaml_value: str,
    refs: tuple[str, ...],
    has_default: bool,
    when_empty: bool,
    default: str | None,
) -> None:
    arg = _arg(_main_args(hfx, f"interp-{label}", f"        A: {yaml_value}\n"), "A")
    assert arg.kind == "interpolated"
    assert arg.references == refs
    assert (arg.has_default, arg.default_when_empty, arg.default) == (has_default, when_empty, default)
    assert arg.value is None, "an interpolated value is never resolved"
    assert arg.template == yaml_value.strip("'")


UNSUPPORTED = [
    ("alt-colon", "'${V:+x}'"),
    ("alt", "'${V+x}'"),
    ("nested-default", "'${V:-${W}}'"),
    ("default-interpolates", "'${V:-$W}'"),
    ("unclosed", "'${V'"),
    ("empty-name", "'${}'"),
    ("bad-name", "'${1V}'"),
    ("bad-operator", "'${V:x}'"),
    ("lone-dollar", "'a$'"),
    ("dollar-space", "'a$ b'"),
    ("too-long", "'" + "x" * 513 + "'"),
    ("bool", "true"),
    ("bool-yaml11", "yes"),
    ("list", "[1, 2]"),
    ("map", "{a: b}"),
    ("float", "3.10"),
    ("octal-looking", "010"),
    ("hex", "0x10"),
    ("plus-sign", "+5"),
    ("underscore", "1_000"),
    ("sexagesimal", "1:30"),
]


@pytest.mark.case(CASE)
@pytest.mark.parametrize(("label", "yaml_value"), UNSUPPORTED)
def test_unsupported_values(hfx: Any, label: str, yaml_value: str) -> None:
    build = _main_args(hfx, f"unsup-{label}", f"        A: {yaml_value}\n")
    arg = _arg(build, "A")
    assert arg.kind == "unsupported"
    assert (arg.value, arg.template, arg.default) == (None, None, None)
    assert arg.note, "an unsupported argument says why"
    assert build.args_complete is True, "the argument is listed; its kind says it cannot be used"


@pytest.mark.case(CASE)
def test_negative_zero_is_not_a_literal(hfx: Any) -> None:
    """R's NIT N1: PyYAML reads ``-0`` as 0, but Compose passes the text ``-0``; the guard
    ``text == str(value)`` makes it unsupported instead of a wrong literal ``0``."""
    assert load_compose("x: -0\n")["x"] == 0, "premise: PyYAML reads -0 as the integer 0"
    arg = _arg(_main_args(hfx, "negative-zero", "        A: -0\n"), "A")
    assert arg.kind == "unsupported"
    assert arg.value is None
    assert arg.note is not None
    assert "plain decimal" in arg.note


@pytest.mark.case(CASE)
def test_value_over_512_characters_says_so(hfx: Any) -> None:
    for label, yaml_value in (("string", "'" + "x" * 513 + "'"), ("integer", "1" * 600)):
        arg = _arg(_main_args(hfx, f"long-{label}", f"        A: {yaml_value}\n"), "A")
        assert arg.kind == "unsupported", label
        assert arg.note is not None
        assert "512" in arg.note


@pytest.mark.case(CASE)
def test_from_environment_in_both_forms(hfx: Any) -> None:
    mapping = _arg(_main_args(hfx, "env-map", "        TOKEN:\n"), "TOKEN")
    listed = _arg(_main_args(hfx, "env-list", "        - TOKEN\n"), "TOKEN")
    for arg in (mapping, listed):
        assert arg.kind == "from_environment"
        assert arg.references == ("TOKEN",)
        assert (arg.value, arg.template, arg.default, arg.has_default) == (None, None, None, False)


@pytest.mark.case(CASE)
def test_list_form_order_duplicates_and_bad_entries(hfx: Any) -> None:
    build = _main_args(
        hfx,
        "list-form",
        "        - BASE=python:3.12\n        - TOKEN\n        - EMPTY=\n        - X=${Y:-z}\n"
        "        - BASE=python:3.13\n        - 5\n",
    )
    assert [a.name for a in build.args] == ["BASE", "TOKEN", "EMPTY", "X"]
    base = build.args[0]
    assert (base.kind, base.value) == ("literal", "python:3.13"), "last one wins"
    assert base.note is not None
    assert "more than once" in base.note
    assert (build.args[2].kind, build.args[2].value) == ("literal", "")
    assert (build.args[3].kind, build.args[3].default) == ("interpolated", "z")
    assert build.args_complete is False, "the entry 5 is neither NAME nor NAME=value"
    assert build.not_fully_available


@pytest.mark.case(CASE)
def test_mapping_form_keeps_compose_order(hfx: Any) -> None:
    build = _main_args(hfx, "order", "        Z: '1'\n        A: '2'\n        M: '3'\n")
    assert [a.name for a in build.args] == ["Z", "A", "M"]
    assert [a.origin for a in build.args] == ["task_overlay"] * 3
    assert all(a.note is None for a in build.args)


@pytest.mark.case(CASE)
def test_numbers_without_source_text_are_unsupported() -> None:
    doc = load_compose("services:\n  main:\n    build:\n      args:\n        A: 3\n")
    analysis = analyse_compose(doc, has_dockerfile=True)
    (build,) = analysis.builds
    assert _arg(build, "A").kind == "unsupported", "without the YAML text the number's spelling is unknown"
    analysis = analyse_compose(
        doc, has_dockerfile=True, source="services:\n  main:\n    build:\n      args:\n        A: 3\n"
    )
    assert _arg(analysis.builds[0], "A").value == "3"
    broken = analyse_compose(doc, has_dockerfile=True, source="services: [\n")
    assert _arg(broken.builds[0], "A").kind == "unsupported", "a source that does not load gives no number text"


@pytest.mark.case(CASE)
def test_a_bound_breach_on_the_second_read_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """The numeric second read runs ``scan_yaml`` first; a breach means no number text, never a load."""
    import yaml

    from ontral_boundary.adapters.harbor import compose as compose_mod
    from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

    doc = load_compose("services:\n  main:\n    build:\n      args:\n        A: 3\n")
    layers = "".join(f"l{i}: &l{i} [{', '.join([f'*l{i - 1}'] * 10)}]\n" for i in range(1, 7))
    bomb = (
        "l0: &l0 [x, x, x, x, x, x, x, x, x, x]\n"
        + layers
        + "services:\n  main:\n    build:\n      args:\n        A: 3\n"
    )
    with pytest.raises(BoundaryError) as raised:
        compose_mod.scan_yaml(bomb)
    assert raised.value.code is ErrorCode.INPUT_TOO_LARGE, "premise: the text breaches the expansion bound"
    scanned: list[int] = []
    loaders: list[object] = []
    original_scan, original_load = compose_mod.scan_yaml, yaml.load

    def scan_spy(text: str) -> int:
        scanned.append(len(text))
        return original_scan(text)

    def load_spy(stream: Any, Loader: Any) -> Any:  # noqa: N803 - yaml.load's own parameter name
        loaders.append(Loader)
        return original_load(stream, Loader=Loader)

    monkeypatch.setattr(compose_mod, "scan_yaml", scan_spy)
    monkeypatch.setattr(yaml, "load", load_spy)
    analysis = analyse_compose(doc, has_dockerfile=True, source=bomb)
    assert _arg(analysis.builds[0], "A").kind == "unsupported", "no number text: the argument fails closed"
    assert scanned == [len(bomb)], "the second read is bounded by scan_yaml"
    assert loaders == [], "nothing is constructed after a bound breach"


@pytest.mark.case(CASE)
def test_non_string_names_and_too_many_args_mark_the_args_incomplete(hfx: Any) -> None:
    build = _main_args(hfx, "int-name", "        1: a\n        B: b\n")
    assert [a.name for a in build.args] == ["B"]
    assert build.args_complete is False
    assert any("not a string" in r for r in build.not_fully_available)
    many = "".join(f"        A{i}: v\n" for i in range(300))
    build = _main_args(hfx, "too-many", many)
    assert len(build.args) == 256
    assert build.args_complete is False
    assert any("more than 256" in r for r in build.not_fully_available)


@pytest.mark.case(CASE)
def test_build_keys_extension_interpolated_and_withheld_service(hfx: Any) -> None:
    (build,) = _builds(hfx, "x-key", "services:\n  main:\n    build: {x-note: 1, context: .}\n")
    assert build.not_fully_available == (), "x-* extension keys are ignored"
    (build,) = _builds(hfx, "interp-key", "services:\n  main:\n    build: {$K: 1}\n")
    assert any("interpolated build key" in r for r in build.not_fully_available)
    assert any("does not analyse" in r for r in build.not_fully_available)
    (build,) = _builds(
        hfx, "remote-dockerfile", "services:\n  main:\n    build: {context: 'git@example.invalid:r', dockerfile: D}\n"
    )
    assert (build.context_kind, build.dockerfile, build.dockerfile_kind) == ("remote", None, "literal")
    builds = _builds(hfx, "secret-service", f"services:\n  {GITHUB_TOKEN}:\n    build: ./h\n")
    assert len(builds) == 2
    assert builds[0].service == "main"
    secret = builds[1]
    assert secret.service != GITHUB_TOKEN
    assert GITHUB_TOKEN not in json.dumps(secret.model_dump(mode="json"))
    assert (secret.status, secret.args_complete) == ("unknown", False)


# --------------------------------------------------------------------------------------------
# Context, Dockerfile and target kinds
# --------------------------------------------------------------------------------------------
PATHS = [
    # label, main build yaml, (context, context_kind), (dockerfile, dockerfile_kind), (target, target_kind)
    ("string-form", "build: ./sub", ("environment/sub", "literal"), ("environment/sub/Dockerfile", "default"), None),
    (
        "task-root",
        "build: {context: .., dockerfile: environment/Dockerfile}",
        (".", "literal"),
        ("environment/Dockerfile", "literal"),
        None,
    ),
    (
        "dockerfile-only",
        "build: {dockerfile: Dockerfile.dev}",
        ("environment", "default"),
        ("environment/Dockerfile.dev", "literal"),
        None,
    ),
    ("remote", "build: https://example.invalid/r.git", (None, "remote"), (None, "default"), None),
    ("interp-context", "build: {context: '${CTX}'}", (None, "interpolated"), (None, "default"), None),
    ("absolute-context", "build: {context: /srv}", (None, "outside_task"), (None, "default"), None),
    ("escaping-context", "build: {context: ../../x}", (None, "outside_task"), (None, "default"), None),
    ("bad-context", "build: {context: 5}", (None, "invalid"), (None, "default"), None),
    ("empty-context", "build: {context: ''}", (None, "invalid"), (None, "default"), None),
    ("abs-dockerfile", "build: {dockerfile: /x/Dockerfile}", ("environment", "default"), (None, "outside_task"), None),
    ("escaping-dockerfile", "build: {dockerfile: ../../D}", ("environment", "default"), (None, "outside_task"), None),
    ("interp-dockerfile", "build: {dockerfile: '$DF'}", ("environment", "default"), (None, "interpolated"), None),
    ("inline", "build: {dockerfile_inline: 'FROM x'}", ("environment", "default"), (None, "inline"), None),
    (
        "both-dockerfiles",
        "build: {dockerfile: D, dockerfile_inline: 'FROM x'}",
        ("environment", "default"),
        (None, "invalid"),
        None,
    ),
    ("bad-dockerfile", "build: {dockerfile: [x]}", ("environment", "default"), (None, "invalid"), None),
    (
        "target",
        "build: {target: builder}",
        ("environment", "default"),
        ("environment/Dockerfile", "default"),
        ("builder", "literal"),
    ),
    (
        "interp-target",
        "build: {target: '${T}'}",
        ("environment", "default"),
        ("environment/Dockerfile", "default"),
        (None, "interpolated"),
    ),
    (
        "bad-target",
        "build: {target: 3}",
        ("environment", "default"),
        ("environment/Dockerfile", "default"),
        (None, "invalid"),
    ),
    (
        "empty-target",
        "build: {target: ''}",
        ("environment", "default"),
        ("environment/Dockerfile", "default"),
        (None, "invalid"),
    ),
]


@pytest.mark.case(CASE)
@pytest.mark.parametrize(("label", "build_yaml", "context", "dockerfile", "target"), PATHS)
def test_context_dockerfile_and_target_kinds(
    hfx: Any,
    *,
    label: str,
    build_yaml: str,
    context: tuple[str | None, str],
    dockerfile: tuple[str | None, str],
    target: tuple[str | None, str] | None,
) -> None:
    builds = _builds(hfx, f"path-{label}", f"services:\n  main:\n    {build_yaml}\n")
    assert len(builds) == 1
    build = builds[0]
    assert build.status == "described"
    assert (build.context, build.context_kind) == context
    assert (build.dockerfile, build.dockerfile_kind) == dockerfile
    assert (build.target, build.target_kind) == (target or (None, "none"))


@pytest.mark.case(CASE)
def test_interpolated_build_paths_are_not_fully_available(hfx: Any) -> None:
    for label, build_yaml in (
        ("context", "build: {context: '${CTX}'}"),
        ("dockerfile", "build: {dockerfile: '$DF'}"),
        ("target", "build: {target: '${T}'}"),
    ):
        (build,) = _builds(hfx, f"nfa-interp-{label}", f"services:\n  main:\n    {build_yaml}\n")
        assert any("interpolat" in r for r in build.not_fully_available), (label, build.not_fully_available)


# --------------------------------------------------------------------------------------------
# not_fully_available
# --------------------------------------------------------------------------------------------
REASONS = [
    # label, compose text, extra files {rel: text}, service, expected reason fragment
    ("env-file", "services:\n  main:\n    env_file: vars.env\n", {}, "main", "env_file"),
    (
        "extends",
        "services:\n  helper:\n    build: ./h\n    extends: {service: main}\n",
        {},
        "helper",
        "extends",
    ),
    ("include", "include: [other.yaml]\nservices: {}\n", {}, "main", "include"),
    ("profiles", "services:\n  helper:\n    build: ./h\n    profiles: [debug]\n", {}, "helper", "profiles"),
    ("unsupported-key", "services:\n  main:\n    build: {frobnicate: 1}\n", {}, "main", "frobnicate"),
    (
        "additional-contexts",
        "services:\n  main:\n    build: {additional_contexts: {python: 'docker-image://python:3.12'}}\n",
        {},
        "main",
        "additional_contexts",
    ),
    ("interpolated-arg-name", "services:\n  main:\n    build:\n      args:\n        $X: a\n", {}, "main", "interpolat"),
    ("dotenv-environment", "services: {}\n", {"environment/.env": "BASE=python:3.12\n"}, "main", ".env"),
    ("dotenv-root", None, {".env": "COMPOSE_FILE=x.yaml\n"}, "main", ".env"),
    (
        "other-compose-file",
        "services: {}\n",
        {"environment/compose.override.yaml": "services: {}\n"},
        "main",
        "another",
    ),
    ("root-compose-file", None, {"docker-compose.yaml": "services: {}\n"}, "main", "another compose file"),
]


@pytest.mark.case(CASE)
@pytest.mark.parametrize(("label", "compose", "extra", "service", "fragment"), REASONS)
def test_not_fully_available_reasons(
    hfx: Any, *, label: str, compose: str | None, extra: dict[str, str], service: str, fragment: str
) -> None:
    path = _task(hfx, f"nfa-{label}", compose)
    for rel, text in extra.items():
        (path / rel).write_text(text, encoding="utf-8", newline="\n")
    desc = hfx.describe_path(path)
    topology = desc.harbor.topology
    assert topology is not None
    by_service = {b.service: b for b in topology.builds}
    assert service in by_service, [b.service for b in topology.builds]
    reasons = by_service[service].not_fully_available
    assert any(fragment in r for r in reasons), reasons
    dump = json.dumps(desc.model_dump(mode="json"))
    assert "BASE=python" not in dump, ".env contents are never read"
    assert "x.yaml" not in dump, ".env contents are never read"


@pytest.mark.case(CASE)
def test_dotenv_is_never_read(hfx: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """The adapter's only file reader never opens a ``.env`` (identity hashing uses the walk's digests)."""
    from ontral_boundary.adapters.harbor import adapter as adapter_mod
    from ontral_boundary.workspace.readers import read_bytes

    read: list[str] = []

    def spy(path: Any) -> bytes:
        read.append(str(path))
        return read_bytes(path)

    monkeypatch.setattr(adapter_mod, "read_bytes", spy)
    path = _task(hfx, "dotenv-unread", "services: {}\n")
    (path / "environment" / ".env").write_text("A=1\n", encoding="utf-8", newline="\n")
    (path / ".env").write_text("A=1\n", encoding="utf-8", newline="\n")
    hfx.describe_path(path)
    assert read, "the spy sees the adapter's reads"
    assert not [p for p in read if p.replace("\\", "/").endswith(".env")], read


# --------------------------------------------------------------------------------------------
# Confidentiality: exact strings are in memory only; serialized text is masked
# --------------------------------------------------------------------------------------------
@pytest.mark.case(CASE)
def test_exact_values_are_never_serialized_logged_or_shown(
    hfx: Any, caplog: pytest.LogCaptureFixture, evidence: EvidenceWriter
) -> None:
    assert masked(GITHUB_TOKEN) != GITHUB_TOKEN, "premise: the token is credential-shaped"
    compose = (
        "services:\n  main:\n    build:\n      args:\n"
        f"        TOKEN: {GITHUB_TOKEN}\n"
        f"        T2: 'x${{V:-{GITHUB_TOKEN}}}'\n"
        f"        T3: '${{{GITHUB_TOKEN[:8]}_X}}'\n"
    )
    with caplog.at_level(logging.DEBUG):
        desc = hfx.describe_path(_task(hfx, "secret-arg", compose))
    build = desc.harbor.topology.builds[0]
    token, t2 = _arg(build, "TOKEN"), _arg(build, "T2")
    assert (token.kind, token.value) == ("literal", GITHUB_TOKEN), "exact in memory"
    assert (t2.kind, t2.default) == ("interpolated", "x" + GITHUB_TOKEN)
    dump = json.dumps(desc.model_dump(mode="json"))
    assert GITHUB_TOKEN not in dump
    assert GITHUB_TOKEN not in desc.model_dump_json()
    assert GITHUB_TOKEN not in repr(desc)
    assert GITHUB_TOKEN not in repr(build)
    assert GITHUB_TOKEN not in caplog.text
    for key in ("value", "template", "default"):
        assert key not in token.model_dump(mode="json")
    reloaded = HarborDescription.model_validate_json(desc.model_dump_json())
    assert reloaded.harbor.topology is not None
    assert [a.name for a in reloaded.harbor.topology.builds[0].args] == ["TOKEN", "T2", "T3"]
    for arg in reloaded.harbor.topology.builds[0].args:
        assert (arg.value, arg.template, arg.default) == (None, None, None)
    evidence("ocr_bm12_9_secret_arg_dump", build.model_dump(mode="json"))


@pytest.mark.case(CASE)
def test_credential_shaped_names_are_masked_and_mark_the_args_incomplete(hfx: Any) -> None:
    build = _main_args(hfx, "secret-name", f"        {GITHUB_TOKEN}: a\n")
    (arg,) = build.args
    assert arg.name != GITHUB_TOKEN
    assert GITHUB_TOKEN not in arg.name
    assert arg.kind == "unsupported"
    assert arg.value is None
    assert build.args_complete is False
    assert build.not_fully_available


@pytest.mark.case(CASE)
def test_serialized_text_fields_are_masked(hfx: Any) -> None:
    compose = (
        "services:\n  main:\n    build:\n"
        f"      context: '{GITHUB_TOKEN}'\n      target: '{GITHUB_TOKEN}'\n"
        f"      args:\n        A: '${{{GITHUB_TOKEN}}}'\n        B: [1]\n"
    )
    desc = hfx.describe_path(_task(hfx, "secret-paths", compose))
    build = desc.harbor.topology.builds[0]
    dumped = json.dumps(build.model_dump(mode="json"))
    assert GITHUB_TOKEN not in dumped
    assert build.context is None, "a credential-shaped path is withheld, not shown"
    assert build.target is None
    assert build.not_fully_available


# --------------------------------------------------------------------------------------------
# Nothing else changes
# --------------------------------------------------------------------------------------------
@pytest.mark.case(CASE)
def test_build_args_do_not_change_restricted_hidden_oracle_or_capabilities(hfx: Any) -> None:
    adapter = HarborAdapter()
    plain = hfx.describe_path(_task(hfx, "cmp-plain", "services:\n  main:\n    build: {context: .}\n"), adapter)
    with_args = hfx.describe_path(
        _task(
            hfx,
            "cmp-args",
            "services:\n  main:\n    build:\n      context: .\n      args: {BASE: 'python:3.12', TOKEN: null}\n",
        ),
        adapter,
    )
    assert plain.harbor.restricted == with_args.harbor.restricted == ()
    assert plain.capabilities == with_args.capabilities
    assert plain.known_unknowns == with_args.known_unknowns
    assert [o.rule for o in plain.observations] == [o.rule for o in with_args.observations]
    assert plain.reward_source == with_args.reward_source
    assert plain.reference_solution == with_args.reference_solution
    assert plain.harbor.topology.hidden_exposures == with_args.harbor.topology.hidden_exposures
