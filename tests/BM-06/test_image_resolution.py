"""Effective base-image resolution (OCR-BM12-9, P5 section 7).

Covered here:
- the nine cases at the resolver;
- the E-A1 consumer mapping with BM-04's public ``ServiceBuild`` / ``BuildArg``, and every
  fail-closed rule of E-A1 item 7 as corrected by E-A9;
- BM-04's restricted keys (R's S42);
- the build plan;
- the synthetic ``res-cases`` and the BM-17 Reservation Lab, inspected end to end with the real
  producer (BM-04 b36133c9, merged from integration 7fe4d9c9);
- BM-12's fail-closed check on the result;
- identity invariance against values computed by the code of integration commit f576efb9.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from ontral_boundary.adapters.harbor import BuildArg, ServiceBuild
from ontral_boundary.contracts.ports import AdapterDescription
from ontral_boundary.contracts.records import BaseImage, ReferenceSolution, RewardSource, RuntimeInfo
from ontral_boundary.diff.sources import base_images_literal
from ontral_boundary.inspection.build_inputs import (
    COMPOSE_UNKNOWN,
    PREDEFINED_ARGS,
    UNATTRIBUTED,
    UNESTABLISHED_SUFFIX,
    ArgValue,
    BuildInputs,
    plan_from_topology,
    service_inputs,
)
from ontral_boundary.inspection.dockerfile import DockerfileFacts, digest_pinned, parse_dockerfile
from ontral_boundary.inspection.facts import StaticFacts
from ontral_boundary.inspection.manifest import base_images
from ontral_boundary.inspection.observations import evaluate

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
GOLDEN = json.loads((HERE / "golden" / "identity_f576efb9.json").read_text(encoding="utf-8"))["trees"]
DIGEST = "558bb81cf74f2d2d82ca9f2722c5f930d4357db703cc293574c77ac1d3198a61"
PIN = f"python:3.12-slim@sha256:{DIGEST}"
# BM-17 re-pinned both Reservation Labs (OCR-BM17-W1); the BM-06 fixtures keep PIN.
LAB_PIN = "python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"
DF = "environment/Dockerfile"
TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
NL = chr(10)
ARG_KINDS_PRODUCED = ("literal", "interpolated", "from_environment", "unsupported")


# ------------------------------------------------------------------------------ BM-04 records
def make_arg(name: str, value: str | None = None, kind: str = "literal", **extra: Any) -> BuildArg:
    """A public BM-04 ``BuildArg``; ``value`` is its in-memory exact value (``None`` after a reload)."""
    fields: dict[str, Any] = {"name": name, "kind": kind, "origin": "task_overlay", "value": value, **extra}
    if kind not in ARG_KINDS_PRODUCED:  # a kind BM-04 does not produce today: BM-06 must still fail closed
        return BuildArg.model_construct(**fields)
    return BuildArg(**fields)


def make_build(service: str = "main", origin: str = "harbor_base", **extra: Any) -> ServiceBuild:
    """A public BM-04 ``ServiceBuild``; the defaults are Harbor's base ``main`` (``build.base_build``)."""
    fields: dict[str, Any] = {
        "service": service,
        "origin": origin,
        "status": "described",
        "context": "environment",
        "context_kind": "default",
        "dockerfile": DF,
        "dockerfile_kind": "default",
        "target_kind": "none",
        "args_complete": True,
        **extra,
    }
    if fields["status"] not in ("described", "unknown"):  # a status BM-04 does not produce today
        return ServiceBuild.model_construct(**fields)
    return ServiceBuild(**fields)


@dataclass(frozen=True)
class Service:
    """The existing BM-04 ``ComposeService`` fields BM-06 reads (``ComposeService`` is not exported)."""

    name: str = "main"
    build_context: str | None = "environment"
    dockerfile: str | None = DF


def _passes(service: str = "main", **args: str | None) -> BuildInputs:
    """A build with complete, described arguments; ``None`` marks one inspection cannot use."""
    values = {
        k: ArgValue(k, v, None if v is not None else f"services.{service}.build.args.{k}: unusable")
        for k, v in args.items()
    }
    return BuildInputs(service=service, build_known=True, args_known=True, args=MappingProxyType(values))


def _refs(facts: DockerfileFacts) -> list[tuple[str, bool, str | None, bool, bool]]:
    return [(i.ref, i.resolved, i.resolution, i.pinned_by_digest, i.stage_ref) for i in facts.base_images]


# ------------------------------------------------------------------------------ the nine cases (resolver)
ARG_PIN = f"ARG BASE={PIN}\nFROM ${{BASE}}\n"
CASES: list[tuple[str, str, Sequence[BuildInputs], list[tuple[str, bool, str | None, bool, bool]], str | None]] = [
    ("1 literal FROM", f"FROM {PIN}\n", (), [(PIN, True, "literal", True, False)], None),
    ("1 literal, unpinned", "FROM python:3.12-slim\n", (), [("python:3.12-slim", True, "literal", False, False)], None),
    (
        "2 ARG default, no build information",
        ARG_PIN,
        (),
        [("${BASE}", False, "unresolved", False, False)],
        "not described by the adapter",
    ),
    (
        "2 ARG default, a build that passes nothing",
        ARG_PIN,
        [BuildInputs.no_overrides("main")],
        [(PIN, True, "arg_default", True, False)],
        "the Dockerfile default applies",
    ),
    (
        "3 literal override of a pinned default",
        ARG_PIN,
        [_passes(BASE="python:3.12-slim")],
        [("python:3.12-slim", True, "build_arg", False, False)],
        "passes a literal value",
    ),
    (
        "3 pinned literal override of an unpinned default",
        "ARG BASE=python:3.12-slim\nFROM ${BASE}\n",
        [_passes(BASE=PIN)],
        [(PIN, True, "build_arg", True, False)],
        "passes a literal value",
    ),
    (
        "4 interpolated override",
        ARG_PIN,
        [_passes(BASE=None)],
        [("${BASE}", False, "unresolved", False, False)],
        "services.main.build.args.BASE: unusable",
    ),
    (
        "5 no default and no override",
        "ARG BASE\nFROM ${BASE}\n",
        [BuildInputs.no_overrides("main")],
        [("${BASE}", False, "unresolved", False, False)],
        "has no literal default and the build passes no value",
    ),
    (
        "5 an argument not declared before the first FROM",
        "FROM python:${TAG}\n",
        [_passes(TAG="3.12")],
        [("python:${TAG}", False, "unresolved", False, False)],
        "not declared by an ARG before the first FROM",
    ),
    (
        "6 stage aliases, literal and through an argument",
        f"ARG BASE={PIN}\nARG STAGE=build\nFROM ${{BASE}} AS Build\n"
        "FROM build\nFROM BUILD AS second\nFROM ${STAGE}\n",
        [BuildInputs.no_overrides("main")],
        [
            (PIN, True, "arg_default", True, False),
            ("build", True, "literal", False, True),
            ("BUILD", True, "literal", False, True),
            ("build", True, "arg_default", False, True),
        ],
        None,
    ),
    (
        "6 a stage reference is a stage even when the build is unknown",
        f"FROM {PIN} AS build\nFROM build\n",
        [BuildInputs.unknown(UNATTRIBUTED)],
        [(PIN, False, "unresolved", False, False), ("build", True, "literal", False, True)],
        "no established build uses this one",
    ),
    (
        "7 operator forms",
        f"ARG BASE={PIN}\nFROM ${{BASE:-python:3.12}}\nFROM python:${{BASE:+3.12}}\n",
        [BuildInputs.no_overrides("main")],
        [
            ("${BASE:-python:3.12}", False, "unresolved", False, False),
            ("python:${BASE:+3.12}", False, "unresolved", False, False),
        ],
        "uses an operator form",
    ),
    (
        "7 a builder-set platform argument",
        "ARG TARGETARCH=amd64\nFROM --platform=$BUILDPLATFORM python:3.12-slim-${TARGETARCH}\n",
        [_passes(TARGETARCH="amd64")],
        [("python:3.12-slim-${TARGETARCH}", False, "unresolved", False, False)],
        "set by the builder",
    ),
    (
        "7 a value that is not a valid reference, or carries '$'",
        "ARG TAG=\nARG BASE=x\nFROM python:${TAG}\nFROM ${BASE}\n",
        [_passes(BASE="$OTHER")],
        [("python:${TAG}", False, "unresolved", False, False), ("${BASE}", False, "unresolved", False, False)],
        "does not expand to a valid image reference",
    ),
    (
        "9 arguments from configuration not fully available",
        f"{ARG_PIN}FROM {PIN}\n",
        [BuildInputs(service="main", build_known=True, args_known=False, reason="service main: not fully available")],
        [("${BASE}", False, "unresolved", False, False), (PIN, True, "literal", True, False)],
        "service main: not fully available",
    ),
]


@pytest.mark.parametrize(("label", "text", "builds", "expected", "note"), CASES, ids=[c[0] for c in CASES])
def test_the_nine_cases_at_the_resolver(
    label: str,
    text: str,
    builds: Sequence[BuildInputs],
    expected: list[tuple[str, bool, str | None, bool, bool]],
    note: str | None,
) -> None:
    facts = parse_dockerfile(text, DF, builds)
    assert _refs(facts) == expected, label
    for ref in facts.base_images:
        assert not ref.pinned_by_digest or ref.resolved  # never a pin claim for an unresolved base
        assert ref.from_build_arg == ("$" in ref.ref or ref.resolution in ("arg_default", "build_arg"))
    if note is not None:
        assert any(note in n for n in facts.notes), facts.notes
    arg_lines = {ref.line for ref in facts.base_images if ref.from_build_arg and not ref.stage_ref}
    for line in arg_lines:  # every ARG-dependent FROM is noted with BM-12's marker
        assert any(f":{line}:" in n and "build argument" in n for n in facts.notes), (line, facts.notes)


def test_case_8_each_dockerfile_is_resolved_for_the_builds_that_use_it() -> None:
    alt = "environment/alt/Dockerfile.alt"
    plan = plan_from_topology(
        "described",
        [Service("main", "environment/alt", alt), Service("api"), Service("worker"), Service("db", None, None)],
        [
            make_build(
                "main",
                "harbor_base+task_overlay",
                context="environment/alt",
                context_kind="literal",
                dockerfile=alt,
                dockerfile_kind="literal",
                args=(make_arg("BASE", PIN),),
            ),
            make_build("api", "task_overlay", args=(make_arg("BASE", "python:3.12-slim"),)),
            make_build("worker", "task_overlay"),
        ],
    )
    assert plan.unestablished == ()
    assert _refs(parse_dockerfile("ARG BASE\nFROM ${BASE}\n", alt, plan.inputs_for(alt))) == [
        (PIN, True, "build_arg", True, False)
    ]
    shared = parse_dockerfile(ARG_PIN, DF, plan.inputs_for(DF))  # two builds: one effective base each
    assert _refs(shared) == [
        ("python:3.12-slim", True, "build_arg", False, False),
        (PIN, True, "arg_default", True, False),
    ]
    assert [i.line for i in shared.base_images] == [2, 2]
    assert any("service api passes a literal value" in n for n in shared.notes)
    assert any("service worker passes no value" in n for n in shared.notes)
    assert plan.inputs_for("environment/Other.Dockerfile") == (BuildInputs.no_build_information(),)


def test_case_8_an_unestablished_dockerfile_leaves_every_unattributed_base_unresolved() -> None:
    plan = plan_from_topology(
        "described",
        [Service("main", "environment", None)],
        [make_build(dockerfile=None, dockerfile_kind="interpolated", not_fully_available=("build.dockerfile",))],
    )
    assert plan.unestablished == (f"service main: its Dockerfile is interpolated; {UNESTABLISHED_SUFFIX}",)
    assert "build arguments" in plan.unestablished[0]
    facts = parse_dockerfile(f"FROM {PIN}\n", DF, plan.inputs_for(DF))
    assert _refs(facts) == [(PIN, False, "unresolved", False, False)]


def test_the_harbor_base_main_proves_that_no_argument_is_passed() -> None:
    """A Dockerfile-only task: BM-04's base ``main`` record (described, no args, complete) lets the default apply."""
    plan = plan_from_topology("absent", [Service()], [make_build()])
    assert plan.unestablished == ()
    assert _refs(parse_dockerfile(ARG_PIN, DF, plan.inputs_for(DF))) == [(PIN, True, "arg_default", True, False)]


# ------------------------------------------------------------------------------ E-A1 mapping (item 7)
UNESTABLISHED: list[tuple[str, list[Service], list[ServiceBuild], str]] = [
    ("status unknown", [Service()], [make_build(status="unknown", args_complete=False)], "could not be analysed"),
    ("an unrecognised status", [Service()], [make_build(status="other")], "could not be analysed"),
    (
        "interpolated context",
        [Service(build_context=None, dockerfile=None)],
        [make_build(context=None, context_kind="interpolated", dockerfile=None)],
        "its build context is interpolated",
    ),
    (
        "remote context",
        [Service(build_context=None, dockerfile=None)],
        [make_build(context=None, context_kind="remote", dockerfile=None)],
        "its build context is remote",
    ),
    ("context outside the task", [Service()], [make_build(context_kind="outside_task")], "context is outside_task"),
    ("invalid context", [Service()], [make_build(context_kind="invalid")], "its build context is invalid"),
    ("inline Dockerfile", [Service()], [make_build(dockerfile=None, dockerfile_kind="inline")], "Dockerfile is inline"),
    ("Dockerfile outside the task", [Service()], [make_build(dockerfile_kind="outside_task")], "is outside_task"),
    (
        "withheld Dockerfile path",
        [Service()],
        [make_build(dockerfile=None, dockerfile_kind="literal")],
        "not available",
    ),
    (
        "inconsistent Dockerfile",
        [Service()],
        [make_build(dockerfile="environment/Other", dockerfile_kind="literal")],
        "described inconsistently",
    ),
    ("a building service without a record", [Service()], [], "gives no build record for it"),
    ("duplicate records", [Service()], [make_build(), make_build()], "more than one build record"),
    ("a record for no service", [Service("db", None, None)], [make_build("ghost")], "names no topology service"),
]


@pytest.mark.parametrize(("label", "services", "builds", "why"), UNESTABLISHED, ids=[u[0] for u in UNESTABLISHED])
def test_a_build_that_is_not_established_fails_closed(
    label: str, services: list[Service], builds: list[ServiceBuild], why: str
) -> None:
    plan = plan_from_topology("described", services, builds)
    assert len(plan.unestablished) == 1, label
    assert why in plan.unestablished[0]
    assert UNESTABLISHED_SUFFIX in plan.unestablished[0]
    assert all(not inputs.build_known for path in plan.by_dockerfile for inputs in plan.inputs_for(path))
    assert all(not inputs.build_known for inputs in plan.inputs_for(DF))
    assert _refs(parse_dockerfile(f"FROM {PIN}\n", DF, plan.inputs_for(DF))) == [
        (PIN, False, "unresolved", False, False)
    ]


RESTRICTED: list[tuple[str, list[str], set[str]]] = [
    ("a host-path context (S42)", ["services.main.build.context"], {"main"}),
    ("an outside Dockerfile", ["services.api.build.dockerfile"], {"api"}),
    ("a malformed build section", ["services.main.build"], {"main"}),
    ("an outside additional context", ["services.api.build.additional_contexts.x"], {"api"}),
    ("a name that matches no service", ["services.m[REDACTED].build.context"], {"main", "api"}),
    ("other build keys change no path", ["services.main.build.ssh", "services.main.privileged"], set()),
]


@pytest.mark.parametrize(("label", "keys", "flagged"), RESTRICTED, ids=[r[0] for r in RESTRICTED])
def test_a_restricted_context_or_dockerfile_is_never_replaced_by_the_fallback(
    label: str, keys: list[str], flagged: set[str]
) -> None:
    """BM-04 gives ``main`` the base ``environment/`` context when its own is unusable (S42); never use it."""
    api_df = "environment/api/Dockerfile"
    paths = {"main": DF, "api": api_df}
    services = [Service(), Service("api", "environment/api", api_df), Service("db", None, None)]
    api = make_build("api", "task_overlay", context="environment/api", context_kind="literal", dockerfile=api_df)
    for builds in ([make_build(), api], [make_build(context=None, context_kind="outside_task", dockerfile=None), api]):
        if builds[0].context_kind != "default" and "main" not in flagged:
            continue  # main's own record already makes it unestablished; only the key-driven path is checked here
        plan = plan_from_topology("described", services, builds, keys)
        named = {statement.split(":", 1)[0].removeprefix("service ") for statement in plan.unestablished}
        assert named == flagged, label
        assert all("the adapter restricts" in s for s in plan.unestablished)
        assert all(UNESTABLISHED_SUFFIX in s for s in plan.unestablished)
        for name, path in paths.items():
            facts = parse_dockerfile(f"FROM {PIN}\n", path, plan.inputs_for(path))
            expected = (
                (PIN, False, "unresolved", False, False) if name in flagged else (PIN, True, "literal", True, False)
            )
            assert _refs(facts) == [expected], (label, name)


def test_an_unestablished_build_keeps_an_unresolved_base_in_a_dockerfile_another_build_shares() -> None:
    """The established build's pinned base is listed, and so is the unestablished one's: never all pinned."""
    services = [Service(), Service("api")]
    api = make_build("api", "task_overlay")
    for builds, restricted in (
        ([make_build(), api], ["services.main.build.context"]),  # S42: the key flags main
        ([make_build(status="unknown", args_complete=False), api], []),  # its record says so
        ([make_build(context=None, context_kind="outside_task", dockerfile=None), api], []),  # S42 after E-A1
    ):
        plan = plan_from_topology("described", services, builds, restricted)
        assert len(plan.unestablished) == 1
        assert plan.unestablished[0].startswith("service main: ")
        facts = parse_dockerfile(f"FROM {PIN}{NL}", DF, plan.inputs_for(DF))
        assert _refs(facts) == [(PIN, False, "unresolved", False, False), (PIN, True, "literal", True, False)]
        assert any("the build of service main is not established" in n for n in facts.notes)


def test_image_only_services_build_nothing() -> None:
    db = Service("db", None, None)
    assert service_inputs(db, None) is None
    plan = plan_from_topology("described", [db], [])
    assert plan.unestablished == ()
    assert plan.by_dockerfile == {}


def test_a_described_build_maps_its_arguments_and_the_last_one_wins() -> None:
    build = make_build(
        origin="harbor_base+task_overlay",
        args=(make_arg("BASE", "python:3.11"), make_arg("BASE", PIN), make_arg("TAG", "3.12")),
    )
    found = service_inputs(Service(), build)
    assert found is not None
    assert found.inputs is not None
    assert found.dockerfile == DF
    assert found.inputs.args_known
    assert found.inputs.build_known
    assert {k: v.value for k, v in found.inputs.args.items()} == {"BASE": PIN, "TAG": "3.12"}
    assert _refs(parse_dockerfile(ARG_PIN, DF, [found.inputs])) == [(PIN, True, "build_arg", True, False)]


ARG_KINDS: list[tuple[BuildArg, str]] = [
    (make_arg("BASE", None), "exact value is not available"),  # a reloaded description keeps no value
    (
        make_arg(
            "BASE", None, kind="interpolated", references=("BASE_IMAGE",), has_default=True, template="${BASE_IMAGE:-x}"
        ),
        "host environment",
    ),
    (make_arg("BASE", None, kind="from_environment"), "host environment at build time"),
    (make_arg("BASE", None, kind="unsupported", note="a boolean"), "does not resolve"),
    (make_arg("BASE", PIN, kind="surprise"), "is not recognised"),
]


@pytest.mark.parametrize(("arg", "why"), ARG_KINDS, ids=[f"{a.kind}-{a.value is None}" for a, _ in ARG_KINDS])
def test_an_argument_that_is_not_a_usable_literal_fails_closed(arg: BuildArg, why: str) -> None:
    found = service_inputs(Service(), make_build(args=(arg,)))
    assert found is not None
    assert found.inputs is not None
    passed = found.inputs.args["BASE"]
    assert passed.value is None
    assert passed.reason is not None
    assert why in passed.reason
    assert passed.reason.startswith("services.main.build.args.BASE: ")
    facts = parse_dockerfile(ARG_PIN, DF, [found.inputs])
    assert _refs(facts) == [("${BASE}", False, "unresolved", False, False)]
    assert any(why in n and "build argument" in n for n in facts.notes)


def test_incomplete_arguments_fail_closed_for_arg_dependent_froms_only() -> None:
    """``args_complete=False`` alone: an argument could not be recorded, the build itself is known (E-A9)."""
    build = make_build(args=(make_arg("BASE", PIN),), args_complete=False)
    found = service_inputs(Service(), build)
    assert found is not None
    assert found.inputs is not None
    assert not found.inputs.args_known
    assert found.inputs.build_known
    assert found.inputs.reason == "service main: its build arguments could not all be recorded exactly"
    facts = parse_dockerfile(f"{ARG_PIN}FROM {PIN}{NL}", DF, [found.inputs])
    assert _refs(facts) == [("${BASE}", False, "unresolved", False, False), (PIN, True, "literal", True, False)]
    plan = plan_from_topology("described", [Service()], [build])
    assert plan.unestablished == ()


@pytest.mark.parametrize("complete", [True, False], ids=["args complete", "args incomplete"])
def test_configuration_not_fully_available_fails_closed_for_every_from(complete: bool) -> None:
    """E-A9: extends, include, an override file, named contexts or a project .env can change the build itself."""
    reasons = (f"environment/.env: a project .env file is present {TOKEN}", "services.main.extends")
    build = make_build(args=(make_arg("BASE", PIN),), args_complete=complete, not_fully_available=reasons)
    found = service_inputs(Service(), build)
    assert found is not None
    assert found.inputs is not None
    assert found.dockerfile == DF
    assert not found.inputs.build_known
    assert found.inputs.reason is not None
    assert "not fully available" in found.inputs.reason
    assert "services.main.extends" in found.inputs.reason
    assert TOKEN not in found.inputs.reason
    facts = parse_dockerfile(f"{ARG_PIN}FROM {PIN}{NL}FROM {PIN} AS last{NL}FROM last{NL}", DF, [found.inputs])
    assert _refs(facts) == [
        ("${BASE}", False, "unresolved", False, False),
        (PIN, False, "unresolved", False, False),
        (PIN, False, "unresolved", False, False),
        ("last", True, "literal", False, True),  # a stage is still a stage
    ]
    plan = plan_from_topology("described", [Service()], [build])
    assert len(plan.unestablished) == 1
    statement = plan.unestablished[0]
    assert statement.startswith("service main: configuration that can change its build is not fully available")
    assert UNESTABLISHED_SUFFIX in statement
    assert statement.index(UNESTABLISHED_SUFFIX) < statement.index("services.main.extends")  # reasons come last
    assert TOKEN not in statement
    assert _refs(parse_dockerfile(f"FROM {PIN}{NL}", DF, plan.inputs_for(DF))) == [
        (PIN, False, "unresolved", False, False)
    ]


def test_a_compose_file_that_could_not_be_analysed_leaves_every_base_unresolved() -> None:
    plan = plan_from_topology("unknown", [Service()], [])
    assert plan.unestablished == (COMPOSE_UNKNOWN,)
    assert "build arguments" in COMPOSE_UNKNOWN
    facts = parse_dockerfile(f"FROM {PIN}\n", DF, plan.inputs_for(DF))
    assert _refs(facts) == [(PIN, False, "unresolved", False, False)]


def test_credential_shaped_values_never_reach_a_ref_or_a_note() -> None:
    for value in (TOKEN, f"registry.example/{TOKEN.lower()}:1"):
        facts = parse_dockerfile("ARG BASE\nFROM ${BASE}\n", DF, [_passes(BASE=value)])
        shown = " ".join([*facts.notes, *(i.ref for i in facts.base_images)])
        assert TOKEN not in shown
        assert TOKEN.lower() not in shown


@pytest.mark.parametrize("name", sorted(PREDEFINED_ARGS))
def test_builder_set_arguments_are_never_resolved(name: str) -> None:
    facts = parse_dockerfile(f"ARG {name}=x\nFROM img-${{{name}}}\n", DF, [_passes(**{name: "y"})])
    assert [(i.resolved, i.pinned_by_digest) for i in facts.base_images] == [(False, False)]


# ------------------------------------------------------------------------------ pins and notes
@pytest.mark.parametrize(
    ("ref", "expected"),
    [
        (PIN, True),
        (f"localhost:5000/team/app:1.0@sha256:{DIGEST}", True),
        (f"ghcr.io/org/app@sha256:{DIGEST}", True),
        (f"[::1]:5000/app@sha256:{DIGEST}", True),
        ("python:3.12-slim", False),
        (f"Python@sha256:{DIGEST}", False),  # repository names are lower case
        (f"@sha256:{DIGEST}", False),
        ("python@sha256:abc", False),
        (f"python@sha256:{DIGEST.upper()}", False),
        (f"python@sha256:{DIGEST}@sha256:{DIGEST}", False),
        (f"${{REG}}/python@sha256:{DIGEST}", False),  # an interpolated reference is not provably pinned
        (f"python:{'t' * 129}@sha256:{DIGEST}", False),
        (f"{'a/' * 300}x@sha256:{DIGEST}", False),
        (f"python@sha512:{'0' * 128}", False),
    ],
)
def test_digest_pinned_needs_a_valid_reference(ref: str, expected: bool) -> None:
    assert digest_pinned(ref) is expected


def test_a_long_dockerfile_path_never_hides_the_build_argument_marker() -> None:
    path = "environment/" + "d" * 300 + "/Dockerfile"
    facts = parse_dockerfile(ARG_PIN, path)
    assert facts.notes
    assert all(len(n) <= 280 for n in facts.notes)
    assert any("build argument" in n for n in facts.notes)
    assert facts.path == path  # the matched path keeps its full text


# ------------------------------------------------------------------------------ end to end (the real producer)
CASE_DIRS = sorted(p.name for p in (FIXTURES / "res-cases").iterdir() if p.is_dir())
EXPECTED_IMAGES: Mapping[str, list[tuple[str, bool]]] = {
    "c1-literal": [(PIN, True)],
    "c2-arg-default": [(PIN, True)],  # Harbor's base main passes no argument (BM-04 base_build)
    "c2-arg-default-compose": [(PIN, True)],
    "c3-override-literal": [("python:3.12-slim", False)],  # R12-2: the override is what is built
    "c3-override-pinned": [(PIN, True)],
    "c4-override-host-env": [("${BASE}", False)],
    "c4-override-interpolated": [("${BASE}", False)],
    "c5-missing": [("${BASE}", False), ("python:${TAG}", False)],
    "c6-multi-stage": [(PIN, True)],  # ${BASE} resolves to the same pinned image as the literal FROM
    "c7-dynamic": [
        ("${BASE:-python:3.12-slim}", False),
        ("python:3.12-slim-${TARGETARCH}", False),
        ("python:${BASE:+3.12}", False),
    ],
    "c8-alternate-dockerfile": [("python:3.12-slim", False), (PIN, True)],  # alt/ for main; environment/ unused
    "c8-interpolated-dockerfile": [(PIN, False)],
    "c8-s42-tilde-context": [(PIN, False)],
    "c9-not-available": [("${BASE}", False)],  # E-A9: env_file is a not_fully_available reason
}


def _case_tree(kit: Any, case: str) -> str:
    target = kit.copy("res-base", f"res__{case}")
    shutil.copytree(FIXTURES / "res-cases" / case, target, dirs_exist_ok=True)
    return f"res__{case}"


def _identity(manifest: Any) -> dict[str, Any]:
    return {
        "environment_id": manifest.environment_id,
        "components": {k.value: v.model_dump(mode="json") for k, v in manifest.components.items()},
    }


def test_every_case_directory_has_an_expectation() -> None:
    assert sorted(EXPECTED_IMAGES) == CASE_DIRS


@pytest.mark.parametrize("case", CASE_DIRS)
def test_each_case_end_to_end_with_the_real_producer(
    kit: Any, spy: Any, schema: Any, case: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("BASE", "BASE_IMAGE", "MAIN_DOCKERFILE", "TAG", "TARGETARCH", "R_SENTINEL_BASE"):
        monkeypatch.setenv(name, f"attacker-{name.lower()}/image:latest")
    home = kit.base / "home"  # outside the approved root: ``~`` must never be expanded to it (R's S42)
    (home / "r-sentinel-ctx").mkdir(parents=True)
    (home / "r-sentinel-ctx" / "Dockerfile").write_text(f"FROM attacker-home@sha256:{'c' * 64}\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    rel = _case_tree(kit, case)
    with spy(kit.root / rel) as watched:
        report = kit.inspect(rel)
    assert watched.log.calls == []
    assert watched.log.audit == []
    manifest = report.manifest
    dumped = json.dumps(manifest.model_dump(mode="json"))
    assert "attacker" not in dumped
    assert "attacker" not in json.dumps([d.model_dump(mode="json") for d in report.dockerfiles])
    assert (
        list(
            Draft202012Validator(schema("environment_manifest.schema.json")).iter_errors(
                manifest.model_dump(mode="json")
            )
        )
        == []
    )
    assert manifest.runtime is not None
    assert [(b.ref, b.pinned_by_digest) for b in manifest.runtime.base_images] == EXPECTED_IMAGES[case]
    unproven = [b for b in manifest.runtime.base_images if not b.pinned_by_digest]
    unpinned = [o for o in manifest.observations if o.rule == "OBS-UNPINNED-BASE"]
    assert len(unpinned) >= len(unproven)
    restricted_key = {
        "c8-interpolated-dockerfile": "services.main.build.dockerfile",  # BM-04 restricts interpolated paths
        "c8-s42-tilde-context": "services.main.build.context",  # R's S42: a host path, never expanded
    }.get(case)
    if (
        restricted_key is not None
    ):  # the build itself is reported; environment/Dockerfile is not taken as its Dockerfile
        statement = (
            f"service main: the adapter restricts {restricted_key}, so the context or Dockerfile it "
            f"builds is not a path inside the task; {UNESTABLISHED_SUFFIX}"
        )
        assert statement in manifest.known_unknowns
        assert [o.detail for o in unpinned if o.location == "environment/docker-compose.yaml"] == [statement]
        assert [(i.ref, i.resolved, i.resolution) for d in report.dockerfiles for i in d.base_images] == [
            (PIN, False, "unresolved")
        ]
    assert all(o.level.value == "OBSERVATION" and o.hint_category is not None for o in unpinned)
    literal = case == "c1-literal"
    assert base_images_literal(manifest) is literal  # BM-12's manifest-only check
    assert base_images_literal(manifest, report.dockerfiles) is literal
    if not literal:
        assert any("build argument" in u for u in manifest.known_unknowns)
    assert _identity(manifest) == {k: GOLDEN[f"res/{case}"][k] for k in ("environment_id", "components")}


def _froms(report: Any) -> list[tuple[str, bool, str | None, bool]]:
    return [(i.ref, i.resolved, i.resolution, i.pinned_by_digest) for d in report.dockerfiles for i in d.base_images]


@pytest.mark.parametrize(
    ("case", "expected", "note"),
    [
        ("c2-arg-default", [(PIN, True, "arg_default", True)], "service main passes no value"),
        ("c2-arg-default-compose", [(PIN, True, "arg_default", True)], "service main passes no value"),
        (
            "c3-override-literal",
            [("python:3.12-slim", True, "build_arg", False)],
            "service main passes a literal value",
        ),
        ("c3-override-pinned", [(PIN, True, "build_arg", True)], "service main passes a literal value"),
    ],
)
def test_cases_2_and_3_resolve_from_the_real_build_records(kit: Any, case: str, expected: Any, note: str) -> None:
    """BM-04's ServiceBuild for main proves what it passes, so the effective base is known, flagged as ARG-derived."""
    report = kit.inspect(_case_tree(kit, case))
    assert _froms(report) == expected
    assert all(i.from_build_arg for d in report.dockerfiles for i in d.base_images)
    assert any(note in u and "build argument" in u for u in report.manifest.known_unknowns)
    assert not base_images_literal(report.manifest)  # BM-12 still never REUSEs an ARG-derived base (R12-2)
    assert not base_images_literal(report.manifest, report.dockerfiles)


@pytest.mark.parametrize("with_project_env", [False, True], ids=["env_file", "env_file and a project .env"])
def test_case_9_configuration_not_fully_available_with_the_real_producer(kit: Any, with_project_env: bool) -> None:
    rel = _case_tree(kit, "c9-not-available")
    if with_project_env:  # the repository ignores .env files, so the test adds one to its copy
        (kit.root / rel / "environment" / ".env").write_text("COMPOSE_PROFILES=fixture" + NL, encoding="utf-8")
    report = kit.inspect(rel)
    assert _froms(report) == [("${BASE}", False, "unresolved", False)]
    statement = (
        "service main: configuration that can change its build is not fully available to static inspection; "
        f"{UNESTABLISHED_SUFFIX}"
    )
    unknowns = [u for u in report.manifest.known_unknowns if u.startswith("service main: configuration that can")]
    assert len(unknowns) == 1
    assert unknowns[0].startswith(statement)  # the known unknown may be clipped to 280 characters: reasons come last
    compose = [
        o for o in report.manifest.observations if o.rule == "OBS-UNPINNED-BASE" and o.location.endswith(".yaml")
    ]
    assert len(compose) == 1
    detail = compose[0].detail or ""
    assert detail.startswith(statement)
    assert "services.main.env_file" in detail  # the masked reasons, in full in the observation
    assert ("environment/.env" in detail) is with_project_env
    assert not base_images_literal(report.manifest)


E_A9: list[tuple[str, str]] = [
    ("env_file", "    env_file:" + NL + "      - main.env" + NL),
    ("extends", "    extends:" + NL + "      file: base.yaml" + NL + "      service: base" + NL),
    ("profiles", "    profiles:" + NL + "      - fixture" + NL),
    ("additional_contexts", "    build:" + NL + "      additional_contexts:" + NL + "        python: ./alt" + NL),
]


@pytest.mark.parametrize(("label", "service_keys"), E_A9, ids=[e[0] for e in E_A9])
def test_e_a9_a_literal_pinned_from_is_unresolved_when_the_build_is_not_fully_available(
    kit: Any, label: str, service_keys: str
) -> None:
    """E-A9: these can change which Dockerfile, context or base image is used, so even a literal pin is not proven."""
    rel = _case_tree(kit, "c1-literal")
    compose = "services:" + NL + "  main:" + NL + service_keys + "    networks:" + NL + "      - lab" + NL
    compose += NL + "networks:" + NL + "  lab:" + NL + "    internal: true" + NL
    environment = kit.root / rel / "environment"
    (environment / "docker-compose.yaml").write_text(compose, encoding="utf-8", newline="\n")
    (environment / "main.env").write_text("APP_MODE=fixture" + NL, encoding="utf-8", newline="\n")
    (environment / "alt").mkdir()
    report = kit.inspect(rel)
    assert _froms(report) == [(PIN, False, "unresolved", False)], label
    assert report.manifest.runtime is not None
    assert [(b.ref, b.pinned_by_digest) for b in report.manifest.runtime.base_images] == [(PIN, False)]
    statements = [u for u in report.manifest.known_unknowns if u.startswith("service main: configuration that can")]
    assert len(statements) == 1, report.manifest.known_unknowns
    statement = statements[0].removesuffix("...")  # a clipped known unknown; the observation keeps more of it
    assert any(
        o.rule == "OBS-UNPINNED-BASE" and (o.detail or "").startswith(statement) for o in report.manifest.observations
    )
    assert UNESTABLISHED_SUFFIX in statements[0]
    assert not base_images_literal(report.manifest)


@pytest.mark.parametrize(
    "name",
    ["examples/reservation-lab", "examples/reservation-lab-repaired"],
    ids=["reservation-lab", "reservation-lab-repaired"],  # BM-17's root collection guard forbids "examples/" in IDs
)
def test_the_bm17_reservation_labs_are_unchanged(kit: Any, name: str) -> None:
    tree = kit.root / name.replace("/", "__")
    shutil.copytree(HERE.parents[1] / name, tree)
    report = kit.inspect(tree.name)
    manifest = report.manifest
    golden = GOLDEN[name]
    assert manifest.runtime is not None
    assert (
        [b.model_dump(mode="json") for b in manifest.runtime.base_images]
        == golden["base_images"]
        == [{"ref": LAB_PIN, "pinned_by_digest": True}]
    )
    assert [f"{o.location}: {o.detail}" for o in manifest.observations if o.rule == "OBS-UNPINNED-BASE"] == []
    assert [(i.ref, i.resolution) for d in report.dockerfiles for i in d.base_images] == [(LAB_PIN, "literal")]
    assert base_images_literal(manifest)
    assert base_images_literal(manifest, report.dockerfiles)
    assert _identity(manifest) == {k: golden[k] for k in ("environment_id", "components")}


COMMITTED = sorted(k.split("/", 1)[1] for k in GOLDEN if k.startswith("BM-06/"))


@pytest.mark.parametrize("name", COMMITTED)
def test_identity_and_base_images_are_unchanged_on_every_committed_fixture(kit: Any, name: str) -> None:
    kit.copy(name)
    manifest = kit.inspect(name).manifest
    golden = GOLDEN[f"BM-06/{name}"]
    assert _identity(manifest) == {k: golden[k] for k in ("environment_id", "components")}
    images = [b.model_dump(mode="json") for b in manifest.runtime.base_images] if manifest.runtime else []
    assert images == golden["base_images"]
    unpinned = [f"{o.location}: {o.detail}" for o in manifest.observations if o.rule == "OBS-UNPINNED-BASE"]
    assert unpinned == golden["unpinned_observations"]


# ------------------------------------------------------------------------------ isolated guards
def test_a_passed_value_with_a_dollar_is_not_expanded_again() -> None:
    facts = parse_dockerfile("ARG BASE=x\nFROM ${BASE}\n", DF, [_passes(BASE="$OTHER")])
    assert _refs(facts) == [("${BASE}", False, "unresolved", False, False)]
    assert any("the value passed for BASE contains '$', which is not expanded again" in n for n in facts.notes)


def test_an_unknown_build_is_the_reason_given_first() -> None:
    """When no established build uses the Dockerfile, that is what the note says, before any argument detail."""
    facts = parse_dockerfile("ARG TARGETARCH\nFROM img-${TARGETARCH}\n", DF, [BuildInputs.unknown(UNATTRIBUTED)])
    assert _refs(facts) == [("img-${TARGETARCH}", False, "unresolved", False, False)]
    assert any(f"is unresolved: {UNATTRIBUTED}" in n for n in facts.notes)
    assert not any("set by the builder" in n for n in facts.notes)


def test_a_dollar_form_that_is_not_a_build_argument_stays_unresolved() -> None:
    facts = parse_dockerfile("FROM python:3.12${}\n", DF, [BuildInputs.no_overrides("main")])
    assert _refs(facts) == [("python:3.12${}", False, "unresolved", False, False)]
    assert any("it uses a '$' form that is not a plain build argument" in n for n in facts.notes)


def test_the_adapter_fallback_claims_a_pin_only_for_a_valid_reference() -> None:
    """A Dockerfile BM-06 could not read falls back to the adapter's list; BM-06 re-checks each pin."""
    interpolated = f"${{REG}}/python@sha256:{DIGEST}"
    description = AdapterDescription(
        adapter="harbor",
        adapter_version="0",
        reward_source=RewardSource(kind="harbor_verifier_files", path="/logs/verifier"),
        reference_solution=ReferenceSolution(present=True),
        runtime=RuntimeInfo(
            dockerfile=DF,
            base_images=(BaseImage(ref=interpolated, pinned_by_digest=True), BaseImage(ref=PIN, pinned_by_digest=True)),
        ),
    )
    facts = StaticFacts(adapter="harbor", dockerfiles=(DockerfileFacts(path=DF, parsed=False),))
    assert base_images(description, facts) == [
        {"ref": interpolated, "pinned_by_digest": False},
        {"ref": PIN, "pinned_by_digest": True},
    ]
    unpinned = [o for o in evaluate(description, (), facts=facts) if o.rule == "OBS-UNPINNED-BASE"]
    assert [(o.location, interpolated in (o.detail or "")) for o in unpinned] == [(DF, True)]
