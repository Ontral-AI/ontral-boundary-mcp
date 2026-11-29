"""Additive port fields for arch 09's category rules (BM-00 correction 3c).

Each new field has a default that cannot confirm: a run context without ``harness_fidelity`` is not a
harness-fidelity run, a backend without ``PlatformReporter`` leaves ``arch``/``userns`` unknown (H7 then
refuses), and an image whose startup is not known is not plain (P4's image startup then refuses).
"""

from __future__ import annotations

import dataclasses

import pytest

from ontral_boundary.contracts.engine import CancelToken
from ontral_boundary.contracts.ports import (
    BackendCapabilities,
    BackendPlatform,
    BuiltImage,
    ImageInspector,
    ImageStartup,
    PlatformReporter,
    RunContext,
)


def test_run_context_defaults_to_no_harness_fidelity() -> None:
    ctx = RunContext(audit_id="aud_01JABCDEFGHJKMNPQRSTVWXYZ1", run_id="run_1", cancel=CancelToken())
    assert ctx.harness_fidelity is False
    assert [f.name for f in dataclasses.fields(RunContext)][-1] == "harness_fidelity"
    fidelity = dataclasses.replace(ctx, harness_fidelity=True)
    assert fidelity.harness_fidelity is True
    assert dataclasses.replace(fidelity, offline=True).harness_fidelity is True
    with pytest.raises(dataclasses.FrozenInstanceError):
        ctx.harness_fidelity = True  # type: ignore[misc]


def test_backend_capabilities_keep_their_frozen_shape() -> None:
    """BM-05 pins this exact field list; the H7 facts travel in ``BackendPlatform`` instead."""
    caps = BackendCapabilities(
        available=True,
        reason=None,
        name="docker",
        version="27.0",
        compose=True,
        rootless=False,
        runtime="runc",
        can_commit_state=False,
        sealed_topology=True,
    )
    assert [f.name for f in dataclasses.fields(caps)] == [
        "available",
        "reason",
        "name",
        "version",
        "compose",
        "rootless",
        "runtime",
        "can_commit_state",
        "sealed_topology",
    ]


def test_backend_platform_is_an_optional_port_whose_unknowns_are_none() -> None:
    platform = BackendPlatform(arch="x86_64", userns=False)
    assert (platform.arch, platform.userns) == ("x86_64", False)
    assert [f.name for f in dataclasses.fields(BackendPlatform)] == ["arch", "userns"]
    with pytest.raises(TypeError):
        BackendPlatform()  # type: ignore[call-arg]  # no default: a backend must state each fact or None

    class Reporting:
        def platform(self) -> BackendPlatform:
            return BackendPlatform(None, None)

    class Plain:
        pass

    assert isinstance(Reporting(), PlatformReporter)
    assert not isinstance(Plain(), PlatformReporter)


def test_image_startup_is_plain_only_when_known_empty() -> None:
    assert ImageStartup(entrypoint=(), healthcheck=False).plain is True
    assert ImageStartup(entrypoint=None, healthcheck=False).plain is False
    assert ImageStartup(entrypoint=(), healthcheck=None).plain is False
    assert ImageStartup(entrypoint=("/docker-entrypoint.sh",), healthcheck=False).plain is False
    assert ImageStartup(entrypoint=(), healthcheck=True).plain is False


def test_image_inspector_is_an_optional_runtime_checkable_port() -> None:
    class Inspecting:
        def inspect_startup(self, image: BuiltImage, ctx: RunContext) -> ImageStartup:
            return ImageStartup((), False)

    class Plain:
        pass

    assert isinstance(Inspecting(), ImageInspector)
    assert not isinstance(Plain(), ImageInspector)
