"""The network-fidelity contract (owner ruling 3, option A; BM-00 correction 3d, commit 1).

``network_parity`` passes only on a complete, verified ``boundary-netns`` observation with every counter
0 and a default route, together with D1b's zero in-container counters. Anything else is FAILED and an
absent port is UNSUPPORTED (None). A default route and zero counters alone are never sufficient.
"""

from __future__ import annotations

import dataclasses
import re
import sys
from pathlib import Path
from typing import Any, get_args

import pytest

from ontral_boundary.contracts.enums import ControlResult
from ontral_boundary.contracts.ports import (
    DNS_PORT,
    EMBEDDED_RESOLVER,
    FIDELITY_NETNS_IMAGE,
    NETWORK_OBSERVATION_COUNTERS,
    TOPOLOGY_ELEMENTS,
    HarnessFidelityBackend,
    NetworkObservation,
    NetworkObserver,
    TopologyElement,
    counts_as_dns,
    harness_fidelity_supported,
    network_parity_result,
)

ROOT = Path(__file__).resolve().parents[2]

GOOD = NetworkObservation(
    nonlocal_tcp=0,
    nonlocal_udp=0,
    nonlocal_icmp=0,
    dns_packets=0,
    proxied_tcp=0,
    default_route=True,
    topology_verified=True,
    unmatched=(),
    source="boundary-netns",
)


class Observer:
    def __init__(self, observation: object) -> None:
        self.observation = observation
        self.asked: list[str] = []

    def network_observation(self, run_id: str) -> NetworkObservation | None:
        self.asked.append(run_id)
        return self.observation  # type: ignore[return-value]


class Raising:
    def network_observation(self, run_id: str) -> NetworkObservation | None:
        raise RuntimeError(run_id)


def _change(name: str, value: object) -> dict[str, Any]:
    return {name: value}


def _parity(observation: object, *, zero: bool | None = True) -> ControlResult | None:
    return network_parity_result(Observer(observation), "run_1", in_container_counters_zero=zero)


def test_image_is_harbors_sidecar_base_by_digest_never_a_tag() -> None:
    assert FIDELITY_NETNS_IMAGE == (
        "gogost/gost@sha256:afc0137758ab4ce399d47a299f9abbacbf522b52a17e59cbb4b4e7a1a66e9196"
    )
    assert re.fullmatch(r"[a-z0-9./-]+@sha256:[0-9a-f]{64}", FIDELITY_NETNS_IMAGE)
    assert ":" not in FIDELITY_NETNS_IMAGE.split("@", 1)[0]


def test_docker_tests_job_pulls_and_digest_checks_the_netns_image() -> None:
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    job = ci.split("\n  docker-tests:", 1)[1].split("\n  docker:", 1)[0]
    assert f"BM00_FIDELITY_NETNS_IMAGE: {FIDELITY_NETNS_IMAGE}\n" in job
    assert 'docker pull "$BM00_FIDELITY_NETNS_IMAGE"' in job
    assert 'require_digest "$BM00_FIDELITY_NETNS_IMAGE" "$BM00_FIDELITY_NETNS_IMAGE"' in job


def test_observation_has_exactly_the_contract_fields_and_no_defaults() -> None:
    names = [f.name for f in dataclasses.fields(NetworkObservation)]
    assert names == [
        "nonlocal_tcp",
        "nonlocal_udp",
        "nonlocal_icmp",
        "dns_packets",
        "proxied_tcp",
        "default_route",
        "topology_verified",
        "unmatched",
        "source",
    ]
    assert all(f.default is dataclasses.MISSING for f in dataclasses.fields(NetworkObservation))
    assert all(f.default_factory is dataclasses.MISSING for f in dataclasses.fields(NetworkObservation))
    assert tuple(names[:5]) == NETWORK_OBSERVATION_COUNTERS
    with pytest.raises(TypeError):
        NetworkObservation()  # type: ignore[call-arg]
    with pytest.raises(dataclasses.FrozenInstanceError):
        GOOD.nonlocal_tcp = 1  # type: ignore[misc]


def test_ports_are_runtime_checkable_and_optional() -> None:
    assert isinstance(Observer(GOOD), NetworkObserver)
    assert not isinstance(object(), NetworkObserver)

    class Faithful:
        def harness_fidelity_supported(self) -> bool:
            return True

    assert isinstance(Faithful(), HarnessFidelityBackend)
    assert not isinstance(Observer(GOOD), HarnessFidelityBackend)
    assert not isinstance(object(), HarnessFidelityBackend)


def test_complete_verified_zero_observation_passes() -> None:
    observer = Observer(GOOD)
    assert network_parity_result(observer, "run_7", in_container_counters_zero=True) is ControlResult.PASSED
    assert observer.asked == ["run_7"]


def test_absent_port_is_unsupported() -> None:
    assert network_parity_result(object(), "run_1", in_container_counters_zero=True) is None


@pytest.mark.parametrize("name", [f.name for f in dataclasses.fields(NetworkObservation)])
def test_any_none_field_fails(name: str) -> None:
    assert _parity(dataclasses.replace(GOOD, **_change(name, None))) is ControlResult.FAILED


@pytest.mark.parametrize("name", NETWORK_OBSERVATION_COUNTERS)
def test_any_nonzero_counter_fails(name: str) -> None:
    assert _parity(dataclasses.replace(GOOD, **_change(name, 1))) is ControlResult.FAILED


@pytest.mark.parametrize(
    "change",
    [
        {"topology_verified": False},
        {"unmatched": ("routing_table",)},
        {"default_route": False},
        {"source": "main"},
        {"nonlocal_tcp": True},
        {"dns_packets": -1},
    ],
)
def test_unverified_or_unmatched_topology_or_no_route_fails(change: dict[str, object]) -> None:
    assert _parity(dataclasses.replace(GOOD, **change)) is ControlResult.FAILED  # type: ignore[arg-type]


def test_default_route_and_zero_counters_alone_never_pass() -> None:
    unverified = dataclasses.replace(GOOD, topology_verified=None, unmatched=())
    assert _parity(unverified) is ControlResult.FAILED
    assert _parity(dataclasses.replace(GOOD, topology_verified=False)) is ControlResult.FAILED


@pytest.mark.parametrize("zero", [False, None])
def test_in_container_counters_must_also_be_zero(zero: bool | None) -> None:
    assert _parity(GOOD, zero=zero) is ControlResult.FAILED


@pytest.mark.parametrize("observation", [None, "observation", {"nonlocal_tcp": 0}])
def test_absent_or_foreign_observation_fails(observation: object) -> None:
    assert _parity(observation) is ControlResult.FAILED


def test_a_raising_observer_fails_closed() -> None:
    assert network_parity_result(Raising(), "run_1", in_container_counters_zero=True) is ControlResult.FAILED


# --------------------------------------------------------------------------------------------
# Follow-up (c3d review finding 3): the DNS counter, the element vocabulary, the marker helper
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("destination", "port", "counted"),
    [
        ("127.0.0.11", 53, True),
        ("8.8.8.8", 53, True),
        ("10.0.0.1", 53, True),
        ("127.0.0.11", 35_123, True),  # DNS over TCP straight to the embedded resolver's real listener port
        ("127.0.0.11", 1, True),
        ("127.0.0.1", 35_123, False),
        ("10.0.0.1", 5353, False),
        ("1.1.1.1", 443, False),
    ],
)
def test_dns_packets_count_on_the_original_destination(destination: str, port: int, counted: bool) -> None:
    assert (DNS_PORT, EMBEDDED_RESOLVER) == (53, "127.0.0.11")
    assert counts_as_dns(destination, port) is counted


def test_the_topology_vocabulary_is_frozen_and_matches_bm05s_profile_keys() -> None:
    assert TOPOLOGY_ELEMENTS == (
        "route",
        "routeget",
        "addresses",
        "interfaces",
        "hostname",
        "hosts",
        "resolv",
        "listeners",
        "ruleset",
        "namespaces",
    )
    assert get_args(TopologyElement) == TOPOLOGY_ELEMENTS
    assert len(set(TOPOLOGY_ELEMENTS)) == len(TOPOLOGY_ELEMENTS)


def test_the_observation_cites_bm05s_in_repository_profile_not_a_handoff() -> None:
    doc = " ".join(str(NetworkObservation.__doc__ or "").split())
    source = (ROOT / "src" / "ontral_boundary" / "contracts" / "ports.py").read_text(encoding="utf-8")
    block = source.split("    topology_verified: bool | None", 1)[1].split("    unmatched:", 1)[0]
    assert "execution/fidelity.HARBOR_PROFILE" in block
    assert "handoff" not in block
    assert "TOPOLOGY_ELEMENTS" in source.split("    unmatched: tuple[str, ...]", 1)[1].split("    source:", 1)[0]
    assert "never sufficient" in doc


@pytest.mark.parametrize(("element"), TOPOLOGY_ELEMENTS)
def test_any_unmatched_element_fails(element: str) -> None:
    assert _parity(dataclasses.replace(GOOD, unmatched=(element,))) is ControlResult.FAILED


def test_harness_fidelity_supported_never_raises_and_fails_closed() -> None:
    class Yes:
        def harness_fidelity_supported(self) -> bool:
            return True

    class No:
        def harness_fidelity_supported(self) -> bool:
            return False

    class Truthy:
        def harness_fidelity_supported(self) -> object:
            return 1

    class Raises:
        def harness_fidelity_supported(self) -> bool:
            raise RuntimeError("daemon gone")

    assert harness_fidelity_supported(Yes()) is True
    for backend in (No(), Truthy(), Raises(), object(), None):
        assert harness_fidelity_supported(backend) is False


# --------------------------------------------------------------------------------------------
# Final fix (11414e1 recheck, non-blocking 1): the port check itself may raise
# --------------------------------------------------------------------------------------------
class GoneProxy:
    """A delegating proxy whose engine is gone: every attribute it does not define raises RuntimeError.

    On Python 3.11 a runtime_checkable ``isinstance`` falls back to ``hasattr``, which lets anything but
    AttributeError through, so the port check itself raises. Python 3.12+ checks statically and never
    consults ``__getattr__``, so there the port is simply absent.
    """

    def __getattr__(self, name: str) -> Any:
        raise RuntimeError(f"engine gone ({name})")


class GoneClassProxy:
    """A proxy whose ``__class__`` raises: every ``isinstance`` on a Protocol raises, on 3.11 to 3.14."""

    @property  # type: ignore[misc]
    def __class__(self) -> type:  # deliberately hostile
        raise RuntimeError("engine gone (__class__)")


@pytest.mark.parametrize("proxy", [GoneProxy, GoneClassProxy])
def test_harness_fidelity_supported_never_raises_when_the_port_check_raises(proxy: type) -> None:
    assert harness_fidelity_supported(proxy()) is False


@pytest.mark.parametrize("proxy", [GoneProxy, GoneClassProxy])
def test_network_parity_result_never_raises_when_the_port_check_raises(proxy: type) -> None:
    result = network_parity_result(proxy(), "run_1", in_container_counters_zero=True)
    if proxy is GoneProxy and sys.version_info >= (3, 12):
        assert result is None  # the check is static here: the port is absent, UNSUPPORTED (fail closed)
    else:
        assert result is ControlResult.FAILED  # the check raised: an absent observation, FAILED (fail closed)


def test_network_parity_result_never_raises_when_the_observation_check_raises() -> None:
    # The final recheck's probe: the observer works, but what it returns has a __class__ that raises,
    # so the observation's own isinstance check raises (on 3.11 to 3.14).
    observer = Observer(GoneClassProxy())
    assert network_parity_result(observer, "run_1", in_container_counters_zero=True) is ControlResult.FAILED
    assert observer.asked == ["run_1"]
