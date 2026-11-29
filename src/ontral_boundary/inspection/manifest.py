"""Builds ``EnvironmentManifest`` records (``schemas/environment_manifest.schema.json``).

The manifest is assembled as plain JSON data and then validated as a whole with
``EnvironmentManifest.model_validate``. Validating from plain data (never passing model instances
through) means every nested value is checked again, including anything an adapter produced.

Determinism: nothing in a manifest depends on where the tree lives, when it was inspected or how
the hashes were obtained (stat cache or not). Every list is in a defined order, so the same tree
always yields the same canonical bytes (:func:`manifest_bytes`), wherever it is copied.

Credentials: every string that can carry environment text is passed through BM-00's
``mask_credentials`` before validation (identifiers and digests are left alone). When any value
shows ``[REDACTED]``, a known unknown says how many; the count depends only on the tree, so the
bytes stay deterministic.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any, Final

from ontral_boundary.adapters.base import KnownUnknowns, clip
from ontral_boundary.contracts.canonical import canonical_json
from ontral_boundary.contracts.enums import ComponentClass
from ontral_boundary.contracts.ports import AdapterDescription
from ontral_boundary.contracts.records import ComponentDigest, EnvironmentManifest, Observation
from ontral_boundary.store.identity import EnvironmentIdentity

from ._mask import markers, mask_json, masked
from .facts import StaticFacts, pinned, unique

SCHEMA_VERSION: Final = "boundary.manifest.v1"
STATIC_SCOPE: Final = (
    "inspection is static: nothing was built, pulled, run or fetched, so image contents produced by build steps "
    "(RUN instructions, base image layers) and all runtime behaviour are untested scope"
)
"""The known unknown every inspection carries: it is true of every static result."""
MAX_BASE_IMAGES: Final = 64
MAX_EXTERNAL: Final = 100
MAX_REF_CHARS: Final = 256
"""Contract cap of a base image reference (``RefStr``)."""
MAX_DEPENDENCY_CHARS: Final = 128
"""Contract cap of an external dependency (``NameStr``)."""
MAX_PATH_CHARS: Final = 1024
"""Contract cap of a manifest path (``PathStr``). Inspection keeps whole paths for matching, so every
manifest path field is masked first and then clipped to this length."""


def components_of(identity: EnvironmentIdentity) -> dict[ComponentClass, ComponentDigest]:
    """Per-class digest (BM-02 / BM-00 derivation) and file count, in ``ComponentClass`` order."""
    counts = Counter(f.component_class for f in identity.files)
    return {
        cls: ComponentDigest(digest=identity.component_digests[cls], files=counts[cls])
        for cls in ComponentClass
        if cls in identity.component_digests
    }


def base_images(description: AdapterDescription, facts: StaticFacts) -> list[dict[str, Any]]:
    """Base images from BM-06's Dockerfile reader, compose service images and a prebuilt image.

    A Dockerfile BM-06 could not read falls back to the adapter's own list. Unresolved
    references keep their literal text with ``pinned_by_digest = false``.
    """
    refs: list[tuple[str, bool]] = []
    parsed = {d.path for d in facts.dockerfiles if d.parsed}
    for dockerfile in facts.dockerfiles:
        refs += [(i.ref, i.pinned_by_digest) for i in dockerfile.base_images if not i.stage_ref]
    runtime = description.runtime
    if runtime and runtime.dockerfile and runtime.dockerfile not in parsed:
        refs += [(b.ref, b.pinned_by_digest and pinned(b.ref)) for b in runtime.base_images]
    if facts.topology is not None:
        refs += [(s.image, pinned(s.image)) for s in facts.topology.services if s.image and not s.built]
    if facts.prebuilt_image and not (runtime and runtime.dockerfile):
        refs.append((facts.prebuilt_image, pinned(facts.prebuilt_image)))
    seen: set[tuple[str, bool]] = set()
    out: list[dict[str, Any]] = []
    for ref, is_pinned in refs:
        key = (clip(masked(ref), MAX_REF_CHARS), is_pinned)
        if key not in seen and len(out) < MAX_BASE_IMAGES:
            seen.add(key)
            out.append({"ref": key[0], "pinned_by_digest": is_pinned})
    return out


def external_dependencies(description: AdapterDescription, facts: StaticFacts) -> list[str]:
    """Things outside the tree the environment needs: external volumes, remote ADD sources, hosts."""
    items: list[str] = []
    compose = description.runtime.compose if description.runtime else None
    if compose is not None:
        items += [f"volume:{v.external_name or v.name}" for v in compose.volumes if v.external]
    for dockerfile in facts.dockerfiles:
        for copy in dockerfile.copies:
            items += [f"url:{s}" for s in copy.remote_sources]
    items += [f"host:{h}" for h in facts.allowed_hosts]
    return sorted(unique(clip(masked(i), MAX_DEPENDENCY_CHARS) for i in items))[:MAX_EXTERNAL]


def known_unknowns(adapter_items: Sequence[str], own: Sequence[str]) -> tuple[str, ...]:
    """:data:`STATIC_SCOPE`, the adapter's statements, then BM-06's: de-duplicated and bounded
    (200 entries of at most 280 characters; a final entry counts any that were dropped)."""
    collected = KnownUnknowns()
    collected.add(STATIC_SCOPE)
    collected.extend(masked(item) for item in adapter_items)
    collected.extend(masked(item) for item in own)
    return collected.items()


def masking_note(count: int) -> str:
    """The known unknown that records how many values are shown masked.

    It does not contain the redaction marker itself, so counting markers counts masked values only.
    """
    return (
        f"{count} credential-looking value(s) in environment text are masked: inspection replaces them with "
        "the redaction marker before anything is stored or returned"
    )


def build_manifest(
    *,
    description: AdapterDescription,
    identity: EnvironmentIdentity,
    capabilities: Mapping[str, bool],
    facts: StaticFacts,
    observations: Sequence[Observation],
    unknowns: Sequence[str],
) -> EnvironmentManifest:
    """The manifest of one inspected tree; raises pydantic ``ValidationError`` if anything is off."""
    runtime = description.runtime
    data: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "environment_id": identity.environment_id,
        "adapter": description.adapter,
        "adapter_version": description.adapter_version,
        "format_version": description.format_version,
        "task_ids": list(description.task_ids[:500]),
        "components": {k.value: v.model_dump(mode="json") for k, v in components_of(identity).items()},
        "task": facts.task.model_dump(mode="json") if facts.task else None,
        "grader": facts.grader.model_dump(mode="json") if facts.grader else None,
        "reward_source": description.reward_source.model_dump(mode="json"),
        "reference_solution": description.reference_solution.model_dump(mode="json"),
        "runtime": {
            "dockerfile": runtime.dockerfile if runtime else None,
            "base_images": base_images(description, facts),
            "compose": runtime.compose.model_dump(mode="json") if runtime and runtime.compose else None,
        },
        "paths": {
            "declared_writable": sorted(unique(clip(masked(path), MAX_PATH_CHARS) for path, _ in facts.writable))[:200],
            "hidden_candidates": list(facts.hidden_roots[:500]),
        },
        "network": description.network.model_dump(mode="json") if description.network else None,
        "external_dependencies": external_dependencies(description, facts),
        "observations": [o.model_dump(mode="json") for o in observations],
        "known_unknowns": list(unknowns),
        "capabilities": {k: bool(v) for k, v in sorted(capabilities.items())},
    }
    data["runtime"] = {k: v for k, v in data["runtime"].items() if v is not None}
    data = mask_json({k: v for k, v in data.items() if v is not None})
    count = markers(data)
    if count:
        items = data["known_unknowns"]
        collected = KnownUnknowns()
        collected.add(items[0])
        collected.add(masking_note(count))
        collected.extend(items[1:])
        data["known_unknowns"] = list(collected.items())
    return EnvironmentManifest.model_validate(data)


def manifest_bytes(manifest: EnvironmentManifest) -> bytes:
    """Canonical JSON bytes of ``manifest`` (RFC 8785, BM-00's ``canonical_json``)."""
    return canonical_json(manifest.model_dump(mode="json"))


__all__ = [
    "SCHEMA_VERSION",
    "STATIC_SCOPE",
    "base_images",
    "build_manifest",
    "components_of",
    "external_dependencies",
    "known_unknowns",
    "manifest_bytes",
    "masking_note",
]
