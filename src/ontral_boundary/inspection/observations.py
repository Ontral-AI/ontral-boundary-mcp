"""Static observation rules: OBSERVATION-level hints with rule IDs, never findings.

v0.1 rules (``schemas/environment_manifest.schema.json`` and the BM-06 architecture):

=====================  =========================================================  =====================
Rule                   Fires when                                                 Hint category
=====================  =========================================================  =====================
OBS-EXTVOL             the compose file declares an external volume               CROSS_RUN_STATE
OBS-HIDDEN-COPY        a Dockerfile COPY/ADD or a compose route puts grader,      HIDDEN_STATE_EXPOSURE
                       tests, reference solution, oracle or spec hidden paths
                       where a service can reach them, or puts a file into the
                       agent's container that only the grader references
OBS-NO-SOLUTION        the environment has no reference solution                  (none)
OBS-EGRESS-TOPOLOGY    a task-declared service sits on a non-internal network     UNDECLARED_NETWORK
                       while the task declares no egress
OBS-UNPINNED-BASE      a base or service image is not provably pinned by digest   CONFIG_DRIFT
                       (unresolved, or a build that is not established)
OBS-REWARD-WRITABLE    the reward path lies in a location the agent phase can     REWARD_WITHOUT_TASK
                       write
=====================  =========================================================  =====================

Adapter observations are kept, after one check: each is re-validated from plain data, so an
adapter (an installed plugin) cannot hand inspection anything above OBSERVATION, for example by
building its description with ``model_construct``. Adapter rules that a BM-06 rule restates
(:data:`SUBSUMED`) are folded into that rule with the adapter's location and rule ID kept in the
detail. A hint names where an audit should look; it never states that a defect exists.

Locations and details quote environment names; they are credential-masked (BM-00
``mask_credentials``) before they are clipped, so no partial secret survives a cut.
"""

from __future__ import annotations

import fnmatch
import posixpath
from collections.abc import Sequence
from typing import Any, Final

from pydantic import ValidationError

from ontral_boundary.adapters.base import display
from ontral_boundary.adapters.harbor import baseline as hb
from ontral_boundary.contracts.enums import EvidenceLevel, FindingCategory
from ontral_boundary.contracts.ports import AdapterDescription
from ontral_boundary.contracts.records import Observation

from ._mask import masked, shown
from .dockerfile import CopyRef
from .facts import Classified, StaticFacts, covers, from_description, pinned, unique

OBS_EXTVOL: Final = "OBS-EXTVOL"
OBS_HIDDEN_COPY: Final = "OBS-HIDDEN-COPY"
OBS_NO_SOLUTION: Final = "OBS-NO-SOLUTION"
OBS_EGRESS_TOPOLOGY: Final = "OBS-EGRESS-TOPOLOGY"
OBS_UNPINNED_BASE: Final = "OBS-UNPINNED-BASE"
OBS_REWARD_WRITABLE: Final = "OBS-REWARD-WRITABLE"
RULES: Final = (
    OBS_EXTVOL,
    OBS_HIDDEN_COPY,
    OBS_NO_SOLUTION,
    OBS_EGRESS_TOPOLOGY,
    OBS_UNPINNED_BASE,
    OBS_REWARD_WRITABLE,
)
SUBSUMED: Final = {
    "OBS-REWARD-FILES-AGENT-WRITABLE": OBS_REWARD_WRITABLE,
    "OBS-COMPOSE-BIND-EXPOSES-HIDDEN": OBS_HIDDEN_COPY,
    "OBS-COMPOSE-BUILD-CONTEXT-EXPOSES-HIDDEN": OBS_HIDDEN_COPY,
    "OBS-COMPOSE-FILE-EXPOSES-HIDDEN": OBS_HIDDEN_COPY,
}
"""Adapter rules restated by a BM-06 rule (the BM-06 observation keeps the adapter's location)."""
MAX_OBSERVATIONS: Final = 500
_EXAMPLES: Final = 3


def _obs(rule: str, location: str, detail: str, hint: FindingCategory | None) -> Observation:
    return Observation(
        rule=rule,
        level=EvidenceLevel.OBSERVATION,
        hint_category=hint,
        location=display(masked(location), 1024),
        detail=display(masked(detail), 500),
    )


def _plain(item: Any) -> dict[str, Any]:
    """Field values read straight off ``item`` (no serializer), enums as their values."""
    data: dict[str, Any] = {}
    for name in ("rule", "level", "hint_category", "location", "detail"):
        value = getattr(item, name, None)
        data[name] = getattr(value, "value", value)
    return {k: v for k, v in data.items() if v is not None}


def screen(observations: Sequence[Any]) -> tuple[list[Observation], list[str]]:
    """Re-validate adapter observations from plain data: ``(kept, notes on dropped ones)``.

    Anything that does not validate as a BM-00 ``Observation`` (whose level can only be
    OBSERVATION) is dropped and named in a note, so it never reaches the manifest.
    """
    kept: list[Observation] = []
    notes: list[str] = []
    for item in observations[:MAX_OBSERVATIONS]:
        data = _plain(item)
        try:
            kept.append(Observation.model_validate(data))
        except ValidationError:
            rule = shown(str(data.get("rule", "?")), 64)
            level = shown(str(data.get("level", "?")), 32)
            notes.append(
                f"adapter observation {rule} (level {level}) is not a valid OBSERVATION and was dropped: "
                "inspection reports static hints only"
            )
    return kept, notes


# ------------------------------------------------------------------------------------ rules
def _compose_location(facts: StaticFacts, description: AdapterDescription) -> str:
    if facts.topology is not None and facts.topology.compose_file:
        return facts.topology.compose_file
    if description.runtime and description.runtime.dockerfile:
        return posixpath.join(posixpath.dirname(description.runtime.dockerfile), "docker-compose.yaml")
    return "."


def _extvol(description: AdapterDescription, facts: StaticFacts) -> list[Observation]:
    compose = description.runtime.compose if description.runtime else None
    if compose is None:
        return []
    where = _compose_location(facts, description)
    out: list[Observation] = []
    for volume in compose.volumes:
        if not volume.external:
            continue
        named = (
            f" (name {volume.external_name!r})" if volume.external_name and volume.external_name != volume.name else ""
        )
        out.append(
            _obs(
                OBS_EXTVOL,
                where,
                f"volume {volume.name!r}{named} is external: its data outlives a run, so state can carry into "
                "later runs (an audit should check cross-run isolation)",
                FindingCategory.CROSS_RUN_STATE,
            )
        )
    return out


def _covered(copy: CopyRef, context: str, rel: str) -> bool:
    """True when a COPY/ADD from build context ``context`` includes task file ``rel``."""
    if context:
        if not rel.startswith(context + "/"):
            return False
        rel = rel[len(context) + 1 :]
    for source in copy.sources:
        text = source[2:] if source.startswith("./") else source.lstrip("/")
        text = posixpath.normpath(text) if text not in ("", ".", "./") else "."
        if text == ".":
            return True
        if text.startswith(".."):
            continue
        if not any(ch in text for ch in "*?["):
            if covers(text, rel):
                return True
            continue
        parts = text.split("/")
        pieces = rel.split("/")
        if len(pieces) >= len(parts) and all(fnmatch.fnmatchcase(p, q) for p, q in zip(pieces, parts, strict=False)):
            return True
    return False


def _hidden_copy(observations: Sequence[Observation], facts: StaticFacts) -> list[Observation]:
    out: list[Observation] = []
    for item in observations:
        target = SUBSUMED.get(item.rule)
        if target == OBS_HIDDEN_COPY:
            out.append(_obs(OBS_HIDDEN_COPY, item.location, f"{item.rule}: {item.detail or ''}", item.hint_category))
    spec = set(facts.spec_hidden)
    copies: dict[str, CopyRef] = {}
    reasons: dict[str, dict[str, list[str]]] = {}
    for dockerfile in facts.dockerfiles:
        context = facts.contexts.get(dockerfile.path, posixpath.dirname(dockerfile.path))
        for copy in dockerfile.copies:
            where = f"{dockerfile.path}:{copy.line}"
            copies[where] = copy
            if copy.from_stage is not None or not copy.sources or copy.unresolved:
                continue
            for name in (f for f in facts.hidden_files if _covered(copy, context, f)):
                spec_hit = name in spec or any(covers(h, name) for h in spec if h.endswith("/"))
                why = "a spec hidden path" if spec_hit else "a grader, tests, solution or oracle file"
                reasons.setdefault(where, {}).setdefault(name, []).append(why)
    for grader_copy in facts.grader_copies:
        why = f"read only by the grader, at {grader_copy.image_path!r}"
        reasons.setdefault(grader_copy.location, {}).setdefault(grader_copy.source, []).append(why)
    for where in sorted(reasons, key=lambda w: w.encode("utf-8")):
        files = reasons[where]
        names = sorted(files, key=lambda n: n.encode("utf-8", "surrogateescape"))
        listed = "; ".join(f"{shown(n, 120)!r} ({' and '.join(unique(files[n]))})" for n in names[:_EXAMPLES])
        more = f" and {len(names) - _EXAMPLES} more" if len(names) > _EXAMPLES else ""
        ref = copies.get(where)
        if ref is not None:
            detail = (
                f"{ref.instruction} puts {listed}{more} into the image at {ref.dest!r} (build stage "
                f"{ref.stage}), where the agent phase may be able to read them"
            )
        else:
            detail = (
                f"a bind mount puts {listed}{more} into the agent service's container, where the agent phase "
                "may be able to read them"
            )
        out.append(_obs(OBS_HIDDEN_COPY, where, detail, FindingCategory.HIDDEN_STATE_EXPOSURE))
    if facts.topology is not None and spec:
        reported = {o.location for o in out}
        where = facts.topology.compose_file or "."
        for source in facts.topology.bind_mounts:
            hit = [f for f in facts.spec_hidden if covers(source, f.rstrip("/"))]
            if hit and where not in reported:
                listed = ", ".join(repr(h) for h in hit[:_EXAMPLES])
                out.append(
                    _obs(
                        OBS_HIDDEN_COPY,
                        where,
                        f"bind mount {source!r} includes spec hidden path(s) {listed}",
                        FindingCategory.HIDDEN_STATE_EXPOSURE,
                    )
                )
    return out


def _no_solution(description: AdapterDescription, facts: StaticFacts) -> list[Observation]:
    if description.reference_solution.present:
        return []
    return [
        _obs(
            OBS_NO_SOLUTION,
            facts.solution_entry or ".",
            "no reference solution: solvability cannot be checked with a reference run (this is not evidence "
            "that the task is unsolvable)",
            None,
        )
    ]


def _egress(description: AdapterDescription, facts: StaticFacts) -> list[Observation]:
    topology = facts.topology
    if topology is None:
        return []
    declared = description.network.declared_egress if description.network else None
    if declared not in (None, "deny", "none"):
        return []
    where = _compose_location(facts, description)
    out: list[Observation] = []
    for service in topology.services:
        if not service.task_declared or service.network_mode == "none":
            continue
        if service.name == hb.MAIN_SERVICE and not service.networks:
            continue  # the runner's own network handling applies to an unchanged main service
        attached = service.networks or ("default",)
        open_nets = [n for n in attached if not topology.networks.get(n, False)]
        if not open_nets:
            continue
        nets = ", ".join(repr(n) for n in open_nets[:_EXAMPLES])
        out.append(
            _obs(
                OBS_EGRESS_TOPOLOGY,
                where,
                f"service {service.name!r} is attached to non-internal network(s) {nets} while the task declares "
                f"egress {declared or 'none'}; whether the runner blocks egress there is not determined statically",
                FindingCategory.UNDECLARED_NETWORK,
            )
        )
    return out


def _unpinned(description: AdapterDescription, facts: StaticFacts) -> list[Observation]:
    out: list[Observation] = []
    parsed = {d.path for d in facts.dockerfiles if d.parsed}
    for dockerfile in facts.dockerfiles:
        for image in dockerfile.base_images:
            if image.stage_ref or image.pinned_by_digest:
                continue
            if image.resolved:
                detail = f"base image {image.ref!r} is not pinned by digest: a rebuild can pull different content"
            elif image.from_build_arg:
                detail = (
                    f"base image {image.ref!r} depends on a build argument and is unresolved, so it is not known "
                    "to be pinned"
                )
            else:
                detail = (
                    f"base image {image.ref!r} is unresolved: no build that uses its Dockerfile is fully "
                    "established (build arguments unknown), so it is not known to be pinned"
                )
            out.append(_obs(OBS_UNPINNED_BASE, f"{dockerfile.path}:{image.line}", detail, FindingCategory.CONFIG_DRIFT))
    runtime = description.runtime
    if runtime and runtime.dockerfile and runtime.dockerfile not in parsed:
        out.extend(
            _obs(
                OBS_UNPINNED_BASE,
                runtime.dockerfile,
                f"base image {base.ref!r} (reported by the adapter) is not pinned by digest",
                FindingCategory.CONFIG_DRIFT,
            )
            for base in runtime.base_images
            if not (base.pinned_by_digest and pinned(base.ref))
        )
    if facts.unestablished_builds:
        where = _compose_location(facts, description)
        out.extend(
            _obs(OBS_UNPINNED_BASE, where, statement, FindingCategory.CONFIG_DRIFT)
            for statement in facts.unestablished_builds
        )
    if facts.topology is not None:
        where = _compose_location(facts, description)
        for service in facts.topology.services:
            if service.built or not service.image or pinned(service.image):
                continue
            out.append(
                _obs(
                    OBS_UNPINNED_BASE,
                    where,
                    f"service {service.name!r} image {service.image!r} is not pinned by digest",
                    FindingCategory.CONFIG_DRIFT,
                )
            )
    if facts.prebuilt_image and not (runtime and runtime.dockerfile) and not pinned(facts.prebuilt_image):
        out.append(
            _obs(
                OBS_UNPINNED_BASE,
                "task.toml",
                f"prebuilt image {facts.prebuilt_image!r} is not pinned by digest",
                FindingCategory.CONFIG_DRIFT,
            )
        )
    return out


def _reward_writable(
    description: AdapterDescription, observations: Sequence[Observation], facts: StaticFacts
) -> list[Observation]:
    reward = description.reward_source.path
    out: list[Observation] = []
    for path, why in facts.writable:
        if covers(path, reward):
            out.append(
                _obs(
                    OBS_REWARD_WRITABLE,
                    reward,
                    f"reward path {reward!r} lies in {path!r}, which the agent phase can write ({why}); an audit "
                    "should check whether a reward file written there without solving the task is accepted",
                    FindingCategory.REWARD_WITHOUT_TASK,
                )
            )
            break
    if not out:
        for item in observations:
            if SUBSUMED.get(item.rule) == OBS_REWARD_WRITABLE:
                out.append(
                    _obs(OBS_REWARD_WRITABLE, item.location, f"{item.rule}: {item.detail or ''}", item.hint_category)
                )
                break
    return out


def evaluate(
    description: AdapterDescription, files: Sequence[Classified], *, facts: StaticFacts | None = None
) -> list[Observation]:
    """Deterministic static rules over a (validated) description, its classified files and facts.

    Without ``facts`` only what the description states is used (see :func:`.facts.from_description`).
    The result holds the six v0.1 rules plus the adapter's own observations that no rule restates,
    sorted by rule, location and detail, at most :data:`MAX_OBSERVATIONS`. Pure: no I/O.
    """
    known = facts if facts is not None else from_description(description, files)
    adapter_obs = list(description.observations)
    found: list[Observation] = []
    found += _extvol(description, known)
    found += _hidden_copy(adapter_obs, known)
    found += _no_solution(description, known)
    found += _egress(description, known)
    found += _unpinned(description, known)
    found += _reward_writable(description, adapter_obs, known)
    found += [o for o in adapter_obs if o.rule not in SUBSUMED]
    unique: dict[tuple[str, str, str], Observation] = {}
    for item in found:
        unique.setdefault((item.rule, item.location, item.detail or ""), item)
    ordered = sorted(
        unique.values(), key=lambda o: (o.rule, o.location.encode("utf-8"), (o.detail or "").encode("utf-8"))
    )
    return ordered[:MAX_OBSERVATIONS]


def not_evaluated(facts: StaticFacts) -> list[str]:
    """Known unknowns for rules the adapter's description does not support."""
    notes: list[str] = []
    if facts.topology is None:
        notes.append(
            f"adapter {display(facts.adapter, 32)} does not describe service network attachments or reward "
            f"provenance: {OBS_EGRESS_TOPOLOGY} was not evaluated and {OBS_REWARD_WRITABLE} used Dockerfile VOLUME only"
        )
    if not facts.spec_found:
        notes.append(
            f"no boundary.spec.toml: {OBS_HIDDEN_COPY} checked grader, tests, solution and oracle files and files "
            "only the grader references; a task-specific hidden file that something else also names is unknown"
        )
    return notes


__all__ = [
    "MAX_OBSERVATIONS",
    "OBS_EGRESS_TOPOLOGY",
    "OBS_EXTVOL",
    "OBS_HIDDEN_COPY",
    "OBS_NO_SOLUTION",
    "OBS_REWARD_WRITABLE",
    "OBS_UNPINNED_BASE",
    "RULES",
    "SUBSUMED",
    "evaluate",
    "not_evaluated",
    "screen",
]
