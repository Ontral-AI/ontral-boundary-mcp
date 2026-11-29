"""The pure decision function: one base evidence item, one change set -> REUSE, RERUN, INVALID or UNKNOWN.

Order of the rules (the first that applies wins):

1. **INVALID** when any ``determines`` dependency changed: the prior result no longer applies.
2. **UNKNOWN** when any of these holds (every reason is listed):
   the kind or property has no dependency rule; ``tracking`` is ``PARTIAL``; the change set is
   component-level (``file manifest unavailable``); a recorded dependency digest cannot be
   resolved against the base; an unclassified runtime input changed and the item depends on
   runtime inputs; the item is runtime evidence and the base images are neither pinned by digest
   nor verified equal.
3. **RERUN** when only ``parameter`` dependencies changed.
4. **UNKNOWN** instead of REUSE when the target is not trusted for reuse
   (``ChangeSet.target_trusted`` is fail-closed; its ``untrusted_reason`` is the reason).
5. **REUSE** otherwise: no dependency changed, tracking COMPLETE, (for runtime evidence) image
   identity pinned or verified, and target digests from a content read or a verified packet.

UNKNOWN is never reused; :mod:`.plan` puts every non-REUSE item in the rerun plan. The function is
pure: it reads only its arguments, and its reasons hold class names and masked paths only.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from ontral_boundary.contracts.enums import DiffDecision
from ontral_boundary.contracts.records import EvidenceItem

from ._display import clip, shown
from .changes import RUNTIME_CLASSES, ChangeSet
from .dependencies import Dependency, changed, effective_dependencies, evidence_label, rule_for

MAX_REASON_CHARS: Final = 500
REASON_PATH_CHARS: Final = 160
FILE_MANIFEST_UNAVAILABLE: Final = "file manifest unavailable"
BASE_IMAGE_NOT_PINNED: Final = "base image not pinned"
BASE_IMAGE_FROM_BUILD_ARG: Final = (
    "base image derived from a build argument; the effective image may differ from the pinned default"
)
TRACKING_PARTIAL: Final = "dependency tracking PARTIAL"
NOT_CONTENT_VERIFIED: Final = "target digests not verified by a content read (stat cache only)"
STORED_TARGET_UNVERIFIED: Final = (
    "target version identity is a stored record without content-verification proof; diff the directory "
    "to get a content-verified target"
)


def _classes(deps: Sequence[Dependency]) -> str:
    names: list[str] = []
    for dep in deps:
        name = dep.component_class.value + (" file" if dep.level == "file" else "")
        if name not in names:
            names.append(name)
    return " and ".join(names) if len(names) <= 2 else ", ".join(names[:-1]) + " and " + names[-1]


def _role_phrase(deps: Sequence[Dependency], role: str) -> str:
    verb = "determines" if role == "determines" else "parameter"
    if role == "determines" and len({d.component_class for d in deps}) > 1:
        verb = "determine"
    return f"{_classes(deps)} ({verb}) changed"


def is_runtime(deps: Sequence[Dependency]) -> bool:
    """Runtime evidence: the item depends on the runtime image or topology."""
    return any(d.component_class in RUNTIME_CLASSES for d in deps)


def decide(
    item: EvidenceItem,
    changeset: ChangeSet,
    images_verified: bool,
    *,
    image_note: str = BASE_IMAGE_NOT_PINNED,
) -> tuple[DiffDecision, str]:
    """Decide one base evidence item (see the module docstring for the rule order).

    ``images_verified`` is true when the base images of both versions are pinned by digest or
    were verified equal; ``image_note`` names how (when true) or why not (when false) and is used
    in the reason. Returns the decision and a reason of at most 500 characters.
    """
    decision, reason = _decide(item, changeset, images_verified, image_note)
    return decision, clip(reason, MAX_REASON_CHARS)


def _decide(
    item: EvidenceItem, changeset: ChangeSet, images_verified: bool, image_note: str
) -> tuple[DiffDecision, str]:
    deps = effective_dependencies(item, changeset)
    changed_d: list[Dependency] = []
    changed_p: list[Dependency] = []
    unresolved: list[Dependency] = []
    for dep in deps:
        state = changed(dep, changeset)
        if state is None:
            unresolved.append(dep)
        elif state:
            (changed_d if dep.role == "determines" else changed_p).append(dep)
    if changed_d:
        return DiffDecision.INVALID, _role_phrase(changed_d, "determines")

    unknown: list[str] = []
    if rule_for(item) is None:
        unknown.append(
            f"no dependency rule for evidence kind {shown(item.kind, 64)!r} / {shown(evidence_label(item), 64)!r}"
        )
    if item.tracking == "PARTIAL":
        unknown.append(TRACKING_PARTIAL)
    if changeset.granularity == "component":
        unknown.append(FILE_MANIFEST_UNAVAILABLE)
    elif unresolved:
        unknown.append(f"dependency digest for {_classes(unresolved)} not found in the base manifest")
    runtime = is_runtime(deps)
    pending = changeset.unclassified_runtime
    if pending and (runtime or any(d.component_class in changeset.unclassified_runtime_classes for d in deps)):
        more = f" (+{len(pending) - 1} more)" if len(pending) > 1 else ""
        unknown.append(f"unclassified runtime input changed: {shown(pending[0], REASON_PATH_CHARS)}{more}")
    if runtime and not images_verified:
        unknown.append(image_note)
    if unknown:
        return DiffDecision.UNKNOWN, "; ".join(unknown)

    if changed_p:
        return DiffDecision.RERUN, _role_phrase(changed_p, "parameter")
    if not changeset.target_trusted:
        # Fail closed: the target's digests carry no proof of a content read (A8).
        return DiffDecision.UNKNOWN, changeset.untrusted_reason
    reason = "no dependency changed; tracking COMPLETE"
    if runtime:
        reason += f"; {image_note}"
    return DiffDecision.REUSE, reason


__all__ = [
    "BASE_IMAGE_FROM_BUILD_ARG",
    "BASE_IMAGE_NOT_PINNED",
    "FILE_MANIFEST_UNAVAILABLE",
    "NOT_CONTENT_VERIFIED",
    "STORED_TARGET_UNVERIFIED",
    "TRACKING_PARTIAL",
    "decide",
    "is_runtime",
]
