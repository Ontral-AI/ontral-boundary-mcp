"""Evidence dependency rules: which component classes determine or parameterize each evidence row.

:data:`RULES` is the frozen BM-12 table (``determines`` = D, ``parameter`` = P; ``TESTS/GRADER``
covers both classes):

====================================  ======  ===========  ============  =========  =====  ========  ======  ====
Evidence                              TASK    INSTRUCTION  TESTS/GRADER  REFERENCE  IMAGE  TOPOLOGY  ORACLE  SPEC
====================================  ======  ===========  ============  =========  =====  ========  ======  ====
TASK_SOLVABILITY                      D       P            D             D          D      D         D       D
REWARD_SOUNDNESS                      D       P            D             P          D      D         D       D
GRADER_CONSISTENCY                    P       --           D             P          D      P         --      P
DETERMINISM                           P       --           D             D          D      D         P       P
PERSISTENCE, CROSS_RUN_ISOLATION      P       --           --            --         D      D         --      D
UNDECLARED_EGRESS                     D       --           --            --         P      D         --      D
HIDDEN_STATE_SEPARATION               --      --           P             P          D      D         P       D
RESET_INTEGRITY                       --      --           --            --         D      D         --      D
Spec validation and oracle coverage   D       D            --            --         --     --        D       D
====================================  ======  ===========  ============  =========  =====  ========  ======  ====

Witnesses, confirmations and findings inherit the rules of their property. An item's recorded
``depends_on`` entries are combined with the rule (:func:`effective_dependencies`):

* a recorded entry keeps its digest (it may name one file inside the class, so a change to
  another file of the class does not touch it) and takes the **stronger** of its recorded role and
  the rule's role for that class;
* a class the rule lists but the item does not record is added at class level with the rule's
  role, so a producer can narrow a dependency but never drop one;
* recorded classes the rule does not list are kept (more dependencies are only more conservative).

Each dependency digest is resolved against the base version: equal to the base's component digest
(``class`` level), equal to the content of base files of that class (``file`` level), or neither
(``unresolved``, which never permits reuse).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

from ontral_boundary.contracts.enums import ComponentClass, Property
from ontral_boundary.contracts.records import EvidenceItem

from .changes import ChangeSet

Role = Literal["determines", "parameter"]
Level = Literal["class", "file", "unresolved"]

D: Final[Role] = "determines"
P: Final[Role] = "parameter"
_STRENGTH: Final[Mapping[Role, int]] = {"parameter": 0, "determines": 1}

STATIC_LABELS: Final = ("spec validation", "oracle coverage")
"""Evidence labels of the "Spec validation and oracle coverage" row (static, no runtime input)."""
KNOWN_KINDS: Final = frozenset(
    {"property_result", "finding", "witness", "confirmation", "spec_validation", "oracle_coverage"}
)
"""Evidence kinds BM-12 has rules for; any other kind is never reused."""

_C = ComponentClass
_COLUMNS: Final = (
    (_C.TASK_DEFINITION,),
    (_C.INSTRUCTION,),
    (_C.TESTS, _C.GRADER),
    (_C.REFERENCE_SOLUTION,),
    (_C.RUNTIME_IMAGE,),
    (_C.RUNTIME_TOPOLOGY,),
    (_C.ORACLE,),
    (_C.SPEC,),
)
CLASS_ORDER: Final[Mapping[ComponentClass, int]] = MappingProxyType({c: i for i, c in enumerate(ComponentClass)})


def _row(*cells: str) -> Mapping[ComponentClass, Role]:
    if len(cells) != len(_COLUMNS):
        raise ValueError("a rule row needs one cell per column")
    out: dict[ComponentClass, Role] = {}
    for classes, cell in zip(_COLUMNS, cells, strict=True):
        if cell == "-":
            continue
        role: Role = D if cell == "D" else P
        for cls in classes:
            out[cls] = role
    return MappingProxyType(out)


_ISOLATION: Final = _row("P", "-", "-", "-", "D", "D", "-", "D")
_STATIC: Final = _row("D", "D", "-", "-", "-", "-", "D", "D")

RULES: Final[Mapping[str, Mapping[ComponentClass, Role]]] = MappingProxyType(
    {
        Property.TASK_SOLVABILITY.value: _row("D", "P", "D", "D", "D", "D", "D", "D"),
        Property.REWARD_SOUNDNESS.value: _row("D", "P", "D", "P", "D", "D", "D", "D"),
        Property.GRADER_CONSISTENCY.value: _row("P", "-", "D", "P", "D", "P", "-", "P"),
        Property.DETERMINISM.value: _row("P", "-", "D", "D", "D", "D", "P", "P"),
        Property.PERSISTENCE.value: _ISOLATION,
        Property.CROSS_RUN_ISOLATION.value: _ISOLATION,
        Property.UNDECLARED_EGRESS.value: _row("D", "-", "-", "-", "P", "D", "-", "D"),
        Property.HIDDEN_STATE_SEPARATION.value: _row("-", "-", "P", "P", "D", "D", "P", "D"),
        Property.RESET_INTEGRITY.value: _row("-", "-", "-", "-", "D", "D", "-", "D"),
        **dict.fromkeys(STATIC_LABELS, _STATIC),
    }
)


@dataclass(frozen=True, slots=True)
class Dependency:
    """One effective dependency of an evidence item.

    ``digest`` is ``None`` only for a rule-added class the base does not have. ``source`` tells
    whether the item recorded it or the rule added it.
    """

    component_class: ComponentClass
    digest: str | None
    role: Role
    level: Level
    source: Literal["recorded", "rule"]

    def label(self) -> str:
        """``CLASS:role`` (``CLASS:role:file`` for a file-level dependency), as written in results."""
        suffix = ":file" if self.level == "file" else ""
        return f"{self.component_class.value}:{self.role}{suffix}"


def evidence_label(item: EvidenceItem) -> str:
    """The property label of an item (its ``property``, else its ``kind``)."""
    return item.property if item.property is not None else item.kind


def rule_for(item: EvidenceItem) -> Mapping[ComponentClass, Role] | None:
    """The dependency rule of ``item``, or ``None`` for an unknown kind or property label."""
    if item.kind not in KNOWN_KINDS:
        return None
    return RULES.get(evidence_label(item))


def stronger(first: Role, second: Role | None) -> Role:
    """The stronger of two roles (``determines`` beats ``parameter``)."""
    if second is None:
        return first
    return first if _STRENGTH[first] >= _STRENGTH[second] else second


def resolve(component_class: ComponentClass, digest: str, changeset: ChangeSet) -> Level:
    """Resolve a recorded dependency digest against the base version (see the module docstring)."""
    if changeset.base_components.get(component_class) == digest:
        return "class"
    if changeset.files_changed(component_class, digest) is not None:
        return "file"
    return "unresolved"


def effective_dependencies(item: EvidenceItem, changeset: ChangeSet) -> tuple[Dependency, ...]:
    """The item's recorded dependencies merged with its rule (see the module docstring)."""
    rule = rule_for(item) or {}
    deps: list[Dependency] = []
    recorded: set[ComponentClass] = set()
    for entry in item.depends_on:
        cls = entry.component_class
        recorded.add(cls)
        role = stronger(entry.role, rule.get(cls))
        deps.append(Dependency(cls, entry.digest, role, resolve(cls, entry.digest, changeset), "recorded"))
    for cls, role in rule.items():
        if cls not in recorded:
            deps.append(Dependency(cls, changeset.base_components.get(cls), role, "class", "rule"))
    deps.sort(key=lambda d: (CLASS_ORDER[d.component_class], d.digest or "", d.role))
    return tuple(deps)


def changed(dep: Dependency, changeset: ChangeSet) -> bool | None:
    """Whether a dependency changed between base and target; ``None`` when it cannot be resolved."""
    if dep.level == "unresolved":
        return None
    if dep.level == "file":
        if dep.digest is None:  # pragma: no cover - file-level dependencies always carry a digest
            return None
        return changeset.files_changed(dep.component_class, dep.digest)
    return changeset.class_changed(dep.component_class)


__all__ = [
    "CLASS_ORDER",
    "KNOWN_KINDS",
    "RULES",
    "STATIC_LABELS",
    "D",
    "Dependency",
    "Level",
    "P",
    "Role",
    "changed",
    "effective_dependencies",
    "evidence_label",
    "resolve",
    "rule_for",
    "stronger",
]
