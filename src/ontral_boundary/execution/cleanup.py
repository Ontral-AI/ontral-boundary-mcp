"""Verified removal of recorded resources, and label discovery that never deletes on its own (E-R2).

**Labels discover; records authorise.** A selector (Boundary labels only) lists *candidates*. A
destructive command is only ever issued for an object ID held in a trusted ownership record
(:mod:`.ownership`), and only after re-inspecting that object (:func:`remove_verified`):

1. ``docker inspect --type <kind> <recorded ID>`` (JSON, exact label pairs, ER1-A2);
2. a **definitive** not-found means the entry is already gone; a timeout, a daemon error,
   unparsable output or any other failure is *not* verified, and the entry stays as residual;
3. the object must have the **same ID** (for a volume: the same name and ``CreatedAt``) and carry
   exactly this entry's identity labels (instance, owner, audit and, per run, execution). A
   replaced or relabelled object is left in place, as residual with the reason;
4. then the delete, by ID, and a second inspect that must report it gone.

An *intent* entry (the create command ran but its ID was never recorded) is resolved by its
token-bearing name, and accepted only when the object there carries exactly this entry's identity.

**Image tags (E-R3, N1).** A ``tag`` entry is an image tag this instance's compose build created. It
is inspected **by its name** (``inspect --type image <tag>``), must resolve to the **recorded** image
ID and carry this instance's exact identity labels, and is then removed by its name (``image rm
<tag>``, never ``--force``) and re-inspected: only a definitive not-found counts as gone. A tag that
resolves elsewhere, or answers unknown, is left in place. Tags are removed before images, and an
image is removed by ID only when it then holds no reference at all (``RepoTags`` and ``RepoDigests``
both empty): another tag on it, whoever's, keeps it in place as residual and is named, never removed.
Ownership of a tag is never inferred from an image ID.

Residual lists are truncated truthfully: the last item says how many more were not shown.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from ontral_boundary.contracts.errors import BoundaryError, ErrorCode

from .docker_cli import CliResult, DockerCliPort
from .ownership import Entry, Kind, OwnershipStore
from .plan import LABEL_AUDIT, LABEL_EXECUTION, LABEL_INSTANCE, LABEL_KEY_RE, LABEL_OWNER, LABEL_RUN, LABEL_VALUE_RE

SELECTOR_KEYS: Final = frozenset({LABEL_AUDIT, LABEL_RUN, LABEL_OWNER, LABEL_INSTANCE, LABEL_EXECUTION})
MAX_SELECTOR: Final = 8
MAX_LISTED: Final = 5000
INSPECT_CAP: Final = 4 * 1024 * 1024
REMOVE_ORDER: Final = {"container": 0, "network": 1, "volume": 2, "tag": 3, "image": 4}
"""Tags before images: an image goes only once every tag this instance recorded on it is handled."""
MAX_NAMED_REFERENCES: Final = 3
_INSPECT_TYPE: Final = {"tag": "image"}
_BY_NAME: Final = frozenset({"volume", "tag"})
"""Kinds removed and re-inspected by their (verified) name: volumes have no ID; a tag is a name."""
_LIST: Final = {
    "container": ("ps", "--all", "--no-trunc", "--quiet"),
    "network": ("network", "ls", "--no-trunc", "--quiet"),
    "volume": ("volume", "ls", "--quiet"),
    "image": ("image", "ls", "--all", "--no-trunc", "--quiet"),
}
_REMOVE: Final = {
    "container": ("rm", "--force", "--volumes"),
    "network": ("network", "rm"),
    "volume": ("volume", "rm"),
    "image": ("image", "rm"),
    "tag": ("image", "rm"),
}


def check_selector(selector: Mapping[str, str]) -> dict[str, str]:
    """A validated copy of ``selector`` (Boundary labels only, at least one identifying label)."""
    if not selector or len(selector) > MAX_SELECTOR:
        raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a cleanup selector needs 1 to 8 Boundary labels")
    checked: dict[str, str] = {}
    pairs: tuple[tuple[object, object], ...] = tuple(selector.items())
    for key, value in pairs:
        if not isinstance(key, str) or not isinstance(value, str):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "cleanup selector labels must be strings")
        if not LABEL_KEY_RE.fullmatch(key) or not LABEL_VALUE_RE.fullmatch(value):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "cleanup selectors use ontral.boundary.* labels only")
        checked[key] = value
    if not SELECTOR_KEYS & checked.keys():
        raise BoundaryError(
            ErrorCode.INVALID_ARGUMENT, "a cleanup selector must name an audit, a run, an owner or an execution label"
        )
    return checked


def cap(items: Sequence[str], limit: int, item_chars: int = 256) -> tuple[str, ...]:
    """At most ``limit`` items of at most ``item_chars``; the last says how many more were not shown."""
    clipped = [item[:item_chars] for item in items]
    if len(clipped) <= limit:
        return tuple(clipped)
    shown = clipped[: limit - 1]
    return (*shown, f"... {len(clipped) - len(shown)} more not shown")


# --------------------------------------------------------------------------------------------
# Observation
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Observed:
    """What one inspect established: present (with the object), absent (definitive) or unknown (why)."""

    state: Literal["present", "absent", "unknown"]
    obj: Mapping[str, Any] | None = None
    reason: str = ""


_NETWORK_NOT_FOUND: Final = "Error response from daemon: network {ref} not found"
"""The daemon's answer to ``inspect --type network <ref>`` for a missing network (RV-01 run 4), exactly."""


def _not_found(result: CliResult, kind: Kind, ref: str) -> bool:
    """A definitive not-found: exit 1, completed, no object printed, and a known not-found answer.

    ``No such ...`` counts for every kind. For a network only, the daemon's exact
    ``Error response from daemon: network <ref> not found`` for the very reference inspected also
    counts, as that one line ending in nothing, one LF or one CRLF; any other wording, reference,
    whitespace or extra text is not a not-found (the caller: unknown).
    """
    stderr = result.stderr_text()
    out = result.stdout_text().strip()
    if result.exit_code != 1 or result.timed_out or result.cancelled or out not in ("", "[]"):
        return False
    if "no such" in stderr.casefold():
        return True
    expected = _NETWORK_NOT_FOUND.format(ref=ref)
    return kind == "network" and stderr in (expected, expected + "\n", expected + "\r\n")


def observe(cli: DockerCliPort, kind: Kind, ref: str, timeout_s: float) -> Observed:
    """``docker inspect --type <kind> <ref>`` (a tag is inspected as an image, by its name), read strictly."""
    try:
        result = cli.run(
            ["inspect", "--type", _INSPECT_TYPE.get(kind, kind), ref], timeout_s=timeout_s, stdout_cap=INSPECT_CAP
        )
    except BoundaryError as exc:
        return Observed("unknown", reason=f"inspect could not run ({exc.code.value})")
    if result.timed_out or result.cancelled:
        return Observed("unknown", reason="inspect did not complete")
    if _not_found(result, kind, ref):
        return Observed("absent")
    if result.exit_code != 0:
        return Observed("unknown", reason=f"inspect failed (exit {result.exit_code})")
    try:
        data = json.loads(result.stdout_text())
    except ValueError:
        return Observed("unknown", reason="inspect output is not JSON")
    if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict):
        return Observed("unknown", reason="inspect output is not exactly one object")
    return Observed("present", data[0])


def identity(kind: Kind, obj: Mapping[str, Any]) -> tuple[str | None, dict[str, str], str | None]:
    """``(object ID, labels as exact pairs, CreatedAt)`` from one inspect object."""
    if kind == "volume":
        ident, labels, created = obj.get("Name"), obj.get("Labels"), obj.get("CreatedAt")
    elif kind == "network":
        ident, labels, created = obj.get("Id"), obj.get("Labels"), None
    else:
        config = obj.get("Config") if isinstance(obj.get("Config"), Mapping) else {}
        ident, labels, created = obj.get("Id"), (config or {}).get("Labels"), None
    pairs = {str(k): str(v) for k, v in labels.items()} if isinstance(labels, Mapping) else {}
    return (ident if isinstance(ident, str) else None), pairs, (created if isinstance(created, str) else None)


def mismatch(entry: Entry, obj: Mapping[str, Any]) -> str | None:
    """Why ``obj`` is not this entry's object, or ``None`` when it is (same identity, exact labels)."""
    ident, labels, created = identity(entry.kind, obj)
    if entry.object_id is not None and ident != entry.object_id:
        if entry.kind == "tag":
            return "the tag was reassigned (it resolves to another image than the recorded one)"
        return "the object was replaced (a different object ID)"
    if entry.kind == "volume" and entry.created_at is not None and created != entry.created_at:
        return "the volume was replaced (a different creation time)"
    for key, value in entry.label_identity().items():
        if labels.get(key) != value:
            return f"the object does not carry this execution's identity ({key.rsplit('.', 1)[-1]})"
    return None


def references(obj: Mapping[str, Any]) -> tuple[str, ...] | None:
    """An inspected image's references (``RepoTags``, then ``RepoDigests``); ``None`` when unreadable.

    Both must be lists of strings; JSON ``null`` is an empty list (Go's nil slice). A missing key or
    any other shape means the references are unknown, so the image is never removed on them.
    """
    found: list[str] = []
    for key in ("RepoTags", "RepoDigests"):
        value = obj.get(key, ...)
        if value is None:
            continue
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            return None
        found += value
    return tuple(found)


def _named(refs: Sequence[str]) -> str:
    shown = ", ".join(ref[:128] for ref in refs[:MAX_NAMED_REFERENCES])
    more = len(refs) - MAX_NAMED_REFERENCES
    return f"{shown} and {more} more" if more > 0 else shown


# --------------------------------------------------------------------------------------------
# Verified removal of one recorded entry
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Removal:
    """The result of :func:`remove_verified`: removed now, already gone, or left (with the reason)."""

    outcome: Literal["removed", "gone", "left"]
    reason: str = ""
    object_id: str | None = None
    created_at: str | None = None


def resolve_intent(cli: DockerCliPort, entry: Entry, timeout_s: float) -> Removal | Observed:
    """An intent entry's object, found by its token-bearing name and accepted only with its exact identity."""
    seen = observe(cli, entry.kind, entry.name, timeout_s)
    if seen.state == "absent":
        return Removal("gone", "never created (verified absent by name)")
    if seen.state == "unknown" or seen.obj is None:
        return Removal("left", f"its creation is unconfirmed: {seen.reason}")
    wrong = mismatch(dataclasses.replace(entry, object_id=None, created_at=None), seen.obj)
    if wrong is not None:
        return Removal("left", f"an object with its name is not this execution's ({wrong}); left in place")
    return seen


def remove_verified(cli: DockerCliPort, entry: Entry, timeout_s: float) -> Removal:
    """Remove ``entry``'s object by its recorded ID (a volume, a tag: its name), re-verified before and after."""
    object_id, created_at = entry.object_id, entry.created_at
    if object_id is None:
        resolved = resolve_intent(cli, entry, timeout_s)
        if isinstance(resolved, Removal):
            return resolved
        object_id, _, created_at = identity(entry.kind, resolved.obj or {})
        if object_id is None:
            return Removal("left", "the object's identity could not be read")
    probe = dataclasses.replace(entry, object_id=object_id, created_at=created_at)
    ref = probe.name if entry.kind in _BY_NAME else object_id
    before = observe(cli, entry.kind, ref, timeout_s)
    if before.state == "absent":
        return Removal("gone", "verified gone", object_id, created_at)
    if before.state == "unknown" or before.obj is None:
        return Removal("left", f"not verified ({before.reason})", object_id, created_at)
    wrong = mismatch(probe, before.obj)
    if wrong is not None:
        return Removal("left", f"{wrong}; left in place", object_id, created_at)
    if entry.kind == "image":
        held = references(before.obj)
        if held is None:
            return Removal("left", "its references cannot be read; left in place", object_id, created_at)
        if held:
            return Removal("left", f"still referenced by {_named(held)}; left in place", object_id, created_at)
    try:
        cli.run([*_REMOVE[entry.kind], ref], timeout_s=timeout_s)
    except BoundaryError as exc:
        return Removal("left", f"the removal could not run ({exc.code.value})", object_id, created_at)
    after = observe(cli, entry.kind, ref, timeout_s)
    if after.state == "absent":
        return Removal("removed", "removed and verified gone", object_id, created_at)
    if after.state == "present":
        return Removal("left", "still present after its removal", object_id, created_at)
    return Removal("left", f"its removal is not verified ({after.reason})", object_id, created_at)


# --------------------------------------------------------------------------------------------
# The ledger: creation bookkeeping and verified removal for one instance
# --------------------------------------------------------------------------------------------
Mark = Callable[[Entry, Removal], None]


class Ledger:
    """Ties one :class:`~.ownership.OwnershipStore` to the CLI: names checked free, intents, confirmed IDs."""

    def __init__(self, store: OwnershipStore, timeout_s: float) -> None:
        self.store = store
        self.timeout_s = timeout_s

    def ensure_absent(self, cli: DockerCliPort, kind: Kind, name: str) -> None:
        """Refuse (CONFLICT) to create ``name`` when an object of that name exists; never adopt it."""
        seen = observe(cli, kind, name, self.timeout_s)
        if seen.state == "present":
            raise BoundaryError(
                ErrorCode.CONFLICT, f"a {kind} named like this run's resource already exists; it is never adopted"
            )
        if seen.state == "unknown":
            raise BoundaryError(
                ErrorCode.EXECUTION_BACKEND_UNAVAILABLE, f"whether the {kind} name is free is unknown ({seen.reason})"
            )

    def confirm(self, cli: DockerCliPort, entry: Entry, reported: str | None = None, *, by_name: bool = True) -> bool:
        """Record the engine's identity for ``entry`` when the object carries exactly its identity.

        ``reported`` is the ID the create command printed (inspected, never trusted as is); without
        it, the object is found by the entry's token-bearing name. ``by_name=False`` (compose
        containers, whose names compose chooses) accepts a reported ID on its labels alone.
        """
        ref = reported if reported else entry.name
        seen = observe(cli, entry.kind, ref, self.timeout_s)
        if seen.state != "present" or seen.obj is None:
            return False
        if mismatch(dataclasses.replace(entry, object_id=None, created_at=None), seen.obj) is not None:
            return False
        object_id, _, created_at = identity(entry.kind, seen.obj)
        if object_id is None:
            return False
        if by_name and _name_of(seen.obj) not in (entry.name, None):
            return False
        self.store.created(entry, object_id, created_at)
        return True

    def remove(self, cli: DockerCliPort, entries: Sequence[Entry], mark: Mark | None = None) -> tuple[int, list[str]]:
        """Verified removal of open ``entries`` (containers, networks, volumes, images; newest first)."""
        removed = 0
        residual: list[str] = []
        ordered = sorted(entries, key=lambda e: (REMOVE_ORDER[e.kind], -e.seq))
        for entry in ordered:
            outcome = remove_verified(cli, entry, self.timeout_s)
            if outcome.outcome == "left":
                residual.append(f"{entry.describe()}: {outcome.reason}")
                continue
            if mark is not None:
                mark(entry, outcome)
            else:
                if entry.object_id is None and outcome.object_id is not None:
                    self.store.created(entry, outcome.object_id, outcome.created_at)
                self.store.removed(entry, outcome.reason)
            removed += outcome.outcome == "removed"
        return removed, residual


def _name_of(obj: Mapping[str, Any]) -> str | None:
    """The inspected object's name (containers show it as ``/name``); ``None`` when it has none."""
    name = obj.get("Name")
    return name.removeprefix("/") if isinstance(name, str) else None


# --------------------------------------------------------------------------------------------
# Discovery (never destructive)
# --------------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Candidate:
    kind: Kind
    ref: str


def discover(
    cli: DockerCliPort, selector: Mapping[str, str], kinds: Sequence[Kind], timeout_s: float
) -> tuple[list[Candidate], list[str]]:
    """Objects the engine lists for every selector pair (``--filter label=k=v``); nothing is removed."""
    filters: list[str] = []
    for key in sorted(selector):
        filters += ["--filter", f"label={key}={selector[key]}"]
    found: list[Candidate] = []
    failures: list[str] = []
    for kind in kinds:
        try:
            result = cli.run([*_LIST[kind], *filters], timeout_s=timeout_s)
        except BoundaryError as exc:
            failures.append(f"{kind}s: the label listing could not run ({exc.code.value})")
            continue
        if not result.ok:
            failures.append(f"{kind}s: the label listing failed; candidates are unknown")
            continue
        refs = [line.split()[0] for line in result.stdout_text().splitlines() if line.strip()][:MAX_LISTED]
        found += [Candidate(kind, ref) for ref in dict.fromkeys(refs)]
    return found, failures


def exact_match(labels: Mapping[str, str], selector: Mapping[str, str]) -> bool:
    """True when every selector pair is present, exactly, among ``labels`` (ER1-A2: no text parsing)."""
    return all(labels.get(key) == value for key, value in selector.items())


def entry_matches(entry: Entry, selector: Mapping[str, str]) -> bool:
    """True when the record entry's own fields satisfy every selector pair (unknown keys never match)."""
    fields = {
        LABEL_AUDIT: entry.audit,
        LABEL_RUN: entry.run,
        LABEL_OWNER: entry.owner,
        LABEL_INSTANCE: entry.instance,
        LABEL_EXECUTION: entry.execution,
    }
    return all(key in fields and fields[key] == value for key, value in selector.items())
