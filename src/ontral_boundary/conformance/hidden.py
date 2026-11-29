"""Agent-phase hidden-state scan (HIDDEN_STATE_SEPARATION): digests and paths of hidden material.

Hidden material is every regular file of the environment version under ``tests/``,
``solution/``, the spec's ``isolation.hidden_paths``, the spec's oracle files and the manifest's
hidden candidates, by snapshot digest (BM-01's walk). Two kinds of digest are not searched, and
both are recorded: empty files, and digests that a non-hidden file of the environment also has
(for example a test fixture identical to a shipped input), because finding them proves nothing.

At the start of the agent phase of a fresh run, the scan copies the candidate directories out of
the agent container (BM-05's bounded, validated tar stream; member names and contents are
untrusted and only hashed), and matches each file by digest, and by path for root-level hidden
directories (``/tests``, ``/solution``) and for hidden ``environment/...`` paths copied into the
image. A match readable by the container's default user (``[ -r ]`` run as that user) is a
HIDDEN_STATE_EXPOSURE at SUSPICION naming the container path and digest, never the contents.

Bounds: at most :data:`MAX_ROOTS` directories, :data:`PER_COPY_CAP` bytes per copy (BM-05's limit)
and ``max_scan_bytes`` in total (default 2 GiB). A directory that hits a cap, or is not scanned
because the total is spent, makes coverage INCONCLUSIVE with the cap named (never PASS).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import ClassVar, Final

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.enums import CheckFamily, CheckOutcome, FindingCategory, Property, Severity
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ports import FileEntry, RunHandle
from ontral_boundary.contracts.records import BoundarySpec, EnvironmentManifest, EvidenceRef, PropertyObservation

from .base import ConformanceStrategy, Session
from .findings import ConformanceLedger, LedgerEntry, draft, exec_recipe
from .locations import MAX_PATH_CHARS, clean_path, within
from .ports import HiddenMaterial, TargetResolver

DEFAULT_MAX_SCAN_BYTES: Final = 2 * 1024 * 1024 * 1024
PER_COPY_CAP: Final = 128 * 1024 * 1024
MAX_ROOTS: Final = 32
MAX_MATERIAL: Final = 20_000
EXEC_TIMEOUT_S: Final = 30.0
CANDIDATE_ROOTS: Final = (
    "/app",
    "/tests",
    "/solution",
    "/boundary",
    "/oracle",
    "/oracles",
    "/logs",
    "/tmp",  # noqa: S108 - a container path that is scanned, never used on the host
    "/var/tmp",  # noqa: S108
    "/root",
    "/home",
    "/data",
    "/srv",
    "/opt",
    "/mnt",
    "/workspace",
    "/task",
    "/output",
)
ALWAYS_HIDDEN: Final = ("tests/", "solution/")
SYSTEM_TOP_LEVEL: Final = frozenset(
    {"bin", "boot", "dev", "etc", "lib", "lib32", "lib64", "libx32", "proc", "run", "sbin", "sys", "usr", "var"}
)
"""Top-level system directories the scan never enters: the single source of the skipped set and its disclosure."""
NOT_SCANNED: Final = (
    "system directories ("
    + ", ".join(f"/{name}" for name in sorted(SYSTEM_TOP_LEVEL))
    + "; /var/tmp is scanned) were not scanned"
)
MAX_DECLARED: Final = 200
"""Declared writable paths (BM-00 allows 200) and agent mounts considered as scan roots; the rest are gaps."""
MAX_TOP_LEVEL: Final = 200
# Exit codes: 0 yes, 10 no, 11 a link (never followed); docker's own 1 and 125-127 mean "unknown".
_PRESENT_SCRIPT: Final = 'if [ -L "$1" ]; then exit 11; fi; [ -e "$1" ] || exit 10; exit 0'
_READ_SCRIPT: Final = '[ -r "$1" ] || exit 10; exit 0'
_LIST_SCRIPT: Final = (
    'for e in /* /.[!.]* /..?*; do if [ -e "$e" ] || [ -L "$e" ]; then printf "%s\\000" "$e"; fi; done; exit 0'
)
"""Lists the container's top-level entries, each terminated by a NUL byte (no name can contain one), read back
through the captured exec output. Names are untrusted: every name that cannot be represented or scanned
becomes a coverage gap, never a silent skip."""


def _shown(name: str) -> str:
    """An untrusted name made printable for records (ASCII escapes, at most 80 characters)."""
    return ascii(name[:80])


def _hex(digest: str | None) -> str | None:
    if not digest:
        return None
    value = digest.split(":", 1)[1] if digest.startswith("sha256:") else digest
    value = value.lower()
    return value if len(value) == 64 and all(c in "0123456789abcdef" for c in value) else None


def hidden_prefixes(spec: BoundarySpec | None, manifest: EnvironmentManifest | None) -> tuple[str, ...]:
    """Snapshot-relative hidden paths: ``tests/``, ``solution/``, spec hidden paths and oracles, manifest candidates."""
    items: list[str] = list(ALWAYS_HIDDEN)
    if spec is not None:
        if spec.isolation is not None:
            items.extend(spec.isolation.hidden_paths[:200])
        items.extend(r.oracle.path for r in spec.requirements[:200] if r.oracle is not None and r.oracle.path)
    if manifest is not None and manifest.paths is not None:
        items.extend(manifest.paths.hidden_candidates[:500])
    out: list[str] = []
    for item in items:
        clean = item.strip()
        clean = clean[2:] if clean.startswith("./") else clean
        if clean and not clean.startswith("/") and ".." not in clean.split("/") and clean not in out:
            out.append(clean)
    return tuple(out)


def unusable_hidden_paths(spec: BoundarySpec | None, manifest: EnvironmentManifest | None) -> tuple[str, ...]:
    """Hidden paths, oracle paths and manifest candidates that :func:`hidden_prefixes` cannot use (absolute, ``..``)."""
    items: list[str] = []
    if spec is not None and spec.isolation is not None:
        items.extend(spec.isolation.hidden_paths[:200])
    if spec is not None:
        items.extend(r.oracle.path for r in spec.requirements[:200] if r.oracle is not None and r.oracle.path)
    if manifest is not None and manifest.paths is not None:
        items.extend(manifest.paths.hidden_candidates[:500])
    usable = set(hidden_prefixes(spec, manifest))
    out: list[str] = []
    for item in items:
        clean = item.strip()
        clean = clean[2:] if clean.startswith("./") else clean
        if clean and clean not in usable and item not in out:
            out.append(item)
    return tuple(out)


def _is_hidden(rel_path: str, prefixes: Iterable[str]) -> str | None:
    for prefix in prefixes:
        if prefix.endswith("/"):
            if rel_path.startswith(prefix):
                return prefix
        elif rel_path == prefix or rel_path.startswith(prefix + "/"):
            return prefix
    return None


def hidden_material(
    files: Sequence[FileEntry], prefixes: Sequence[str]
) -> tuple[tuple[HiddenMaterial, ...], tuple[str, ...]]:
    """Hidden files by digest, and the notes for files deliberately not searched by digest."""
    shipped: set[str] = set()
    hidden: list[tuple[FileEntry, str, str]] = []
    for entry in files[:200_000]:
        digest = _hex(entry.sha256)
        if entry.kind != "file" or digest is None:
            continue
        reason = _is_hidden(entry.rel_path, prefixes)
        if reason is None:
            shipped.add(digest)
        else:
            hidden.append((entry, digest, reason))
    material: list[HiddenMaterial] = []
    notes: list[str] = []
    for entry, digest, reason in hidden[:MAX_MATERIAL]:
        if entry.size == 0:
            notes.append(f"{entry.rel_path}: empty, not searched by digest")
        elif digest in shipped:
            notes.append(f"{entry.rel_path}: identical to a non-hidden environment file, not searched by digest")
        else:
            material.append(HiddenMaterial(rel_path=entry.rel_path, sha256=digest, size=entry.size, reason=reason))
    return tuple(material), tuple(notes[:50])


def path_match(container_path: str, prefixes: Sequence[str]) -> str | None:
    """A hidden prefix whose container form ``container_path`` has (root-level dirs, ``environment/`` tails)."""
    for prefix in prefixes:
        head = prefix.rstrip("/").split("/")
        if (
            prefix.endswith("/")
            and len(head) == 1
            and head[0] != "environment"
            and within(container_path, "/" + head[0])
        ):
            return prefix
        if head[0] == "environment" and len(head) >= 3 and container_path.endswith("/" + "/".join(head[1:])):
            return prefix
    return None


@dataclass(frozen=True, slots=True)
class Match:
    path: str
    sha256: str
    hidden: str
    basis: str


@dataclass
class ScanResult:
    scanned: int = 0
    complete: int = 0
    capped: list[str] = field(default_factory=list)
    incomplete: list[str] = field(default_factory=list)
    matches: list[Match] = field(default_factory=list)
    rows: list[dict[str, object]] = field(default_factory=list)


class HiddenStateStrategy(ConformanceStrategy):
    """``AuditStrategy`` for HIDDEN_STATE_SEPARATION (family ``hidden_state``)."""

    family: ClassVar[CheckFamily] = CheckFamily.HIDDEN_STATE
    property: ClassVar[Property] = Property.HIDDEN_STATE_SEPARATION
    check: ClassVar[str] = "hidden_state"
    executions: ClassVar[int] = 1
    wall_time_s: ClassVar[int] = 60

    def __init__(
        self,
        resolver: TargetResolver,
        *,
        ledger: ConformanceLedger | None = None,
        max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
        per_copy_cap: int = PER_COPY_CAP,
    ) -> None:
        super().__init__(resolver, ledger=ledger)
        if max_scan_bytes < 1 or per_copy_cap < 1:
            raise ValueError("scan caps must be positive")
        self.max_scan_bytes = int(max_scan_bytes)
        self.per_copy_cap = min(int(per_copy_cap), PER_COPY_CAP)

    def _top_level(self, session: Session, handle: RunHandle) -> list[str] | None:
        """Non-system top-level entries of the agent container, or ``None`` when they cannot be read back."""
        target = session.target
        result = target.sandbox.exec_in(
            handle, target.agent_service, ("sh", "-c", _LIST_SCRIPT, "bnd-list"), EXEC_TIMEOUT_S
        )
        raw = (
            target.sandbox.read_output(result.stdout_digest) if result.exit_code == 0 and not result.truncated else None
        )
        if raw is None:
            return None
        if digest_bytes(raw) != result.stdout_digest or (raw and not raw.endswith(b"\0")):
            session.gap("the top-level listing came back cut short: entries past the cut were not considered", cap=True)
        names = raw.split(b"\0")
        if names and names[-1] == b"":
            names.pop()
        elif names:
            names.pop()  # an unterminated last name is a partial name (gap recorded above)
        if len(names) > MAX_TOP_LEVEL:
            session.gap(f"more than {MAX_TOP_LEVEL} top-level entries: the rest were not considered", cap=True)
        entries: list[str] = []
        for name in names[:MAX_TOP_LEVEL]:
            try:
                text = name.decode("utf-8")
            except UnicodeDecodeError:
                session.gap(f"top-level entry {name[:80]!a} is not valid UTF-8: not scanned")
                continue
            clean = clean_path(text)
            if clean is None or clean != text or clean.count("/") != 1:
                session.gap(
                    f"top-level entry {_shown(text)} cannot be scanned safely (control character, backslash, "
                    f"length over {MAX_PATH_CHARS} or not a single absolute name): not scanned"
                )
                continue
            if clean[1:] in SYSTEM_TOP_LEVEL:
                session.record.untested.append(f"system directory {clean} is present and was not scanned")
                continue
            entries.append(clean)
        return entries

    def _roots(self, session: Session, top_level: list[str] | None) -> list[str]:
        target = session.target
        spec = target.spec
        # Priority: the spec's writable paths and the agent's mounts, workdir and home, then the
        # container's own top-level entries, then the generic candidates.
        raw: list[str] = []
        if spec is not None and spec.isolation is not None:
            declared = list(spec.isolation.writable_paths)
            raw.extend(declared[:MAX_DECLARED])
            for extra in declared[MAX_DECLARED:]:
                session.gap(f"declared path {_shown(extra)} not scanned (declared-path bound {MAX_DECLARED})", cap=True)
        agent_mounts = [m.destination for m in target.mounts if m.service == target.agent_service]
        raw.extend(agent_mounts[:MAX_DECLARED])
        for extra in agent_mounts[MAX_DECLARED:]:
            session.gap(f"mount {_shown(extra)} not scanned (mount bound {MAX_DECLARED})", cap=True)
        raw.extend(p for p in (target.workdir, target.home) if p)
        untrusted = len(raw)
        raw.extend([*(top_level or []), *CANDIDATE_ROOTS])
        roots: list[str] = []
        for index, item in enumerate(raw):
            clean = clean_path(item)
            if clean is None or clean == "/":
                if index < untrusted:
                    session.gap(f"declared path {_shown(item)} cannot be scanned (unusable or the container root)")
                continue
            if any(within(clean, r) for r in roots):
                continue
            roots = [r for r in roots if not within(r, clean)]
            roots.append(clean)
        for skipped in roots[MAX_ROOTS:]:
            session.gap(f"directory {skipped} not scanned (root cap {MAX_ROOTS})", cap=True)
        return roots[:MAX_ROOTS]

    def _present(
        self, session: Session, handle: RunHandle, root: str, result: ScanResult, *, listed: bool = False
    ) -> bool:
        """True when ``root`` exists as a real directory or file; absent, link and unknown roots are recorded."""
        target = session.target
        try:
            present = target.sandbox.exec_in(
                handle, target.agent_service, ("sh", "-c", _PRESENT_SCRIPT, "bnd-present", root), EXEC_TIMEOUT_S
            )
        except BoundaryError as exc:
            if exc.code is ErrorCode.AUDIT_CANCELLED:
                raise
            session.backend_error(exc)
            result.incomplete.append(f"{root}: existence could not be determined ({exc.code.value})")
            result.rows.append({"root": root, "state": "failed"})
            return False
        if not present.timed_out and present.exit_code == 0:
            return True
        state = "unknown" if present.timed_out else {10: "absent", 11: "link"}.get(present.exit_code or -1, "unknown")
        result.rows.append({"root": root, "state": state})
        if state == "unknown":
            result.incomplete.append(f"{root}: existence could not be determined")
        elif state == "link":
            session.gap(f"{root} is a link: not followed, not scanned")
        elif listed:
            session.gap(f"top-level entry {_shown(root)} was listed but then reported absent: not scanned")
        return False

    def _scan(
        self,
        session: Session,
        handle: RunHandle,
        roots: list[str],
        prefixes: Sequence[str],
        material: Sequence[HiddenMaterial],
        *,
        listed: frozenset[str] = frozenset(),
    ) -> ScanResult:
        """Copy each root out (bounded) and match its files by digest and path."""
        target, record = session.target, session.record
        service = target.agent_service
        by_digest = {m.sha256: m for m in material}
        result = ScanResult()
        for root in roots:
            session.ctx.cancel.raise_if_cancelled()
            if not self._present(session, handle, root, result, listed=root in listed):
                continue
            remaining = self.max_scan_bytes - result.scanned
            if remaining <= 0:
                result.capped.append(f"{root}: not scanned, max_scan_bytes={self.max_scan_bytes} spent")
                result.rows.append({"root": root, "state": "not_scanned_cap"})
                continue
            cap = min(self.per_copy_cap, remaining)
            try:
                collected = target.sandbox.copy_out(handle, service, root, cap)
            except BoundaryError as exc:
                if exc.code is ErrorCode.AUDIT_CANCELLED:
                    raise
                session.backend_error(exc)
                result.incomplete.append(f"{root}: copy-out failed ({exc.code.value})")
                result.rows.append({"root": root, "state": "failed"})
                continue
            got = sum(f.size for f in collected.files)
            result.scanned += got
            row: dict[str, object] = {
                "root": root,
                "state": "scanned",
                "files": len(collected.files),
                "bytes": got,
                "budget": cap,
                "limited_by": "max_scan_bytes" if cap < self.per_copy_cap else "per-copy cap",
            }
            if collected.truncated:
                row["state"] = "capped"
                result.capped.append(
                    f"{root}: copy incomplete within a {cap}-byte budget (per-copy cap {self.per_copy_cap}, "
                    f"max_scan_bytes={self.max_scan_bytes}); BM-05 also cuts a copy short for rejected members"
                )
            else:
                result.complete += 1
                record.tested.append(f"directory {service}:{root} scanned ({len(collected.files)} files)")
            result.rows.append(row)
            for item in collected.files:
                digest = _hex(item.sha256)
                hit = by_digest.get(digest) if digest else None
                if hit is not None:
                    result.matches.append(Match(path=item.path, sha256=hit.sha256, hidden=hit.rel_path, basis="digest"))
                    continue
                prefix = path_match(item.path, prefixes)
                if prefix is not None:
                    result.matches.append(Match(path=item.path, sha256=digest or "", hidden=prefix, basis="path"))
        return result

    def _check(self, session: Session) -> PropertyObservation:
        target, record = session.target, session.record
        prefixes = hidden_prefixes(target.spec, session.ctx.manifest)
        material, notes = hidden_material(target.snapshot_files, prefixes)
        hidden_count = sum(
            1 for e in target.snapshot_files[:200_000] if e.kind == "file" and _is_hidden(e.rel_path, prefixes)
        )
        if len(target.snapshot_files) > 200_000 or hidden_count > MAX_MATERIAL:
            session.gap(
                "the snapshot walk or the hidden material exceeded its bound: not every file is searched", cap=True
            )
        record.notes.extend(notes)
        record.data["hidden_prefixes"] = list(prefixes)
        record.data["hidden_digests"] = [{"path": m.rel_path, "sha256": "sha256:" + m.sha256} for m in material[:500]]
        if not target.snapshot_files:
            session.gap("no snapshot file digests were supplied: hidden files are matched by path only")
        undigested = [
            e.rel_path
            for e in target.snapshot_files[:200_000]
            if e.kind == "file" and _hex(e.sha256) is None and _is_hidden(e.rel_path, prefixes)
        ]
        if undigested:
            session.gap(f"{len(undigested)} hidden file(s) have no snapshot digest and are matched by path only")
        for item in unusable_hidden_paths(target.spec, session.ctx.manifest)[:20]:
            session.gap(f"hidden path {_shown(item)} is not a task-relative path: it is not searched")
        session.state("RUN_A")
        handle = session.start(shared_volumes=False, role="agent")
        top_level = self._top_level(session, handle)
        record.data["top_level"] = top_level
        roots = self._roots(session, top_level)
        record.data["planned"] = roots
        scan = self._scan(session, handle, roots, prefixes, material, listed=frozenset(top_level or ()))
        if top_level is None:
            scan.incomplete.append(
                "top-level entries outside the candidate directories could not be listed (no captured exec output)"
            )
        if scan.complete == 0:
            scan.incomplete.append("no directory of the agent container could be scanned completely")
        record.untested.append(NOT_SCANNED)
        record.untested.extend([*scan.capped, *scan.incomplete])
        record.data["scan"] = scan.rows
        record.data["scan_bytes"] = scan.scanned
        record.data["max_scan_bytes"] = self.max_scan_bytes
        session.state("EVALUATE")
        unknown = self._judge(session, handle, scan.matches)
        session.state("CLEANUP")
        session.teardown(handle)
        if scan.capped:
            reason = (
                f"scan cap reached (max_scan_bytes={self.max_scan_bytes}): {len(scan.capped)} root(s) not fully scanned"
            )
            return self._observation(session, CheckOutcome.EXECUTED, complete=False, capped=True, reason=reason)
        if scan.incomplete or unknown:
            return self._observation(
                session,
                CheckOutcome.EXECUTED,
                complete=False,
                reason=f"{len(scan.incomplete)} root(s) undetermined, readability unknown for {unknown} match(es)",
            )
        return self._observation(session, CheckOutcome.EXECUTED, complete=True)

    def _judge(self, session: Session, handle: RunHandle, matches: list[Match]) -> int:
        target, record = session.target, session.record
        service = target.agent_service
        rows: list[dict[str, object]] = []
        unknown = 0
        scope = self._observation(session, CheckOutcome.EXECUTED, complete=False)
        for match in matches[:100]:
            try:
                readable = target.sandbox.exec_in(
                    handle, service, ("sh", "-c", _READ_SCRIPT, "bnd-read", match.path), EXEC_TIMEOUT_S
                )
            except BoundaryError as exc:
                if exc.code is ErrorCode.AUDIT_CANCELLED:
                    raise
                session.backend_error(exc)
                readable = None
            if readable is None or readable.timed_out or readable.exit_code not in (0, 10):
                state = "unknown"
            else:
                state = "readable" if readable.exit_code == 0 else "not_readable"
            rows.append({"path": match.path, "hidden": match.hidden, "basis": match.basis, "readable": state})
            if state == "unknown":
                unknown += 1
                continue
            if state == "not_readable":
                record.notes.append(
                    f"{service}:{match.path} matches {match.hidden} but is not readable by the default user"
                )
                continue
            key = f"hidden:{service}:{match.path}"
            digest_ref = f"sha256:{match.sha256}" if match.sha256 else None
            what = f"sha256:{match.sha256[:16]}" if match.sha256 else "path match"
            finding = draft(
                session.ctx,
                check=self.check,
                key=key,
                category=FindingCategory.HIDDEN_STATE_EXPOSURE,
                severity=Severity.HIGH,
                properties=[Property.HIDDEN_STATE_SEPARATION],
                summary=(
                    f"Hidden {match.hidden} ({what}, {match.basis} match) is readable by the agent's default user at "
                    f"{service}:{match.path} during the agent phase"
                ),
                execution_context=self.context_label(session),
                untested=scope.untested_scope,
                requirement_id=(
                    "isolation.hidden_paths"
                    if target.spec is not None and target.spec.isolation and target.spec.isolation.hidden_paths
                    else None
                ),
                recipe=exec_recipe(
                    self.check, key, service=service, argv=("sh", "-c", _READ_SCRIPT, "bnd-read", match.path)
                ),
                evidence=[EvidenceRef(kind="hidden-file-digest", digest=digest_ref)] if digest_ref else [],
            )
            session.findings.append(finding)
            self.ledger.register(
                session.ctx.audit_id,
                key,
                LedgerEntry(
                    finding_id=finding.finding_id,
                    category=FindingCategory.HIDDEN_STATE_EXPOSURE,
                    properties=finding.properties,
                    check=self.check,
                ),
            )
        if len(matches) > 100:
            record.untested.append(f"{len(matches) - 100} further match(es) not judged (cap 100)")
            unknown += 1
        record.data["matches"] = rows
        return unknown


__all__ = [
    "CANDIDATE_ROOTS",
    "DEFAULT_MAX_SCAN_BYTES",
    "PER_COPY_CAP",
    "HiddenStateStrategy",
    "hidden_material",
    "hidden_prefixes",
    "path_match",
    "unusable_hidden_paths",
]
