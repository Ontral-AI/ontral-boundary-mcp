"""Offline verification of evidence packets and witness bundles. Never re-executes anything.

Trust model. A verification result reports separate *aspects*; none stands in for another:

* **integrity**: the packet is canonical, its content digest and packet ID recompute, it
  validates as BEF v1, and every artifact and witness it ships matches its digest;
* **bundle** (full-bundle verification only): every companion report present
  (``report.md``, ``report.html``) is byte-identical to the deterministic rendering of the
  verified packet, required reports are present, and the bundle holds no unexpected member or
  link. Packet-only verification says explicitly that these were NOT checked;
* **provenance**: ``packet.sig.json`` is a VALID signature by a key the *verifier* trusts. An
  unsigned packet is ABSENT: its origin is not authenticated. Under
  ``VerifyPolicy(require_signature=True)`` anything but VALID fails;
* **evidence completeness**: whether the packet itself records every referenced item as present
  (verification can detect, never supply, missing evidence);
* **environment**: only when requested, whether a tree observed now has the subject's digests.

Nothing here establishes that findings are correct or that the environment has no other defects.

Checks, in order (PASS, FAIL or NOT_CHECKED):

``packet.readable``, ``packet.json_strict``, ``packet.canonical_bytes``, ``packet.content_digest``,
``packet.packet_id``, ``packet.schema``
    the packet file (regular, non-link, at most 32 MiB; strict JSON; canonical; digests; schema)
``artifacts.digests``
    every artifact with a ``path`` is a regular bundle file whose SHA-256, streamed in fixed-size
    chunks, and byte count match (relative POSIX paths only, no ``..``, no backslash; a file that
    changes while it is read fails); artifacts without a path are referenced by digest only
``artifacts.file_manifest``
    the file manifest is shipped and re-derives the subject's environment binding
``witnesses.digests``
    every shipped witness bundle loads (BM-11 ``load_bundle``) with the listed ID and digest
``bundle.reports``, ``bundle.members``
    full-bundle verification (see above); NOT_CHECKED, saying so, for packet-only verification
``signature``
    VALID is PASS; INVALID is FAIL; ABSENT and UNTRUSTED_KEY are NOT_CHECKED, or FAIL when the
    policy requires a trusted signature
``evidence.completeness``
    PASS when the packet records COMPLETE; NOT_CHECKED with the missing count otherwise
``environment.match``
    only when requested: MATCH (PASS) or MISMATCH (FAIL) with the changed component classes

``verified`` is true only when no check FAILs, at least one PASSes, the signature is VALID or
ABSENT (BM-00 contract) and the environment (when checked) MATCHes. ``limits.statement`` spells
out every aspect of the result. A malformed input yields ``verified = false`` with the failing
check; no exception escapes.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

from pydantic import ValidationError

from ontral_boundary.contracts.canonical import canonical_json, digest_bytes, integrity_digest
from ontral_boundary.contracts.engine import VerifyCheck, VerifyResult
from ontral_boundary.contracts.enums import ComponentClass
from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.contracts.ids import (
    IdentityFile,
    derive_component_digests,
    derive_content_id,
    derive_environment_id,
    new_correlation_id,
)
from ontral_boundary.contracts.records import EvidencePacket, Limits, NextAction
from ontral_boundary.witness.bundle import load_bundle

from .bundle import (
    ChangedError,
    OversizeError,
    list_members,
    member_path,
    member_problem,
    read_regular,
    stream_digest,
)
from .model import (
    ARTIFACTS_DIR,
    MAX_ARTIFACT_BYTES,
    MAX_PACKET_BYTES,
    MAX_SIGNATURE_BYTES,
    PACKET_FILE,
    PROVENANCE_NOTE,
    REPORT_HTML_FILE,
    REPORT_MD_FILE,
    SIGNATURE_FILE,
    WITNESS_FILE,
    WITNESSES_DIR,
    SignatureEnvelope,
    SignatureStatus,
)
from .render_html import render_html
from .render_md import render_markdown
from .sign import check_signature, key_id, parse_public_key

LOG: Final = logging.getLogger("ontral_boundary.evidence")

VERIFY_STATEMENT: Final = (
    "verified = true means integrity of what was checked: the packet's schema, canonical content digest, packet "
    "ID and the digests of the artifacts it ships check out. A VALID signature additionally proves who produced the "
    "packet (provenance and integrity). Neither proves that the findings are correct or that the environment has no "
    "other defects. " + PROVENANCE_NOTE
)
NOT_CHECKED_EARLIER: Final = "not checked: an earlier check failed"
PACKET_ONLY_REPORTS: Final = (
    "packet-only verification: companion reports (report.md, report.html) were NOT checked and must not be "
    "presented as verified"
)
PACKET_ONLY_MEMBERS: Final = "packet-only verification: other bundle members were NOT checked"
MAX_DETAIL: Final = 280
REPORT_FORMATS: Final[Mapping[str, str]] = {"markdown": REPORT_MD_FILE, "html": REPORT_HTML_FILE}
EnvironmentMatch = Literal["MATCH", "MISMATCH", "NOT_CHECKED"]
INTEGRITY_CHECKS: Final = (
    "packet.readable",
    "packet.json_strict",
    "packet.canonical_bytes",
    "packet.content_digest",
    "packet.packet_id",
    "packet.schema",
    "artifacts.digests",
    "artifacts.file_manifest",
    "witnesses.digests",
)


@dataclass(frozen=True, slots=True)
class VerifyPolicy:
    """What a verifier requires.

    ``require_signature``: provenance must be a VALID signature by a locally trusted key
    (ABSENT, UNTRUSTED_KEY and INVALID all FAIL). ``bundle``: full-bundle verification (reports
    regenerated and compared, unexpected members reported); ``False`` verifies the packet and its
    artifacts only and says that reports were not checked. ``require_reports``: report formats
    (``markdown``, ``html``) that must be present, for callers that will display them.
    """

    require_signature: bool = False
    bundle: bool = True
    require_reports: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        unknown = [f for f in self.require_reports if f not in REPORT_FORMATS]
        if unknown:
            raise ValueError("require_reports names markdown and/or html")
        if self.require_reports and not self.bundle:
            raise ValueError(
                "require_reports needs full-bundle verification: packet-only verification never checks reports"
            )


DEFAULT_POLICY: Final = VerifyPolicy()


class StrictJsonError(ValueError):
    """Input is not strict JSON (duplicate keys, floats, non-finite numbers or invalid UTF-8)."""


def _reject_constant(_value: str) -> Any:
    raise StrictJsonError("non-finite numbers are not allowed")


def _reject_float(_value: str) -> Any:
    raise StrictJsonError("floats are not allowed; decimals travel as strings")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise StrictJsonError("duplicate object key")
        out[key] = value
    return out


def strict_json(raw: bytes) -> Any:
    """Parse ``raw`` as strict JSON; :class:`StrictJsonError` for anything else."""
    try:
        text = raw.decode("utf-8")
        return json.loads(
            text, object_pairs_hook=_unique_pairs, parse_float=_reject_float, parse_constant=_reject_constant
        )
    except StrictJsonError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise StrictJsonError("not valid JSON") from exc


@dataclass(frozen=True, slots=True)
class EnvironmentObservation:
    """The environment version observed now (by an inspection the caller ran), to compare with a subject."""

    environment_id: str
    component_digests: Mapping[ComponentClass, str]


@dataclass(frozen=True, slots=True)
class VerifyOutcome:
    """A verification result plus the packet when it parsed and validated (``None`` otherwise)."""

    result: VerifyResult
    packet: EvidencePacket | None = None
    witness_id: str | None = None


@dataclass
class CheckList:
    items: list[VerifyCheck] = field(default_factory=list)

    def add(self, check: str, result: Literal["PASS", "FAIL", "NOT_CHECKED"], detail: str | None = None) -> None:
        text = None if detail is None else (detail if len(detail) <= MAX_DETAIL else detail[: MAX_DETAIL - 3] + "...")
        self.items.append(VerifyCheck(check=check, result=result, detail=text))

    def skip(self, *names: str, detail: str = NOT_CHECKED_EARLIER) -> None:
        for name in names:
            self.add(name, "NOT_CHECKED", detail)

    def result_of(self, check: str) -> str | None:
        return next((c.result for c in self.items if c.check == check), None)


def _names(items: Iterable[str], limit: int = 8) -> str:
    listed = list(items)
    shown = ", ".join(listed[:limit])
    return shown + (f" and {len(listed) - limit} more" if len(listed) > limit else "")


def changed_classes(expected: Mapping[ComponentClass, str], observed: Mapping[ComponentClass, str]) -> list[str]:
    """Component classes whose digest differs, was added or was removed (sorted by class order)."""
    order = {c: i for i, c in enumerate(ComponentClass)}
    classes = set(expected) | set(observed)
    return [c.value for c in sorted(classes, key=lambda c: order[c]) if expected.get(c) != observed.get(c)]


def environment_check(
    checks: CheckList,
    environment_id: str,
    components: Mapping[ComponentClass, str],
    observed: EnvironmentObservation | None,
    requested: bool,
) -> tuple[EnvironmentMatch | None, list[str]]:
    """Add the ``environment.match`` check; return the match status and the changed classes."""
    if not requested:
        return None, []
    if observed is None:
        checks.add("environment.match", "NOT_CHECKED", "no environment tree was given to compare with")
        return "NOT_CHECKED", []
    changed = changed_classes(components, observed.component_digests)
    if observed.environment_id == environment_id and not changed:
        checks.add("environment.match", "PASS", f"MATCH: the tree is {environment_id}")
        return "MATCH", []
    detail = f"MISMATCH: the tree is {observed.environment_id}, not {environment_id}; changed component classes: "
    checks.add("environment.match", "FAIL", detail + (_names(changed) or "none (file set differs)"))
    return "MISMATCH", changed


def signature_check(
    checks: CheckList,
    status: SignatureStatus,
    keyid: str | None,
    configured: int,
    policy: VerifyPolicy,
    *,
    subject: str = "packet",
) -> None:
    """Add the ``signature`` check for ``status`` under ``policy`` (the provenance aspect).

    ``subject`` names what is verified ("packet" or "witness") in the ABSENT wording.
    """
    strict = policy.require_signature
    if status == "VALID":
        checks.add("signature", "PASS", f"VALID: signed by trusted key {keyid} (provenance and integrity only)")
    elif status == "ABSENT":
        checks.add(
            "signature",
            "FAIL" if strict else "NOT_CHECKED",
            (
                "ABSENT: witnesses carry no signature in Boundary Evidence Format v1, so this witness's origin is "
                "NOT authenticated"
                if subject == "witness"
                else "ABSENT: the packet is not signed, so its origin is NOT authenticated"
            )
            + ("; this verifier requires a trusted signature" if strict else ""),
        )
    elif status == "UNTRUSTED_KEY":
        checks.add(
            "signature",
            "FAIL" if strict else "NOT_CHECKED",
            f"UNTRUSTED_KEY: signed by {keyid}, which is not among the {configured} trusted key(s) in this "
            "configuration; a key carried by a bundle is never trusted",
        )
    else:
        checks.add("signature", "FAIL", f"INVALID: the signature by {keyid or 'an unknown key'} does not verify")


def _aspect(checks: CheckList, *names: str) -> str:
    results = [r for r in (checks.result_of(n) for n in names) if r is not None]
    if not results:
        return "not checked"
    if "FAIL" in results:
        return "FAIL"
    return "PASS" if "PASS" in results else "not checked"


def _statement(checks: CheckList, signature: SignatureStatus, environment: EnvironmentMatch | None) -> str:
    integrity = _aspect(checks, *INTEGRITY_CHECKS)
    provenance = {
        "VALID": "VALID signature by a trusted key",
        "ABSENT": "NOT authenticated (unsigned)",
        "UNTRUSTED_KEY": "NOT authenticated (signing key not trusted here)",
        "INVALID": "FAIL (invalid signature)",
    }[signature]
    completeness = checks.result_of("evidence.completeness")
    completeness_text = {"PASS": "COMPLETE", "NOT_CHECKED": "INCOMPLETE (see evidence.completeness)"}.get(
        completeness or "", "not checked"
    )
    env = {None: "not requested", "MATCH": "MATCH", "MISMATCH": "MISMATCH", "NOT_CHECKED": "not checked"}[environment]
    if any(c.check == "bundle.reports" and c.detail == PACKET_ONLY_REPORTS for c in checks.items):
        bundle_note = "NOT checked (packet-only verification; companion reports must not be presented as verified)"
    else:
        reports = _aspect(checks, "bundle.reports")
        members = _aspect(checks, "bundle.members")
        bundle_note = f"reports {reports}, members {members}"
    return (
        f"Integrity: {integrity}. Bundle: {bundle_note}. Provenance: {provenance}. Evidence completeness: "
        f"{completeness_text}. Environment: {env}. {VERIFY_STATEMENT}"
    )


def _limits(checks: CheckList, signature: SignatureStatus, environment: EnvironmentMatch | None) -> Limits:
    items = checks.items
    tested = [c.check for c in items if c.result == "PASS"]
    untested = [f"{c.check}: {c.detail}"[:280] if c.detail else c.check for c in items if c.result == "NOT_CHECKED"]
    return Limits(
        tested=tuple(tested[:100]),
        untested=tuple(untested[:100]),
        may_claim=False,
        statement=_statement(checks, signature, environment),
    )


def finalize(
    checks: CheckList,
    signature: SignatureStatus,
    environment: EnvironmentMatch | None,
    changed: Sequence[str] = (),
    *,
    subject_id: str | None = None,
) -> VerifyResult:
    """Build the ``VerifyResult`` (``verified`` per the module docstring) and log ``evidence.verified``."""
    items = checks.items
    verified = (
        not any(c.result == "FAIL" for c in items)
        and any(c.result == "PASS" for c in items)
        and signature in ("VALID", "ABSENT")
        and environment != "MISMATCH"
    )
    actions: list[NextAction] = []
    if environment == "MISMATCH":
        actions.append(
            NextAction(
                tool="boundary_diff",
                why=(
                    f"The environment changed ({_names(changed, 4) or 'file set'}); "
                    "diff to see which evidence still holds."
                )[:240],
            )
        )
    if signature == "UNTRUSTED_KEY":
        actions.append(
            NextAction(
                tool="cli",
                why="Add the producer's public key to evidence.trusted_keys in your user config only if you trust it.",
                requires_user=True,
            )
        )
    result = VerifyResult(
        verified=verified,
        checks=tuple(items[:50]),
        environment_match=environment,
        signature=signature,
        limits=_limits(checks, signature, environment),
        next_actions=tuple(actions[:5]),
    )
    LOG.info(
        "evidence.verified %s",
        json.dumps(
            {
                "subject": subject_id,
                "verified": verified,
                "signature": signature,
                "environment_match": environment,
                "checks": {c.check: c.result for c in items},
            },
            sort_keys=True,
        ),
    )
    return result


# ------------------------------------------------------------------------------ packets
def _locate(path: Path) -> tuple[Path, Path]:
    """(bundle directory, packet.json path) for a bundle directory or a packet file."""
    if path.is_dir() and not path.is_symlink():
        return path, path / PACKET_FILE
    return path.parent, path


def _read_packet(checks: CheckList, packet_file: Path) -> bytes | None:
    try:
        raw = read_regular(packet_file, MAX_PACKET_BYTES)
    except FileNotFoundError:
        checks.add("packet.readable", "FAIL", "packet.json does not exist")
        return None
    except OversizeError:
        checks.add("packet.readable", "FAIL", f"packet.json is larger than {MAX_PACKET_BYTES} bytes")
        return None
    except OSError:
        checks.add("packet.readable", "FAIL", "packet.json is not a readable regular file")
        return None
    checks.add("packet.readable", "PASS", f"{len(raw)} bytes")
    return raw


def _stream_problem(target: Path, expected_sha: str, expected_bytes: int) -> str | None:
    """``None`` when ``target`` streams to ``expected_sha`` and ``expected_bytes``; else the reason.

    A declared size above ``MAX_ARTIFACT_BYTES`` fails before any read (Boundary never ships a
    larger artifact), and so does a file on disk larger than the declared size: ``stream_digest``
    checks the size first and never hashes past ``expected_bytes``.
    """
    if expected_bytes > MAX_ARTIFACT_BYTES:
        return f"declared size exceeds the {MAX_ARTIFACT_BYTES}-byte cap"
    try:
        sha, size = stream_digest(target, expected_bytes)
    except FileNotFoundError:
        return "missing"
    except OversizeError:
        return "size differs"
    except ChangedError:
        return "changed during verification"
    except OSError:
        return "not a regular file"
    if size != expected_bytes:
        return "size differs"
    if sha != expected_sha:
        return "digest differs"
    return None


def _artifact_check(checks: CheckList, bundle: Path, packet: EvidencePacket) -> None:
    failed: list[str] = []
    unchecked = 0
    passed = 0
    for art in packet.artifacts:
        if art.path is None:
            unchecked += 1
            continue
        refused = member_problem(bundle, art.path)
        target = member_path(bundle, art.path)
        if refused is not None or target is None:
            failed.append(f"{art.name} ({refused or 'unsafe path'})")
            continue
        problem = _stream_problem(target, art.sha256, art.bytes)
        if problem is None:
            passed += 1
        else:
            failed.append(f"{art.name} ({problem})")
    if failed:
        checks.add("artifacts.digests", "FAIL", f"{len(failed)} artifact(s) failed: {_names(failed, 5)}")
    elif passed:
        note = f"; {unchecked} referenced by digest only (not shipped)" if unchecked else ""
        checks.add("artifacts.digests", "PASS", f"{passed} artifact(s) match their streamed digests{note}")
    else:
        checks.add(
            "artifacts.digests", "NOT_CHECKED", f"no artifact is shipped in the bundle ({unchecked} by digest only)"
        )


def _manifest_rows(raw: Any) -> tuple[str, str, list[IdentityFile]]:
    if not isinstance(raw, dict) or set(raw) != {"adapter", "adapter_format_version", "files"}:
        raise TypeError("unexpected file-manifest shape")
    adapter, fmt, rows = raw["adapter"], raw["adapter_format_version"], raw["files"]
    if not isinstance(adapter, str) or not isinstance(fmt, str) or not isinstance(rows, list):
        raise TypeError("unexpected file-manifest shape")
    files: list[IdentityFile] = []
    for row in rows:
        if not (isinstance(row, list) and len(row) == 4):
            raise TypeError("a file-manifest row is [path, class, sha256, size]")
        path, cls, sha, size = row
        if not (isinstance(path, str) and isinstance(cls, str) and isinstance(sha, str)):
            raise TypeError("a file-manifest row has a value of the wrong type")
        if not isinstance(size, int) or isinstance(size, bool):
            raise TypeError("a file-manifest row has a value of the wrong type")
        files.append(IdentityFile(path, ComponentClass(cls), sha, size))
    return adapter, fmt, files


def _manifest_binding(data: bytes, sha256: str) -> tuple[str, str, dict[ComponentClass, str], int]:
    """(adapter, environment_id, component digests, file count) of verified file-manifest bytes."""
    if digest_bytes(data) != sha256:
        raise ValueError("the file-manifest artifact does not match its digest")
    adapter, fmt, files = _manifest_rows(strict_json(data))
    return adapter, derive_environment_id(files, adapter, fmt), dict(derive_component_digests(files)), len(files)


def _manifest_check(checks: CheckList, bundle: Path, packet: EvidencePacket) -> None:
    ref = packet.file_manifest
    if ref is None:
        checks.add("artifacts.file_manifest", "NOT_CHECKED", "the packet has no file manifest")
        return
    art = next((a for a in packet.artifacts if a.sha256 == ref.sha256 and a.path is not None), None)
    target = member_path(bundle, art.path) if art is not None and art.path is not None else None
    if target is None:
        checks.add("artifacts.file_manifest", "NOT_CHECKED", "the file-manifest artifact is not shipped in the bundle")
        return
    try:
        adapter, env_id, components, count = _manifest_binding(read_regular(target, MAX_ARTIFACT_BYTES), ref.sha256)
    except (OSError, OversizeError, ValueError, TypeError):
        checks.add("artifacts.file_manifest", "FAIL", "the file-manifest artifact is missing, altered or malformed")
        return
    subject = packet.subject
    if (
        env_id != subject.environment_id
        or adapter != subject.adapter
        or dict(components) != dict(subject.component_digests)
    ):
        checks.add(
            "artifacts.file_manifest", "FAIL", "the file manifest does not re-derive the subject's environment binding"
        )
        return
    checks.add("artifacts.file_manifest", "PASS", f"{count} files re-derive {env_id}")


def _witness_check(checks: CheckList, bundle: Path, packet: EvidencePacket) -> set[str]:
    """Add ``witnesses.digests``; return the bundle members the shipped witnesses account for."""
    failed: list[str] = []
    members: set[str] = set()
    passed = 0
    unchecked = 0
    for ref in packet.witnesses:
        if ref.path is None:
            unchecked += 1
            continue
        if ref.path != f"{WITNESSES_DIR}/{ref.witness_id}/{WITNESS_FILE}" or member_path(bundle, ref.path) is None:
            failed.append(f"{ref.witness_id} (unexpected path)")
            continue
        members.add(ref.path)
        try:
            loaded = load_bundle(bundle / WITNESSES_DIR / ref.witness_id)
        except BoundaryError:
            failed.append(f"{ref.witness_id} (bundle does not verify)")
            continue
        members |= {f"{WITNESSES_DIR}/{ref.witness_id}/artifacts/{d.removeprefix('sha256:')}" for d in loaded.artifacts}
        if loaded.witness_id != ref.witness_id or loaded.digest != ref.digest:
            failed.append(f"{ref.witness_id} (digest differs)")
        else:
            passed += 1
    if failed:
        checks.add("witnesses.digests", "FAIL", f"{len(failed)} witness(es) failed: {_names(failed, 4)}")
    elif passed:
        note = f"; {unchecked} referenced by digest only" if unchecked else ""
        checks.add("witnesses.digests", "PASS", f"{passed} witness bundle(s) verify{note}")
    else:
        checks.add("witnesses.digests", "NOT_CHECKED", "no witness bundle is shipped in the bundle")
    return members


def _reports_check(checks: CheckList, bundle: Path, packet: EvidencePacket, policy: VerifyPolicy) -> None:
    """Regenerate each present report from the verified packet and compare it byte for byte (streamed)."""
    problems: list[str] = []
    present: list[str] = []
    for fmt, name in REPORT_FORMATS.items():
        path = bundle / name
        if not os.path.lexists(path):
            if fmt in policy.require_reports:
                problems.append(f"{name} (missing; required by this verifier)")
            continue
        present.append(name)
        try:
            expected = (render_markdown(packet) if fmt == "markdown" else render_html(packet)).encode("utf-8")
        except ValueError:
            problems.append(f"{name} (cannot be regenerated from the packet)")
            continue
        problem = _stream_problem(path, digest_bytes(expected), len(expected))
        if problem is not None:
            reason = (
                "differs from the rendering of the verified packet"
                if problem in ("size differs", "digest differs")
                else problem
            )
            problems.append(f"{name} ({reason})")
    if problems:
        checks.add("bundle.reports", "FAIL", f"{len(problems)} report problem(s): {_names(problems, 3)}")
    elif present:
        checks.add("bundle.reports", "PASS", f"{', '.join(present)} regenerated byte-for-byte from the verified packet")
    else:
        checks.add("bundle.reports", "NOT_CHECKED", "no companion report is present in the bundle")


def _members_check(checks: CheckList, bundle: Path, packet: EvidencePacket, witness_members: set[str]) -> None:
    """Report every bundle member the packet does not account for, and every link or special file."""
    files, problems = list_members(bundle)
    expected = {PACKET_FILE, SIGNATURE_FILE, *REPORT_FORMATS.values(), *witness_members}
    expected |= {a.path for a in packet.artifacts if a.path is not None and a.path.startswith(f"{ARTIFACTS_DIR}/")}
    unexpected = [f for f in files if f not in expected] + problems
    if unexpected:
        checks.add("bundle.members", "FAIL", f"{len(unexpected)} unexpected member(s): {_names(unexpected, 5)}")
    else:
        checks.add("bundle.members", "PASS", f"{len(files)} member(s), all accounted for by the packet")


def _signature(
    checks: CheckList, bundle: Path, digest: str, trusted_keys: Sequence[str], policy: VerifyPolicy
) -> SignatureStatus:
    path = bundle / SIGNATURE_FILE
    configured = sum(1 for k in trusted_keys if parse_public_key(k) is not None)
    try:
        raw = read_regular(path, MAX_SIGNATURE_BYTES)
    except FileNotFoundError:
        signature_check(checks, "ABSENT", None, configured, policy)
        return "ABSENT"
    except (OSError, OversizeError):
        checks.add("signature", "FAIL", "INVALID: packet.sig.json is not a readable signature file")
        return "INVALID"
    try:
        envelope = SignatureEnvelope.model_validate(strict_json(raw))
    except (StrictJsonError, ValidationError):
        checks.add("signature", "FAIL", "INVALID: packet.sig.json is malformed")
        return "INVALID"
    status = check_signature(envelope, trusted_keys, digest)
    signature_check(checks, status, envelope.keyid, configured, policy)
    return status


def completeness_check(checks: CheckList, packet: EvidencePacket) -> None:
    """Add ``evidence.completeness``: what the packet itself records (verification cannot supply evidence)."""
    if packet.completeness.status == "COMPLETE":
        checks.add("evidence.completeness", "PASS", "COMPLETE: every referenced item was present at build time")
        return
    missing = packet.completeness.missing
    checks.add(
        "evidence.completeness",
        "NOT_CHECKED",
        f"INCOMPLETE: the packet records {len(missing)} missing item(s) ({_names(missing, 2)}); integrity "
        "verification does not supply missing evidence",
    )


def _identity_checks(
    checks: CheckList, data: Mapping[str, Any], raw: bytes, *, canonical: bytes, computed: str, derived: str
) -> None:
    checks.add(
        "packet.canonical_bytes",
        "PASS" if canonical == raw else "FAIL",
        None if canonical == raw else "packet.json is not in canonical form (edited or re-serialized)",
    )
    integrity = data.get("integrity")
    claimed = integrity.get("content_digest") if isinstance(integrity, dict) else None
    if claimed == computed:
        checks.add("packet.content_digest", "PASS", computed)
    else:
        shown = claimed if isinstance(claimed, str) and len(claimed) <= 71 else "(malformed)"
        checks.add("packet.content_digest", "FAIL", f"content digest mismatch: claimed {shown}, computed {computed}")
    claimed_id = data.get("packet_id")
    if claimed_id == derived:
        checks.add("packet.packet_id", "PASS", derived)
    else:
        shown_id = claimed_id if isinstance(claimed_id, str) and len(claimed_id) <= 32 else "(malformed)"
        checks.add("packet.packet_id", "FAIL", f"packet_id {shown_id} does not derive from the content ({derived})")


def _schema_check(checks: CheckList, data: Mapping[str, Any]) -> EvidencePacket | None:
    try:
        return EvidencePacket.model_validate(data)
    except (ValidationError, ValueError, TypeError) as exc:
        where = ""
        if isinstance(exc, ValidationError) and exc.errors():
            loc = exc.errors()[0].get("loc", ())
            where = " at " + ".".join(str(p) for p in loc)[:120]
        checks.add("packet.schema", "FAIL", f"does not validate as Boundary Evidence Format v1{where}")
        return None


def _bundle_checks(
    checks: CheckList, bundle: Path, packet: EvidencePacket, policy: VerifyPolicy, witness_members: set[str]
) -> None:
    if not policy.bundle:
        checks.add("bundle.reports", "NOT_CHECKED", PACKET_ONLY_REPORTS)
        checks.add("bundle.members", "NOT_CHECKED", PACKET_ONLY_MEMBERS)
        return
    if checks.result_of("packet.content_digest") != "PASS" or checks.result_of("packet.packet_id") != "PASS":
        checks.skip("bundle.reports", detail="not checked: the packet failed integrity, so no rendering is trusted")
    else:
        _reports_check(checks, bundle, packet, policy)
    _members_check(checks, bundle, packet, witness_members)


def _verify_packet(
    path: Path,
    trusted_keys: Sequence[str],
    environment: EnvironmentObservation | None,
    check_environment: bool,
    policy: VerifyPolicy,
) -> VerifyOutcome:
    checks = CheckList()
    later = ("packet.json_strict", "packet.canonical_bytes", "packet.content_digest", "packet.packet_id")
    later_schema = (
        "packet.schema",
        "artifacts.digests",
        "artifacts.file_manifest",
        "witnesses.digests",
        "bundle.reports",
        "bundle.members",
    )
    bundle, packet_file = _locate(path)

    def stop(*remaining: str) -> VerifyOutcome:
        checks.skip(*remaining, *later_schema)
        if policy.require_signature:
            signature_check(checks, "ABSENT", None, 0, policy)
        else:
            checks.skip("signature")
        if check_environment:
            checks.add("environment.match", "NOT_CHECKED", NOT_CHECKED_EARLIER)
        return VerifyOutcome(finalize(checks, "ABSENT", "NOT_CHECKED" if check_environment else None))

    raw = _read_packet(checks, packet_file)
    if raw is None:
        return stop(*later)
    try:
        data = strict_json(raw)
    except StrictJsonError as exc:
        checks.add("packet.json_strict", "FAIL", str(exc))
        return stop(*later[1:])
    if not isinstance(data, dict):
        checks.add("packet.json_strict", "FAIL", "the packet is not a JSON object")
        return stop(*later[1:])
    checks.add("packet.json_strict", "PASS")
    try:
        canonical = canonical_json(data)
        computed = integrity_digest(data)
        derived = derive_content_id("evp", data, "packet_id")
    except (TypeError, ValueError):
        checks.add("packet.canonical_bytes", "FAIL", "the packet cannot be canonicalized")
        return stop(*later[2:])
    _identity_checks(checks, data, raw, canonical=canonical, computed=computed, derived=derived)
    packet = _schema_check(checks, data)
    if packet is not None:
        checks.add("packet.schema", "PASS", "Boundary Evidence Format v1")
        _artifact_check(checks, bundle, packet)
        _manifest_check(checks, bundle, packet)
        members = _witness_check(checks, bundle, packet)
        _bundle_checks(checks, bundle, packet, policy, members)
    else:
        checks.skip(*later_schema[1:])
    signature = _signature(checks, bundle, computed, trusted_keys, policy)
    if packet is not None:
        completeness_check(checks, packet)
    env: EnvironmentMatch | None = None
    changed: list[str] = []
    if packet is not None:
        env, changed = environment_check(
            checks, packet.subject.environment_id, packet.subject.component_digests, environment, check_environment
        )
    elif check_environment:
        checks.add("environment.match", "NOT_CHECKED", NOT_CHECKED_EARLIER)
        env = "NOT_CHECKED"
    subject_id = packet.packet_id if packet is not None else None
    return VerifyOutcome(finalize(checks, signature, env, changed, subject_id=subject_id), packet)


def verify_packet_path(
    path: Path,
    *,
    trusted_keys: Sequence[str] = (),
    environment: EnvironmentObservation | None = None,
    check_environment: bool = False,
    policy: VerifyPolicy = DEFAULT_POLICY,
) -> VerifyOutcome:
    """Verify the bundle at ``path`` (a bundle directory or its ``packet.json``); never raises.

    ``trusted_keys`` are ``ed25519:<64 hex>`` public keys from the verifier's own user config; a
    key shipped with a bundle is never used. ``policy`` selects full-bundle or packet-only
    verification and whether a trusted signature is required (see :class:`VerifyPolicy`).
    ``environment`` is the current environment as observed by the caller; it is compared only when
    ``check_environment``.
    """
    try:
        return _verify_packet(path, trusted_keys, environment, check_environment, policy)
    except Exception:  # verification reports, it never raises (failure behavior table)
        correlation = new_correlation_id()
        LOG.exception("evidence.verify_failed %s", correlation)
        checks = CheckList()
        checks.add("verify.internal", "FAIL", f"unexpected failure while verifying (correlation {correlation})")
        return VerifyOutcome(finalize(checks, "ABSENT", "NOT_CHECKED" if check_environment else None))


# ------------------------------------------------------------------------------ witnesses
def verify_witness_path(
    path: Path,
    *,
    environment: EnvironmentObservation | None = None,
    check_environment: bool = False,
    policy: VerifyPolicy = DEFAULT_POLICY,
) -> VerifyOutcome:
    """Verify a BoundaryWitness bundle (directory or ``witness.json``) offline; never raises.

    The bundle checks are BM-11's ``load_bundle`` (size caps, strict JSON, integrity digest,
    content-derived ID, schema, every shipped artifact). Witnesses carry no signature in v1
    (ABSENT), so ``policy.require_signature`` makes witness verification FAIL.
    """
    checks = CheckList()
    try:
        try:
            loaded = load_bundle(path)
        except BoundaryError as exc:
            checks.add("witness.bundle", "FAIL", exc.detail)
            if check_environment:
                checks.add("environment.match", "NOT_CHECKED", NOT_CHECKED_EARLIER)
            return VerifyOutcome(finalize(checks, "ABSENT", "NOT_CHECKED" if check_environment else None))
        checks.add("witness.bundle", "PASS", f"{loaded.witness_id} {loaded.digest}")
        signature_check(checks, "ABSENT", None, 0, policy, subject="witness")
        subject = loaded.witness.subject
        env, changed = environment_check(
            checks, subject.environment_id, subject.component_digests, environment, check_environment
        )
        result = finalize(checks, "ABSENT", env, changed, subject_id=loaded.witness_id)
        return VerifyOutcome(result, None, loaded.witness_id)
    except Exception:  # verification reports, it never raises
        correlation = new_correlation_id()
        LOG.exception("evidence.verify_failed %s", correlation)
        failed = CheckList()
        failed.add("verify.internal", "FAIL", f"unexpected failure while verifying (correlation {correlation})")
        return VerifyOutcome(finalize(failed, "ABSENT", "NOT_CHECKED" if check_environment else None))


def trusted_key_ids(trusted_keys: Iterable[str]) -> list[str]:
    """Key IDs of the well-formed trusted keys (for display)."""
    return [key_id(k) for k in trusted_keys if parse_public_key(k) is not None]


__all__ = [
    "DEFAULT_POLICY",
    "INTEGRITY_CHECKS",
    "PACKET_ONLY_REPORTS",
    "VERIFY_STATEMENT",
    "CheckList",
    "EnvironmentObservation",
    "StrictJsonError",
    "VerifyOutcome",
    "VerifyPolicy",
    "changed_classes",
    "completeness_check",
    "environment_check",
    "finalize",
    "signature_check",
    "strict_json",
    "trusted_key_ids",
    "verify_packet_path",
    "verify_witness_path",
]
