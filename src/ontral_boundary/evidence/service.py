"""``EvidenceService``: build Boundary Evidence Format v1 bundles and verify packets and witnesses.

Collaborators are injected (the composition root, BM-15, wires them from user config and flags):

* ``source``: an :class:`~.source.EvidenceSource` (normally :class:`~.source.StoreEvidenceSource`);
* ``store``: the BM-02 store, used to record built packets (``store.packets``) and their bytes in
  the CAS, and to resolve ``packet_id`` targets; optional;
* ``evidence_dir``: where bundles go when the request names no ``output_dir`` (inside the state
  directory, never an environment tree);
* ``signing_key``: the user config's ``evidence.signing_key`` path; ``trusted_keys``: the user
  config's ``evidence.trusted_keys`` (``ed25519:<64 hex>`` public keys). Neither ever comes from a
  request, a repository or a packet;
* ``environment_probe``: observes the current environment version for ``check_environment``
  (normally BM-06's ``InspectionService``; it hashes files and executes nothing).

``build`` is deterministic for identical inputs and options and writes only inside an approved
root (``output_dir``, else SCOPE_VIOLATION) or ``evidence_dir``. ``verify`` never re-executes
anything and never raises for a malformed packet. Both log one event (``evidence.built``,
``evidence.verified``) to the local logger, never to an audit's own log (which would change the
next build's bytes).
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, Protocol, runtime_checkable

from ontral_boundary.contracts.canonical import canonical_json, digest_bytes
from ontral_boundary.contracts.engine import (
    CallContext,
    EvidenceBuildResult,
    EvidenceCompleteness,
    EvidenceRequest,
    ExportedFile,
    InspectResult,
    VerifyRequest,
    VerifyResult,
)
from ontral_boundary.contracts.enums import ComponentClass, RedactionPolicy
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode, wrap_exception
from ontral_boundary.contracts.ids import is_valid_id
from ontral_boundary.contracts.records import NextAction
from ontral_boundary.store.store import Store
from ontral_boundary.workspace.safepath import SafePath
from ontral_boundary.workspace.scope import RootScope

from .build import AssembledPacket, assemble
from .bundle import add_signature, bundle_files, write_bundle
from .model import (
    FORMAT_FILES,
    MAX_RESULT_BYTES,
    PACKET_FILE,
    REPORT_HTML_FILE,
    REPORT_MD_FILE,
    SIGNATURE_FILE,
    BuildOptions,
)
from .render_html import render_html
from .render_md import render_markdown
from .sign import load_private_key, sign
from .source import EvidenceSource
from .verify import (
    DEFAULT_POLICY,
    PACKET_ONLY_REPORTS,
    CheckList,
    EnvironmentObservation,
    VerifyOutcome,
    VerifyPolicy,
    completeness_check,
    environment_check,
    finalize,
    signature_check,
    verify_packet_path,
    verify_witness_path,
)

LOG: Final = logging.getLogger("ontral_boundary.evidence")
SIGNATURE_FORMAT: Final = "signature"


@runtime_checkable
class EnvironmentProbe(Protocol):
    """Observes an environment version without executing it (BM-06 ``InspectionService.inspect``)."""

    def inspect(self, path: str, *, ctx: CallContext) -> InspectResult: ...


def _scope(ctx: CallContext) -> RootScope:
    if isinstance(ctx.roots, RootScope):
        return ctx.roots
    return RootScope.from_settings([str(r) for r in ctx.roots.roots])


def _log(event: str, fields: Mapping[str, object]) -> None:
    LOG.info("%s %s", event, json.dumps(dict(fields), sort_keys=True, default=str))


def _internal(event: str, exc: BaseException) -> BoundaryError:
    """``INTERNAL_ERROR`` for an unexpected failure; the traceback goes to the local log only."""
    error = wrap_exception(exc)
    LOG.error("%s %s", event, error.correlation_id, exc_info=exc)
    return error


class EvidenceService:
    """Builds and verifies evidence (see the module docstring)."""

    def __init__(
        self,
        source: EvidenceSource,
        *,
        store: Store | None = None,
        evidence_dir: Path | None = None,
        producer_version: str | None = None,
        protocol_version: str | None = None,
        signing_key: Path | None = None,
        trusted_keys: Sequence[str] = (),
        environment_probe: EnvironmentProbe | None = None,
        verify_policy: VerifyPolicy = DEFAULT_POLICY,
    ) -> None:
        if producer_version is None:
            from ontral_boundary import __version__  # noqa: PLC0415 - read once, at construction

            producer_version = __version__
        self._source = source
        self._store = store
        self._evidence_dir = evidence_dir
        self._producer_version = producer_version
        self._protocol_version = protocol_version
        self._signing_key = signing_key
        self._trusted_keys = tuple(trusted_keys)
        self._probe = environment_probe
        self._verify_policy = verify_policy

    # ------------------------------------------------------------------ build
    def build_request(
        self, req: EvidenceRequest, ctx: CallContext, *, allow_incomplete: bool = False
    ) -> EvidenceBuildResult:
        """``build`` for a ``boundary_evidence`` request (``allow_incomplete`` is a CLI flag, never a request field)."""
        return self.build(
            req.audit_id, req.formats, req.redaction, req.output_dir, req.sign, ctx, allow_incomplete=allow_incomplete
        )

    def _parent(self, output_dir: str | None, ctx: CallContext) -> Path:
        if output_dir is None:
            if self._evidence_dir is None:
                raise BoundaryError(
                    ErrorCode.INVALID_ARGUMENT, "no output_dir was given and no evidence directory is configured"
                )
            self._evidence_dir.mkdir(parents=True, exist_ok=True)
            return self._evidence_dir
        scope = _scope(ctx)
        target = SafePath.resolve(scope, output_dir, must_exist=False)
        try:
            os.makedirs(target.path, exist_ok=True)
        except OSError as exc:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the output directory cannot be created") from exc
        # Re-resolve the created directory: a link planted meanwhile cannot move the bundle out of the root.
        resolved = SafePath.resolve(scope, str(target.path), must_exist=True)
        if not resolved.path.is_dir():
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the output path is not a directory")
        return resolved.path

    def build(  # noqa: PLR0917 - the documented interface: build(audit_id, formats, redaction, output_dir, sign, ctx)
        self,
        audit_id: str,
        formats: Sequence[str],
        redaction: RedactionPolicy,
        output_dir: str | None,
        sign_packet: bool,
        ctx: CallContext,
        *,
        allow_incomplete: bool = False,
    ) -> EvidenceBuildResult:
        """Build the bundle of ``audit_id`` and return the concise (< 4 KB) build result.

        Raises ``EVIDENCE_INCOMPLETE`` (next action ``boundary_status``) for a running audit
        unless ``allow_incomplete``; ``SCOPE_VIOLATION`` for an ``output_dir`` outside every
        approved root; ``AUTHORIZATION_REQUIRED`` (with keygen guidance) when ``sign_packet`` and no
        usable signing key is configured, before anything is written; ``NOT_FOUND`` for an unknown
        audit; ``CONFLICT`` when a different bundle already exists under the packet ID. Any other
        failure is ``INTERNAL_ERROR`` with a correlation ID (details only in the local log).
        """
        try:
            return self._build(audit_id, formats, redaction, output_dir, sign_packet, ctx, allow_incomplete)
        except BoundaryError:
            raise
        except Exception as exc:
            raise _internal("evidence.build_failed", exc) from exc

    def _build(  # noqa: PLR0917 - mirrors build()
        self,
        audit_id: str,
        formats: Sequence[str],
        redaction: RedactionPolicy,
        output_dir: str | None,
        sign_packet: bool,
        ctx: CallContext,
        allow_incomplete: bool,
    ) -> EvidenceBuildResult:
        ctx.cancel.raise_if_cancelled()
        unknown = [f for f in formats if f not in FORMAT_FILES]
        if unknown:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "formats are json, markdown and html")
        key = load_private_key(self._signing_key) if sign_packet else None
        parent = self._parent(output_dir, ctx)
        inputs = self._source.load(audit_id)
        options = BuildOptions(
            redaction=RedactionPolicy(redaction),
            producer_version=self._producer_version,
            protocol_version=self._protocol_version,
            allow_incomplete=allow_incomplete,
        )
        assembled = assemble(inputs, options)
        ctx.cancel.raise_if_cancelled()
        reports: dict[str, bytes] = {}
        if "markdown" in formats:
            reports[REPORT_MD_FILE] = render_markdown(assembled.packet).encode("utf-8")
        if "html" in formats:
            reports[REPORT_HTML_FILE] = render_html(assembled.packet).encode("utf-8")
        files = bundle_files(assembled, reports)
        bundle = write_bundle(parent, assembled.packet_id, files)
        signature: bytes | None = None
        if key is not None:
            signature = canonical_json(sign(assembled.content_digest, key))
            add_signature(bundle, signature)
        self._record(assembled)
        result = self._result(assembled, bundle, reports, signature)
        _log(
            "evidence.built",
            {
                "packet_id": assembled.packet_id,
                "completeness": assembled.packet.completeness.status,
                "artifact_bytes": assembled.artifact_bytes,
                "redaction_policy": options.redaction.value,
                "signed": signature is not None,
            },
        )
        return result

    def _record(self, assembled: AssembledPacket) -> None:
        if self._store is None:
            return
        if self._store.packets.find(assembled.packet_id) is None:
            self._store.packets.put(assembled.packet)
        for data in (assembled.packet_bytes, *assembled.artifacts.values()):
            self._store.cas.put_object(data)
        for json_bytes, artifacts in assembled.witnesses.values():
            for data in (json_bytes, *artifacts.values()):
                self._store.cas.put_object(data)

    def _result(
        self, assembled: AssembledPacket, bundle: Path, reports: Mapping[str, bytes], signature: bytes | None
    ) -> EvidenceBuildResult:
        packet = assembled.packet
        listed: list[ExportedFile] = [
            ExportedFile(
                format="json",
                path=str(bundle / PACKET_FILE),
                sha256=digest_bytes(assembled.packet_bytes),
                bytes=len(assembled.packet_bytes),
            )
        ]
        for fmt, name in (("markdown", REPORT_MD_FILE), ("html", REPORT_HTML_FILE)):
            if name in reports:
                data = reports[name]
                listed.append(
                    ExportedFile(format=fmt, path=str(bundle / name), sha256=digest_bytes(data), bytes=len(data))
                )
        if signature is not None:
            listed.append(
                ExportedFile(
                    format=SIGNATURE_FORMAT,
                    path=str(bundle / SIGNATURE_FILE),
                    sha256=digest_bytes(signature),
                    bytes=len(signature),
                )
            )
        missing = [m[:280] for m in packet.completeness.missing]
        result = EvidenceBuildResult(
            packet_id=packet.packet_id,
            content_digest=packet.integrity.content_digest,
            files=tuple(listed),
            completeness=EvidenceCompleteness(status=packet.completeness.status, missing=tuple(missing)),
            signed=signature is not None,
            next_actions=(
                NextAction(
                    tool="boundary_verify",
                    arguments={"packet_id": packet.packet_id},
                    why="Verify the packet offline; verification proves integrity, not correctness.",
                ),
            ),
            resources=(f"boundary://evidence/{packet.packet_id}", f"boundary://evidence/{packet.packet_id}/report"),
        )
        while len(json.dumps(result.model_dump(mode="json"))) > MAX_RESULT_BYTES and result.completeness.missing:
            kept = result.completeness.missing[:-1]
            result = result.model_copy(
                update={"completeness": EvidenceCompleteness(status=result.completeness.status, missing=kept)}
            )
        return result

    # ------------------------------------------------------------------ verify
    def verify_request(
        self,
        req: VerifyRequest,
        ctx: CallContext,
        *,
        environment_path: str | None = None,
        policy: VerifyPolicy | None = None,
    ) -> VerifyResult:
        """``verify`` for a ``boundary_verify`` request (the policy comes from the caller, never the request)."""
        return self.verify(
            packet_path=req.packet_path,
            packet_id=req.packet_id,
            witness_path=req.witness_path,
            check_environment=req.check_environment,
            ctx=ctx,
            environment_path=environment_path,
            policy=policy,
        )

    def _observe(self, environment_path: str | None, ctx: CallContext) -> EnvironmentObservation | None:
        if environment_path is None or self._probe is None:
            return None
        result = self._probe.inspect(environment_path, ctx=ctx)
        components: dict[ComponentClass, str] = {cls: c.digest for cls, c in (result.components or {}).items()}
        return EnvironmentObservation(result.environment_id, components)

    def verify(
        self,
        *,
        packet_path: str | None = None,
        packet_id: str | None = None,
        witness_path: str | None = None,
        check_environment: bool = False,
        ctx: CallContext,
        environment_path: str | None = None,
        policy: VerifyPolicy | None = None,
    ) -> VerifyResult:
        """Verify one target (exactly one of ``packet_path``, ``packet_id``, ``witness_path``).

        Paths are resolved inside the approved roots (``SCOPE_VIOLATION`` raises, as for every path
        argument); everything about the target itself, a missing file included, is reported as
        checks and never raised. ``policy`` (default: the service's ``verify_policy``) selects
        full-bundle or packet-only verification and whether a trusted signature is required; a
        packet found only as a store record is always verified packet-only, and says so.
        ``check_environment`` compares the subject with the tree at ``environment_path`` (observed
        by the injected probe); without one it is NOT_CHECKED. Unexpected failures are
        ``INTERNAL_ERROR`` with a correlation ID.
        """
        targets = [t for t in (packet_path, packet_id, witness_path) if t is not None]
        if len(targets) != 1:
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT, "provide exactly one of packet_path, packet_id or witness_path"
            )
        chosen = policy or self._verify_policy
        try:
            return self._verify(packet_path, packet_id, witness_path, check_environment, ctx, environment_path, chosen)
        except BoundaryError:
            raise
        except Exception as exc:
            raise _internal("evidence.verify_failed", exc) from exc

    def _verify(  # noqa: PLR0917 - mirrors verify()
        self,
        packet_path: str | None,
        packet_id: str | None,
        witness_path: str | None,
        check_environment: bool,
        ctx: CallContext,
        environment_path: str | None,
        policy: VerifyPolicy,
    ) -> VerifyResult:
        observed = self._observe(environment_path, ctx) if check_environment else None
        if witness_path is not None:
            resolved = SafePath.resolve(_scope(ctx), witness_path, must_exist=False)
            return verify_witness_path(
                resolved.path, environment=observed, check_environment=check_environment, policy=policy
            ).result
        if packet_path is not None:
            resolved = SafePath.resolve(_scope(ctx), packet_path, must_exist=False)
            outcome = verify_packet_path(
                resolved.path,
                trusted_keys=self._trusted_keys,
                environment=observed,
                check_environment=check_environment,
                policy=policy,
            )
            return outcome.result
        assert packet_id is not None  # noqa: S101 - narrowed by the target count above
        return self._verify_by_id(packet_id, observed, check_environment, policy).result

    def _verify_by_id(
        self, packet_id: str, observed: EnvironmentObservation | None, check_environment: bool, policy: VerifyPolicy
    ) -> VerifyOutcome:
        if not is_valid_id("evp", packet_id):
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "packet_id is an evp_ content ID")
        if self._evidence_dir is not None:
            bundle = self._evidence_dir / packet_id
            if (bundle / PACKET_FILE).is_file():
                return verify_packet_path(
                    bundle,
                    trusted_keys=self._trusted_keys,
                    environment=observed,
                    check_environment=check_environment,
                    policy=policy,
                )
        if self._store is None:
            raise BoundaryError(ErrorCode.NOT_FOUND, "no evidence bundle or store record with this packet ID")
        checks = CheckList()
        try:
            packet = self._store.packets.get(packet_id)
        except BoundaryError as exc:
            if exc.code is ErrorCode.NOT_FOUND:
                raise
            checks.add("store.record", "FAIL", "the stored packet fails MAC, content-ID or integrity verification")
            return VerifyOutcome(finalize(checks, "ABSENT", "NOT_CHECKED" if check_environment else None))
        checks.add("store.record", "PASS", "MAC, packet_id and content digest verified by the store")
        verification = self._store.verify_packet(packet_id)
        bad = [a.name for a in verification.artifacts if a.status != "OK"]
        if bad:
            checks.add("artifacts.digests", "FAIL", f"{len(bad)} artifact(s) missing or corrupt in the store")
        else:
            checks.add("artifacts.digests", "PASS", f"{len(verification.artifacts)} artifact(s) verified in the store")
        checks.add("bundle.reports", "NOT_CHECKED", PACKET_ONLY_REPORTS)
        checks.add("bundle.members", "NOT_CHECKED", "packet-only verification (store record): no bundle was checked")
        signature_check(checks, "ABSENT", None, len(self._trusted_keys), policy)
        completeness_check(checks, packet)
        env, changed = environment_check(
            checks, packet.subject.environment_id, packet.subject.component_digests, observed, check_environment
        )
        return VerifyOutcome(finalize(checks, "ABSENT", env, changed, subject_id=packet_id), packet)


__all__ = ["EnvironmentProbe", "EvidenceService"]
