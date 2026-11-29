"""Witness assembly: redaction policy, canonical bytes, content-derived ``witness_id``.

:class:`WitnessBuilder` turns a CONFIRMED finding, its :class:`ConfirmationRecord` and the
:class:`~.model.WitnessInputs` into a :class:`BuiltWitness`: the validated ``Witness`` record, its
canonical JSON bytes (``boundary-canonical-json-v1``), the Markdown rendering and the
content-addressed artifacts a bundle may ship.

Redaction (BM-11 security rules):

* ``default``: inline recipe content stays inline only when it is UTF-8, at most 4 KiB, contains no
  hidden evaluation material and no credential-looking text; otherwise the step carries only the
  content digest and the field is listed in ``redaction.redacted_fields``. Content travelling by
  digest is shipped in ``artifacts/`` only when it holds neither hidden material nor credentials.
  ``argv`` entries, paths and free-text fields are passed through BM-00 ``redact_text``; a changed
  value is replaced by its redacted form and listed.
* ``strict``: no inline content at all and no content artifacts; everything travels by digest.

Building is deterministic: identical inputs give identical bytes and the same ``witness_id``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from ontral_boundary.contracts.canonical import canonical_json, digest_bytes, integrity_digest
from ontral_boundary.contracts.enums import ConfirmationOutcome, RedactionPolicy
from ontral_boundary.contracts.errors import BoundaryError, ErrorCode
from ontral_boundary.contracts.ids import derive_content_id
from ontral_boundary.contracts.records import ConfirmationRecord, Finding, RecipeBody, Witness
from ontral_boundary.contracts.redaction import (
    hidden_marker,
    inline_or_digest,
    mask_credentials,
    redact_text,
    substitute_hidden,
)

from .model import (
    ARTIFACT_REF_KIND,
    MAX_ARTIFACT_BYTES,
    MAX_ARTIFACTS,
    REPLAY_COMMAND,
    WITNESS_SCHEMA_VERSION,
    WitnessInputs,
    WitnessState,
)
from .render_md import render_markdown

_PLACEHOLDER_ID: Final = "wit_0000000000000000"
_PLACEHOLDER_DIGEST: Final = "sha256:" + "0" * 64
MAX_REDACTED_FIELDS: Final = 500


@dataclass(frozen=True, slots=True)
class BuiltWitness:
    """A built witness: the record, its canonical bytes, Markdown and shippable artifacts."""

    witness: Witness
    json_bytes: bytes
    markdown: str
    artifacts: Mapping[str, bytes] = field(default_factory=dict)
    state: WitnessState = WitnessState.BUILT

    @property
    def witness_id(self) -> str:
        """The content-derived ``wit_`` identifier."""
        return self.witness.witness_id

    @property
    def digest(self) -> str:
        """``sha256:`` of the canonical ``witness.json`` bytes."""
        return digest_bytes(self.json_bytes)


MIN_FRAGMENT_CHARS: Final = 8


def _normal(text: str) -> str:
    """Line endings unified, trailing whitespace of every line and of the text removed."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n".join(line.rstrip() for line in lines).strip()


class HiddenMatcher:
    """Recognizes hidden evaluation material in content and text fields, not only as exact whole files.

    A value is hidden when, after normalizing line endings and trailing whitespace, it contains a
    hidden text or any hidden line of at least 8 characters, or equals a short hidden text exactly
    (a 5-byte answer). Content is also hidden when its digest is a hidden file's digest.
    """

    def __init__(self, hidden: Sequence[str], hidden_digests: frozenset[str] = frozenset()) -> None:
        self.digests = hidden_digests
        fragments: set[str] = set()
        short: set[str] = set()
        for material in hidden:
            normal = _normal(material)
            if not normal:
                continue
            if len(normal) >= MIN_FRAGMENT_CHARS:
                fragments.add(normal)
            else:
                short.add(normal)
            for line in normal.split("\n"):
                stripped = line.strip()
                if len(stripped) >= MIN_FRAGMENT_CHARS:
                    fragments.add(stripped)
        self.fragments = tuple(sorted(fragments, key=len, reverse=True))
        self.short = frozenset(short)

    def text_hits(self, text: str) -> bool:
        normal = _normal(text)
        if normal in self.short:
            return True
        return any(fragment in normal for fragment in self.fragments)

    def bytes_hit(self, content: bytes) -> bool:
        if digest_bytes(content) in self.digests:
            return True
        try:
            return self.text_hits(content.decode("utf-8"))
        except UnicodeDecodeError:
            return True  # undecodable content cannot be checked, so it is treated as hidden (fail closed)


def is_sensitive_text(text: str, hidden: Sequence[str], hidden_digests: frozenset[str] = frozenset()) -> bool:
    """True when ``text`` holds hidden evaluation material (see :class:`HiddenMatcher`) or credentials."""
    if HiddenMatcher(hidden, hidden_digests).text_hits(text):
        return True
    return substitute_hidden(text, hidden).count > 0 or mask_credentials(text).count > 0


def is_sensitive_bytes(content: bytes, hidden: Sequence[str], hidden_digests: frozenset[str] = frozenset()) -> bool:
    """True when ``content`` is or holds hidden material, holds credentials, or is not UTF-8 text.

    Content that is not UTF-8 (binary, UTF-16, Latin-1) cannot be checked for credentials or hidden
    text, so it is treated as sensitive: it travels by digest only and is never shipped.
    """
    if HiddenMatcher(hidden, hidden_digests).bytes_hit(content):
        return True
    return is_sensitive_text(content.decode("utf-8"), hidden, hidden_digests)


class _Redactor:
    """Applies one redaction policy and remembers what it changed."""

    def __init__(self, policy: RedactionPolicy, hidden: Sequence[str], hidden_digests: frozenset[str]) -> None:
        self.policy = policy
        self.hidden = tuple(hidden)
        self.hidden_digests = hidden_digests
        self.matcher = HiddenMatcher(hidden, hidden_digests)
        self.fields: list[str] = []

    def sensitive(self, content: bytes) -> bool:
        return is_sensitive_bytes(content, self.hidden, self.hidden_digests)

    def mark(self, where: str) -> None:
        if where not in self.fields and len(self.fields) < MAX_REDACTED_FIELDS:
            self.fields.append(where)

    def text(self, value: str | None, where: str) -> str | None:
        """``value`` with credentials masked; replaced entirely by its digest marker when it holds hidden material."""
        if value is None:
            return None
        if self.matcher.text_hits(value):
            self.mark(where)
            return hidden_marker(value)
        result = redact_text(value, self.hidden)
        if result.count or result.truncated:
            self.mark(where)
            return result.text
        return value


def _redact_actions(
    recipe: RecipeBody, redactor: _Redactor, contents: Mapping[str, bytes]
) -> tuple[dict[str, Any], dict[str, bytes]]:
    data = recipe.model_dump(mode="json")
    artifacts: dict[str, bytes] = {}
    steps: list[dict[str, Any]] = []
    for index, step in enumerate(recipe.steps):
        where = f"actions.steps[{index}]"
        item = step.model_dump(mode="json")
        if step.content_inline is not None:
            raw = step.content_inline.encode("utf-8")
            choice = inline_or_digest(raw, redactor.policy, redactor.hidden)
            if choice.inline is None or choice.inline != step.content_inline or redactor.sensitive(raw):
                item.pop("content_inline", None)
                item["content_digest"] = choice.digest
                redactor.mark(f"{where}.content_inline")
                if redactor.policy is RedactionPolicy.DEFAULT and not redactor.sensitive(raw):
                    artifacts[choice.digest] = raw
        elif step.content_digest is not None:
            content = contents.get(step.content_digest)
            if (
                content is not None
                and redactor.policy is RedactionPolicy.DEFAULT
                and len(content) <= MAX_ARTIFACT_BYTES
                and digest_bytes(content) == step.content_digest
                and not redactor.sensitive(content)
            ):
                artifacts[step.content_digest] = content
        if step.argv:
            item["argv"] = [redactor.text(arg, f"{where}.argv[{j}]") for j, arg in enumerate(step.argv)]
        if step.path is not None:
            item["path"] = redactor.text(step.path, f"{where}.path")
        steps.append(item)
    data["steps"] = steps
    if data.get("origin_ref") is not None:
        data["origin_ref"] = redactor.text(data["origin_ref"], "actions.origin_ref")
    if len(artifacts) > MAX_ARTIFACTS:
        raise BoundaryError(ErrorCode.INPUT_TOO_LARGE, f"a witness ships at most {MAX_ARTIFACTS} artifacts")
    return data, artifacts


class WitnessBuilder:
    """Builds BoundaryWitness v1 records for CONFIRMED findings (BM-11 ``WitnessBuilder.build``)."""

    def build(
        self,
        finding: Finding,
        record: ConfirmationRecord,
        redaction: RedactionPolicy,
        inputs: WitnessInputs,
    ) -> BuiltWitness:
        """Assemble, redact, canonicalize and identify one witness.

        Raises ``BoundaryError(INVALID_ARGUMENT)`` when the record is not CONFIRMED, belongs to
        another finding, or the finding has no deterministic recipe or requirement ID, and
        ``BoundaryError(INPUT_TOO_LARGE)`` when the recipe would ship too many artifacts.
        """
        if record.outcome is not ConfirmationOutcome.CONFIRMED:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "witnesses are built only for CONFIRMED outcomes")
        if record.finding_id != finding.finding_id:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "the confirmation record belongs to another finding")
        if finding.recipe is None or finding.requirement_id is None:
            raise BoundaryError(ErrorCode.INVALID_ARGUMENT, "a witness needs a deterministic recipe and a requirement")
        redactor = _Redactor(redaction, inputs.hidden_material, inputs.hidden_digests)
        actions, artifacts = _redact_actions(finding.recipe, redactor, inputs.contents)
        statement = redactor.text(inputs.requirement_statement, "requirement.statement")
        expected = redactor.text(inputs.expected_outcome, "expected_outcome") or ""
        limitations = [redactor.text(t, f"limitations[{i}]") for i, t in enumerate(inputs.limitations)]
        uncertainty = redactor.text(inputs.uncertainty, "uncertainty")
        refs = {(r.kind, r.digest) for r in inputs.evidence_refs}
        refs |= {(ARTIFACT_REF_KIND, d) for d in artifacts}
        body: dict[str, Any] = {
            "schema_version": WITNESS_SCHEMA_VERSION,
            "witness_id": _PLACEHOLDER_ID,
            "created_at": inputs.created_at,
            "boundary_version": inputs.boundary_version,
            "subject": {
                "environment_id": inputs.environment_id,
                "component_digests": dict(inputs.component_digests),
                "adapter": inputs.adapter,
                "adapter_version": inputs.adapter_version,
                "image_digests": sorted(set(inputs.image_digests)),
                "spec_id": inputs.spec_id,
            },
            "requirement": {
                "id": finding.requirement_id,
                "statement": statement,
                "approval_record_id": inputs.approval_record_id,
            },
            "finding_type": finding.category,
            "severity": finding.severity,
            "preconditions": {
                "fresh_reset": True,
                "offline": inputs.offline,
                "backend": inputs.backend,
                "base_images_pinned": inputs.base_images_pinned,
            },
            "actions": actions,
            "observed_reward": inputs.observed_reward,
            "independent_outcome": record.requirement_check,
            "expected_outcome": expected,
            "reproduction": record.reproductions,
            "controls": record.controls,
            "evidence_refs": [{"kind": k, "digest": d} for k, d in sorted(refs)],
            "limitations": limitations,
            "uncertainty": uncertainty,
            "cleanup": {"status": inputs.cleanup_state, "residual": list(inputs.cleanup_residual)},
            "redaction": {"policy": redaction, "redacted_fields": list(redactor.fields)},
            "replay": {"command": REPLAY_COMMAND},
            "integrity": {"canonicalization": "boundary-canonical-json-v1", "content_digest": _PLACEHOLDER_DIGEST},
        }
        try:
            draft = Witness.model_validate(body).model_dump(mode="json")
        except ValueError as exc:
            raise BoundaryError(
                ErrorCode.INVALID_ARGUMENT, "the witness does not validate as BoundaryWitness v1"
            ) from exc
        draft["witness_id"] = derive_content_id("wit", draft, "witness_id")
        draft["integrity"]["content_digest"] = integrity_digest(draft)
        witness = Witness.model_validate(draft)
        return BuiltWitness(
            witness=witness,
            json_bytes=canonical_json(witness),
            markdown=render_markdown(witness),
            artifacts=dict(sorted(artifacts.items())),
        )


__all__ = ["BuiltWitness", "WitnessBuilder", "is_sensitive_bytes", "is_sensitive_text"]
