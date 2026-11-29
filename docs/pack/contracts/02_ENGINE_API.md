# 02 — EngineAPI

Owner: BM-00 (protocol), BM-15 (implementation `ontral_boundary.app.engine.Engine`). Every surface calls only this protocol. Models are pydantic v2, frozen, `extra="forbid"`.

```python
from typing import Protocol, Literal

class CallContext(BaseModel):
    principal: Principal                 # OS user (local) or OAuth iss+sub (remote)
    roots: RootScopeRef                  # approved roots, fixed at process start or per principal
    authority: AuthorityConfig           # from user config and flags only
    deadline_s: float | None
    cancel: CancelToken
    surface: Literal["mcp", "cli", "api", "test"]
    client: ClientInfo | None            # host identity when known (recorded with approvals)

class EngineAPI(Protocol):
    def inspect(self, req: InspectRequest, ctx: CallContext) -> InspectResult: ...
    def spec_draft(self, req: SpecDraftRequest, ctx: CallContext) -> SpecDraftResult: ...
    def spec_validate(self, req: SpecValidateRequest, ctx: CallContext) -> SpecValidateResult: ...
    def spec_approval_request(self, spec_id: SpecId, requirement_ids: list[str] | None,
                              ctx: CallContext) -> ApprovalRequest: ...
    def spec_approve(self, approval: HumanApproval, ctx: CallContext) -> SpecApproveResult: ...
    def audit_start(self, req: AuditRequest, ctx: CallContext) -> AuditHandle: ...
    def audit_wait(self, audit_id: AuditId, wait_s: float, ctx: CallContext) -> AuditResult: ...
    def audit_status(self, audit_id: AuditId, ctx: CallContext) -> AuditResult: ...
    def cancel(self, audit_id: AuditId, reason: str | None, ctx: CallContext) -> CancelResult: ...
    def confirm_start(self, req: ConfirmRequest, ctx: CallContext) -> AuditHandle: ...
    def diff(self, req: DiffRequest, ctx: CallContext) -> DiffResult: ...
    def evidence_build(self, req: EvidenceRequest, ctx: CallContext) -> EvidenceBuildResult: ...
    def verify(self, req: VerifyRequest, ctx: CallContext) -> VerifyResult: ...
    def get(self, req: GetRequest, ctx: CallContext) -> GetResult: ...
    def read_resource(self, uri: str, ctx: CallContext) -> ResourceContent: ...
```

## Mapping to tools and CLI

| EngineAPI | MCP tool | CLI |
| --- | --- | --- |
| `inspect` | `boundary_inspect` | `boundary inspect` |
| `spec_draft` | `boundary_spec_draft` | `boundary spec draft` |
| `spec_validate` | `boundary_spec_validate` | `boundary spec validate` |
| `spec_approval_request` + `spec_approve` | `boundary_spec_approve` (MRTR elicitation) | `boundary spec approve` (TTY) |
| `audit_start` + `audit_wait` | `boundary_audit` | `boundary audit` |
| `audit_status` | `boundary_status` | `boundary status` |
| `cancel` | `boundary_cancel` | `boundary cancel` |
| `confirm_start` + `audit_wait` | `boundary_confirm` | `boundary confirm`, `boundary witness replay` |
| `diff` | `boundary_diff` | `boundary diff` |
| `evidence_build` | `boundary_evidence` | `boundary evidence build` |
| `verify` | `boundary_verify` | `boundary evidence verify` |
| `get`, `read_resource` | `boundary_get`, `resources/read` | `boundary evidence show`, `boundary witness show` |
| `DeepConsentAPI.deep_consent_request` + `deep_consent` | inside `boundary_audit` with `mode = "deep"` (MRTR elicitation) | `boundary audit --mode deep` (TTY, local principals) |

Request and result models mirror the tool schemas in `schemas/tools/` (generated from these models; drift fails CI). The Python API (`ontral_boundary.Boundary`) exposes the same operations except approval.

## Deep-mode consent (`DeepConsentAPI`, additive)

Deep mode calls a model provider, so the **requesting human** consents to it for exactly one audit. The operations live in a separate protocol, `ontral_boundary.contracts.consent.DeepConsentAPI`, which BM-15's `Engine` adopts; `EngineAPI` above is unchanged. Surfaces obtain it only through `consent_api(engine)`, which raises `AUTHORIZATION_REQUIRED` for an engine without it, so a missing implementation is never read as consent. A later BM-00 pass folds both operations into `EngineAPI` once BM-15 implements them.

```python
class DeepConsentAPI(Protocol):
    def deep_consent_request(self, req: AuditRequest, channel: ApprovalChannel,
                             ctx: CallContext) -> DeepConsentRequest: ...
    def deep_consent(self, consent: DeepConsent, ctx: CallContext) -> DeepConsentResult: ...

class DeepConsentSubject(BaseModel):    # what one consent binds to; all values engine-resolved
    principal: Principal                # the requester: kind + issuer + subject (from ctx)
    environment_id: EnvironmentId       # content-addressed: the environment's exact version
    spec_id: SpecId | None              # content-addressed: the spec's exact version
    spec_status: SpecStatus
    boundary_version: str
    mode: Literal["deep"]
    checks: tuple[CheckFamily, ...]     # effective families, sorted
    roots: tuple[str, ...]              # ctx.roots, POSIX, sorted
    operation: Literal["deep_audit.model_assisted_search"]
    provider: str; model_id: str; model_parameters: dict[str, str | int | bool]
    budget: Budget                      # effective; max_model_calls, max_tokens, wall_time_s required
    channel: ApprovalChannel            # remote principals: mcp_elicitation only
    surface: Surface; client: ClientInfo | None

class DeepConsentRequest(BaseModel):   # text = deep_consent_text(subject); 0 < lifetime <= 600 s
    subject: DeepConsentSubject; text: str; binding_digest: Digest
    issued_at: datetime; expires_at: datetime

class DeepConsent(BaseModel):          # from a human channel only, never a model
    binding_digest: Digest; decision: Literal["consent", "decline"]
    channel: ApprovalChannel; principal: Principal; client: ClientInfo | None; decided_at: datetime

class DeepConsentResult(BaseModel):
    binding_digest: Digest; status: Literal["CONSENTED", "DECLINED"]; consent_record_id: str
    channel: ApprovalChannel; valid_until: datetime | None; next_actions: tuple[NextAction, ...]
```

`binding_digest` is `sha256` over the canonical JSON of `{"format": "boundary.deep_consent.v1", "subject": ..., "text": ...}`. The stored decision is the public record `DeepConsentRecord` (`schemas/deep_consent.schema.json`, `schema_version = "boundary.deep_consent.v1"`), kept in a `DeepConsentLedger` keyed by principal and binding digest and shared by replicas.

Rules (BM-08 enforces 1 to 5 through `check_deep_consent`, before any model call):

1. A `remote` principal always needs a recorded consent of its own, whatever `model_consent` says. A local operator waiver (`model_consent = "waived"`) applies to local principals only and never substitutes for a remote requester's consent.
2. A consent authorizes only the audit whose subject has the same binding digest: any change to the requester, environment, spec or its status, Boundary version, checks, roots, operation, provider, model, parameters, budget, channel, surface or client is `MISMATCHED`.
3. Only the requester decides, through a channel `approval.channels` allows. A remote requester decides only through `mcp_elicitation` on its own host; the operator's terminal never consents for it.
4. A request can be answered for 600 s after it was issued; a decision outside that window records nothing. A recorded consent authorizes one audit start within 600 s after the decision (`STALE` later, `CONSUMED` once used); a later decline supersedes it.
5. Missing, declined, cancelled (no decision recorded), invalid, stale, consumed or mismatched consent refuses the audit with `AUTHORIZATION_REQUIRED` and a `requires_user` next action; its detail starts with `DEEP_CONSENT_REFUSAL_PREFIX`, so a surface recognises it with `is_deep_consent_refusal` and asks the human (configuration refusals are not consent refusals). Nothing in a request, tool argument, request `_meta` or model output produces a consent.
6. A host or surface without the required consent mechanism (no declared form elicitation, a disallowed channel, an engine without `DeepConsentAPI`, a transport that cannot ask) gets `AUTHORIZATION_REQUIRED` naming why, never a silent approval.

## Rules

- No method accepts authority from its request model. Budgets in requests are bounded by `ctx.authority` ceilings.
- Every method raises only `BoundaryError` with a catalogued code.
- Long work never blocks `audit_start` beyond identity verification and planning.
- `FakeEngine` (in `contracts/fakes.py`) implements this protocol with scripted results for seam tests and must never be wired into production.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
