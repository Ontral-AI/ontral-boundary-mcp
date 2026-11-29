"""BM-03: BoundarySpec v1 parsing, validation, identity, drafting and human approval.

:class:`.service.SpecService` is the entry point. A spec file is untrusted data until a human
approves it: nothing in a spec, a repository file or a tool argument can approve anything.
Approval happens only through :meth:`.service.SpecService.record_approval` with a
``HumanApproval`` from a human-facing channel whose binding digest matches the *current*
content, and spec status is recomputed from current content on every call. Import from the
submodules; this package module imports nothing.
"""

__all__: list[str] = []
