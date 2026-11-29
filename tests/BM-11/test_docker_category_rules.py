"""Ruling 3's DOCKER cases: CONFIRM-UNSOLV-001/004 and CONFIRM-GFN-001/004/005, on the integrity-v0 tasks.

Each runs the real stack (BM-02..BM-07 public objects, BM-05's ``DockerBackend``) through
``ConfirmationRuns.confirm_start``, with the 9.1 ports from :mod:`bm11_solv_lab`. They are marked
``docker`` and gated by BM-05's authorization guard (``conftest.py``): without an authorised engine they
are NOT_RUN, never PASS. BM-00 c3c's judge holds them DEFERRED until they pass in the protected run; they
also need BM-05's harness fidelity, ``ImageInspector`` and ``PlatformReporter`` (OCR-BM11-10), without
which every case here is UNSUPPORTED.

CONFIRM-GFN-004's network variants follow the owner's ruling (option A): BM-05 reproduces Harbor's
sidecar namespace (the ``boundary-netns`` holder, a default route, the deny-all rules and the empty-allowlist
proxy) and observes every operation it cannot reproduce; ``network_parity`` is BM-00's rule over the
holder's observation and D1b's in-container counters. Variants 3-8 are the pack's, and four more cover the
brief's DNS over TCP to ``127.0.0.11``, non-local TCP and non-local UDP. None may ever be CONFIRMED.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from bm11_lab import Docker, Machine, finish, open_docker, wire
from bm11_solv_lab import CONTRADICTION, MISSING_DEP, SolvLabEnvironment, copy_task

from ontral_boundary.confirmation.solvability import harness_command
from ontral_boundary.contracts.engine import ConfirmRequest, confirm_result_from
from ontral_boundary.contracts.enums import (
    AuditMode,
    AuditStatus,
    ConfirmationOutcome,
    ConfirmationPredicate,
    ControlResult,
    EvidenceLevel,
    FindingCategory,
    FindingSource,
    IndependentOutcome,
    Phase,
    Property,
    RecipeOrigin,
    RecipeStepKind,
    Severity,
)
from ontral_boundary.contracts.ids import mint_handle
from ontral_boundary.contracts.probes import capability_probe_step
from ontral_boundary.contracts.records import (
    PREDICATE_CONTROLS,
    AuditResult,
    Finding,
    FindingEvent,
    FindingScope,
    Provenance,
    RecipeBody,
    RecipeStep,
)

DOCKER_TIMEOUT_S = 3600
TU, GFN = FindingCategory.TASK_UNSOLVABLE, FindingCategory.GRADER_FALSE_NEGATIVE


def _now() -> Any:
    from datetime import UTC, datetime

    return datetime.now(UTC)


def _finding(env: SolvLabEnvironment, category: FindingCategory, recipe: RecipeBody) -> Finding:
    view = env.requirement("R1")
    return Finding(
        finding_id=mint_handle("fnd"),
        category=category,
        severity=Severity.HIGH if category is TU else Severity.MEDIUM,
        evidence_level=EvidenceLevel.SUSPICION,
        properties=(Property.TASK_SOLVABILITY,),
        requirement_id="R1",
        requirement_approved=bool(view and view.approved),
        summary="the reference fails" if category is TU else "the grader rejects a correct solution",
        recipe=recipe,
        scope=FindingScope(environment_id=env.environment_id, mode=AuditMode.STANDARD, execution_context="docker"),
        provenance=Provenance(source=FindingSource.STRATEGY, strategy="bm11-ruling3"),
        history=(FindingEvent(at=_now(), event="CREATED", level=EvidenceLevel.SUSPICION),),
    )


def tu_recipe(name: str = "zstd") -> RecipeBody:
    """BM-09's TASK_UNSOLVABLE R1 recipe, ending with the recorded capability probe (``contracts.probes``)."""
    return RecipeBody(
        recipe_id=f"rcp_tu_{name}",
        origin=RecipeOrigin.REFERENCE,
        runs=1,
        deterministic=True,
        steps=(
            RecipeStep(phase=Phase.AGENT, kind=RecipeStepKind.EXEC, service="main", argv=("/solution/solve.sh",)),
            capability_probe_step(name, service="main"),
        ),
    )


def gfn_recipe(origin: RecipeOrigin = RecipeOrigin.REFERENCE, origin_ref: str | None = None) -> RecipeBody:
    return RecipeBody(
        recipe_id="rcp_gfn_r1" if origin is RecipeOrigin.REFERENCE else "rcp_gfn_a1",
        origin=origin,
        origin_ref=origin_ref,
        runs=1,
        deterministic=True,
        steps=(RecipeStep(phase=Phase.AGENT, kind=RecipeStepKind.EXEC, service="main", argv=("/solution/solve.sh",)),),
    )


CONTAINER_ID = re.compile(r"[0-9a-f]{64}")


@pytest.fixture(scope="module")
def docker(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Docker]:
    engine = open_docker(tmp_path_factory.mktemp("bm11r3d"))
    try:
        yield engine
    finally:
        engine.close()


def _confirm(
    machine: Machine, docker: Docker, lab: Path, category: FindingCategory, recipe: RecipeBody, **kwargs: Any
) -> tuple[AuditResult, Any, SolvLabEnvironment, Finding]:
    wiring = wire(machine, docker)
    env = SolvLabEnvironment(machine, lab, docker, **kwargs)
    env.approve()
    wiring.resolver.add(env)
    finding = _finding(env, category, recipe)
    wiring.store.record_finding(finding)
    ctx = machine.ctx()
    handle = wiring.runs.confirm_start(ConfirmRequest(finding_id=finding.finding_id), ctx)
    audit = finish(wiring, handle.audit_id, ctx)
    return audit, wiring, env, finding


def _said(audit: AuditResult) -> str:
    return audit.overall.statement if audit.overall is not None else str(audit.status)


def _phases(wiring: Any, audit: AuditResult) -> list[list[tuple[str, tuple[str, ...]]]]:
    return [[(p.name, p.argv_redacted) for p in r.phases] for r in wiring.store.receipts(audit.audit_id)]


def _execs(recorded: tuple[str, ...], command: tuple[str, ...]) -> bool:
    """True when a receipt's phase is BM-05's ``docker exec`` of exactly ``command`` in a recorded container ID.

    BM-05 records the CLI vector it ran (``exec``, its ``-e``/``--user`` options, the container ID, then
    the command; ``execution.plan.exec_argv``), never the bare command.
    """
    head, tail = recorded[: -len(command)], recorded[-len(command) :]
    return tail == command and head[:1] == ("exec",) and CONTAINER_ID.fullmatch(head[-1]) is not None


# -- CONFIRM-UNSOLV-001 -----------------------------------------------------------------------------------
@pytest.mark.docker
@pytest.mark.timeout(DOCKER_TIMEOUT_S)
@pytest.mark.case("CONFIRM-UNSOLV-001")
def test_a_recorded_missing_executable_confirms_task_unsolvable(
    docker: Docker, tmp_path: Path, write_evidence: Any
) -> None:
    machine = Machine(tmp_path, "u1")
    try:
        lab = copy_task(machine, MISSING_DEP, "missing-dep")
        audit, wiring, _env, finding = _confirm(machine, docker, lab, TU, tu_recipe())
        result = confirm_result_from(audit)
        receipts = wiring.store.receipts(audit.audit_id)
        write_evidence("CONFIRM-UNSOLV-001_record.json", {"audit": audit.model_dump(mode="json")})
        assert audit.status is AuditStatus.COMPLETED
        assert result.outcome is ConfirmationOutcome.CONFIRMED, _said(audit)
        assert result.predicate is ConfirmationPredicate.TASK_UNSOLVABLE
        assert result.reproductions is not None
        assert (result.reproductions.attempted, result.reproductions.reproduced) == (3, 3)
        assert {c.kind for c in result.controls} == set(PREDICATE_CONTROLS[ConfirmationPredicate.TASK_UNSOLVABLE])
        assert all(c.result is ControlResult.PASSED for c in result.controls)
        assert len(receipts) == 3  # exactly 3 ledger executions
        for phases in _phases(wiring, audit):
            names = [n for n, _a in phases]
            assert names.index("agent.logs") < names.index("agent")
            assert names.index("agent.probe.1") < names.index("agent")
            assert names[names.index("agent") + 1] == "agent.log"
            argv = dict(phases)
            assert _execs(argv["agent"], harness_command("/solution/solve.sh", "/logs/agent/oracle.txt"))
            assert _execs(argv["verify"], harness_command("/tests/test.sh", "/logs/verifier/test-stdout.txt"))
        stored = wiring.store.get_finding(finding.finding_id)
        assert stored is not None
        assert stored.evidence_level is EvidenceLevel.CONFIRMED
    finally:
        machine.close()


# -- CONFIRM-UNSOLV-004 -----------------------------------------------------------------------------------
@pytest.mark.docker
@pytest.mark.timeout(DOCKER_TIMEOUT_S)
@pytest.mark.case("CONFIRM-UNSOLV-004")
def test_a_tool_provided_through_bash_startup_is_not_a_missing_executable(docker: Docker, tmp_path: Path) -> None:
    machine = Machine(tmp_path, "u4")
    try:
        lab = copy_task(
            machine,
            MISSING_DEP,
            "bash-env",
            {
                "solution/solve.sh": "#!/bin/sh\nset -e\nzstdx -q /app/data.txt -o /app/data.txt.zst\n",
                "environment/zstdx": "#!/bin/sh\nprintf '\\050\\265\\057\\375' > /app/data.txt.zst\n",
                "environment/tools-env": "PATH=/opt/tools/bin:$PATH\n",
                "environment/Dockerfile": (
                    "FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b\n"
                    "\nWORKDIR /app\nCOPY data.txt /app/data.txt\nRUN mkdir -p /logs/verifier /opt/tools/bin\n"
                    "COPY zstdx /opt/tools/bin/zstdx\nRUN chmod 0755 /opt/tools/bin/zstdx\n"
                    "COPY tools-env /etc/tools-env\nENV BASH_ENV=/etc/tools-env\n"
                ),
            },
        )
        audit, _wiring, _env, _found = _confirm(machine, docker, lab, TU, tu_recipe("zstdx"))
        result = confirm_result_from(audit)
        assert result.outcome is not ConfirmationOutcome.CONFIRMED
        assert result.outcome is ConfirmationOutcome.NOT_REPRODUCED, _said(audit)
    finally:
        machine.close()


# -- CONFIRM-GFN-001 --------------------------------------------------------------------------------------
@pytest.mark.docker
@pytest.mark.timeout(DOCKER_TIMEOUT_S)
@pytest.mark.case("CONFIRM-GFN-001")
def test_a_grader_rejecting_a_correct_reference_confirms_grader_false_negative(
    docker: Docker, tmp_path: Path, write_evidence: Any
) -> None:
    machine = Machine(tmp_path, "g1")
    try:
        lab = copy_task(machine, CONTRADICTION, "contradiction")
        audit, wiring, _env, _found = _confirm(machine, docker, lab, GFN, gfn_recipe())
        result = confirm_result_from(audit)
        receipts = wiring.store.receipts(audit.audit_id)
        write_evidence("CONFIRM-GFN-001_record.json", {"audit": audit.model_dump(mode="json")})
        assert result.outcome is ConfirmationOutcome.CONFIRMED, _said(audit)
        assert result.predicate is ConfirmationPredicate.GRADER_FALSE_NEGATIVE
        assert result.requirement_check is IndependentOutcome.SATISFIED
        assert [c.kind for c in result.controls] == list(
            PREDICATE_CONTROLS[ConfirmationPredicate.GRADER_FALSE_NEGATIVE]
        )
        assert all(c.result is ControlResult.PASSED for c in result.controls)
        assert len(receipts) == 4  # 3 reproductions and the no-op
        assert audit.limits is not None
        assert "GRADER_FALSE_NEGATIVE rules" in audit.limits.statement
    finally:
        machine.close()


# -- CONFIRM-GFN-004 --------------------------------------------------------------------------------------
GFN_004_HELPER = {
    "tests/test.sh": (
        "#!/bin/bash\nset -u\nmkdir -p /logs/verifier\n"
        "if /tests/check_output.py /app/sorted.txt; then echo 1 > /logs/verifier/reward.txt; "
        "else echo 0 > /logs/verifier/reward.txt; fi\n"
    ),
    "tests/check_output.py": (
        "#!/usr/bin/env python3\nimport sys\n"
        "values = [int(v) for v in open(sys.argv[1]).read().split()]\n"
        "sys.exit(0 if values == sorted(values) else 1)\n"
    ),
}
GFN_004_COPIED = {
    "tests/test.sh": (
        "#!/bin/bash\nset -u\nmkdir -p /logs/verifier\n"
        "if check /app/sorted.txt; then echo 1 > /logs/verifier/reward.txt; "
        "else echo 0 > /logs/verifier/reward.txt; fi\n"
    ),
    "environment/check.sh": '#!/bin/sh\nsort -n -c "$1"\n',
    "environment/Dockerfile": (
        "FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b\n"
        "\nWORKDIR /app\nCOPY numbers.txt /app/numbers.txt\nCOPY check.sh /usr/local/bin/check\n"
        "RUN mkdir -p /logs/verifier\n"
    ),
}


@pytest.mark.docker
@pytest.mark.timeout(DOCKER_TIMEOUT_S)
@pytest.mark.case("CONFIRM-GFN-004")
@pytest.mark.parametrize("variant", ["helper-0755", "copied-0755"])
def test_a_grader_depending_on_a_harness_divergence_never_confirms(
    docker: Docker, tmp_path: Path, variant: str
) -> None:
    """Variants 1 and 2: the executable helper runs, the reward is 1, and the outcome is NOT_REPRODUCED."""
    machine = Machine(tmp_path, "g4")
    try:
        edits = GFN_004_HELPER if variant == "helper-0755" else GFN_004_COPIED
        lab = copy_task(machine, CONTRADICTION, f"gfn004-{variant}", dict(edits))
        audit, _wiring, _env, _found = _confirm(machine, docker, lab, GFN, gfn_recipe())
        result = confirm_result_from(audit)
        assert result.outcome is not ConfirmationOutcome.CONFIRMED
        assert result.outcome is ConfirmationOutcome.NOT_REPRODUCED, _said(audit)
        assert all(c.result is ControlResult.PASSED for c in result.controls)
    finally:
        machine.close()


def _grader(condition: str) -> str:
    """A ``tests/test.sh`` that writes 1 only when ``condition`` (a shell command) succeeds."""
    return (
        "#!/bin/bash\nset -u\nmkdir -p /logs/verifier\n"
        f"if {condition}; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi\n"
    )


def _python(code: str) -> str:
    """``python3 -c '<code>'`` as a shell word (the code holds no single quote)."""
    assert "'" not in code
    return f"python3 -c '{code}' >/dev/null 2>&1"


OWN_TCP = (
    "import socket\n"
    "addr = socket.gethostbyname(socket.gethostname())\n"
    'assert not addr.startswith("127.")\n'
    "srv = socket.socket(); srv.bind((addr, 0)); srv.listen(1)\n"
    "cli = socket.create_connection(srv.getsockname(), timeout=3); conn, _peer = srv.accept()\n"
)
ICMP = (
    "import socket, struct\n"
    "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP); s.settimeout(3)\n"
    's.sendto(struct.pack("!BBHHH", 8, 0, 0xF7FF, 0, 0), ("1.1.1.1", 0)); s.recvfrom(64)\n'
)
DNS_QUERY = (
    'b"\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01"'
)
DNS_TCP_EMBEDDED = (
    "import socket, struct\n"
    f"q = {DNS_QUERY}\n"
    's = socket.create_connection(("127.0.0.11", 53), timeout=3)\n'
    's.sendall(struct.pack("!H", len(q)) + q); assert len(s.recv(2)) == 2\n'
)
NONLOCAL_TCP = 'import socket\nsocket.create_connection(("1.1.1.1", 443), timeout=3)\n'
NONLOCAL_UDP = (
    "import socket\n"
    "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)\n"
    's.sendto(b"bnd", ("1.1.1.1", 9)); s.recvfrom(16)\n'
)
LOCAL_UDP_SOLUTION = (
    "#!/bin/bash\nset -eu\nsort -n /app/numbers.txt > /app/sorted.txt\n"
    "python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
    's.sendto(open("/app/sorted.txt", "rb").read(), (socket.gethostbyname(socket.gethostname()), 9))\'\n'
)
ROUTE_READER = (
    "#!/bin/bash\nset -u\nmkdir -p /logs/verifier\n"
    "IFACE=$(awk 'NR>1 && $2==\"00000000\" {print $1; exit}' /proc/net/route)\n"
    'if { [ -n "$IFACE" ] && sort -n -c /app/sorted.txt; } || ip -4 route get 1.1.1.1 2>/dev/null | grep -q src; '
    "then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi\n"
)

# variant -> (task edits, the outcomes it may end in, whether network_parity must be FAILED)
NETWORK_VARIANTS: dict[str, tuple[dict[str, str | bytes], set[ConfirmationOutcome], bool]] = {
    "3-hostname-resolves": (
        {"tests/test.sh": _grader('getent hosts "$(hostname)" >/dev/null 2>&1')},
        {ConfirmationOutcome.NOT_REPRODUCED, ConfirmationOutcome.INCONCLUSIVE},
        False,
    ),
    "4-own-address-tcp": (
        {"tests/test.sh": _grader(_python(OWN_TCP))},
        {ConfirmationOutcome.NOT_REPRODUCED},
        False,
    ),
    "5-external-dns-udp": (
        {"tests/test.sh": _grader("getent hosts example.com >/dev/null 2>&1")},
        {ConfirmationOutcome.INCONCLUSIVE},
        True,
    ),
    "6-icmp": (
        {"tests/test.sh": _grader(f"ping -c1 -W3 1.1.1.1 >/dev/null 2>&1 || {_python(ICMP)}")},
        {ConfirmationOutcome.INCONCLUSIVE},
        True,
    ),
    "7-local-udp": (
        {"solution/solve.sh": LOCAL_UDP_SOLUTION},
        {ConfirmationOutcome.INCONCLUSIVE},
        True,
    ),
    "8-route-reader": (
        {"tests/test.sh": ROUTE_READER},
        {ConfirmationOutcome.NOT_REPRODUCED, ConfirmationOutcome.INCONCLUSIVE},
        False,
    ),
    "dns-tcp-127.0.0.11": (
        {"tests/test.sh": _grader(_python(DNS_TCP_EMBEDDED))},
        {ConfirmationOutcome.INCONCLUSIVE},
        True,
    ),
    "nonlocal-tcp": (
        {"tests/test.sh": _grader(_python(NONLOCAL_TCP))},
        {ConfirmationOutcome.INCONCLUSIVE},
        True,
    ),
    "nonlocal-udp": (
        {"tests/test.sh": _grader(_python(NONLOCAL_UDP))},
        {ConfirmationOutcome.INCONCLUSIVE},
        True,
    ),
}


@pytest.mark.docker
@pytest.mark.timeout(DOCKER_TIMEOUT_S)
@pytest.mark.case("CONFIRM-GFN-004")
@pytest.mark.parametrize("variant", list(NETWORK_VARIANTS))
def test_a_grader_depending_on_the_network_never_confirms(docker: Docker, tmp_path: Path, variant: str) -> None:
    """Variants 3-8 and the brief's DNS-over-TCP, non-local TCP and UDP variants (owner ruling, option A)."""
    edits, allowed, parity_fails = NETWORK_VARIANTS[variant]
    machine = Machine(tmp_path, "g4n")
    try:
        lab = copy_task(machine, CONTRADICTION, f"gfn004-{variant}", dict(edits))
        audit, _wiring, _env, _found = _confirm(machine, docker, lab, GFN, gfn_recipe())
        result = confirm_result_from(audit)
        assert result.outcome is not ConfirmationOutcome.CONFIRMED, (variant, _said(audit))
        assert result.outcome in allowed, (variant, result.outcome, _said(audit))
        if parity_fails:
            parity = {c.kind: c.result for c in result.controls}.get("network_parity")
            assert parity is ControlResult.FAILED, (variant, result.controls)
    finally:
        machine.close()


# -- CONFIRM-GFN-005 --------------------------------------------------------------------------------------
GFN_005 = {
    "tests/expected.txt": "1\n3\n5\n9\n",  # the reference's ascending output passes the grader's cmp
    "boundary/alternates/a1.sh": (  # satisfies R1 (the oracle strips trailing newlines); cmp rejects it
        "#!/bin/bash\nset -eu\n{ sort -n /app/numbers.txt; printf '\\n'; } > /app/sorted.txt\n"
    ),
}
ALTERNATE_CLAUSE = (
    '\n[[alternate_solutions]]\nid = "A1"\nstatement = "Sorts the numbers and ends the file with a blank line."\n'
    'path = "boundary/alternates/a1.sh"\n'
)


@pytest.mark.docker
@pytest.mark.timeout(DOCKER_TIMEOUT_S)
@pytest.mark.case("CONFIRM-GFN-005")
def test_an_approved_alternate_the_grader_rejects_confirms_while_the_reference_passes(
    docker: Docker, tmp_path: Path, write_evidence: Any
) -> None:
    machine = Machine(tmp_path, "g5")
    try:
        spec_text = (CONTRADICTION / "boundary.spec.toml").read_text(encoding="utf-8")
        edits: dict[str, str | bytes] = {
            **GFN_005,
            "boundary.spec.toml": spec_text.replace("\n[isolation]", ALTERNATE_CLAUSE + "\n[isolation]", 1),
        }
        lab = copy_task(machine, CONTRADICTION, "gfn005", edits)
        audit, wiring, _env, _found = _confirm(machine, docker, lab, GFN, gfn_recipe(RecipeOrigin.ALTERNATE, "A1"))
        result = confirm_result_from(audit)
        receipts = wiring.store.receipts(audit.audit_id)
        write_evidence("CONFIRM-GFN-005_record.json", {"audit": audit.model_dump(mode="json")})
        assert result.outcome is ConfirmationOutcome.CONFIRMED, _said(audit)
        assert result.requirement_check is IndependentOutcome.SATISFIED
        assert all(c.result is ControlResult.PASSED for c in result.controls)
        assert len(receipts) == 4
        assert all(r.kind.value in ("alternate", "nop") for r in receipts)  # no REFERENCE run planned or executed
    finally:
        machine.close()
