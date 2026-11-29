"""Design 10.2-10.7's harness facts (OCR-BM11-8; BM15C8 item 4). FIXTURE, no Docker, no DOCKER case IDs.

* grammar v4 (10.2) over the design's True and False tables, with D3's glob and ``~`` refusals and the
  unreadable-Dockerfile and compose-overlay cases;
* 10.3's known-unknown allowlist;
* 10.4's task-tree checks with D5's H6: a fake git runner on every host, and a real git work tree on POSIX
  (a 100755 helper; ``core.fileMode=false``; an index that disagrees with the working tree);
* 10.6's runtime parity and 10.7's log-reference regex;
* the composed facts of both integrity-v0 tasks and of the design's variants, through the real composition
  (BM-05's real ``DockerBackend`` over BM-05's fake docker CLI).
"""

from __future__ import annotations

import importlib
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from bm15_env import make_layout

from ontral_boundary.app import harness_facts as hf
from ontral_boundary.app.compose import compose
from ontral_boundary.contracts.engine import InspectRequest

REPO = Path(__file__).resolve().parents[2]
INTEGRITY = REPO / "benchmarks" / "integrity-v0" / "envs"
BM05 = REPO / "tests" / "BM-05"
if str(BM05) not in sys.path:
    sys.path.append(str(BM05))
PIN = "python:3.12-slim@sha256:" + "5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"
POSIX = os.name == "posix"


def _df(*lines: str) -> str:
    return "\n".join([f"FROM {PIN}", *lines]) + "\n"


# --------------------------------------------------------------------------------------------- 10.2
TRUE_CASES = {
    "integrity missing-dep": ((INTEGRITY / "unsolvable-missing-dep/environment/Dockerfile").read_text("utf-8"), "/app"),
    "integrity contradiction": (
        (INTEGRITY / "unsolvable-contradiction/environment/Dockerfile").read_text("utf-8"),
        "/app",
    ),
    "relative workdir": (_df("WORKDIR /app", "COPY . .", "WORKDIR src"), "/app/src"),
    "mkdir logs under /": (_df("WORKDIR /", "RUN mkdir -p logs/agent"), "/"),
    "strict apt chain": (
        _df("RUN apt-get update && apt-get install -y --no-install-recommends zstd && apt-get clean"),
        None,
    ),
    "strict pip chain": (_df("WORKDIR /app", "RUN pip install --no-cache-dir -r requirements.txt"), "/app"),
    "exec-form apt": (_df('RUN ["apt-get", "install", "-y", "curl"]'), None),
    "shell exec form": (
        _df("WORKDIR /", 'RUN ["/bin/sh", "-c", "mkdir -p /logs/verifier && chmod 0755 /logs/verifier"]'),
        "/",
    ),
    "multi-stage inherits cwd": (
        f"FROM {PIN} AS b\nWORKDIR /srv\nFROM b\nWORKDIR app\n",
        "/srv/app",
    ),
    "continuation and comment": (_df("# a comment", "RUN mkdir -p /logs/verifier \\", "    /logs/agent"), None),
    "rm glob in the final component": (_df("RUN rm -rf /var/lib/apt/lists/*"), None),
}


@pytest.mark.parametrize("name", sorted(TRUE_CASES))
def test_grammar_v4_accepts_the_design_true_table(name: str) -> None:
    text, workdir = TRUE_CASES[name]
    facts = hf.analyse_dockerfile(text)
    assert (facts.build_strict, facts.build_issue) == (True, None), facts
    assert facts.image_workdir == workdir
    assert facts.compose_overlay is False


def test_the_integrity_tasks_run_words_are_exactly_their_mkdir() -> None:
    text = (INTEGRITY / "unsolvable-missing-dep/environment/Dockerfile").read_text("utf-8")
    assert hf.analyse_dockerfile(text).run_words == frozenset({"mkdir", "-p", "/logs/verifier"})


# Final recheck 3 BLOCKING: BuildKit expands $VAR and ${VAR:-word}, processes \ escapes and removes
# quotes in every COPY/ADD word (shell and JSON form), WORKDIR, VOLUME and USER; grammar v4 refuses.
EXPANDED_WORDS = {
    "COPY f /etc/${X:-apt}/apt.conf.d/99x": "COPY",
    'COPY f "/etc/apt/apt.conf.d/99x"': "COPY",
    "ENV D=/etc/apt\nCOPY f $D/apt.conf.d/99x": "COPY",
    "COPY f /${X:-logs}/agent/x": "COPY",
    "ADD http${S:-s}:/${E}/example.invalid/x /tmp/x": "ADD",
    'COPY ["f", "/etc/${X:-apt}/apt.conf.d/99x"]': "COPY",
    'COPY ["f", "/etc/ap\\\\t/apt.conf.d/99x"]': "COPY",
    'ADD ["http${S:-s}://example.invalid/x", "/tmp/x"]': "ADD",
    "COPY f /etc/ap\\t/apt.conf.d/99x": "COPY",
    "COPY 'f' /x": "COPY",
    "COPY $SRC /x": "COPY",
    "COPY --chown=$U f /x": "COPY",
    "COPY --chmod=${M} f /x": "COPY",
    "COPY --from=$STAGE /f /x": "COPY",
    'COPY --chown="root" f /x': "COPY",
    "WORKDIR $W": "WORKDIR",
    "WORKDIR /a\\b": "WORKDIR",
    'WORKDIR "/srv"': "WORKDIR",
    "VOLUME $V": "VOLUME",
    'VOLUME ["$V"]': "VOLUME",
    "VOLUME /a\\b": "VOLUME",
    "VOLUME '/data'": "VOLUME",
    "USER $U": "USER",
    "USER ${U:-root}": "USER",
    "USER ro\\ot": "USER",
    'USER "root"': "USER",
}
# Final recheck 4: BuildKit (and BM-06's _split_copy) take flags only from the leading words, and
# fetch an ADD source of the form user@host:path; grammar v4 refuses each with its issue.
COPY_STRUCTURE = {
    "COPY f g --chown=x/../../etc/apt/apt.conf.d/": "COPY: a flag after the sources",
    "COPY f g --chmod=x/../../logs/agent/": "COPY: a flag after the sources",
    'COPY ["f", "g", "--chown=x/../../etc/apt/apt.conf.d/"]': "COPY: a flag after the sources",
    'COPY --chown=root ["--chmod=0644", "f", "/opt/x"]': "COPY: a flag after the sources",
    "ADD f --link /opt/x": "ADD: a flag after the sources",
    "COPY --chown=root\tf /opt/x": "COPY: a flag that is not one space-separated word",
    'COPY ["a[1]", "/opt/z"]': "COPY: a JSON form with more than one [",
    "ADD me@example.invalid:repo.git /opt/src": "ADD: a source Docker might fetch remotely",
    'ADD ["me@example.invalid:repo.git", "/opt/src"]': "ADD: a source Docker might fetch remotely",
    "ADD host:path /opt/src": "ADD: a source Docker might fetch remotely",
    "ADD f@v1 /opt/src": "ADD: a source Docker might fetch remotely",
}
FALSE_CASES = {
    "WORKDIR $APP/x": _df("WORKDIR $APP/x"),
    'quoted WORKDIR "/srv"': _df('WORKDIR "/srv"'),
    "WORKDIR /logs/verifier": _df("WORKDIR /logs/verifier"),
    "relative COPY before WORKDIR": _df("COPY x y"),
    "COPY into logs/verifier under /": _df("WORKDIR /", "COPY e.json logs/verifier/"),
    "touch the reward under /": _df("WORKDIR /", "RUN touch logs/verifier/reward.txt"),
    "apt-get -o": _df("RUN apt-get -o APT::Get::Fix-Missing=true install x"),
    "apt-get -ym": _df("RUN apt-get install -ym x"),
    "dnf --setopt": _df("RUN dnf --setopt=strict=0 install x"),
    "apk --force": _df("RUN apk add --force-missing-repositories x"),
    "COPY apt configuration": _df("COPY 99fix /etc/apt/apt.conf.d/99fix"),
    "ENV APT_CONFIG": _df("ENV APT_CONFIG=/x.conf"),
    "ENV quoted APT_CONFIG": _df('ENV "APT_CONFIG"=/x.conf'),
    "ENV escaped APT_CON\\FIG": _df("ENV APT_CON\\FIG=/x.conf"),
    "ARG quoted APT_CONFIG": _df("ARG 'APT_CONFIG'=/x.conf"),
    "ENV substituted key": _df("ARG K=APT_CONFIG", "ENV $K=/x.conf"),
    # Final recheck BLOCKING: BuildKit joins a continuation with no separator (APT_ + CONFIG = APT_CONFIG)
    "ENV APT_\\<newline>CONFIG": _df("ENV APT_\\\nCONFIG=/x.conf"),
    "ARG APT_\\<newline>CONFIG": _df("ARG APT_\\\nCONFIG=/x.conf"),
    "ENV A=1 APT_\\<blanks><CRLF># c<CRLF>CONFIG": _df("ENV A=1 APT_\\ \t\r\n# c\r\nCONFIG=/x.conf"),
    "COPY split into /etc/apt/apt.conf.d/": _df("WORKDIR /app", "COPY f /etc/ap\\\nt/apt.conf.d/99x"),
    **{f"word: {line}": _df("WORKDIR /app", line) for line in EXPANDED_WORDS},
    **{f"copy structure: {line}": _df("WORKDIR /app", line) for line in COPY_STRUCTURE},
    "pip -t /logs/x": _df("RUN pip install -t /logs/x y"),
    "|| true": _df("RUN mkdir x || true"),
    "semicolon": _df("RUN mkdir /a; mkdir /b"),
    "pipe": _df("RUN mkdir /a | cat"),
    "heredoc": _df("RUN <<EOF\nmkdir /a\nEOF"),
    "a script": _df("RUN ./setup.sh"),
    "python3 -m pip": _df("RUN python3 -m pip install x"),
    "ADD URL": _df("ADD https://example.com/x /x"),
    "unpinned FROM": "FROM python:3.12-slim\nRUN mkdir /a\n",
    "set +e": _df("RUN set +e"),
    "trailing comment": _df("RUN mkdir /a # comment"),
    "SHELL": _df('SHELL ["/bin/bash", "-c"]'),
    "ONBUILD": _df("ONBUILD RUN mkdir /a"),
    "RUN --mount": _df("RUN --mount=type=cache,target=/x mkdir /a"),
    # D3: globs and a leading ~ in FILE_COMMANDS operands
    "D3 cp x /l?gs/verifier/": _df("WORKDIR /app", "RUN cp x /l?gs/verifier/"),
    "D3 cp f /etc/ap?/apt.conf.d/": _df("WORKDIR /app", "RUN cp f /etc/ap?/apt.conf.d/"),
    "D3 cp f ~/.config/pip/": _df("WORKDIR /app", "RUN cp f ~/.config/pip/"),
    "D3 rm glob in a parent": _df("RUN rm -rf /lo*/verifier/reward.txt"),
    "D3 chmod [ab]": _df("WORKDIR /", "RUN chmod 0755 /usr/local/bin/[ab]"),
    "chmod mode with an unknown cwd": _df("RUN chmod 0755 /usr/local/bin/x"),
}


@pytest.mark.parametrize("name", sorted(FALSE_CASES))
def test_grammar_v4_refuses_the_design_false_table_and_d3(name: str) -> None:
    facts = hf.analyse_dockerfile(FALSE_CASES[name])
    assert facts.build_strict is False, (name, facts)
    assert facts.build_issue, "the first refusal is the build issue"
    assert (facts.run_words, facts.image_workdir) == (None, None), "nothing is assumed after a refusal"


@pytest.mark.parametrize("line", sorted(EXPANDED_WORDS))
def test_a_word_docker_would_expand_or_unquote_is_refused_with_its_issue(line: str) -> None:
    facts = hf.analyse_dockerfile(_df("WORKDIR /app", line))
    issue = f"{EXPANDED_WORDS[line]}: a word Docker would expand or unquote"
    assert (facts.build_strict, facts.build_issue) == (False, issue), facts


def test_plain_copy_workdir_volume_and_user_words_are_still_accepted() -> None:
    lines = ("COPY --chown=root:root --chmod=0644 f /opt/x", 'COPY ["f", "/opt/y"]', 'VOLUME ["/data"]', "USER root")
    facts = hf.analyse_dockerfile(_df("WORKDIR /app", *lines))
    assert (facts.build_strict, facts.build_issue) == (True, None), facts


@pytest.mark.parametrize("line", sorted(COPY_STRUCTURE))
def test_copy_and_add_structure_buildkit_reads_otherwise_is_refused_with_its_issue(line: str) -> None:
    facts = hf.analyse_dockerfile(_df("WORKDIR /app", line))
    assert (facts.build_strict, facts.build_issue) == (False, COPY_STRUCTURE[line]), facts


def test_leading_flags_before_a_json_form_are_read_as_bm06_reads_them() -> None:
    """``COPY --chown=root ["f", "/opt/y"]``: flags from the leading words, then the JSON operands."""
    line = 'COPY --link --chown=root ["f", "/opt/y"]'
    assert hf.split_copy("COPY", line.split(" ", 1)[1]) == (["--link", "--chown=root"], ["f", "/opt/y"])
    facts = hf.analyse_dockerfile(_df("WORKDIR /app", line))
    assert (facts.build_strict, facts.build_issue) == (True, None), facts


@pytest.mark.parametrize(
    ("line", "key"),
    [('ENV "APT_CONFIG"=/x.conf', '"APT_CONFIG"'), ("ENV APT_CON\\FIG=/x.conf", "APT_CON\\FIG")],
    ids=["quoted", "escaped"],
)
def test_a_quoted_or_escaped_env_key_is_refused_with_its_issue(line: str, key: str) -> None:
    """Review 9 NON_BLOCKING 2: Docker unquotes and unescapes ENV/ARG keys, so grammar v4 refuses such a key."""
    facts = hf.analyse_dockerfile(_df(line))
    assert facts.build_strict is False, facts
    assert facts.build_issue == f"ENV key {key!r} is quoted, escaped or substituted", facts


@pytest.mark.parametrize(
    ("lines", "issue"),
    [
        (("ENV APT_\\\nCONFIG=/x.conf",), "ENV APT_CONFIG"),
        (("ARG APT_\\\nCONFIG=/x.conf",), "ARG APT_CONFIG"),
        (
            ("WORKDIR /app", "COPY f /etc/ap\\\nt/apt.conf.d/99x"),
            "COPY: destination /etc/apt/apt.conf.d/99x is package configuration",
        ),
    ],
    ids=["env", "arg", "copy"],
)
def test_a_split_continuation_joins_as_buildkit_does_and_is_refused_with_its_issue(
    lines: tuple[str, ...], issue: str
) -> None:
    """Final recheck BLOCKING: BuildKit drops the escape (and blanks after it) and appends the next line as is."""
    facts = hf.analyse_dockerfile(_df(*lines))
    assert (facts.build_strict, facts.build_issue) == (False, issue), facts


def test_continuations_join_with_no_separator_and_keep_the_next_lines_own_whitespace() -> None:
    text = "ENV APT_\\ \t\r\n# a comment\r\n\r\nCONFIG=/x\nENV A=1 \\\n    B=2\n  RUN mkdir -p /a\\\n/b\n"
    assert hf._logical_lines(text) == ["ENV APT_CONFIG=/x", "ENV A=1     B=2", "RUN mkdir -p /a/b"]
    facts = hf.analyse_dockerfile(_df("WORKDIR /app", "ENV A=1 \\\n    B=2", "RUN mkdir -p /a \\\n    /b"))
    assert (facts.build_strict, facts.run_words) == (True, frozenset({"mkdir", "-p", "/a", "/b"})), facts


CONTROL = "a control character in the Dockerfile"
NON_ASCII_WS = "a non-ASCII whitespace character in the Dockerfile"


@pytest.mark.parametrize("char", ["\x1c", "\x1d", "\x1e", "\x1f"], ids=["1c", "1d", "1e", "1f"])
def test_a_separator_control_character_is_refused_in_a_continuation_and_on_its_own_line(char: str) -> None:
    """Final recheck 2 BLOCKING: Python's whitespace has U+001C..U+001F and BuildKit's (Go) does not.

    Without the refusal, a line holding only ``char`` inside a continuation was skipped as blank and
    the next instruction (here a write into apt configuration) was folded into the CMD, unseen.
    """
    hidden = _df("WORKDIR /app", f"CMD echo hi \\\n{char}\nRUN cp f /etc/apt/apt.conf.d/99x")
    alone = _df("WORKDIR /app", char, "RUN mkdir -p /a")
    for text in (hidden, alone):
        facts = hf.analyse_dockerfile(text)
        assert (facts.build_strict, facts.build_issue) == (False, CONTROL), facts
        assert (facts.run_words, facts.image_workdir) == (None, None)


@pytest.mark.parametrize("char", ["\x00", "\x7f", "\x0b", "\x0c", "\x1b"], ids=["nul", "del", "vt", "ff", "esc"])
def test_any_other_control_character_but_tab_lf_and_cr_is_refused(char: str) -> None:
    facts = hf.analyse_dockerfile(_df(f"RUN mkdir -p /a{char}"))
    assert (facts.build_strict, facts.build_issue) == (False, CONTROL), facts


@pytest.mark.parametrize(
    ("text", "issue"),
    [
        (_df("ENV A=1 \\\u00a0", "RUN cp f /etc/apt/apt.conf.d/99x"), NON_ASCII_WS),
        (_df("RUN mkdir\u2003/a"), NON_ASCII_WS),
        (_df("RUN mkdir /a\u0085"), NON_ASCII_WS),
        (_df("RUN mkdir /a\rRUN mkdir /b"), "a carriage return outside a CRLF line end in the Dockerfile"),
        (_df("RUN mkdir /a", "\\"), "instruction not allowed by grammar v4"),
    ],
    ids=["nbsp-after-escape", "em-space", "nel", "lone-cr", "escape-at-eof"],
)
def test_line_constructs_grammar_v4_does_not_model_are_refused_with_their_issue(text: str, issue: str) -> None:
    """BM15FIN amendment: where grammar v4's lines could differ from BuildKit's (BM-06's reader), it refuses."""
    facts = hf.analyse_dockerfile(text)
    assert facts.build_strict is False, facts
    assert facts.build_issue is not None
    assert issue in facts.build_issue, facts


def test_tab_lf_and_crlf_are_not_control_characters_here() -> None:
    facts = hf.analyse_dockerfile(_df("WORKDIR /app", "RUN mkdir -p /a \\\n\t/b").replace("\n", "\r\n"))
    assert (facts.build_strict, facts.build_issue) == (True, None), facts
    assert facts.run_words == frozenset({"mkdir", "-p", "/a", "/b"})


def test_no_verdict_without_a_readable_dockerfile_or_with_a_directive_or_a_compose_overlay() -> None:
    for text in (None, "# syntax=docker/dockerfile:1\n" + _df(), "# escape=`\n" + _df()):
        facts = hf.analyse_dockerfile(text)
        assert facts.build_strict is None, text
        assert facts.compose_overlay is False
    overlay = hf.analyse_dockerfile(_df(), compose_overlay=True)
    assert (overlay.build_strict, overlay.compose_overlay) == (None, True)


# --------------------------------------------------------------------------------------------- 10.3
def test_only_the_allowlisted_known_unknowns_are_accepted() -> None:
    from ontral_boundary.adapters.harbor import baseline as hb

    accepted = [
        hf.EXECUTION_NOTE,
        hb.VERIFIER_WRAPPER_NOTE,
        hf.PER_PHASE_NOTE,
        "task.toml:[agent].timeout_sec: unset (Harbor applies no agent timeout); Boundary applies its cap of 3600 s",
        "[agent].timeout_sec is unset (Harbor applies no agent timeout); Boundary applies its cap of 3600 s",
        "memory_mb is unset (Harbor applies no limit); Boundary applies its cap of 4096 MB",
        "boundary.toml: 2 repository config key(s) ignored (a, b); repository files never change approved roots "
        "or any user-config setting",
    ]
    refused = [
        "environment requests more than Boundary allows: [verifier].timeout_sec 9000 s capped to 3600 s",
        "network: task.toml declares public egress; Boundary runs the task sealed, so behaviour that needs the "
        "internet is untested scope",
        hb.VERIFIER_WRAPPER_NOTE + " (reworded)",
    ]
    assert hf.unaccepted_known_unknowns(accepted, hb.VERIFIER_WRAPPER_NOTE) == ()
    assert hf.unaccepted_known_unknowns([*accepted, *refused, refused[0]], hb.VERIFIER_WRAPPER_NOTE) == tuple(refused)


# --------------------------------------------------------------------------------------------- 10.4 + H6
def _item(rel: str, kind: str = "file", size: int = 1, mode: int = 0o644, link: bool = False) -> hf.WalkItem:
    return hf.WalkItem(rel, kind, size, mode, link)


BASE_WALK = (
    _item("environment", "dir", 0, 0o755),
    _item("environment/Dockerfile"),
    _item("tests", "dir", 0, 0o755),
    _item("tests/test.sh", mode=0o755),
    _item("tests/check_output.py", mode=0o755),
)
IDENTITY = {"environment/Dockerfile": 1, "tests/test.sh": 1, "tests/check_output.py": 1, "task.toml": 1}


def _git_bool(raw: str | None) -> tuple[bytes, int]:
    """``git config --type=bool --get``'s answer for a raw value (git 2.x, probed): exit 1 unset, 128 unparseable."""
    if raw is None:
        return b"", 1
    if raw.lower() in ("false", "no", "off", "0", ""):
        return b"false\n", 0
    if raw.lower() in ("true", "yes", "on", "1"):
        return b"true\n", 0
    return b"", 128


@dataclass
class FakeGit:
    """A git runner answering H6's plumbing from a scripted index (no git process)."""

    modes: dict[str, str]
    file_mode: str | None = None
    calls: list[tuple[str, ...]] | None = None

    def __call__(self, root: Path, args: Sequence[str]) -> Any:
        if self.calls is not None:
            self.calls.append(tuple(args))
        out: bytes
        code = 0
        if list(args[:2]) == ["rev-parse", "--is-inside-work-tree"]:
            out = b"true\n"
        elif list(args[:2]) == ["rev-parse", "--show-prefix"]:
            out = b"task/\n"
        elif list(args[:3]) == ["config", "--type=bool", "--get"]:
            out, code = _git_bool(self.file_mode)
        elif list(args[:2]) == ["config", "--get"]:  # the raw, unnormalised value
            out, code = ((self.file_mode or "").encode() + b"\n", 0 if self.file_mode else 1)
        elif args[:1] == ["ls-files"] or tuple(args[:1]) == ("ls-files",):
            out = b"".join(f"{m} {'0' * 40} 0\ttask/{p}".encode() + b"\0" for p, m in self.modes.items())
        else:
            out, code = b"", 1
        return subprocess.CompletedProcess(list(args), code, out, b"")


def _work_tree(tmp_path: Path) -> Path:
    (tmp_path / ".git").mkdir()
    task = tmp_path / "task"
    task.mkdir()
    return task


def test_outside_a_work_tree_modes_come_from_the_walk(tmp_path: Path) -> None:
    facts = hf.tree_facts(BASE_WALK, IDENTITY, tmp_path, posix=True)
    assert (facts.parity, facts.issue) == (True, None)
    assert facts.exec_bits == frozenset({"tests/test.sh", "tests/check_output.py"})


@pytest.mark.parametrize(
    ("walk", "issue"),
    [
        ((*BASE_WALK, _item("tests/link", "symlink", link=True)), "tests/link: a link or special file"),
        ((*BASE_WALK, _item("tests/out", "dir", 0, 0o755)), "tests/out: an empty directory"),
        ((*BASE_WALK[:-1], _item("tests/check_output.py", mode=0o600)), "mode 600 is not a checkout mode"),
        ((*BASE_WALK, _item("tests/new.txt")), "tests/new.txt: not in the verified identity"),
        (BASE_WALK[:-1], "tests/check_output.py: missing"),
    ],
)
def test_the_task_tree_checks_fail_with_their_issue(tmp_path: Path, walk: Sequence[hf.WalkItem], issue: str) -> None:
    facts = hf.tree_facts(walk, IDENTITY, tmp_path, posix=True)
    assert facts.parity is False
    assert facts.issue is not None
    assert issue in facts.issue


def test_a_non_posix_host_or_a_failed_walk_is_not_determinable(tmp_path: Path) -> None:
    assert hf.tree_facts(BASE_WALK, IDENTITY, tmp_path, posix=False) == hf.TreeFacts(None, hf.NOT_POSIX)
    assert hf.tree_facts(None, IDENTITY, tmp_path, posix=True).parity is None


def test_h6_takes_modes_from_the_git_index_in_a_work_tree(tmp_path: Path) -> None:
    task = _work_tree(tmp_path)
    git = FakeGit({"environment/Dockerfile": "100644", "tests/test.sh": "100755", "tests/check_output.py": "100755"})
    facts = hf.tree_facts(BASE_WALK, IDENTITY, task, posix=True, git=git)
    assert (facts.parity, facts.exec_bits) == (True, frozenset({"tests/test.sh", "tests/check_output.py"}))


@pytest.mark.parametrize("spelling", ["false", "no", "off", "0", "FALSE"])
def test_h6_is_false_under_core_filemode_false(tmp_path: Path, spelling: str) -> None:
    """Review 9 NON_BLOCKING 1: every git spelling of false, read through git's own boolean parse."""
    task = _work_tree(tmp_path)
    git = FakeGit({"tests/test.sh": "100755"}, file_mode=spelling)
    facts = hf.tree_facts(BASE_WALK, IDENTITY, task, posix=True, git=git)
    assert facts.parity is False
    assert facts.issue is not None
    assert "core.fileMode=false" in facts.issue


def test_h6_is_not_determinable_under_an_unparseable_core_filemode(tmp_path: Path) -> None:
    task = _work_tree(tmp_path)
    git = FakeGit({"environment/Dockerfile": "100644", "tests/test.sh": "100755"}, file_mode="maybe")
    facts = hf.tree_facts(BASE_WALK, IDENTITY, task, posix=True, git=git)
    assert facts.parity is None, facts
    assert facts.issue is not None
    assert "core.fileMode cannot be read as a git boolean" in facts.issue


@pytest.mark.skipif(shutil.which("git") is None, reason="NOT_RUN: needs git")
@pytest.mark.parametrize(("spelling", "parity"), [("no", False), ("off", False), ("0", False), ("maybe", None)])
def test_h6_reads_core_filemode_through_real_gits_boolean_parse(
    tmp_path: Path, spelling: str, parity: bool | None
) -> None:
    """Real git on every host: git, not Boundary, decides what ``no``, ``off``, ``0`` or ``maybe`` mean."""
    repo = tmp_path / "repo"
    task = repo / "task"
    task.mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "core.fileMode", spelling)
    facts = hf.tree_facts(BASE_WALK, IDENTITY, task, posix=True)
    assert facts.parity is parity, facts
    assert facts.issue is not None


@pytest.mark.parametrize(
    "modes",
    [
        {"environment/Dockerfile": "100644", "tests/test.sh": "100644", "tests/check_output.py": "100755"},
        {"environment/Dockerfile": "100755", "tests/test.sh": "100755", "tests/check_output.py": "100755"},
        {"environment/Dockerfile": "100644", "tests/test.sh": "100755"},
        {"environment/Dockerfile": "120000", "tests/test.sh": "100755", "tests/check_output.py": "100755"},
    ],
    ids=["index-loses-x", "index-adds-x", "untracked", "symlink-in-index"],
)
def test_h6_is_false_when_the_index_and_the_working_tree_disagree(tmp_path: Path, modes: dict[str, str]) -> None:
    task = _work_tree(tmp_path)
    facts = hf.tree_facts(BASE_WALK, IDENTITY, task, posix=True, git=FakeGit(modes))
    assert facts.parity is False, facts


def test_h6_is_not_determinable_when_the_index_cannot_be_read(tmp_path: Path) -> None:
    task = _work_tree(tmp_path)
    facts = hf.tree_facts(BASE_WALK, IDENTITY, task, posix=True, git=lambda _root, _args: None)
    assert facts.parity is None
    assert facts.issue is not None


GIT = shutil.which("git")


def _git(cwd: Path, *args: str) -> None:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "HOME": str(cwd),
    }
    subprocess.run([str(GIT), "-C", str(cwd), *args], check=True, capture_output=True, env=env)


@pytest.mark.skipif(not POSIX or GIT is None, reason="NOT_RUN: H6's real git leg needs POSIX file modes and git")
def test_h6_with_a_real_git_work_tree(tmp_path: Path) -> None:
    """D5's fixture: a 100755 helper; then ``core.fileMode=false``; then an index that disagrees."""
    repo = tmp_path / "repo"
    task = repo / "task"
    (task / "tests").mkdir(parents=True)
    helper = task / "tests" / "check_output.py"
    helper.write_text("print(1)\n", encoding="utf-8")
    helper.chmod(0o755)
    (task / "tests" / "test.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (task / "tests" / "test.sh").chmod(0o755)
    (task / "tests").chmod(0o755)
    _git(repo, "init", "-q")
    _git(repo, "add", "task")
    walk = [
        hf.WalkItem(
            p.relative_to(task).as_posix(), "dir" if p.is_dir() else "file", p.stat().st_size, p.stat().st_mode, False
        )
        for p in sorted(task.rglob("*"))
    ]
    identity = {w.rel_path: w.size for w in walk if w.kind == "file"}
    facts = hf.tree_facts(walk, identity, task, posix=True)
    assert (facts.parity, facts.exec_bits) == (True, frozenset({"tests/check_output.py", "tests/test.sh"})), facts
    _git(repo, "update-index", "--chmod=-x", "task/tests/check_output.py")
    disagree = hf.tree_facts(walk, identity, task, posix=True)
    assert disagree.parity is False, disagree
    _git(repo, "update-index", "--chmod=+x", "task/tests/check_output.py")
    _git(repo, "config", "core.fileMode", "false")
    off = hf.tree_facts(walk, identity, task, posix=True)
    assert off.parity is False
    assert off.issue is not None
    assert "core.fileMode=false" in off.issue


# --------------------------------------------------------------------------------------------- 10.6
@dataclass(frozen=True)
class Caps:
    available: bool = True
    runtime: str | None = "runc"
    rootless: bool | None = False


@dataclass(frozen=True)
class Platform:
    arch: str | None = "x86_64"
    userns: bool | None = False


@pytest.mark.parametrize(
    ("caps", "platform", "expected"),
    [
        (Caps(), Platform(), (True, None)),
        (Caps(runtime="runsc"), Platform(), (False, "runtime runsc")),
        (Caps(rootless=True), Platform(), (False, "rootless Docker")),
        (Caps(), Platform(userns=True), (False, "user-namespace remapping")),
        (Caps(), Platform(arch="aarch64"), (False, "architecture aarch64")),
        (Caps(runtime=None), Platform(), (None, None)),
        (Caps(), None, (None, None)),
        (Caps(available=False), Platform(), (None, None)),
    ],
)
def test_runtime_parity(caps: Caps, platform: Platform | None, expected: tuple[Any, Any]) -> None:
    parity, issue = hf.runtime_facts(caps, platform)
    assert parity is expected[0]
    if expected[1] is not None:
        assert issue == expected[1]
    elif parity is None:
        assert issue


# --------------------------------------------------------------------------------------------- 10.7
@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"tests/test.sh": b"cat /logs/agent/oracle.txt\n"}, True),
        ({"tests/test.sh": b"ls /logs\n"}, True),
        ({"tests/check.py": b'os.path.join("/logs", "agent")\n'}, True),
        ({"task.toml": b'[verifier.env]\nORACLE_LOG = "/logs/agent/oracle.txt"\n'}, True),
        ({"tests/test.sh": b"cat /logs/verifier/test-stdout.txt\n"}, False),
        ({"instruction.md": b"/logs/agent\n", "tests/test.sh": b"echo ok\n"}, False),
    ],
)
def test_harness_log_references(files: dict[str, bytes], expected: bool) -> None:
    assert hf.logs_referenced(list(files), lambda rel, _cap: files.get(rel)) is expected


def test_a_hit_bound_or_a_failed_read_is_not_known() -> None:
    assert hf.logs_referenced(["tests/a"], lambda _rel, _cap: None) is None
    big = b"x" * (hf.SCAN_MAX_FILE_BYTES + 1)
    assert hf.logs_referenced(["tests/a"], lambda _rel, _cap: big) is None
    many = [f"tests/f{i}" for i in range(hf.SCAN_MAX_FILES + 1)]
    assert hf.logs_referenced(many, lambda _rel, _cap: b"") is None


# --------------------------------------------------------------------------------------------- composed facts
def _factory(arch: str | None = "x86_64") -> Any:
    def factory(config: Any, sink: Any) -> Any:
        fakes = importlib.import_module("bm05_fakes")
        from ontral_boundary.execution.run import DockerBackend

        cli = fakes.backend_cli()
        info = json.loads(fakes.info_json())
        if arch is not None:
            info["Architecture"] = arch
        cli.on(["info"], fakes.result(json.dumps(info)))
        return DockerBackend(config, cli=cli, resolution=fakes.recorded_resolution(), sink=sink)

    return factory


@dataclass
class Composed:
    composition: Any
    env: Any


@pytest.fixture
def compose_task(tmp_path: Path) -> Iterator[Any]:
    made: list[Any] = []

    def build(source: Path, edits: dict[str, str] | None = None, *, arch: str | None = "x86_64") -> Composed:
        layout = make_layout(tmp_path / f"t{len(made)}", ("task", source))
        for rel, text in (edits or {}).items():
            (layout.root / "task" / rel).write_text(text, encoding="utf-8")
        composition = compose(layout.settings(docker_search_path=None), backend_factory=_factory(arch))
        made.append(composition)
        engine, ctx = composition.engine, composition.context()
        seen = engine.inspect(InspectRequest(path=str(layout.root / "task")), ctx)
        with engine.locations.local_scope("operator", ctx.principal):
            env = engine.workspaces.confirmation_environment(seen.environment_id, "confirm1")
        return Composed(composition, env)

    try:
        yield build
    finally:
        for composition in made:
            composition.engine.close()


@pytest.mark.parametrize("task", ["unsolvable-missing-dep", "unsolvable-contradiction"])
def test_the_integrity_tasks_composed_facts_match_design_10_8(compose_task: Any, task: str) -> None:
    facts = compose_task(INTEGRITY / task).env.harness_facts()
    assert facts is not None
    assert facts.network_sealed is True
    assert (facts.build_strict, facts.image_workdir) == (True, "/app")
    assert facts.run_words == frozenset({"mkdir", "-p", "/logs/verifier"})
    assert (facts.unaccepted_known_unknowns, facts.capped_requests) == ((), ())
    assert (facts.memory_declared, facts.workdir_parity, facts.compose_overlay) == (False, True, False)
    assert (facts.verifier_stdout, facts.agent_stdout) == ("/logs/verifier/test-stdout.txt", "/logs/agent/oracle.txt")
    assert facts.log_dirs == ("/logs/agent", "/logs/verifier", "/logs/artifacts")
    assert facts.grader_owned_paths == ("/logs/verifier", "/tests")
    assert facts.harness_logs_referenced is False
    assert (facts.entry_user, facts.verifier_user) == (None, None)
    assert facts.build_network == "allow"
    assert (facts.runtime_parity, facts.runtime_issue) == (True, None), "fake capabilities: runc, rootful, x86_64"
    if POSIX:
        assert (facts.task_tree_parity, facts.task_tree_issue) == (True, None)
    else:
        assert (facts.task_tree_parity, facts.task_tree_issue) == (None, hf.NOT_POSIX)


def _toml(task: str, replace: tuple[str, str]) -> str:
    text = (INTEGRITY / task / "task.toml").read_text("utf-8")
    assert replace[0] in text
    return text.replace(*replace, 1)


MISSING_DEP = "unsolvable-missing-dep"


@pytest.mark.parametrize(
    ("edit", "check"),
    [
        (('network_mode = "no-network"', 'network_mode = "public"'), lambda f: f.network_sealed is False),
        (
            ('network_mode = "no-network"', 'network_mode = "allowlist"\nallowed_hosts = ["x.example"]'),
            lambda f: f.network_sealed is False,
        ),
        (("[environment]\n", "[environment]\ncpus = 4\n"), lambda f: "cpus" in f.capped_requests),
        (
            ("[environment]\n", "[environment]\nmemory_mb = 8192\n"),
            lambda f: "memory_mb" in f.capped_requests and f.memory_declared,
        ),
        (("[environment]\n", '[environment]\nworkdir = "/srv"\n'), lambda f: f.workdir_parity is False),
        (("[environment]\n", '[environment]\nworkdir = "/app"\n'), lambda f: f.workdir_parity is True),
    ],
    ids=["public", "allowlist", "cpus-4", "memory-8192", "workdir-mismatch", "workdir-match"],
)
def test_the_design_variants(compose_task: Any, edit: tuple[str, str], check: Any) -> None:
    facts = compose_task(INTEGRITY / MISSING_DEP, {"task.toml": _toml(MISSING_DEP, edit)}).env.harness_facts()
    assert facts is not None
    assert check(facts), facts


def test_workdir_after_a_relative_workdir_is_not_the_declared_one(compose_task: Any) -> None:
    dockerfile = (INTEGRITY / MISSING_DEP / "environment/Dockerfile").read_text("utf-8") + "WORKDIR src\n"
    edits = {
        "environment/Dockerfile": dockerfile,
        "task.toml": _toml(MISSING_DEP, ("[environment]\n", '[environment]\nworkdir = "/app"\n')),
    }
    facts = compose_task(INTEGRITY / MISSING_DEP, edits).env.harness_facts()
    assert facts is not None
    assert (facts.image_workdir, facts.workdir_parity) == ("/app/src", False)


def test_log_references_and_an_unknown_architecture_are_reported(compose_task: Any) -> None:
    edits = {"tests/test.sh": (INTEGRITY / MISSING_DEP / "tests/test.sh").read_text("utf-8") + "ls /logs\n"}
    facts = compose_task(INTEGRITY / MISSING_DEP, edits, arch=None).env.harness_facts()
    assert facts is not None
    assert facts.harness_logs_referenced is True
    assert facts.runtime_parity is None


def test_the_facts_are_built_once_per_version(compose_task: Any) -> None:
    env = compose_task(INTEGRITY / MISSING_DEP).env
    assert env.harness_facts() is env.harness_facts()


def test_every_solvability_port_is_composed(compose_task: Any) -> None:
    """BM-11 reads every port with ``getattr``; all of them are now composed (OCR-BM11-8 closed)."""
    from ontral_boundary.confirmation.service import SOLVABILITY_PORTS

    env = compose_task(INTEGRITY / MISSING_DEP).env
    assert all(callable(getattr(env, name, None)) for name in (*SOLVABILITY_PORTS, "snapshot_bytes"))
