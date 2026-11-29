"""Differential property: grammar v4's logical lines against BM-06's approved reader (BM15FIN amendment).

BM-06's ``inspection/dockerfile.py`` reader (``_Parser.run``, its continuation, comment, directive and
heredoc handling) is the reference model of BuildKit's logical-line semantics: BuildKit removes the
escape token and the spaces and tabs after it and appends the next line with no separator, skips
blank and comment lines inside a continuation, honours ``# escape=`` (backslash or backtick) only in
the leading directives, and reads heredoc bodies as data. The reference is read through a subclass that
records each logical instruction it finishes; BM-06's code is read and never edited.

The property has exactly two branches for every generated Dockerfile text:

* grammar v4 refuses (``build_strict`` False or None); or
* grammar v4's logical lines equal the reference's lines.

``build_strict`` True with a different line sequence is the failure: a construct grammar v4 does not
model must be refused with its issue, never accepted. Generated texts cover backslash and backtick
escapes (also through the escape directive), LF, CRLF and lone CR, blank and comment lines inside
continuations, trailing blanks after the escape, quotes, every non-control whitespace code point,
heredoc markers, and the instructions grammar v4 classifies. 2000 examples, derandomized (a fixed
seed), no example database: the same examples on every run and in CI.
"""

from __future__ import annotations

import json
import sys

from hypothesis import HealthCheck, event, example, given, seed, settings
from hypothesis import strategies as st

from ontral_boundary.app import harness_facts as hf
from ontral_boundary.inspection import dockerfile as bm06

PIN = "python:3.12-slim@sha256:" + "5" * 64
CONTROL = {chr(c) for c in (*range(0x20), 0x7F)} - {"\t", "\n", "\r"}
NON_CONTROL_SPACES = tuple(
    ch for ch in map(chr, range(sys.maxunicode + 1)) if ch.isspace() and ch not in CONTROL and ch not in "\n\r"
)
KEYWORDS = ("FROM", "ENV", "ARG", "COPY", "ADD", "RUN", "WORKDIR", "USER", "CMD", "ENTRYPOINT", "run", "Env")
TOKENS = (
    PIN,
    "APT_",
    "CONFIG=/x.conf",
    "APT_CONFIG",
    "A=1",
    "B=2",
    '"x y"',
    "'q'",
    '"',
    "'",
    "$K",
    "=",
    "/app",
    "/etc/ap",
    "t/apt.conf.d/99x",
    "/etc/apt/apt.conf.d/99x",
    "mkdir",
    "-p",
    "/a",
    "/b",
    "f",
    "x",
    "&&",
    "<<EOF",
    "EOF",
    "#",
    "\\",
    "`",
    "root",
    '["/bin/true"]',
)
ESCAPES = ("\\", "`")
ENDINGS = ("\n", "\r\n", "\r")
DIRECTIVES = ("# escape=\\", "# escape=`", "# syntax=docker/dockerfile:1", "#escape = `")

SAFE = ("mkdir", "-p", "/a", "/b", "/app", "A=1", "B=2", "APT_", "CONFIG=/x.conf", "f", "x", "&&")


def _rarely(common: st.SearchStrategy[str], rare: st.SearchStrategy[str]) -> st.SearchStrategy[str]:
    """``rare`` about one draw in eight, so the accepted branch is reached often."""
    return st.integers(0, 7).flatmap(lambda n: rare if n == 0 else common)


blank = _rarely(st.sampled_from((" ", "\t", "", "  ")), st.sampled_from(NON_CONTROL_SPACES))
blanks = st.lists(blank, max_size=2).map("".join)
words = st.lists(_rarely(st.sampled_from(SAFE), st.sampled_from(TOKENS)), min_size=0, max_size=4)


# Recheck 3: words grammar v4 resolves (COPY/ADD sources, destinations and flags; WORKDIR, VOLUME,
# USER), plain or carrying a mark BuildKit expands or unquotes, in shell and JSON form.
WORD_KEYWORDS = ("COPY", "ADD", "WORKDIR", "VOLUME", "USER")
PLAIN_WORDS = ("f", "/opt/x", "/data", "root", "--chown=root", "--link", "--chmod=0644", "/app/y")
MARKED_WORDS = (
    "${X:-apt}",
    "/etc/${X:-apt}/apt.conf.d/99x",
    '"/etc/apt/apt.conf.d/99x"',
    "$D/apt.conf.d/99x",
    "/${X:-logs}/agent/x",
    "/etc/ap\\t/apt.conf.d/99x",
    "'f'",
    "--chown=$U",
    "--from=$S",
    "http${S:-s}://example.invalid/x",
)


def _marked(word: str) -> bool:
    return any(mark in word for mark in hf.KEY_MARKS)


@st.composite
def _word_line(draw: st.DrawFn) -> str:
    keyword = draw(st.sampled_from(WORD_KEYWORDS))
    chosen = draw(st.lists(st.sampled_from((*PLAIN_WORDS, *MARKED_WORDS)), min_size=1, max_size=3))
    if draw(st.booleans()):
        return f"{keyword} {json.dumps(chosen)}"
    return f"{keyword} {' '.join(chosen)}"


def resolved_words_with_marks(lines: list[str]) -> list[str]:
    """The instructions among ``lines`` whose resolved words carry a mark (each must have been refused)."""
    found = []
    for line in lines:
        keyword, _, rest = line.partition(" ")
        if keyword.upper() not in WORD_KEYWORDS:
            continue
        rest = rest.strip()
        try:
            words = json.loads(rest) if rest.startswith("[") else rest.split()
        except ValueError:
            words = rest.split()
        if isinstance(words, list) and any(isinstance(w, str) and _marked(w) for w in words):
            found.append(line)
    return found


@st.composite
def _line(draw: st.DrawFn) -> str:
    kind = draw(st.sampled_from(("instruction", "instruction", "fragment", "blank", "comment", "word")))
    if kind == "word":
        return str(draw(_word_line()))
    if kind == "blank":
        return draw(blanks)
    if kind == "comment":
        return draw(blanks) + "#" + draw(st.sampled_from(("", " c", " escape=`", " RUN x")))
    sep = draw(_rarely(st.sampled_from((" ", " ", "\t")), st.sampled_from(NON_CONTROL_SPACES)))
    keyword = draw(_rarely(st.sampled_from(("RUN", "ENV", "WORKDIR", "ARG")), st.sampled_from(KEYWORDS)))
    parts = ([keyword] if kind == "instruction" else []) + draw(words)
    body = draw(blanks) + sep.join(parts)
    if draw(st.booleans()):
        body += draw(st.sampled_from(("", " ", "\t"))) + draw(st.sampled_from(ESCAPES)) + draw(blanks)
    return body


@st.composite
def dockerfiles(draw: st.DrawFn) -> str:
    lines = [draw(st.sampled_from(DIRECTIVES))] if draw(st.integers(0, 7)) == 0 else []
    if draw(st.integers(0, 7)) > 0:
        lines.append(f"FROM {PIN}")
    lines += draw(st.lists(_line(), max_size=8))
    ending = _rarely(st.sampled_from(("\n", "\r\n")), st.sampled_from(ENDINGS))
    endings = draw(st.lists(ending, min_size=len(lines), max_size=len(lines)))
    text = "".join(line + end for line, end in zip(lines, endings, strict=True))
    unterminated: bool = draw(st.booleans())
    if lines and unterminated:
        text = text[: -len(endings[-1])]  # no final line end
    return text


class _Reference(bm06._Parser):
    """BM-06's reader, recording each logical instruction it finishes (stripped, as it reads them)."""

    def __init__(self) -> None:
        super().__init__("Dockerfile", ())
        self.lines: list[str] = []

    def _finish(self, logical: str, line: int, original: int) -> list[tuple[str, bool]]:
        self.lines.append(logical.strip())
        return super()._finish(logical, line, original)


def reference_lines(text: str) -> list[str]:
    reader = _Reference()
    reader.run(text)
    return reader.lines


STRICT_EXAMPLES = (
    f"FROM {PIN}\nWORKDIR /app\nENV A=1 \\\n    B=2\nRUN mkdir -p /a \\\n\t/b\n",
    f"FROM {PIN}\r\nWORKDIR /app\r\nRUN mkdir -p /a\\\r\n# c\r\n\r\n/b\r\n",
)


@seed(20261128)
@settings(
    max_examples=2000,
    derandomize=True,
    database=None,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
@example(STRICT_EXAMPLES[0])
@example(STRICT_EXAMPLES[1])
@example(f"FROM {PIN}\nENV APT_\\\nCONFIG=/x.conf\n")
@example(f"FROM {PIN}\nCMD echo hi \\\n\x1c\nRUN mkdir /a\n")
@example(f"# escape=`\nFROM {PIN}\nRUN mkdir /a `\n/b\n")
@example(f"FROM {PIN}\nWORKDIR /app\nCOPY f /etc/${{X:-apt}}/apt.conf.d/99x\n")
@example(f'FROM {PIN}\nWORKDIR /app\nCOPY ["f", "/etc/${{X:-apt}}/apt.conf.d/99x"]\n')
@given(dockerfiles())
def test_grammar_v4_lines_equal_bm06s_reader_or_grammar_v4_refuses(text: str) -> None:
    facts = hf.analyse_dockerfile(text)
    event(f"build_strict={facts.build_strict}")
    event(f"has_marked_resolved_word={bool(resolved_words_with_marks(hf._logical_lines(text)))}")
    if facts.build_strict is True:
        lines = hf._logical_lines(text)
        assert lines == reference_lines(text), (text, facts)
        assert resolved_words_with_marks(lines) == [], ("an expanded or quoted word was accepted", text)


def test_the_property_is_not_vacuous() -> None:
    """The accepted branch is reached: these texts are build_strict True and their lines agree."""
    for text in STRICT_EXAMPLES:
        facts = hf.analyse_dockerfile(text)
        assert facts.build_strict is True, facts
        assert hf._logical_lines(text) == reference_lines(text)


# --------------------------------------------------------------------------------------------- recheck 4
# Word-level differential of COPY/ADD structure: grammar v4's (flags, operands) against BM-06's
# ``_split_copy`` (flags only from the leading words, then the JSON or shell operands).
FLAGS = ("--chown=root", "--chmod=0644", "--link", "--from=builder", "--chown=x/../../etc/apt/apt.conf.d/", "--bogus")
OPERANDS = (
    "f",
    "g",
    "/opt/x",
    "/opt/y/",
    ".",
    "src/a.txt",
    "/etc/apt/apt.conf.d/99x",
    "/logs/agent/x",
    "x/../../etc/apt/apt.conf.d/",
    "me@example.invalid:repo.git",
    "https://example.invalid/x",
    "host:path",
    "f@v1",
    "a[1]",
)
COPY_SEPARATORS = (" ", " ", " ", "  ", "\t")


@st.composite
def copy_lines(draw: st.DrawFn) -> str:
    keyword = draw(st.sampled_from(("COPY", "ADD")))
    leading = draw(st.lists(st.sampled_from(FLAGS), max_size=3))
    operands = draw(st.lists(st.sampled_from((*OPERANDS, *FLAGS)), min_size=1, max_size=4))
    sep = draw(st.sampled_from(COPY_SEPARATORS))
    as_json: bool = draw(st.booleans())
    tail = json.dumps(operands) if as_json else draw(st.sampled_from(COPY_SEPARATORS)).join(operands)
    return f"{keyword} " + "".join(flag + sep for flag in leading) + tail


def bm06_split(args: str) -> tuple[list[str], list[str]] | None:
    return bm06._Parser("Dockerfile", ())._split_copy(1, args)


@seed(20261128)
@settings(
    max_examples=2000,
    derandomize=True,
    database=None,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
@example("COPY f g --chown=x/../../etc/apt/apt.conf.d/")
@example('COPY ["f", "g", "--chown=x/../../etc/apt/apt.conf.d/"]')
@example('COPY --link --chown=root ["f", "/opt/y"]')
@example("COPY --chown=root\tf /opt/x")
@example("ADD me@example.invalid:repo.git /opt/src")
@given(copy_lines())
def test_grammar_v4_copy_split_equals_bm06s_split_or_grammar_v4_refuses(line: str) -> None:
    """Accepted only when grammar v4's (flags, sources, destination) is BM-06's reading of the same words."""
    facts = hf.analyse_dockerfile(f"FROM {PIN}\nFROM {PIN} AS builder\nWORKDIR /app\n{line}\n")
    event(f"build_strict={facts.build_strict}")
    event(f"flag_after_operands={any(w.startswith('--') for w in (bm06_split(line.split(' ', 1)[1]) or ([], []))[1])}")
    if facts.build_strict is True:
        keyword, _, args = line.partition(" ")
        args = args.strip()
        ours = hf.split_copy(keyword, args)
        assert ours == bm06_split(args), (line, ours)
        _flags, operands = ours
        assert not any(word.startswith("--") for word in operands), line
        if keyword == "ADD":
            assert not any(":" in s or "@" in s for s in operands[:-1]), line
