"""Pure redaction primitives used by logging, witnesses and evidence (BM-09, BM-11, BM-13).

* :func:`mask_credentials` replaces credential-looking substrings with ``[REDACTED]``.
* :func:`substitute_hidden` replaces hidden evaluation material (grader or oracle source,
  hidden fixtures) with ``[REDACTED sha256:<hex>]`` so readers can match it by digest without
  seeing it.
* :func:`redact_mapping` applies both to nested data and reports the redacted field paths.
* :func:`inline_or_digest` decides whether recipe content may be shown inline (at most 4 KiB
  after redaction) or only by digest.

Every function is bounded: inputs above ``MAX_TEXT_CHARS`` are truncated (and say so) before
any pattern runs, and credential masking takes O(n log n) time (no pattern re-scans a long
window from every candidate start). These are best-effort pattern masks for Boundary's own
outputs, not a secret scanner.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from .canonical import digest_bytes
from .enums import RedactionPolicy

REDACTED: Final = "[REDACTED]"
TRUNCATED: Final = "[TRUNCATED]"
MAX_TEXT_CHARS: Final = 1_000_000
MAX_INLINE_BYTES: Final = 4096
MIN_HIDDEN_CHARS: Final = 8
MAX_DEPTH: Final = 32

SECRET_KEY_RE: Final = re.compile(
    r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|authorization|cookie)"
)
# Contract field names that SECRET_KEY_RE matches but that never hold a secret (OCR-5 b): the
# BoundarySpec reward's ``pass_threshold`` and the token counts ``tokens`` and ``max_tokens``.
# Exact, case-sensitive names. SECRET_KEY_RE itself is unchanged, and a consumer that ignores
# this set keeps its fail-closed behaviour. In this module only the quoted-pair scanner of
# mask_credentials applies it; the KEY: value / KEY=value scanning keeps fe448be's behaviour.
SECRET_KEY_EXEMPTIONS: Final[frozenset[str]] = frozenset({"max_tokens", "pass_threshold", "tokens"})


def is_secret_key(key: str) -> bool:
    """True when ``SECRET_KEY_RE`` matches ``key`` and ``key`` is not in ``SECRET_KEY_EXEMPTIONS``."""
    return key not in SECRET_KEY_EXEMPTIONS and SECRET_KEY_RE.search(key) is not None


# Token shapes whose regexes cannot backtrack far: each starts with a literal prefix and either
# matches or fails within a short bounded window. Private-key blocks and JWTs, whose naive
# patterns re-scan long windows from every candidate start, use the linear scanners below.
CREDENTIAL_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,200}")),
    ("api_secret_key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,200}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
)

_Span = tuple[int, int]
_SpanFinder = Callable[[str], list[_Span]]


# Provenance. Masking runs in stages, each on the previous stage's output, as fe448be did. A stage
# text remembers which input characters each of its characters stands for, so every replacement
# can be reported in input coordinates and the stages' results can be combined.


@dataclass(frozen=True, slots=True)
class _Stage:
    """The text one masking stage sees, and the input characters behind each of its characters.

    Piece ``i`` is ``text[starts[i]:pieces[i][0]]``, and ``pieces[i]`` is ``(end, origin_start,
    origin_end, marker)``. A plain piece is the input characters ``origin_start..origin_end``
    copied unchanged; a marker piece is (part of) a ``[REDACTED]`` marker that replaced them.
    """

    text: str
    starts: list[int]
    pieces: list[tuple[int, int, int, bool]]

    @classmethod
    def of(cls, text: str) -> _Stage:
        return cls(text, [0], [(len(text), 0, len(text), False)])


def _origin(stage: _Stage, start: int, end: int) -> _Span:
    """The input interval under the non-empty ``stage.text[start:end]``, whole markers included."""
    first = bisect.bisect_right(stage.starts, start) - 1
    last = bisect.bisect_right(stage.starts, end - 1) - 1
    _, origin_start, _, marker = stage.pieces[first]
    if not marker:
        origin_start += start - stage.starts[first]
    _, last_origin, origin_end, marker = stage.pieces[last]
    if not marker:
        origin_end = last_origin + end - stage.starts[last]
    return origin_start, origin_end


def _copy_pieces(
    stage: _Stage, start: int, end: int, offset: int, *, starts: list[int], pieces: list[tuple[int, int, int, bool]]
) -> int:
    """Append the pieces of ``stage.text[start:end]``, placed at ``offset``; return the new offset."""
    index = bisect.bisect_right(stage.starts, start) - 1
    while start < end:
        piece_start = stage.starts[index]
        piece_end, origin_start, origin_end, marker = stage.pieces[index]
        stop = min(end, piece_end)
        starts.append(offset)
        offset += stop - start
        if marker:
            pieces.append((offset, origin_start, origin_end, True))
        else:
            pieces.append((offset, origin_start + start - piece_start, origin_start + stop - piece_start, False))
        start = stop
        index += 1
    return offset


def _replace(stage: _Stage, spans: Sequence[_Span]) -> tuple[_Stage, list[_Span]]:
    """Replace each span of ``stage.text`` (sorted, disjoint, non-empty) with one marker, as
    ``re.sub`` does, and return the input interval each marker stands for."""
    if not spans:
        return stage, []
    covers = [_origin(stage, start, end) for start, end in spans]
    parts: list[str] = []
    starts: list[int] = []
    pieces: list[tuple[int, int, int, bool]] = []
    offset = cursor = 0
    for (start, end), (origin_start, origin_end) in zip(spans, covers, strict=True):
        parts += (stage.text[cursor:start], REDACTED)
        offset = _copy_pieces(stage, cursor, start, offset, starts=starts, pieces=pieces)
        starts.append(offset)
        offset += len(REDACTED)
        pieces.append((offset, origin_start, origin_end, True))
        cursor = end
    parts.append(stage.text[cursor:])
    _copy_pieces(stage, cursor, len(stage.text), offset, starts=starts, pieces=pieces)
    return _Stage("".join(parts), starts, pieces), covers


def _merge(spans: Iterable[_Span]) -> list[_Span]:
    """Sorted union of half-open intervals; touching intervals are joined."""
    merged: list[list[int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


PRIVATE_KEY_WINDOW: Final = 20_000
_PK_BEGIN_RE: Final = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_PK_END_RE: Final = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_B64URL_RUN_RE: Final = re.compile(r"[A-Za-z0-9_-]+")
_WORD_CHAR_RE: Final = re.compile(r"\w")
JWT_SEGMENT_LIMITS: Final = ((8, 2000), (8, 4000), (8, 2000))


def _every_match(text: str, literal: str, pattern: re.Pattern[str]) -> list[_Span]:
    """Spans of ``pattern``, which starts with ``literal``, at every occurrence of ``literal``.

    Overlapping matches are included. Each attempt is bounded by the pattern's own quantifiers.
    """
    spans: list[_Span] = []
    at = text.find(literal)
    while at != -1:
        match = pattern.match(text, at)
        if match is not None:
            spans.append(match.span())
        at = text.find(literal, at + 1)
    return spans


def _private_key_block_spans(text: str) -> list[_Span]:
    """The blocks fe448be's private-key regex replaced, in O(n log n).

    That regex is ``BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----``, then lazily up to
    ``PRIVATE_KEY_WINDOW`` characters, then an END marker. Like ``re.sub`` this is leftmost-first
    and non-overlapping: a header pairs with the first END marker that starts at most
    ``PRIVATE_KEY_WINDOW`` characters after it, and a header without one is skipped, so a later
    header (even one inside its window or overlapping it) can still pair.
    """
    ends = _every_match(text, "-----END ", _PK_END_RE)
    if not ends:
        return []
    end_starts = [start for start, _ in ends]
    spans: list[_Span] = []
    pos = 0
    for start, header_end in _every_match(text, "-----BEGIN ", _PK_BEGIN_RE):
        index = bisect.bisect_left(end_starts, header_end)
        if start >= pos and index < len(ends) and end_starts[index] - header_end <= PRIVATE_KEY_WINDOW:
            spans.append((start, ends[index][1]))
            pos = ends[index][1]
    return spans


def _private_key_window_spans(text: str) -> list[_Span]:
    """1e319c6's private-key masking (R-5), in O(n log n).

    Headers are taken non-overlapping. A header with an END marker starting within
    ``PRIVATE_KEY_WINDOW`` characters is masked through it; a header without one (truncated
    output) is masked together with the following window, so partial key material is never shown.
    """
    ends = [(m.start(), m.end()) for m in _PK_END_RE.finditer(text)]
    end_starts = [start for start, _ in ends]
    spans: list[_Span] = []
    pos = 0
    for match in _PK_BEGIN_RE.finditer(text):
        if match.start() < pos:
            continue
        index = bisect.bisect_left(end_starts, match.end())
        if index < len(ends) and ends[index][0] - match.end() <= PRIVATE_KEY_WINDOW:
            pos = ends[index][1]
        else:
            pos = min(len(text), match.end() + PRIVATE_KEY_WINDOW)
        spans.append((match.start(), pos))
    return spans


def _is_word(text: str, index: int) -> bool:
    return 0 <= index < len(text) and _WORD_CHAR_RE.match(text, index) is not None


def _jwt_end(text: str, runs: list[_Span], index: int, at: int) -> int | None:
    """End of the JWT regex match at ``at`` (an ``eyJ`` inside ``runs[index]``), or None."""
    (first_low, first_high), (second_low, second_high), (third_low, third_high) = JWT_SEGMENT_LIMITS
    first_end = runs[index][1]
    if not first_low <= first_end - at - 3 <= first_high or index + 2 >= len(runs):
        return None
    (second_start, second_end), (third_start, third_end) = runs[index + 1], runs[index + 2]
    if (
        second_start != first_end + 1
        or text[first_end] != "."
        or not second_low <= second_end - second_start <= second_high
    ):
        return None
    if third_start != second_end + 1 or text[second_end] != "." or third_end - third_start < third_low:
        return None
    return min(third_end, third_start + third_high)


def _jwt_spans(text: str) -> list[_Span]:
    """The JWTs fe448be's regex replaced, leftmost-first like ``re.sub``, in O(n log n).

    The regex is ``\\beyJ[A-Za-z0-9_-]{8,2000}\\.[A-Za-z0-9_-]{8,4000}\\.[A-Za-z0-9_-]{8,2000}``.
    A segment cannot contain ``.``, so the first segment runs from ``eyJ`` to the end of its
    maximal base64url run, the second is the whole next run and the third is the first 2,000
    characters at most of the run after. A match that ends inside a longer third run lets the
    next ``eyJ`` in that run start another token, as the regex does.
    """
    at = text.find("eyJ")
    if at == -1:
        return []
    runs = [m.span() for m in _B64URL_RUN_RE.finditer(text)]
    run_starts = [start for start, _ in runs]
    spans: list[_Span] = []
    while at != -1:
        end = None if _is_word(text, at - 1) else _jwt_end(text, runs, bisect.bisect_right(run_starts, at) - 1, at)
        if end is None:
            at = text.find("eyJ", at + 1)
        else:
            spans.append((at, end))
            at = text.find("eyJ", end)
    return spans


def _jwt_start(text: str, run_start: int, run_end: int) -> int | None:
    """Earliest ``eyJ`` at a word boundary whose first segment ends exactly at ``run_end``."""
    low, high = JWT_SEGMENT_LIMITS[0]
    first = max(run_start, run_end - high - 3)
    last = run_end - low - 3
    pos = text.find("eyJ", first, last + 3)
    while pos != -1 and pos <= last:
        if pos == 0 or _WORD_CHAR_RE.match(text, pos - 1) is None:
            return pos
        pos = text.find("eyJ", pos + 1, last + 3)
    return None


def _jwt_run_spans(text: str) -> list[_Span]:
    """1e319c6's JWT scanner: base64url run triples ``eyJ<8-2000>.<8-4000>.<8-2000>``, O(n log n).

    After a match it moves on to the next run triple, so it does not look for a token starting
    inside a third run longer than 2,000 characters; :func:`_jwt_spans` does.
    """
    runs = [(m.start(), m.end()) for m in _B64URL_RUN_RE.finditer(text)]
    spans: list[_Span] = []
    index = 0
    while index + 2 < len(runs):
        (a_start, a_end), (b_start, b_end), (c_start, c_end) = runs[index : index + 3]
        dotted = b_start == a_end + 1 and text[a_end] == "." and c_start == b_end + 1 and text[b_end] == "."
        (b_low, b_high), (c_low, c_high) = JWT_SEGMENT_LIMITS[1], JWT_SEGMENT_LIMITS[2]
        if dotted and b_low <= b_end - b_start <= b_high and c_end - c_start >= c_low:
            start = _jwt_start(text, a_start, a_end)
            if start is not None:
                spans.append((start, min(c_end, c_start + c_high)))
                index += 3
                continue
        index += 1
    return spans


_URL_CREDENTIALS_RE: Final = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,20}://)([^/\s:@]{1,200}):([^/\s@]{1,200})@")

# ``key = value`` assignments whose key mentions a secret. fe448be masked them with one
# case-insensitive regex (kept as the oracle in tests/BM-00/test_redaction.py), which backtracks
# from every word boundary and is too slow on hostile input. The scanners below compute from
# keyword occurrences and character runs instead: _assignment_spans exactly what that regex
# replaced, assignment_value_spans every keyword occurrence's value, overlapping ones included.
# A lookahead finds every keyword start, so "secretoken" yields both "secret" and "token".
_SECRET_KEYWORD_START_RE: Final = re.compile(
    r"(?i)(?=(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret))"
)
# Separator and optional quote of the reference regex; the value itself is the run of
# characters outside [\s"'&,;] that starts right after them, 4 to 500 characters long. A value
# cannot start with whitespace or a quote, so the greedy separator match is the only candidate.
_ASSIGNMENT_SEPARATOR_RE: Final = re.compile(r"\s{0,8}[:=]\s{0,8}[\"']?")
_VALUE_RUN_RE: Final = re.compile(r"[^\s\"'&,;]+")
MIN_ASSIGNMENT_VALUE: Final = 4
MAX_ASSIGNMENT_VALUE: Final = 500
# The ASCII key characters plus the four letters that match them under re.IGNORECASE
# (dotted and dotless I, long s, Kelvin sign), so the scan equals the case-insensitive regex.
_KEY_CHARS: Final = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-\u0130\u0131\u017f\u212a"
)
KEY_AFFIX_LIMIT: Final = 40
_KEY_RUN_RE: Final = re.compile("[" + re.escape("".join(sorted(_KEY_CHARS))) + "]+")
_BOUNDARY_RE: Final = re.compile(r"\b")


def _first_boundary(text: str, low: int, high: int) -> int | None:
    """The first word boundary at a position in ``[low, high]`` (``high < len(text)``), or None.

    The search starts at ``low`` but still reads ``text[low - 1]``. ``endpos`` makes position
    ``high + 1`` look like the end of the text, so a boundary reported there is ignored.
    """
    match = _BOUNDARY_RE.search(text, low, high + 1)
    return match.start() if match is not None and match.start() <= high else None


def assignment_value_spans(text: str) -> list[tuple[int, int]]:
    """Spans of every secret-assignment value in ``text``, in the coordinates of ``text``.

    Guarantee: every value that the pre-R-5 assignment regex (applied with ``re.sub``) would mask
    is covered. Each regex match is one keyword occurrence whose key run (at most 40 key
    characters on either side, starting at a word boundary) ends right before the separator,
    and every such occurrence is evaluated here independently on the original text. The result
    can be larger than the regex's: occurrences the regex skipped because they lay inside an
    earlier match (including a value already starting with ``[REDACTED``) are included. Spans may
    overlap; :func:`_assignment_spans` gives the regex's exact result.

    Cost: three linear scans (overlapping keyword starts, key-character runs, value-character
    runs), then per keyword occurrence two bisections, one anchored separator match of at most
    18 characters (8 spaces, ``:`` or ``=``, 8 spaces, a quote) and one word-boundary search over
    at most 41 positions: O(n log n) overall, with no per-occurrence re-scan of the value.
    """
    key_runs = [(m.start(), m.end()) for m in _KEY_RUN_RE.finditer(text)]
    key_starts = [start for start, _ in key_runs]
    value_runs = [(m.start(), m.end()) for m in _VALUE_RUN_RE.finditer(text)]
    value_starts = [start for start, _ in value_runs]
    spans: list[tuple[int, int]] = []
    for keyword in _SECRET_KEYWORD_START_RE.finditer(text):
        start, end = keyword.start(1), keyword.end(1)
        index = bisect.bisect_right(key_starts, start) - 1
        if index < 0:
            continue
        run_start, run_end = key_runs[index]
        if not run_start <= start < end <= run_end or run_end - end > KEY_AFFIX_LIMIT:
            continue
        separator = _ASSIGNMENT_SEPARATOR_RE.match(text, run_end)
        if separator is None:
            continue
        value_start = separator.end()
        value_index = bisect.bisect_right(value_starts, value_start) - 1
        if value_index < 0 or value_runs[value_index][1] <= value_start:
            continue
        value_end = min(value_runs[value_index][1], value_start + MAX_ASSIGNMENT_VALUE)
        if value_end - value_start < MIN_ASSIGNMENT_VALUE or text.startswith("[REDACTED", value_start):
            continue
        if _first_boundary(text, max(run_start, start - KEY_AFFIX_LIMIT), start) is not None:
            spans.append((value_start, value_end))
    return spans


def _assignment_union_spans(text: str) -> list[_Span]:
    return _merge(assignment_value_spans(text))


def _assignment_value(text: str, key_end: int) -> _Span | None:
    """The value the reference regex takes after a key run ending at ``key_end``, or None.

    Reads at most 18 separator characters and 500 value characters.
    """
    separator = _ASSIGNMENT_SEPARATOR_RE.match(text, key_end)
    if separator is None:
        return None
    start = separator.end()
    value = _VALUE_RUN_RE.match(text, start, start + MAX_ASSIGNMENT_VALUE)
    if value is None or value.end() - start < MIN_ASSIGNMENT_VALUE:
        return None
    return start, value.end()


def _run_match_start(text: str, keywords: list[_Span], low: int, run_end: int) -> int | None:
    """The leftmost start ``p >= low`` of a reference-regex match in one key run, or None.

    ``p`` must be a word boundary at most 40 characters before a keyword of the run that ends at
    most 40 characters before ``run_end``. Taking the keywords in order, the first one with a
    boundary in its window gives the leftmost ``p``: a later keyword's window starts no earlier.
    """
    for start, end in keywords:
        if run_end - end <= KEY_AFFIX_LIMIT:
            boundary = _first_boundary(text, max(low, start - KEY_AFFIX_LIMIT), start)
            if boundary is not None:
                return boundary
    return None


def _assignment_spans(text: str) -> list[_Span]:
    """The values fe448be's assignment regex replaced with ``re.sub``, in O(n log n).

    The regex matches at a word boundary ``p`` when the key run holding ``p`` contains a keyword
    starting at most 40 characters after ``p`` and ending at most 40 before the run's end, and
    the separator and a 4-500 character value follow the run (a key ends only where its run
    ends, because separator characters are not key characters). Every start in one run shares
    the run's end, separator and value, so each run gives at most one match, at its leftmost
    start that ``re.sub`` reaches (not inside the previous match). A value starting with
    ``[REDACTED`` is left in place but still consumed, as fe448be's replacement did.
    """
    keywords = [m.span(1) for m in _SECRET_KEYWORD_START_RE.finditer(text)]
    if not keywords:
        return []
    keyword_starts = [start for start, _ in keywords]
    key_runs = [m.span() for m in _KEY_RUN_RE.finditer(text)]
    run_starts = [start for start, _ in key_runs]
    spans: list[_Span] = []
    pos = index = 0
    while index < len(keywords):
        run_start, run_end = key_runs[bisect.bisect_right(run_starts, keywords[index][0]) - 1]
        stop = bisect.bisect_left(keyword_starts, run_end, index)
        low = max(run_start, pos)
        first = bisect.bisect_left(keyword_starts, low, index, stop)
        value = None
        if first < stop and _run_match_start(text, keywords[first:stop], low, run_end) is not None:
            value = _assignment_value(text, run_end)
        if value is not None:
            pos = value[1]
            if not text.startswith("[REDACTED", *value):
                spans.append(value)
        index = stop
    return spans


_BEARER_RE: Final = re.compile(r"(?i)\b(bearer|token)(\s+)([A-Za-z0-9._~+/=-]{16,2000})")
# The same pattern tried at every position, so overlapping occurrences are all found.
_EVERY_BEARER_RE: Final = re.compile(r"(?i)(?=\b(bearer|token)(\s+)([A-Za-z0-9._~+/=-]{16,2000}))")

# Quoted key/value pairs in free text (OCR-5 a). A key is one run of key characters of at most
# MAX_QUOTED_KEY characters for which is_secret_key holds, written as
#   "key" or 'key'   then a separator, then a quoted value or a plain value;
#   \"key\"          (inside an escaped JSON string), then a separator and a value;
#   key              (unquoted), then a separator and a quoted value only (an unquoted value
#                    after an unquoted key is the assignment scanner's, unchanged).
# The separator is up to 8 whitespace characters, ":", "=" or "=>" (Perl, PHP, Ruby), and up to 8
# more; the KEY: value / KEY=value assignment scanner is unchanged and knows no "=>". Only the value is
# masked: a quoted value up to its closing quote, the end of its line or MAX_QUOTED_VALUE
# characters, whichever comes first; a plain value as the assignment scanner reads one (4-500
# characters outside [\s"'&,;]). Every lookup uses positions computed once per text, so the cost
# is O(n log n) with no re-scan from each candidate.
MAX_QUOTED_KEY: Final = 128
MAX_QUOTED_VALUE: Final = 4096
_QUOTE_CHARS: Final = ('"', "'")  # a tuple, so the empty string is not a quote
_QUOTE_RE: Final = re.compile(r"[\"']")
_NEWLINE_RE: Final = re.compile(r"\n")
_PAIR_SEPARATOR_RE: Final = re.compile(r"\s{0,8}(?:=>|[:=])\s{0,8}")


@dataclass(frozen=True, slots=True)
class _QuoteIndex:
    """Sorted positions of each quote character and of every line end in one text."""

    quotes: dict[str, list[int]]
    newlines: list[int]

    @classmethod
    def of(cls, text: str) -> _QuoteIndex:
        quotes: dict[str, list[int]] = {quote: [] for quote in _QUOTE_CHARS}
        for match in _QUOTE_RE.finditer(text):
            quotes[match.group()].append(match.start())
        return cls(quotes, [match.start() for match in _NEWLINE_RE.finditer(text)])


def _escaped(text: str, at: int, low: int) -> bool:
    """True when an odd number of backslashes (at or after ``low``) directly precede ``at``."""
    count = 0
    while at - count - 1 >= low and text[at - count - 1] == "\\":
        count += 1
    return count % 2 == 1


def _quoted_value(text: str, index: _QuoteIndex, opening: int, *, in_escaped_string: bool) -> _Span | None:
    """The content of the quoted value whose quote is at ``opening``, or None if it is empty.

    The content ends at the first closing quote, at the end of the line, or after
    ``MAX_QUOTED_VALUE`` characters, whichever comes first, so an unterminated value is masked to
    there. A quote preceded by an odd number of backslashes, or a doubled ``''`` inside single
    quotes (YAML), does not close the value. Inside an escaped JSON string (``\\"value\\"``) the
    first quote closes it and its backslash is left in place.
    """
    quote, start = text[opening], opening + 1
    stop = min(len(text), start + MAX_QUOTED_VALUE)
    line = bisect.bisect_left(index.newlines, start)
    if line < len(index.newlines):
        stop = min(stop, index.newlines[line])
    positions = index.quotes[quote]
    at, end = bisect.bisect_left(positions, start), stop
    while at < len(positions) and positions[at] < stop:
        close = positions[at]
        if in_escaped_string:
            end = close - 1 if close > start and text[close - 1] == "\\" else close
            break
        if quote == "'" and close + 1 < stop and text[close + 1] == "'":
            at += 2
        elif _escaped(text, close, start):
            at += 1
        else:
            end = close
            break
    if end <= start or text.startswith("[REDACTED", start):
        return None
    return start, end


def _pair_value(text: str, index: _QuoteIndex, key_start: int, key_end: int) -> _Span | None:
    """The value of the quoted pair whose key run is ``text[key_start:key_end]``, or None."""
    if key_end - key_start > MAX_QUOTED_KEY:
        return None
    before = text[key_start - 1] if key_start else ""
    if before in _QUOTE_CHARS and text.startswith(before, key_end):
        after, quoted_key = key_end + 1, True
    elif (
        before in _QUOTE_CHARS
        and key_start >= 2
        and text[key_start - 2] == "\\"
        and text.startswith("\\" + before, key_end)
    ):
        after, quoted_key = key_end + 2, True
    else:
        after, quoted_key = key_end, False
    separator = _PAIR_SEPARATOR_RE.match(text, after)
    if separator is None:
        return None
    value_at = separator.end()
    if text.startswith("\\", value_at) and text[value_at + 1 : value_at + 2] in _QUOTE_CHARS:
        form = "escaped"
    elif text[value_at : value_at + 1] in _QUOTE_CHARS:
        form = "quoted"
    elif quoted_key:
        form = "plain"
    else:
        return None
    if not is_secret_key(text[key_start:key_end]):
        return None
    if form == "plain":
        # Read the value where this separator ends (it may be "=>"), by the assignment rule.
        value = _VALUE_RUN_RE.match(text, value_at, value_at + MAX_ASSIGNMENT_VALUE)
        if value is None or value.end() - value_at < MIN_ASSIGNMENT_VALUE or text.startswith("[REDACTED", value_at):
            return None
        return value_at, value.end()
    opening = value_at + 1 if form == "escaped" else value_at
    return _quoted_value(text, index, opening, in_escaped_string=form == "escaped")


def _quoted_pair_spans(text: str) -> list[_Span]:
    """Values of quoted key/value pairs whose key is a secret key (see the comment above).

    One pass over the key-character runs; per run, constant-size checks, one separator match of
    at most 17 characters, one ``SECRET_KEY_RE`` search over at most 128 characters and
    bisections into the quote and line-end positions: O(n log n) overall.
    """
    if '"' not in text and "'" not in text:
        return []
    index = _QuoteIndex.of(text)
    spans: list[_Span] = []
    for run in _KEY_RUN_RE.finditer(text):
        value = _pair_value(text, index, run.start(), run.end())
        if value is not None:
            spans.append(value)
    return spans


_KINDS: Final = (
    "private_key_block",
    *(name for name, _ in CREDENTIAL_PATTERNS),
    "jwt",
    "url_credentials",
    "assignment",
    "quoted_assignment",
    "bearer",
)


def _step(stage: _Stage, kind: str, spans: list[_Span], covers: list[_Span], kinds: set[str]) -> _Stage:
    stage, replaced = _replace(stage, spans)
    covers += replaced
    if replaced:
        kinds.add(kind)
    return stage


def _pipeline(
    work: str, private_keys: _SpanFinder, jwts: _SpanFinder, assignments: _SpanFinder
) -> tuple[list[_Span], set[str], _Stage]:
    """Run the masking stages in fe448be's order, each on the previous stage's output.

    Returns the input intervals replaced, the kinds that matched, and the text the assignment
    stage saw.
    """
    covers: list[_Span] = []
    kinds: set[str] = set()
    stage = _step(_Stage.of(work), "private_key_block", private_keys(work), covers, kinds)
    for name, pattern in CREDENTIAL_PATTERNS:
        stage = _step(stage, name, [m.span() for m in pattern.finditer(stage.text)], covers, kinds)
    stage = _step(stage, "jwt", jwts(stage.text), covers, kinds)
    url = [m.span(3) for m in _URL_CREDENTIALS_RE.finditer(stage.text)]
    before_assignments = stage = _step(stage, "url_credentials", url, covers, kinds)
    stage = _step(stage, "assignment", assignments(stage.text), covers, kinds)
    _step(stage, "bearer", [m.span(3) for m in _BEARER_RE.finditer(stage.text)], covers, kinds)
    return covers, kinds, before_assignments


def _reference_pipeline(work: str) -> tuple[list[_Span], set[str]]:
    """What fe448be's ``mask_credentials`` replaced, exactly, as input intervals and kinds.

    Same stages, order and texts as fe448be; its three backtracking regexes are replaced by the
    exact linear equivalents :func:`_private_key_block_spans`, :func:`_jwt_spans` and
    :func:`_assignment_spans`.
    """
    covers, kinds, _ = _pipeline(work, _private_key_block_spans, _jwt_spans, _assignment_spans)
    return covers, kinds


def _extended_pipeline(work: str) -> tuple[list[_Span], set[str]]:
    """What 1e319c6's ``mask_credentials`` replaced, plus every bearer credential (R-22).

    The 1e319c6 stages: unterminated private-key windows (R-5) and overlapping assignment values
    (R-16). Then every ``bearer``/``token`` occurrence of the text the assignment stage saw, so a
    bearer word that is itself an assignment value (``access_token: Bearer <tok>``) or that an
    assignment value covers still has its credential masked.
    """
    covers, kinds, before = _pipeline(work, _private_key_window_spans, _jwt_run_spans, _assignment_union_spans)
    found = [m.span(3) for m in _EVERY_BEARER_RE.finditer(before.text)]
    covers += [_origin(before, start, end) for start, end in found]
    if found:
        kinds.add("bearer")
    return covers, kinds


def _credential_regions(work: str) -> tuple[list[_Span], tuple[str, ...]]:
    """The merged input intervals :func:`mask_credentials` replaces, and the kinds that matched.

    The two pipelines and the quoted-pair scanner run independently on the same input and their
    results are united once, so one finder's extra masking never hides text from another's later
    stages (R-21), and the quoted pairs (OCR-5) only add masked characters.
    """
    reference, reference_kinds = _reference_pipeline(work)
    extended, extended_kinds = _extended_pipeline(work)
    quoted = _quoted_pair_spans(work)
    matched = reference_kinds | extended_kinds | ({"quoted_assignment"} if quoted else set())
    return _merge(reference + extended + quoted), tuple(kind for kind in _KINDS if kind in matched)


@dataclass(frozen=True, slots=True)
class RedactionResult:
    """Redacted text plus how many substitutions of which kinds were made."""

    text: str
    count: int
    kinds: tuple[str, ...]
    truncated: bool = False


def _bounded(text: str) -> tuple[str, bool]:
    if len(text) <= MAX_TEXT_CHARS:
        return text, False
    return text[:MAX_TEXT_CHARS] + TRUNCATED, True


def mask_credentials(text: str) -> RedactionResult:
    """Replace credential-looking substrings with ``[REDACTED]``.

    Keys in ``key=value`` assignments, ``Bearer`` prefixes and URL user names are kept so the
    context stays readable; only the secret part is replaced. Overlapping or touching matches
    become one marker; ``count`` is the number of markers inserted and ``kinds`` names the
    detectors that matched.

    Guarantee: the replaced characters are the union of
    (1) exactly the characters fe448be's ``mask_credentials`` (the pre-R-5 regex pipeline)
    replaced, so no character it masked is ever visible (R-21);
    (2) the characters 1e319c6's ``mask_credentials`` replaced: an unterminated private-key header
    masks its 20,000-character window (R-5), and assignment values whose keyword lies inside an
    earlier match are masked (R-16);
    (3) the token after every ``bearer``/``token`` word followed by whitespace and 16-2000 token
    characters, found in the text before assignment masking, including where that word is itself
    an assignment value such as ``access_token: Bearer <tok>`` (R-22);
    (4) the value of every quoted key/value pair whose key is a secret key (``is_secret_key``:
    ``SECRET_KEY_RE`` minus ``SECRET_KEY_EXEMPTIONS``): ``"KEY": "value"``, ``'key': 'value'``,
    ``"key" = "value"``, ``"key" => "value"``, ``"key": value``, ``key: 'a quoted value'`` and
    ``\\"key\\": \\"value\\"``
    inside an escaped JSON string (OCR-5; the scope and bounds are in the comment above
    ``MAX_QUOTED_KEY``).
    Inputs longer than ``MAX_TEXT_CHARS`` are cut to that length plus ``[TRUNCATED]`` first, and
    the guarantee applies to that text. Cost is O(n log n), with no long re-scan per candidate
    start; on the build machine about 1 MB of each of 35 tested hostile inputs took 0.12-1.42 s
    (measured inputs, not a worst-case bound; docs/modules/BM-00.md has the details).
    """
    work, truncated = _bounded(text)
    regions, kinds = _credential_regions(work)
    parts: list[str] = []
    cursor = 0
    for start, end in regions:
        parts += (work[cursor:start], REDACTED)
        cursor = end
    parts.append(work[cursor:])
    return RedactionResult("".join(parts), len(regions), kinds, truncated)


def hidden_marker(material: str | bytes) -> str:
    """``[REDACTED sha256:<hex>]`` for a piece of hidden material."""
    data = material.encode("utf-8") if isinstance(material, str) else material
    return f"[REDACTED {digest_bytes(data)}]"


def substitute_hidden(text: str, hidden: Iterable[str]) -> RedactionResult:
    """Replace every occurrence of hidden material with its digest marker.

    Materials shorter than ``MIN_HIDDEN_CHARS`` are ignored (too likely to match ordinary
    text); longer ones are replaced first so overlapping materials redact completely.
    """
    work, truncated = _bounded(text)
    materials = sorted({m for m in hidden if len(m) >= MIN_HIDDEN_CHARS}, key=len, reverse=True)
    count = 0
    for material in materials:
        occurrences = work.count(material)
        if occurrences:
            work = work.replace(material, hidden_marker(material))
            count += occurrences
    return RedactionResult(work, count, ("hidden_material",) if count else (), truncated)


def redact_text(text: str, hidden: Iterable[str] = ()) -> RedactionResult:
    """Hidden-material substitution followed by credential masking."""
    first = substitute_hidden(text, hidden)
    second = mask_credentials(first.text)
    return RedactionResult(
        second.text,
        first.count + second.count,
        tuple(dict.fromkeys(first.kinds + second.kinds)),
        first.truncated or second.truncated,
    )


def redact_mapping(
    data: Mapping[str, Any], hidden: Sequence[str] = (), *, path: str = ""
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Redact nested JSON-like data; return the copy and the redacted field paths.

    Values under secret-looking keys (``password``, ``token``, ``api_key``, ...) become
    ``[REDACTED]`` entirely; other strings are passed through :func:`redact_text`. Raises
    ``ValueError`` for nesting deeper than ``MAX_DEPTH``.
    """
    redacted: list[str] = []

    def walk(value: Any, where: str, depth: int) -> Any:
        if depth > MAX_DEPTH:
            raise ValueError("redaction: nesting too deep")
        if isinstance(value, Mapping):
            out: dict[str, Any] = {}
            for key, item in value.items():
                sub = f"{where}.{key}" if where else str(key)
                if isinstance(key, str) and SECRET_KEY_RE.search(key) and item not in (None, "", REDACTED):
                    out[key] = REDACTED
                    redacted.append(sub)
                else:
                    out[key] = walk(item, sub, depth + 1)
            return out
        if isinstance(value, (list, tuple)):
            return [walk(item, f"{where}[{i}]", depth + 1) for i, item in enumerate(value)]
        if isinstance(value, str):
            result = redact_text(value, hidden)
            if result.count:
                redacted.append(where)
            return result.text
        return value

    copy = walk(dict(data), path, 0)
    return copy, tuple(dict.fromkeys(redacted))


@dataclass(frozen=True, slots=True)
class InlineOrDigest:
    """Recipe content: ``inline`` text when it may be shown, always the ``digest`` of the original."""

    inline: str | None
    digest: str
    reason: str


def inline_or_digest(
    content: bytes, policy: RedactionPolicy = RedactionPolicy.DEFAULT, hidden: Iterable[str] = ()
) -> InlineOrDigest:
    """Decide whether content may travel inline in a witness or only by digest.

    ``strict`` never inlines. ``default`` inlines UTF-8 text that, after redaction, contains no
    hidden material and fits in ``MAX_INLINE_BYTES``.
    """
    full = digest_bytes(content)
    if policy is RedactionPolicy.STRICT:
        return InlineOrDigest(None, full, "strict policy: content by digest only")
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return InlineOrDigest(None, full, "binary content")
    hidden_result = substitute_hidden(text, hidden)
    if hidden_result.count:
        return InlineOrDigest(None, full, "contains hidden evaluation material")
    masked = mask_credentials(text).text
    if len(masked.encode("utf-8")) > MAX_INLINE_BYTES:
        return InlineOrDigest(None, full, "larger than 4 KiB after redaction")
    return InlineOrDigest(masked, full, "inline")


__all__ = [
    "CREDENTIAL_PATTERNS",
    "MAX_INLINE_BYTES",
    "REDACTED",
    "SECRET_KEY_EXEMPTIONS",
    "SECRET_KEY_RE",
    "InlineOrDigest",
    "RedactionResult",
    "assignment_value_spans",
    "hidden_marker",
    "inline_or_digest",
    "is_secret_key",
    "mask_credentials",
    "redact_mapping",
    "redact_text",
    "substitute_hidden",
]
