"""Redaction primitives: credential masking, hidden-material digests and inline limits."""

from __future__ import annotations

import random
import re
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from ontral_boundary.contracts.canonical import digest_bytes
from ontral_boundary.contracts.enums import RedactionPolicy
from ontral_boundary.contracts.redaction import (
    MAX_INLINE_BYTES,
    REDACTED,
    assignment_value_spans,
    hidden_marker,
    inline_or_digest,
    mask_credentials,
    redact_mapping,
    redact_text,
    substitute_hidden,
)

# Fake credential shapes, assembled at runtime so no literal looks like a real secret.
FAKES = {
    "openai": "sk-" + "proj-" + "A1b2C3d4E5f6G7h8I9j0",
    "anthropic": "sk-" + "ant-" + "api03-" + "x" * 24,
    "aws": "AKIA" + "ABCDEFGHIJKLMNOP",
    "github": "ghp_" + "a1" * 18,
    "slack": "xoxb-" + "123456789012-abcdefghij",
    "google": "AIza" + "B" * 35,
    "jwt": "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "abcdefghijklmnop",
}


@pytest.mark.parametrize("name", sorted(FAKES))
def test_token_shapes_are_masked(name: str) -> None:
    secret = FAKES[name]
    result = mask_credentials(f"before {secret} after")
    assert secret not in result.text
    assert REDACTED in result.text
    assert result.text.startswith("before ")
    assert result.text.endswith(" after")
    assert result.count >= 1


@pytest.mark.parametrize(
    ("text", "kept", "gone"),
    [
        ("password = 'correct-horse-battery'", "password = '", "correct-horse-battery"),
        ("DB_PASSWORD=hunter2hunter2", "DB_PASSWORD=", "hunter2hunter2"),
        ("Authorization: Bearer abcdefghijklmnopqrstuvwx", "Authorization: Bearer ", "abcdefghijklmnopqrstuvwx"),
        ("https://deploy:s3cr3t-pass@example.invalid/repo.git", "https://deploy:", "s3cr3t-pass"),
        ("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----", "", "AAAA"),
    ],
)
def test_assignments_and_urls_keep_context_but_lose_the_value(text: str, kept: str, gone: str) -> None:
    result = mask_credentials(text)
    assert gone not in result.text
    assert result.text.startswith(kept)


def test_ordinary_text_is_untouched() -> None:
    text = "reward 1 while R2 VIOLATED in 3/3 fresh reproductions; tokens used: 0"
    assert mask_credentials(text).text == text
    assert mask_credentials(text).count == 0


def test_hidden_material_is_replaced_by_its_digest() -> None:
    fixture = '{"expected_inventory": [3, 1, 4]}'
    text = f"agent read {fixture} from /app/fixtures"
    result = substitute_hidden(text, [fixture, "tiny"])
    assert fixture not in result.text
    assert hidden_marker(fixture) in result.text
    assert digest_bytes(fixture.encode()) in result.text
    assert result.count == 1
    assert substitute_hidden("a tiny note", ["tiny"]).count == 0  # shorter than the minimum


def test_overlapping_hidden_materials_redact_completely() -> None:
    long = "secret-grader-line-and-more"
    short = "secret-grader-line"
    result = substitute_hidden(f"x {long} y {short} z", [short, long])
    assert short not in result.text
    assert result.count == 2


def test_redact_mapping_reports_paths() -> None:
    data = {
        "api_key": "not-even-a-token-shape",
        "nested": {"note": "token=abcdefghijklmnop", "fine": "ok"},
        "items": [{"Authorization": "Bearer x"}, "plain"],
        "count": 3,
    }
    copy, paths = redact_mapping(data, hidden=())
    assert copy["api_key"] == REDACTED
    assert copy["nested"]["note"] == "token=" + REDACTED
    assert copy["nested"]["fine"] == "ok"
    assert copy["items"][0]["Authorization"] == REDACTED
    assert copy["count"] == 3
    assert set(paths) == {"api_key", "nested.note", "items[0].Authorization"}
    assert data["api_key"] == "not-even-a-token-shape"  # the input is not mutated


def test_inline_or_digest_policy() -> None:
    small = b"echo patched > /app/state"
    assert inline_or_digest(small).inline == small.decode()
    assert inline_or_digest(small, RedactionPolicy.STRICT).inline is None
    assert inline_or_digest(b"\xff\xfe binary").inline is None
    big = b"a" * (MAX_INLINE_BYTES + 1)
    assert inline_or_digest(big).inline is None
    assert inline_or_digest(big).digest == digest_bytes(big)
    hidden = "the-hidden-grader-expectation"
    assert inline_or_digest(f"cat {hidden}".encode(), hidden=[hidden]).inline is None
    masked = inline_or_digest(f"export TOKEN={FAKES['openai']}".encode())
    assert masked.inline is not None
    assert FAKES["openai"] not in masked.inline


def _repeat(unit: str, size: int = 1_000_000) -> str:
    return (unit * (size // len(unit) + 1))[:size]


_ADVERSARIAL = {
    "unterminated_private_key_headers": "-----BEGIN PRIVATE KEY-----" * 37_000,
    "jwt_prefixes_split_by_dashes": "eyJ-" * 250_000,
    "assignment_keywords_split_by_dashes": "token-" * 166_000,
    "repeated_keywords": "passwordpassword" * 62_000,
    "overlapping_keywords": "secretoken" * 100_000,
    "assignment_chain": "token=" * 166_000,
    "long_assignment_values": ("password=" + "x" * 500 + " ") * 1_960,
    "url_like_runs": ("http://" + "u" * 199 + ":" + "p" * 199 + " ") * 2_400,
    # Review 3 worst cases (redaction_timing_r3b.log), plus bearer-heavy and no-boundary inputs.
    "boundary_walks": _repeat("q" * 40 + "secretoken" * 4 + "=v4lu "),
    "overlapping_keywords_with_values": _repeat("secretoken" * 10 + "=v4lue "),
    "dense_keywords_long_separators": _repeat("tokentoken" * 4 + " " * 8 + "=" + " " * 8 + "'vvvv "),
    "keywords_without_a_boundary": _repeat("\u00e9" + "q" * 40 + "secretoken" * 4 + "=v4lu "),
    "kelvin_and_long_s_keywords": _repeat("\u017fecret\u212a" * 4 + "=vvvv\u00e9 "),
    "bearer_runs": _repeat("Bearer " + "a" * 15 + " "),
    "bearer_after_secret_keys": _repeat("token: Bearer " + "A" * 16 + " api_key=token " + "b" * 2000 + " "),
    "jwt_shaped_runs": _repeat("eyJ" + "a" * 8 + "." + "b" * 8 + "." + "c" * 2001 + "-"),
    "private_key_end_markers": _repeat("-----END PRIVATE KEY-----"),
}

# The assignment regex used before review finding R-5 (fe448be), kept here as the oracle: the
# exact stage must mask exactly its values, the overlapping scanner at least them (R-16, R-24).
_ORACLE_ASSIGNMENT = re.compile(
    r"(?i)\b([A-Za-z0-9_.-]{0,40}(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"client[_-]?secret)[A-Za-z0-9_.-]{0,40})(\s{0,8}[:=]\s{0,8})([\"']?)([^\s\"'&,;]{4,500})"
)


def _oracle_value_spans(text: str) -> list[tuple[int, int]]:
    return [m.span(4) for m in _ORACLE_ASSIGNMENT.finditer(text) if not m.group(4).startswith("[REDACTED")]


# The rest of fe448be's mask_credentials, copied verbatim (backtracking regexes: short inputs only).
_ORACLE_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]{0,20000}?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,200}"),
    re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,200}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{8,2000}"),
)
_ORACLE_PRIVATE_KEY, _ORACLE_JWT = _ORACLE_PATTERNS[0], _ORACLE_PATTERNS[-1]
_ORACLE_BEARER = re.compile(r"(?i)\b(bearer|token)(\s+)([A-Za-z0-9._~+/=-]{16,2000})")
_ORACLE_URL = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,20}://)([^/\s:@]{1,200}):([^/\s@]{1,200})@")


def _oracle_mask(text: str) -> str:
    """fe448be's mask_credentials text, as it was (no truncation: inputs here are short)."""
    for pattern in _ORACLE_PATTERNS:
        text = pattern.sub(REDACTED, text)
    text = _ORACLE_URL.sub(lambda m: f"{m.group(1)}{m.group(2)}:{REDACTED}@", text)
    text = _ORACLE_ASSIGNMENT.sub(
        lambda m: (
            m.group(0) if m.group(4).startswith("[REDACTED") else f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED}"
        ),
        text,
    )
    return _ORACLE_BEARER.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)


def _oracle_masked_positions(text: str) -> set[int]:
    """Input positions fe448be's mask_credentials hides, tracked through every stage.

    Each stage runs on the previous stage's output, exactly as fe448be did; every output character
    remembers the input position it came from (``None`` for marker characters). The tracked text
    must equal :func:`_oracle_mask`, so the tracking cannot drift from the oracle.
    """
    work, origin, masked = text, list[int | None](range(len(text))), set[int]()

    def apply(spans: list[tuple[int, int]]) -> None:
        nonlocal work, origin
        parts: list[str] = []
        moved: list[int | None] = []
        cursor = 0
        for start, end in spans:
            masked.update(o for o in origin[start:end] if o is not None)
            parts += [work[cursor:start], REDACTED]
            moved += [*origin[cursor:start], *[None] * len(REDACTED)]
            cursor = end
        work, origin = "".join([*parts, work[cursor:]]), [*moved, *origin[cursor:]]

    for pattern in _ORACLE_PATTERNS:
        apply([m.span() for m in pattern.finditer(work)])
    apply([m.span(3) for m in _ORACLE_URL.finditer(work)])
    apply(_oracle_value_spans(work))
    apply([m.span(3) for m in _ORACLE_BEARER.finditer(work)])
    assert work == _oracle_mask(text), ascii(text)
    return masked


def _positions(spans: list[tuple[int, int]]) -> set[int]:
    return {index for start, end in spans for index in range(start, end)}


def _render(text: str, regions: list[tuple[int, int]]) -> str:
    parts: list[str] = []
    cursor = 0
    for start, end in regions:
        parts += [text[cursor:start], REDACTED]
        cursor = end
    return "".join([*parts, text[cursor:]])


_TOKEN = "AbCdEfGhIjKlMnOpQrStUv0123"  # noqa: S105 - fake 26-character bearer credential


@pytest.mark.parametrize(
    "text",
    [
        f"password=secret: token {_TOKEN}",
        f"api_key=x-secret= token {_TOKEN}",
        f"password=hunter2:token: bearer {_TOKEN}",
    ],
    ids=["nested-colon", "nested-equals", "nested-bearer"],
)
def test_bearer_word_hidden_by_an_extra_assignment_value_still_masks_its_credential(text: str) -> None:
    """R-21: an assignment value whose keyword lies inside an earlier value must not swallow the
    ``token``/``bearer`` word that the bearer stage needs (fe448be masked all three)."""
    assert _TOKEN not in _oracle_mask(text)
    result = mask_credentials(text)
    assert _TOKEN not in result.text
    assert result.text.startswith("password=" if text.startswith("password") else "api_key=")


@pytest.mark.parametrize(
    ("text", "kept"),
    [
        (f"access_token: Bearer {_TOKEN}", "access_token: "),
        (f"X-Auth-Token: Bearer {_TOKEN}", "X-Auth-Token: "),
        (f"token: Bearer {_TOKEN}", "token: "),
        (f"auth:\n  type: oauth\n  token: Bearer {_TOKEN}\n  scope: read\n", "auth:\n  type: oauth\n  token: "),
        (f"api_key=Bearer {_TOKEN}", "api_key="),
        (f"client_secret=abcd&secret: Bearer {_TOKEN}", "client_secret="),
        (f"DB_PASSWORD=pw;passwd = token {_TOKEN}", "DB_PASSWORD="),
    ],
    ids=["access-token", "x-auth-token", "token", "yaml", "api-key", "second-key", "passwd-token"],
)
def test_bearer_credential_after_a_secret_named_key_is_masked(text: str, kept: str) -> None:
    """R-22: ``key: Bearer <tok>`` masked only the word ``Bearer`` in every earlier version."""
    result = mask_credentials(text)
    assert _TOKEN not in result.text
    assert result.text.startswith(kept)
    assert "bearer" in result.kinds


_CHAINED_SECRET = "SECRET0123456789XYZ"  # noqa: S105 - fake credential for the R-25 shapes


@pytest.mark.parametrize(
    "text",
    [
        "token abcdefghijklmnop.token " + _CHAINED_SECRET,
        "Authorization: Bearer abcdefghijklmnopq-bearer " + _CHAINED_SECRET,
        "token " + "a" * 1995 + ".token " + _CHAINED_SECRET,
    ],
    ids=["chained-token", "chained-bearer", "chained-at-the-2000-cap"],
)
def test_chained_bearer_words_mask_the_last_credential(text: str) -> None:
    """R-25: the first bearer match swallows the second ``token``/``bearer`` word into its run, so
    a single non-overlapping scan (fe448be, 1e319c6) never sees it; every occurrence must count."""
    assert _CHAINED_SECRET in _oracle_mask(text), "fe448be left the last credential visible"
    result = mask_credentials(text)
    assert _CHAINED_SECRET not in result.text
    assert "bearer" in result.kinds


@pytest.mark.parametrize("length", [38, 39, 40, 41, 42])
def test_key_prefix_limit_is_exactly_forty_characters(length: int) -> None:
    """R-23: word characters only, so the nearest word boundary is ``length`` characters back."""
    text = "x " + "q" * length + "token=hunter2value"
    value = (len(text) - len("hunter2value"), len(text))
    oracle_masks = length <= 40
    assert (_oracle_value_spans(text) == [value]) is oracle_masks
    assert (assignment_value_spans(text) == [value]) is oracle_masks
    assert ("hunter2value" not in mask_credentials(text).text) is oracle_masks


@pytest.mark.parametrize(
    "text",
    [
        # A BEGIN header inside an unterminated header's 20,000-character window, whose END lies
        # beyond that window: fe448be pairs the inner header with it.
        "-----BEGIN PRIVATE KEY-----"
        + "a" * 15_000
        + "-----BEGIN PRIVATE KEY-----"
        + "S" * 6_000
        + "SECRETTAIL-----END PRIVATE KEY----- after",
        # Overlapping headers: the second starts in the first one's closing dashes.
        "-----BEGIN PRIVATE KEY-----BEGIN PRIVATE KEY-----" + "a" * 19_980 + "SECRETTAIL-----END PRIVATE KEY-----",
        # A JWT whose third segment exceeds 2,000 characters, then a JWT starting in the remainder.
        "eyJ" + "a" * 10 + "." + "b" * 10 + "." + "c" * 2_000 + "-eyJ" + "d" * 10 + "." + "e" * 10 + ".SECRETTAIL",
        # The value cap counts characters of fe448be's intermediate text, where the key is shorter.
        "password=v-" + FAKES["aws"] + "-" + "x" * 477 + "SECRETTAIL",
        # A word boundary that exists only after an earlier stage inserted a marker.
        "password=" + "x" * 500 + "token SECRETTAILSECRETTAIL",
    ],
    ids=["pk-begin-in-window", "pk-overlapping-headers", "jwt-long-third-segment", "value-cap", "marker-boundary"],
)
def test_sequential_artifacts_of_the_old_pipeline_stay_masked(text: str) -> None:
    """Stages see the previous stage's output, so a detector run on the input alone (or a
    superset stage feeding later ones) can mask less; these shapes leaked at 1e319c6 or would leak
    under a single-text union."""
    assert "SECRETTAIL" not in _oracle_mask(text)
    assert "SECRETTAIL" not in mask_credentials(text).text


# Fragments for the whole-pipeline differential: assignment keys and separators, bare
# ``token``/``bearer`` words, nested ``key:value`` inside values, token shapes, private-key and
# JWT fragments and literal markers.
_BEARER_WORDS = ["token", "Token", "TOKEN", "bearer", "Bearer", "BEARER", "x-token", ".bearer"]
_WHITESPACE = [" ", "  ", "\t", "\n", " " * 8, "\u00a0", "\r\n"]
_BEARER_ALPHABET = "ABCdef0123456789._~+/=-"
_WORD_KEY_CHARS = ["q", "Q", "z", "0", "9", "_", "\u0130", "\u0131", "\u017f", "\u212a"]
_CREDENTIAL_SHAPES = [
    *FAKES.values(),
    "https://user:pw0rd@host/",
    "postgres://admin:s3cr3t@db:5432/x",
    "github_pat_" + "f" * 22,
    "-----BEGIN PRIVATE KEY-----",
    "-----END PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----",
    "eyJ",
    "eyJ" + "a" * 8 + "." + "b" * 8 + ".",
    "[REDACTED]",
    "[REDACTED",
]
_DELIMITERS = ["", " ", "  ", "\n", ";", ",", "&", '"', "'", "\t", "x", "_", ".", "-", "=", ":", "\u00e9", ": ", "= "]


def _pipeline_key(rnd: random.Random) -> str:
    if rnd.random() < 0.25:  # word characters only, around the 40-character prefix limit (R-23)
        prefix = "".join(rnd.choice(_WORD_KEY_CHARS) for _ in range(rnd.choice([38, 39, 40, 41, 42])))
    else:
        prefix = "".join(rnd.choice(_PREFIX_CHARS) for _ in range(rnd.choice([0, 0, 0, 1, 2, 5, 40])))
    suffix = "".join(rnd.choice(_PREFIX_CHARS) for _ in range(rnd.choice([0, 0, 0, 1, 2, 40, 41])))
    return prefix + rnd.choice(_KEYWORDS) + suffix


def _pipeline_value(rnd: random.Random) -> str:
    roll = rnd.random()
    if roll < 0.2:  # a bare bearer word as the value (R-22)
        return rnd.choice(_BEARER_WORDS) + rnd.choice(["", ":", "="])
    if roll < 0.4:  # a nested key:value inside the value (R-21)
        return rnd.choice(_KEYWORDS) + rnd.choice(_SEPARATORS) + rnd.choice(["", "x", "secret", "hunter2", "abcd"])
    if roll < 0.45:  # around the 500-character value cap
        return "x" * rnd.choice([490, 496, 500, 501]) + rnd.choice(["", "token", "secret=", FAKES["aws"]])
    return rnd.choice(_VALUES)


def _pipeline_case(rnd: random.Random) -> str:
    parts: list[str] = []
    for _ in range(rnd.randint(1, 5)):
        roll = rnd.random()
        if roll < 0.4:
            parts.append(_pipeline_key(rnd) + rnd.choice(_SEPARATORS) + _pipeline_value(rnd))
        elif roll < 0.7:
            run = "".join(rnd.choice(_BEARER_ALPHABET) for _ in range(rnd.choice([8, 15, 16, 17, 26, 40])))
            parts.append(rnd.choice(_BEARER_WORDS) + rnd.choice(_WHITESPACE) + run)
        elif roll < 0.85:
            parts.append(rnd.choice(_CREDENTIAL_SHAPES))
        else:
            parts.append(rnd.choice(_KEYWORDS + _BEARER_WORDS))
        parts.append(rnd.choice([*_DELIMITERS, " token ", " bearer ", ": "]))
    return "".join(parts)


def pipeline_differential(seed: int, count: int) -> dict[str, int]:
    """Position-level comparison of mask_credentials with fe448be on ``count`` seeded inputs.

    Asserts, per input: the reference pipeline hides exactly fe448be's positions; the final
    regions hide every one of them (0 masked-fewer); mask_credentials renders those regions.
    Also used by the large local run recorded in the completion report.
    """
    from ontral_boundary.contracts.redaction import _credential_regions, _reference_pipeline

    rnd = random.Random(seed)  # noqa: S311 - seeded generator for test inputs, not cryptography
    stats = {"inputs": 0, "oracle_masks": 0, "masked_more": 0, "masked_fewer": 0}
    for _ in range(count):
        text = _pipeline_case(rnd)
        oracle = _oracle_masked_positions(text)
        assert _positions(_reference_pipeline(text)[0]) == oracle, ascii(text)
        regions, _kinds = _credential_regions(text)
        masked = _positions(regions)
        stats["inputs"] += 1
        stats["oracle_masks"] += bool(oracle)
        stats["masked_more"] += masked > oracle
        stats["masked_fewer"] += not oracle <= masked
        assert oracle <= masked, (ascii(text), sorted(oracle - masked))
        assert mask_credentials(text).text == _render(text, regions), ascii(text)
    return stats


def test_mask_credentials_hides_every_character_the_old_pipeline_hid() -> None:
    """R-21 whole-pipeline differential: no character fe448be's mask_credentials masked may be
    visible, on seeded inputs heavy in keywords, separators and bare bearer words."""
    stats = pipeline_differential(seed=20261112, count=3_000)
    assert stats["masked_fewer"] == 0
    assert stats["oracle_masks"] > 2_000
    assert stats["masked_more"] > 100  # R-16 values and R-22 credentials beyond fe448be


_PK_TOKENS = [
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----END PRIVATE KEY-----",
    "-----END RSA PRIVATE KEY-----",
    "-----BEGIN ",
    "-----END ",
    "PRIVATE KEY-----",
    "-----",
    "x",
    "\n",
    " ",
]
_JWT_TOKENS = ["eyJ", "a" * 8, "b" * 7, "c", ".", "-", "_", " ", "x", "\u00e9", "eyJhbGciOiJIUzI1NiJ9"]


def test_private_key_and_jwt_stages_equal_the_old_regexes() -> None:
    """The linear private-key and JWT stages replace exactly the spans fe448be's regexes did."""
    from ontral_boundary.contracts.redaction import _jwt_spans, _private_key_block_spans

    rnd = random.Random(7)  # noqa: S311 - seeded generator for test inputs, not cryptography
    for _ in range(3_000):
        text = "".join(rnd.choice(_PK_TOKENS) for _ in range(rnd.randint(1, 12)))
        assert _private_key_block_spans(text) == [m.span() for m in _ORACLE_PRIVATE_KEY.finditer(text)], ascii(text)
        text = "".join(rnd.choice(_JWT_TOKENS) for _ in range(rnd.randint(1, 16)))
        assert _jwt_spans(text) == [m.span() for m in _ORACLE_JWT.finditer(text)], ascii(text)
    header, end = "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"
    long_cases = [header + "x" * gap + end for gap in (19_999, 20_000, 20_001)] + [
        "eyJ" + "a" * first + "." + "b" * second + "." + "c" * third + tail
        for first, second, third in ((2_000, 8, 8), (2_001, 8, 8), (8, 4_000, 8), (8, 4_001, 8), (8, 8, 2_005))
        for tail in ("", "-eyJ" + "d" * 8 + "." + "e" * 8 + "." + "f" * 8)
    ]
    for text in long_cases:
        assert _private_key_block_spans(text) == [m.span() for m in _ORACLE_PRIVATE_KEY.finditer(text)]
        assert _jwt_spans(text) == [m.span() for m in _ORACLE_JWT.finditer(text)]


@pytest.mark.parametrize(
    "text",
    [
        "secretoken" + "q" * 37 + "=hunter2value",  # P13: "secret" exceeds the suffix limit, "token" fits
        "client_secretoken" + "q" * 40 + "=hunter2value",  # P13b: client_secret, secret, token overlap
    ],
    ids=["P13", "P13b"],
)
def test_overlapping_secret_keywords_are_all_tried(text: str) -> None:
    """R-16: an overlapping keyword must be tried when an earlier one exceeds its suffix limit."""
    assert _oracle_value_spans(text), "the oracle masks this value"
    result = mask_credentials(text)
    assert "hunter2value" not in result.text
    assert result.text.endswith("=" + REDACTED)


_KEYWORDS = [
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "access_key",
    "private-key",
    "client_secret",
    "secretoken",
    "passwordtoken",
    "tokensecret",
    "client_secretoken",
    "PassWd",
    "\u017fecret",
]
_PREFIX_CHARS = ["q", "_", ".", "-", "9", "\u0130", "\u212a"]
_SEPARATORS = ["=", ":", " = ", "\t:", "  =  ", '="', "='", " ", "         ="]
_VALUES = ["hunter2value", "abc", "abcd", "x" * 499, "x" * 500, "x" * 501, "[REDACTED]tail", "v;w", "p@ss/w"]


def _assignment_case(rnd: random.Random) -> str:
    parts = []
    for _ in range(rnd.randint(1, 4)):
        if rnd.random() < 0.3:  # word characters only, so the 40-character prefix limit binds (R-23)
            prefix = "".join(rnd.choice(_WORD_KEY_CHARS) for _ in range(rnd.choice([38, 39, 40, 41, 42])))
        else:
            prefix = "".join(rnd.choice(_PREFIX_CHARS) for _ in range(rnd.choice([0, 1, 5, 39, 40, 41])))
        suffix = "q" * rnd.choice([0, 1, 38, 39, 40, 41, 42])  # around the 40-character limit
        parts.append(
            rnd.choice(["", " ", ";", "\n", "x"])
            + prefix
            + rnd.choice(_KEYWORDS)
            + suffix
            + rnd.choice(_SEPARATORS)
            + rnd.choice(_VALUES)
        )
    return "".join(parts)


def test_scanner_masks_every_value_the_old_regex_masked() -> None:
    """R-16 differential test: seeded inputs with overlapping and adjacent keywords, prefix and
    suffix lengths 38-42 around the limits (word-only prefixes included, R-23); no value the oracle
    regex masked may stay visible, and the exact stage replaces precisely the oracle's values."""
    from ontral_boundary.contracts.redaction import _assignment_spans

    rnd = random.Random(20261112)  # noqa: S311 - seeded generator for test inputs, not cryptography
    checked = at_prefix_limit = 0
    for _ in range(4_500):
        text = _assignment_case(rnd)
        spans = assignment_value_spans(text)
        oracle = _oracle_value_spans(text)
        assert _assignment_spans(text) == oracle, ascii(text)
        for start, end in oracle:
            checked += 1
            assert any(s <= start and end <= e for s, e in spans), (ascii(text), (start, end))
        at_prefix_limit += re.search(r"(?<!\w)\w{40}(?i:password|passwd|secret|token)", text) is not None
    assert checked > 3_000
    assert at_prefix_limit > 200


@pytest.mark.parametrize("name", sorted(_ADVERSARIAL))
def test_adversarial_megabyte_inputs_finish_quickly(name: str) -> None:
    """R-5: no pattern re-scans a long window from every candidate start (about 1 MB each)."""
    start = time.perf_counter()
    mask_credentials(_ADVERSARIAL[name])
    elapsed = time.perf_counter() - start
    assert elapsed < 5.0, f"{name} took {elapsed:.2f}s"


def test_unterminated_private_key_is_masked_with_its_window() -> None:
    text = "log line\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA" + "Q" * 100 + "\n(output truncated)"
    result = mask_credentials(text)
    assert result.text == "log line\n" + REDACTED
    assert "MIIE" not in result.text
    terminated = "a -----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY----- b"
    assert mask_credentials(terminated).text == f"a {REDACTED} b"


def test_jwt_scanner_handles_boundaries() -> None:
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"  # noqa: S105 - fake JWT shape
    assert mask_credentials(f"auth {token} end").text == f"auth {REDACTED} end"
    assert mask_credentials(f"x-{token}.").text == f"x-{REDACTED}."
    # No word boundary before "eyJ": not a token start, exactly like the regex \beyJ.
    assert mask_credentials(f"abc{token}").text == f"abc{token}"


def test_large_inputs_are_bounded() -> None:
    text = "a " * 1_000_000 + FAKES["aws"]
    start = time.perf_counter()
    result = redact_text(text)
    assert time.perf_counter() - start < 20
    assert result.truncated
    assert FAKES["aws"] not in result.text


@settings(max_examples=200, deadline=None)
@given(prefix=st.text(max_size=40), suffix=st.text(max_size=40), name=st.sampled_from(sorted(FAKES)))
def test_secrets_never_survive_arbitrary_surroundings(prefix: str, suffix: str, name: str) -> None:
    secret = FAKES[name]
    result = mask_credentials(f"{prefix} {secret} {suffix}")
    assert secret not in result.text
