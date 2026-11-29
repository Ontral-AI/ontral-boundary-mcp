"""Quoted key/value credentials in free text (OCR-5 a) and the exact exemption set of contract
field names that ``SECRET_KEY_RE`` matches but that never hold a secret (OCR-5 b). Maintenance M3.

``test_redaction.py`` keeps every earlier guarantee and is unchanged by this round; the tests here
add the quoted forms, the exemption, the bounds and pathological timing at about 1M characters.
"""

from __future__ import annotations

import json
import random
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
from bm00_children import child_python
from hypothesis import given, settings
from hypothesis import strategies as st

from ontral_boundary.contracts import redaction
from ontral_boundary.contracts.redaction import MAX_TEXT_CHARS, REDACTED, SECRET_KEY_RE, mask_credentials

# Fake values only, assembled at runtime so no literal looks like a real secret.
PW = "hunter2" + "hunter2"
PHRASE = "correct horse " + "battery staple"
FENCE = "`" * 3
FAKE_SHAPES = {
    "aws": "AKIA" + "ABCDEFGHIJKLMNOP",
    "github": "ghp_" + "a1" * 18,
    "openai": "sk-" + "proj-" + "A1b2C3d4E5f6G7h8I9j0",
    "jwt": "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "abcdefghijklmnop",
    "slack": "xoxb-" + "123456789012-abcdefghij",
    "google": "AIza" + "B" * 35,
}
SCHEMAS = Path(__file__).resolve().parents[2] / "schemas"


# --------------------------------------------------------------------------------------------
# The quoted forms: value only, context kept
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(f'"PASSWORD": "{PW}"', f'"PASSWORD": "{REDACTED}"', id="json"),
        pytest.param(f'"PASSWORD":"{PW}"', f'"PASSWORD":"{REDACTED}"', id="json-no-space"),
        pytest.param(f'"password"  :  "{PW}"', f'"password"  :  "{REDACTED}"', id="json-spaced"),
        pytest.param(f"'password': '{PW}'", f"'password': '{REDACTED}'", id="dict"),
        pytest.param(f"'password':'{PW}'", f"'password':'{REDACTED}'", id="dict-no-space"),
        pytest.param(f"\"password\": '{PW}'", f"\"password\": '{REDACTED}'", id="mixed-quotes"),
        pytest.param(f'"password" = "{PW}"', f'"password" = "{REDACTED}"', id="toml"),
        pytest.param(f'"password" => "{PW}"', f'"password" => "{REDACTED}"', id="fat-arrow-spaced"),
        pytest.param(f"'token'=>'{PW}'", f"'token'=>'{REDACTED}'", id="fat-arrow-no-space"),
        pytest.param(f'"password"=>{PW}', f'"password"=>{REDACTED}', id="fat-arrow-plain-value"),
        pytest.param(f"password => '{PW}'", f"password => '{REDACTED}'", id="fat-arrow-unquoted-key"),
        pytest.param(
            f"array('password' => '{PW}', 'user' => 'alice')",
            f"array('password' => '{REDACTED}', 'user' => 'alice')",
            id="fat-arrow-php-array",
        ),
        pytest.param(f'"password": {PW}', f'"password": {REDACTED}', id="yaml-plain-value"),
        pytest.param(f"'password': {PW}", f"'password': {REDACTED}", id="yaml-sq-key-plain-value"),
        pytest.param(f'"passphrase": "{PHRASE}"', f'"passphrase": "{REDACTED}"', id="multi-word"),
        pytest.param(f"password: '{PHRASE}'", f"password: '{REDACTED}'", id="unquoted-key-sq-phrase"),
        pytest.param(f'password: "{PHRASE}"', f'password: "{REDACTED}"', id="unquoted-key-dq-phrase"),
        pytest.param('Authorization: "Basic dXNlcjpwYXNz"', f'Authorization: "{REDACTED}"', id="unquoted-basic"),
        pytest.param('"password": "abc\\"defghi"', f'"password": "{REDACTED}"', id="escaped-dq-inside"),
        pytest.param("'password': 'it\\'s a secret'", f"'password': '{REDACTED}'", id="escaped-sq-inside"),
        pytest.param("'password': 'it''s a secret'", f"'password': '{REDACTED}'", id="yaml-doubled-sq"),
        pytest.param(
            f'"payload": "{{\\"password\\": \\"{PW}\\"}}"',
            f'"payload": "{{\\"password\\": \\"{REDACTED}\\"}}"',
            id="json-inside-a-json-string",
        ),
        pytest.param(
            f'{{"password": "{PW}", "user": "alice"}}', f'{{"password": "{REDACTED}", "user": "alice"}}', id="object"
        ),
        pytest.param(
            f"{{'password': '{PW}', 'user': 'alice'}}", f"{{'password': '{REDACTED}', 'user': 'alice'}}", id="repr"
        ),
        pytest.param('"password": "x"', f'"password": "{REDACTED}"', id="one-character"),
    ],
)
def test_quoted_pairs_mask_the_value_only(text: str, expected: str) -> None:
    result = mask_credentials(text)
    assert result.text == expected
    assert result.count == 1
    assert "quoted_assignment" in result.kinds


def test_quoted_pairs_in_markdown_fences_and_inline_text() -> None:
    """The BM-14 witness shape (JSON in a fenced Markdown block), YAML in a fence, and inline."""
    fenced = "\n".join(["# Witness", "", FENCE + "json", json.dumps({"PASSWORD": PW}), FENCE, ""])
    assert mask_credentials(fenced).text == fenced.replace(PW, REDACTED)
    yaml = "\n".join([FENCE + "yaml", "db:", f'  "password": "{PW}"', f"  'api_key': '{PW}x'", FENCE])
    masked = mask_credentials(yaml)
    assert masked.text == yaml.replace(PW + "x", REDACTED).replace(PW, REDACTED)
    assert masked.count == 2
    inline = f'the config was `{{"AWS_SECRET_ACCESS_KEY": "{PW}"}}` yesterday'
    assert mask_credentials(inline).text == inline.replace(PW, REDACTED)


SECRET_KEYS = [
    "password",
    "PASSWORD",
    "PassWord",
    "passwd",
    "passphrase",
    "pass",
    "secret",
    "client_secret",
    "CLIENT_SECRET",
    "token",
    "auth_token",
    "refresh_token",
    "api_key",
    "api-key",
    "apikey",
    "API_KEY",
    "Api-Key",
    "X-Api-Key",
    "x-api-key",
    "access_key",
    "ACCESS-KEY",
    "AWS_SECRET_ACCESS_KEY",
    "aws_secret_access_key",
    "private_key",
    "PRIVATE-KEY",
    "credential",
    "credentials",
    "Authorization",
    "authorization",
    "cookie",
    "Set-Cookie",
    "db.password",
    "\u017fecret",
]
FORMS = [
    '"{k}": "{v}"',
    '"{k}":"{v}"',
    "'{k}': '{v}'",
    "'{k}':'{v}'",
    '{k}: "{v}"',
    "{k} = '{v}'",
    "'{k}' => '{v}'",
]


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("key", SECRET_KEYS)
def test_every_secret_key_spelling_and_quote_style_is_masked(key: str, form: str) -> None:
    """No new leaks: every case and spelling the pattern covers, in every quoted form."""
    text = form.format(k=key, v=PHRASE)
    result = mask_credentials(text)
    for word in PHRASE.split():
        assert word not in result.text, text
    assert result.text.startswith(form.split("{v}", maxsplit=1)[0].format(k=key)), "the key and opening quote are kept"


# --------------------------------------------------------------------------------------------
# The exemption: exact, published next to SECRET_KEY_RE, SECRET_KEY_RE itself unchanged
# --------------------------------------------------------------------------------------------
ORIGINAL_SECRET_KEY_PATTERN = (
    r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|authorization|cookie)"  # noqa: S105 - the key pattern, not a password
)


def test_secret_key_re_is_unchanged() -> None:
    """BM-14's key-aware walk and other consumers depend on exactly this pattern."""
    assert SECRET_KEY_RE.pattern == ORIGINAL_SECRET_KEY_PATTERN
    assert SECRET_KEY_RE.flags == re.compile(ORIGINAL_SECRET_KEY_PATTERN).flags


def test_the_exemption_set_is_exact_and_published() -> None:
    exemptions = redaction.SECRET_KEY_EXEMPTIONS
    assert exemptions == frozenset({"pass_threshold", "tokens", "max_tokens"})
    assert {"SECRET_KEY_EXEMPTIONS", "is_secret_key"} <= set(redaction.__all__)
    for name in exemptions:
        assert SECRET_KEY_RE.search(name), "an exemption exists only because the pattern matches it"
        assert not redaction.is_secret_key(name)
    for name in ("password", "MAX_TOKENS", "Max_Tokens", "Pass_Threshold", "max_tokens_secret", "api_key_env"):
        assert redaction.is_secret_key(name), name
    assert not redaction.is_secret_key("note")


def _schema_property_names() -> set[str]:
    names: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            properties = node.get("properties")
            if isinstance(properties, dict):
                names.update(key for key in properties if isinstance(key, str))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    for path in sorted(SCHEMAS.rglob("*.json")):
        walk(json.loads(path.read_text(encoding="utf-8")))
    return names


def test_every_contract_field_the_pattern_matches_is_reviewed() -> None:
    """The frozen schemas' property names that SECRET_KEY_RE matches are exactly these four.

    Three are exempt (never secret). ``api_key_env`` names the environment variable that holds a
    key, so its value is not a secret either, but its name says "API key": it stays masked (fail
    closed). A new matching field name makes this test fail, so it is reviewed, not silently
    masked or exempted.
    """
    matched = {name for name in _schema_property_names() if SECRET_KEY_RE.search(name)}
    assert matched == {"api_key_env", "max_tokens", "pass_threshold", "tokens"}
    assert matched - {"api_key_env"} == redaction.SECRET_KEY_EXEMPTIONS


@pytest.mark.parametrize(
    "text",
    [
        '"pass_threshold": "0.95"',
        "'pass_threshold': '1'",
        '"tokens": 1234',
        '"max_tokens": 4096',
        '"max_tokens": "4096"',
        '{"tokens": 12, "max_tokens": 4096, "pass_threshold": "0.9"}',
        "{'tokens': '1234', 'max_tokens': '4096'}",
        '"budget": {"tokens": "2000", "max_tokens": "4096"}',
        'pass_threshold = "1"',
        "pass_threshold: '0.95'",
        '"max_tokens" => "4096"',
        "'tokens'=>4096",
        '"pass_threshold" => "0.95"',
        "reward 1 while R2 VIOLATED in 3/3 fresh reproductions; tokens used: 0",
    ],
)
def test_exempt_contract_fields_are_not_masked(text: str) -> None:
    result = mask_credentials(text)
    assert result.text == text
    assert result.count == 0


@pytest.mark.parametrize(
    "key",
    [
        "MAX_TOKENS",
        "Max_Tokens",
        "TOKENS",
        "Pass_Threshold",
        "max_tokens_secret",
        "pass_threshold_password",
        "api_key_env",
    ],
)
def test_the_exemption_is_exact(key: str) -> None:
    """Only the exact field names are exempt; case variants and longer names stay masked."""
    assert PW not in mask_credentials(f'"{key}": "{PW}"').text


def test_existing_key_value_scanning_is_unchanged_for_exempt_names() -> None:
    """The exemption applies to the new quoted-pair scanner only. The existing ``KEY: value`` and
    ``KEY=value`` scanning keeps fe448be's exact behaviour (guarantee 1), so these stay masked."""
    assert mask_credentials("max_tokens: 4096").text == "max_tokens: " + REDACTED
    assert mask_credentials("tokens=12345").text == "tokens=" + REDACTED
    assert mask_credentials('max_tokens: "4096"').text == f'max_tokens: "{REDACTED}"'


# --------------------------------------------------------------------------------------------
# Existing families, empty and already-masked values, idempotence
# --------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "form", ['"note": "{s}"', '"api_key": "{s}"', "'token': '{s}'", "{s}", 'x "{s}" y', '"password": "{s}", "n": "{s}"']
)
@pytest.mark.parametrize("name", sorted(FAKE_SHAPES))
def test_existing_token_families_stay_masked_in_and_around_quoted_pairs(name: str, form: str) -> None:
    secret = FAKE_SHAPES[name]
    assert secret not in mask_credentials(form.format(s=secret)).text


@pytest.mark.parametrize(
    "text",
    [
        '"Authorization": "Bearer abcdefghijklmnopqrstuvwx"',
        '"url": "https://deploy:s3cr3t-pass@example.invalid/repo.git"',
        '"key": "-----BEGIN PRIVATE KEY-----\\nAAAA\\n-----END PRIVATE KEY-----\\n"',
        "DB_PASSWORD=hunter2hunter2",
        "password = 'correct-horse-battery'",
    ],
)
def test_existing_shapes_inside_quoted_values_stay_masked(text: str) -> None:
    result = mask_credentials(text)
    for gone in ("abcdefghijklmnopqrstuvwx", "s3cr3t-pass", "AAAA", "hunter2hunter2", "correct-horse-battery"):
        assert gone not in result.text
    assert result.count >= 1


@pytest.mark.parametrize(
    "text", ['"password": ""', "'password': ''", f'"password": "{REDACTED}"', f'"password": {REDACTED}', '"note": "x"']
)
def test_empty_and_already_masked_values_are_left_alone(text: str) -> None:
    result = mask_credentials(text)
    assert result.text == text
    assert result.count == 0


@pytest.mark.parametrize(
    "text",
    [
        f'"password": "{PW}"',
        f"password: '{PHRASE}'",
        f'{{"a": "{PW}", "token": "{PW}", "api_key": {PW}}}',
        f'"payload": "{{\\"password\\": \\"{PW}\\"}}"',
        f'"password": "{PW}',
    ],
)
def test_masking_quoted_pairs_is_idempotent(text: str) -> None:
    once = mask_credentials(text).text
    again = mask_credentials(once)
    assert again.text == once
    assert again.count == 0


# --------------------------------------------------------------------------------------------
# Bounds
# --------------------------------------------------------------------------------------------
def test_unterminated_quoted_values_are_masked_to_the_end_of_the_line() -> None:
    assert mask_credentials(f'"password": "{PW}').text == f'"password": "{REDACTED}'
    text = f'"password": "{PW}\nnext line "x"'
    assert mask_credentials(text).text == f'"password": "{REDACTED}\nnext line "x"'


def test_quoted_values_are_masked_up_to_the_value_limit() -> None:
    limit = redaction.MAX_QUOTED_VALUE
    assert limit == 4096
    exact = '"password": "' + "x" * limit + '"'
    assert mask_credentials(exact).text == f'"password": "{REDACTED}"'
    longer = '"password": "' + "x" * (limit + 10) + '"'
    assert mask_credentials(longer).text == f'"password": "{REDACTED}' + "x" * 10 + '"'


def test_quoted_keys_are_bounded_at_128_characters() -> None:
    assert redaction.MAX_QUOTED_KEY == 128
    key = "q" * 120 + "password"
    assert mask_credentials(f'"{key}": "{PW}"').text == f'"{key}": "{REDACTED}"'
    too_long = "q" + key
    assert mask_credentials(f'"{too_long}": "{PW}"').text == f'"{too_long}": "{PW}"'


def test_the_separator_allows_at_most_eight_spaces_on_each_side() -> None:
    allowed = '"password"' + " " * 8 + ":" + " " * 8 + f'"{PW}"'
    assert PW not in mask_credentials(allowed).text
    too_wide = '"password"' + " " * 9 + ":" + f'"{PW}"'
    assert mask_credentials(too_wide).text == too_wide
    arrow = '"password"' + " " * 8 + "=>" + " " * 8 + f'"{PW}"'
    assert PW not in mask_credentials(arrow).text
    arrow_too_wide = '"password"' + " " * 9 + "=>" + f'"{PW}"'
    assert mask_credentials(arrow_too_wide).text == arrow_too_wide


# --------------------------------------------------------------------------------------------
# Properties: the value is always covered; the quoted scanner only adds masking
# --------------------------------------------------------------------------------------------
_VALUE_ALPHABET = "abcXYZ019 -_.+/=@!#%*()<>?~:;,&"
_QUOTED_FORMS = [
    ('"{k}": "', '"'),
    ("'{k}': '", "'"),
    ('{k}: "', '"'),
    ("{k}='", "'"),
    ('"{k}" = "', '"'),
    ('"{k}" => "', '"'),
]


def _covered(regions: list[tuple[int, int]], start: int, end: int) -> bool:
    return all(any(s <= i < e for s, e in regions) for i in range(start, end))


@settings(max_examples=300, deadline=None)
@given(
    prefix=st.text(max_size=40),
    suffix=st.text(max_size=40),
    key=st.sampled_from(SECRET_KEYS),
    form=st.sampled_from(_QUOTED_FORMS),
    value=st.text(alphabet=_VALUE_ALPHABET, min_size=1, max_size=60),
)
def test_a_quoted_secret_value_is_always_covered(
    prefix: str, suffix: str, key: str, form: tuple[str, str], value: str
) -> None:
    head, tail = form[0].format(k=key), form[1]
    text = prefix + " " + head + value + tail + suffix
    start = len(prefix) + 1 + len(head)
    regions, _ = redaction._credential_regions(text)
    assert _covered(regions, start, start + len(value)), ascii(text)


@settings(max_examples=200, deadline=None)
@given(
    prefix=st.text(max_size=40),
    key=st.sampled_from(SECRET_KEYS),
    quote=st.sampled_from(['"', "'"]),
    value=st.text(alphabet="abcXYZ019-_.+/=@!#%*()<>?~:", min_size=4, max_size=60),
)
def test_a_plain_value_after_a_quoted_secret_key_is_always_covered(
    prefix: str, key: str, quote: str, value: str
) -> None:
    head = f"{quote}{key}{quote}: "
    text = prefix + " " + head + value + " end"
    start = len(prefix) + 1 + len(head)
    regions, _ = redaction._credential_regions(text)
    assert _covered(regions, start, start + len(value)), ascii(text)


_FRAGMENTS = [
    '"password": "',
    "'token': '",
    '"api_key":',
    "password: '",
    '"pass_threshold": "',
    '"max_tokens": ',
    '\\"secret\\": \\"',
    "hunter2hunter2",
    PHRASE,
    '"',
    "'",
    "''",
    '\\"',
    "\\",
    "\n",
    " ",
    ", ",
    ": ",
    "=",
    "{",
    "}",
    "[REDACTED]",
    "token ",
    "Bearer " + "a" * 16,
    "DB_PASSWORD=",
    *FAKE_SHAPES.values(),
]


def _positions(spans: list[tuple[int, int]]) -> set[int]:
    return {i for start, end in spans for i in range(start, end)}


def test_the_quoted_scanner_only_adds_masking() -> None:
    """Seeded differential: everything the reference and extended pipelines mask (guarantees 1-3)
    stays masked, mask_credentials renders exactly the merged regions, and quoted pairs add more."""
    rnd = random.Random(20261113)  # noqa: S311 - seeded generator for test inputs, not cryptography
    masked_more = 0
    for _ in range(3_000):
        text = "".join(rnd.choice(_FRAGMENTS) for _ in range(rnd.randint(1, 12)))
        reference, _ = redaction._reference_pipeline(text)
        extended, _ = redaction._extended_pipeline(text)
        regions, _ = redaction._credential_regions(text)
        old, new = _positions(reference + extended), _positions(regions)
        assert old <= new, ascii(text)
        masked_more += new > old
        rendered, cursor = [], 0
        for start, end in regions:
            rendered += [text[cursor:start], REDACTED]
            cursor = end
        assert mask_credentials(text).text == "".join([*rendered, text[cursor:]]), ascii(text)
    assert masked_more > 500


# --------------------------------------------------------------------------------------------
# Pathological inputs at about 1M characters
# --------------------------------------------------------------------------------------------
TIMING_BUDGET_S = 5.0  # CPU seconds per mask_credentials call on about 1M characters, as for the R-5 set
MAX_SCALING_RATIO = 2.5  # 2x input may take at most 2.5x the CPU time; quadratic work takes about 4x
TIMING_RUNS = 3
GIVE_UP_FACTOR = 2  # a run over 3x the budget, or a ratio over 2x the limit, is a clear failure: stop early
CHILD_TIMEOUT_S = 420

# How the timing is measured (review finding R-M3-1, and the integrator's pair gates at 0a9fa23,
# where py311 failed the budget at 5.33 s and py312 the ratio at 2.66x while R's mutation runs and
# other gates loaded the machine; both measured wall-clock time):
# - CPU time (time.process_time), not wall time, so waiting for a busy scheduler is not counted.
# - In a fresh `python -I` child, which coverage does not trace, so the bound is about
#   mask_credentials' own work, not the coverage tracer's (about 2.6x on the build machine).
# - The child pins itself to the logical processor it starts on. On a hybrid CPU the same work
#   costs about 1.7x the CPU time on an efficiency core (build machine, i7-13650HX: 2.30-2.38 s
#   against 1.41 s for the 1M unquoted_keys_quoted_values input), so every run of one measurement
#   must use one core type.
# - The ratio interleaves small and large runs and divides their minima, so drift affects both.
# The budget and the ratio limit are unchanged.
_TIMING_CHILD = """
import json, os, sys, time
from ontral_boundary.contracts.redaction import mask_credentials


def pin():
    try:
        if sys.platform == "win32":
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            kernel32.SetProcessAffinityMask.argtypes = [wintypes.HANDLE, ctypes.c_size_t]
            cpu = kernel32.GetCurrentProcessorNumber()
            return bool(kernel32.SetProcessAffinityMask(kernel32.GetCurrentProcess(), 1 << cpu))
        if hasattr(os, "sched_setaffinity"):
            os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
            return True
    except (OSError, AttributeError, ValueError):
        pass
    return False


def cpu_seconds(text):
    start = time.process_time()
    mask_credentials(text)
    return time.process_time() - start


payload = sys.stdin.buffer.read().decode("utf-8")
mode, pinned = sys.argv[1], pin()
if mode == "budget":
    budget, runs, give_up = float(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
    times = []
    for _ in range(runs):
        times.append(cpu_seconds(payload))
        if min(times) < budget or min(times) > give_up:
            break
    print(json.dumps({"times": times, "pinned": pinned}))
else:
    small_size, large_size, rounds, give_up = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])
    small = payload * (small_size // len(payload))
    large = payload * (large_size // len(payload))
    smalls, larges = [], []
    for _ in range(rounds):
        smalls.append(cpu_seconds(small))
        larges.append(cpu_seconds(large))
        if min(larges) / max(min(smalls), 1e-3) > give_up:
            break
    print(json.dumps({"small": smalls, "large": larges, "pinned": pinned}))
"""


def _timing_child(payload: str, *args: object) -> dict[str, Any]:
    """Run one measurement in a fresh interpreter (see the comment above) and return its JSON."""
    run = subprocess.run(
        [*child_python("-I"), "-c", _TIMING_CHILD, *map(str, args)],
        input=payload.encode("utf-8"),
        capture_output=True,
        timeout=CHILD_TIMEOUT_S,
        check=False,
    )
    assert run.returncode == 0, run.stderr.decode("utf-8", "replace")[-2000:]
    result: dict[str, Any] = json.loads(run.stdout)
    return result


def _repeat(unit: str, size: int = MAX_TEXT_CHARS) -> str:
    return unit * (size // len(unit))


_REPEATED_UNITS = {
    "dense_pairs": '"password": "x", ',
    "dense_unterminated_pairs": '"password": "',
    "dense_sq_pairs_no_space": "'token':'",
    "unquoted_keys_quoted_values": 'token: "',
    "escaped_quotes_in_many_values": '"password": "' + '\\"' * 2_000 + '" ',
    "doubled_single_quotes": "'password': '" + "''" * 2_000 + "' ",
    "backslash_runs": '"password": "' + "\\" * 4_000 + '"',
    "long_values_without_close": '"password": "' + "x" * 5_000 + "\n",
    "longest_keys": '"' + "password" * 16 + '": "x" ',
    "too_long_keys": '"' + "q" * 200 + '": "x" ',
    "separators_without_values": '"secret"' + " " * 8 + ":" + " " * 8,
    "escaped_json_pairs": '\\"password\\": \\"x\\", ',
    "exempt_pairs": '"max_tokens": "4096", ',
    "newline_pairs": '"password": "x\n',
}
_PATHOLOGICAL = {
    **{name: _repeat(unit) for name, unit in _REPEATED_UNITS.items()},
    "escaped_quotes_in_one_value": '"password": "' + '\\"' * (MAX_TEXT_CHARS // 2 - 8),
    "all_double_quotes": '"' * MAX_TEXT_CHARS,
    "all_single_quotes": "'" * MAX_TEXT_CHARS,
    "all_escaped_quotes": '\\"' * (MAX_TEXT_CHARS // 2),
}
# The densest families (most pairs, escape loops and separators per character), for the scaling check.
_SCALING_FAMILIES = (
    "unquoted_keys_quoted_values",
    "dense_sq_pairs_no_space",
    "newline_pairs",
    "escaped_quotes_in_many_values",
    "doubled_single_quotes",
)
# Large enough that the 15.625 ms process-time tick on Windows is at most about 5% of a sample.
_SCALING_SIZES = (500_000, MAX_TEXT_CHARS)


@pytest.mark.parametrize("name", sorted(_PATHOLOGICAL))
def test_pathological_quoted_inputs_finish_quickly(name: str) -> None:
    """Bounded, effectively linear scanning: about 1M characters each, like the existing R-5 set.

    The best of up to three CPU-time runs, in a fresh pinned interpreter, must be under the same
    5 s budget (see the comment above TIMING_BUDGET_S for the measurement and its history).
    """
    text = _PATHOLOGICAL[name]
    assert len(text) <= MAX_TEXT_CHARS
    result = _timing_child(text, "budget", TIMING_BUDGET_S, TIMING_RUNS, (GIVE_UP_FACTOR + 1) * TIMING_BUDGET_S)
    best = min(result["times"])
    assert best < TIMING_BUDGET_S, f"{name}: best CPU time {best:.2f}s of {result['times']} (pinned={result['pinned']})"


@pytest.mark.parametrize("name", _SCALING_FAMILIES)
def test_doubling_the_input_at_most_about_doubles_the_time(name: str) -> None:
    """Load-independent check that the scan is not super-linear (R-M3-1).

    500k and 1M characters are timed alternately (small, large, small, large, ...) in CPU time in
    a fresh pinned interpreter, and the ratio of the minima is checked. Linear or O(n log n) work
    gives about 2; quadratic work gives about 4.
    """
    small_size, large_size = _SCALING_SIZES
    result = _timing_child(
        _REPEATED_UNITS[name], "ratio", small_size, large_size, TIMING_RUNS, GIVE_UP_FACTOR * MAX_SCALING_RATIO
    )
    ratio = min(result["large"]) / max(min(result["small"]), 1e-3)
    assert ratio <= MAX_SCALING_RATIO, (
        f"{name}: 2x input took {ratio:.2f}x the CPU time (small {result['small']}, large {result['large']}, "
        f"pinned={result['pinned']})"
    )
