"""task.toml mapping against the baseline's TaskConfig rules (unit level).

Defects back ADAPTER-RESTRICT-001 ("task.toml invalid: the defect and its location are
described and every plan is refused"). Mappings and unknown keys back ADAPTER-HARBOR-002.
"""

from __future__ import annotations

from decimal import Decimal

import pytest

from ontral_boundary.adapters.harbor.task import normalize_allowed_hosts, parse_task_toml

DEFECTS = [
    ('[task]\nversion = "1"\n', "task.toml:[task].name", "required"),
    ('[task]\nname = "a/b"\nversion = ""\n', "task.toml:[task].version", "empty"),
    ('[task]\nname = "a/../b"\n', "task.toml:[task].name", "org/name"),
    ('[task]\nname = "noslash"\n', "task.toml:[task].name", "org/name"),
    ('[task]\nname = "a/b"\nauthors = "x"\n', "task.toml:[task].authors", "array"),
    ('[task]\nname = "a/b"\nauthors = [{email = "e"}]\n', "task.toml:[task].authors[0].name", "required"),
    ('[task]\nname = "a/b"\nauthors = [1]\n', "task.toml:[task].authors[0]", "table"),
    ('[task]\nname = "a/b"\nkeywords = [1]\n', "task.toml:[task].keywords", "strings"),
    ("metadata = 1\n", "task.toml:[metadata]", "table"),
    ("task = 1\n", "task.toml:[task]", "table"),
    ("schema_version = 1.4\n", "task.toml:schema_version", "string"),
    ("source = 3\n", "task.toml:source", "string"),
    ('[verifier]\ntimeout_sec = "600"\n', "task.toml:[verifier].timeout_sec", "coercion"),
    ("[verifier]\ntimeout_sec = inf\n", "task.toml:[verifier].timeout_sec", "non-finite"),
    ("[verifier]\ntimeout_sec = nan\n", "task.toml:[verifier].timeout_sec", "non-finite"),
    ("[verifier]\ntimeout_sec = -1\n", "task.toml:[verifier].timeout_sec", "positive"),
    ("[verifier]\ntimeout_sec = true\n", "task.toml:[verifier].timeout_sec", "number"),
    (
        '[verifier]\nenvironment_mode = "shared"\n[verifier.environment]\nos = "linux"\n',
        "task.toml:[verifier].environment_mode",
        "incompatible",
    ),
    ('[verifier]\nenvironment_mode = "both"\n', "task.toml:[verifier].environment_mode", "enum"),
    ("[verifier]\nenv = {A = 1}\n", "task.toml:[verifier].env", "strings"),
    ("[verifier]\nuser = true\n", "task.toml:[verifier].user", "user name or UID"),
    ('[verifier]\nuser = ""\n', "task.toml:[verifier].user", "empty"),
    ('[verifier]\ncollect = "x"\n', "task.toml:[verifier].collect", "array of tables"),
    ("[verifier]\ncollect = [1]\n", "task.toml:[verifier].collect[0]", "table"),
    ('[[verifier.collect]]\nservice = "bad name!"\n', "task.toml:[verifier].collect[0].command", "required"),
    (
        '[[verifier.collect]]\ncommand = "x"\nservice = "bad name!"\n',
        "task.toml:[verifier].collect[0].service",
        "service name",
    ),
    ("verifier = 3\n", "task.toml:[verifier]", "table"),
    ('[agent]\nnetwork_mode = "public"\nallowed_hosts = ["a.com"]\n', "task.toml:[agent].allowed_hosts", "allowlist"),
    ('[agent]\nallowed_hosts = ["a.com"]\n', "task.toml:[agent].allowed_hosts", "allowlist"),
    ('[agent]\nnetwork_mode = "allowlist"\nallowed_hosts = ["http://x"]\n', "task.toml:[agent].allowed_hosts", "URLs"),
    ("[agent]\ntimeout_sec = 0\n", "task.toml:[agent].timeout_sec", "positive"),
    ('[environment]\nallowed_hosts = ["a.com"]\n', "task.toml:[environment].allowed_hosts", "allowlist"),
    ('[environment]\nos = "Mac"\n', "task.toml:[environment].os", "enum"),
    ("[environment]\ncpus = 1.5\n", "task.toml:[environment].cpus", "fractional"),
    ("[environment]\ncpus = 0\n", "task.toml:[environment].cpus", "positive"),
    ("[environment]\nmemory_mb = -5\n", "task.toml:[environment].memory_mb", "positive"),
    ('[environment]\nmemory = "2GB"\n', "task.toml:[environment].memory", "size string"),
    ('[environment]\nmemory = "infG"\n', "task.toml:[environment].memory", "size string"),
    ('[environment]\nmemory = "1G"\nmemory_mb = 2000\n', "task.toml:[environment].memory", "conflicts"),
    ('[environment]\nstorage = "1G"\nstorage_mb = 5\n', "task.toml:[environment].storage", "conflicts"),
    ("[environment]\nbuild_timeout_sec = 0\n", "task.toml:[environment].build_timeout_sec", "positive"),
    ('[environment]\ntpu = {type = "v4", topology = "2by2"}\n', "task.toml:[environment].tpu.topology", "topology"),
    ('[environment]\ntpu = {type = "", topology = "2x2"}\n', "task.toml:[environment].tpu.type", "empty"),
    ('[environment]\ntpu = {topology = "2x2"}\n', "task.toml:[environment].tpu.type", "required"),
    ('[environment]\nmcp_servers = "x"\n', "task.toml:[environment].mcp_servers", "array of tables"),
    ("[environment]\nmcp_servers = [1]\n", "task.toml:[environment].mcp_servers[0]", "table"),
    (
        '[[environment.mcp_servers]]\nname = "m"\ntransport = "ftp"\n',
        "task.toml:[environment].mcp_servers[0].transport",
        "enum",
    ),
    (
        '[[environment.mcp_servers]]\nname = "m"\ntransport = "sse"\n',
        "task.toml:[environment].mcp_servers[0].url",
        "required",
    ),
    (
        '[[environment.mcp_servers]]\nname = "m"\ntransport = "stdio"\n',
        "task.toml:[environment].mcp_servers[0].command",
        "required",
    ),
    ("[environment.healthcheck]\ninterval_sec = 1\n", "task.toml:[environment].healthcheck.command", "required"),
    (
        '[environment.healthcheck]\ncommand = "x"\nretries = 1.5\n',
        "task.toml:[environment].healthcheck.retries",
        "fractional",
    ),
    ('[environment]\nallow_internet = "yes"\n', "task.toml:[environment].allow_internet", "boolean"),
    ("[environment]\nworkdir = 5\n", "task.toml:[environment].workdir", "string"),
    ("[environment]\ngpu_types = [1]\n", "task.toml:[environment].gpu_types", "strings"),
    ("[environment]\ndocker_image = 2026-01-01\n", "task.toml:[environment].docker_image", "date or time"),
    ('multi_step_reward_strategy = "max"\n', "task.toml:multi_step_reward_strategy", "enum"),
    ('steps = "x"\n', "task.toml:[[steps]]", "array of tables"),
    ("steps = [1]\n", "task.toml:[[steps]][0]", "table"),
    ('[[steps]]\nname = "a/b"\n', "task.toml:[[steps]][0].name", "invalid step name"),
    ('[[steps]]\nname = "CON"\n', "task.toml:[[steps]][0].name", "invalid step name"),
    ('[[steps]]\nname = "x."\n', "task.toml:[[steps]][0].name", "invalid step name"),
    ('[[steps]]\nname = "' + "a" * 256 + '"\n', "task.toml:[[steps]][0].name", "255"),
    ('[[steps]]\nname = "s"\n[[steps]]\nname = "S"\n', "task.toml:[[steps]][1].name", "unique"),
    ("[[steps]]\nmin_reward = 1\n", "task.toml:[[steps]][0].name", "required"),
    ('[[steps]]\nname = "s"\nmin_reward = {reward = "high"}\n', "task.toml:[[steps]][0].min_reward.reward", "number"),
    (
        '[[steps]]\nname = "s"\n[steps.verifier]\nenvironment_mode = "nope"\n',
        "task.toml:[[steps]][0].verifier.environment_mode",
        "enum",
    ),
    ('artifacts = "x"\n', "task.toml:artifacts", "array"),
    ('artifacts = ["../x"]\n', "task.toml:artifacts[0]", ".."),
    ('artifacts = [{source = "/x", destination = "/abs"}]\n', "task.toml:artifacts[0].destination", "relative"),
    ('artifacts = [{source = "/x", destination = "a\\\\b"}]\n', "task.toml:artifacts[0].destination", "forward"),
    (
        'artifacts = [{source = "/x", destination = "manifest.json"}]\n',
        "task.toml:artifacts[0].destination",
        "reserved",
    ),
    ('artifacts = [{source = "/x", destination = "../y"}]\n', "task.toml:artifacts[0].destination", ".."),
    ('artifacts = [{source = "rel", service = "db"}]\n', "task.toml:artifacts[0].source", "absolute"),
    ('artifacts = [{source = "/x", service = "bad name"}]\n', "task.toml:artifacts[0].service", "service name"),
    ('artifacts = [{destination = "d"}]\n', "task.toml:artifacts[0].source", "required"),
    ("artifacts = [1]\n", "task.toml:artifacts[0]", "path string or a table"),
    ("[solution]\nenv = {A = 1}\n", "task.toml:[solution].env", "strings"),
]


@pytest.mark.case("ADAPTER-RESTRICT-001")
@pytest.mark.parametrize(("text", "location", "fragment"), DEFECTS)
def test_values_the_baseline_rejects_become_located_defects(text: str, location: str, fragment: str) -> None:
    parsed = parse_task_toml(text)
    found = {d.location: d.problem for d in parsed.defects}
    assert location in found, found
    assert fragment in found[location], found[location]


@pytest.mark.case("ADAPTER-RESTRICT-001")
def test_syntax_errors_are_located() -> None:
    parsed = parse_task_toml('[environment\nos = "linux"\n')
    assert parsed.syntax_ok is False
    assert parsed.defects[0].location == "task.toml:line 1, column 13"
    assert "TOML syntax error" in parsed.defects[0].problem


@pytest.mark.case("ADAPTER-HARBOR-002")
def test_mapping_mirrors_the_baseline_defaults_and_migrations() -> None:
    empty = parse_task_toml("")
    assert empty.defects == []
    assert empty.verifier_mode == "shared"
    assert empty.verifier.phase.timeout == Decimal(600)
    assert empty.agent.timeout is None
    assert empty.environment.build_timeout == Decimal(600)
    assert empty.environment.network_mode == "public"
    assert empty.schema_version == "1.4"
    assert empty.steps is None
    parsed = parse_task_toml(
        'version = "1.3"\n[agent]\ntimeout_sec = 120\nuser = 1000\n[environment]\nos = "LINUX"\ncpus = 2.0\n'
        'storage = 1024\nallow_internet = true\nnetwork_mode = "no-network"\n'
        '[verifier.environment]\ndocker_image = "img"\n'
        '[[steps]]\nname = "s"\nmin_reward = {reward = 0.5, other = 1}\n'
    )
    assert parsed.defects == [], parsed.defects
    assert parsed.schema_version == "1.3"
    assert any("differs from the baseline's 1.4" in n for n in parsed.notes)
    assert parsed.agent.timeout == Decimal(120)
    assert parsed.agent.user == "1000"
    assert parsed.environment.os == "linux"
    assert parsed.environment.cpus == 2
    assert parsed.environment.network_mode == "no-network"
    assert parsed.verifier_mode == "separate", "[verifier.environment] implies separate"
    assert parsed.steps is not None
    assert parsed.steps[0].min_reward == {"reward": Decimal("0.5"), "other": Decimal(1)}
    notes = dict(parsed.deprecations)
    assert "ignored" in notes["task.toml:[environment].allow_internet"]
    assert "drops it" in notes["task.toml:[environment].storage"]
    legacy = parse_task_toml('version = "1.0"\nschema_version = "1.4"\n')
    assert legacy.schema_version == "1.4", "setdefault keeps an explicit schema_version"


@pytest.mark.case("ADAPTER-HARBOR-002")
def test_size_strings_parse_exactly_like_the_baseline() -> None:
    for text, expected in (("2G", 2048), ("1.5G", 1536), ("512M", 512), ("2048K", 2), ("1k", 0)):
        parsed = parse_task_toml(f'[environment]\nmemory = "{text}"\n')
        assert parsed.environment.memory_mb == expected, text


@pytest.mark.case("ADAPTER-HARBOR-002")
def test_unknown_keys_are_reported_not_rejected() -> None:
    parsed = parse_task_toml(
        '[experimental]\nsidecar = true\n[solution]\nfoo = 1\n[task]\nname = "a/b"\nlicense = "x"\n'
        '[[steps]]\nname = "s"\nretry = 2\n'
    )
    assert parsed.defects == []
    assert parsed.unknown_keys == [
        "task.toml:[experimental]",
        "task.toml:[task].license",
        "task.toml:[solution].foo",
        "task.toml:[[steps]][0].retry",
    ]


@pytest.mark.case("ADAPTER-HARBOR-002")
def test_allowed_hosts_normalize_like_the_baseline() -> None:
    assert normalize_allowed_hosts(["Example.COM.", "*.example.com", "10.0.0.0/8", "2001:DB8::1", "192.0.2.1"]) == [
        "example.com",
        "*.example.com",
        "10.0.0.0/8",
        "2001:db8::1",
        "192.0.2.1",
    ]
    for bad in (
        "",
        "*.",
        "*.10.0.0.1",
        "a*b.com",
        "[::1]",
        "x:80",
        "10.0.0.1/33",
        "bad_label.com",
        "fe80::1%eth0",
        "10.0.0.1/8%x",
    ):
        with pytest.raises(ValueError, match="allowed_hosts"):
            normalize_allowed_hosts([bad])
