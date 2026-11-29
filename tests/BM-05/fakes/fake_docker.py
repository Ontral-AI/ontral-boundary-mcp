"""A fake ``docker`` CLI for BM-05 real-process tests. Boundary-owned test code; it is never Docker.

It is started only through the backend's executable seam, as ``[python, -I, -X pycache_prefix=...,
fake_docker.py, <docker args>]``. It proves how BM-05 starts, feeds, caps, times out, cancels and
kills a CLI process. It is never evidence of container isolation, cleanup, limits or reachability.

Commands (the first argument):
* ``argv-json``: print the remaining arguments as received, as JSON (no shell ever re-parses them).
* ``env-json``: print the whole environment it received, as JSON.
* ``flood <bytes> [stdout|stderr]``: write that many bytes, in chunks.
* ``sleep <seconds>``: sleep.
* ``spawn-and-sleep <pidfile>``: start a grandchild that sleeps, write its PID, then sleep.
* ``stdin-digest``: print the SHA-256 and size of everything read from stdin.
* ``exit <code> [stderr text]``: exit with that code.
* ``prefix-json``: print this child's ``sys.pycache_prefix`` and ``dont_write_bytecode``.
* ``cwd-json``: print this child's working directory.
* ``version``/``info``/``compose version`` (docker probe shapes): with ``--scenario daemon-down``
  first, the client answers and the daemon does not (exit 1, no server section); with
  ``--scenario healthy-fake`` a synthetic server section with a ``-fake`` version is printed.
  These are recorded-shape transcripts, never a real engine's output.
* ``--scenario backend --state <file> <docker args>``: the healthy probes plus the vocabulary
  DockerBackend uses (``build --iidfile``, ``image inspect``, ``run --detach``, ``exec``, ``cp``,
  ``kill``, ``inspect``, ``ps``/``network ls``/``volume ls`` and the removals). Containers live in
  the JSON ``<file>`` (every call is a new process), so ``inspect --type`` answers with the names
  and labels ``run`` received, and a removal really removes. It answers with synthetic data and
  **never executes** any argument it receives: ``exec`` prints the received vector as JSON,
  ``cp ... -`` prints a synthetic one-file tar.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import posixpath
import subprocess
import sys
import tarfile
import time
from typing import Any

CHUNK = 64 * 1024


def _grandchild_argv() -> list[str]:
    argv = [sys.executable, "-I"]
    if sys.pycache_prefix:
        argv += ["-X", f"pycache_prefix={sys.pycache_prefix}"]
    if sys.dont_write_bytecode:
        argv.append("-B")
    return [*argv, "-c", "import time; time.sleep(120)"]


DAEMON_DOWN = "Cannot connect to the Docker daemon at npipe:////./pipe/docker_engine. Is the docker daemon running?"


def _probe(scenario: str, command: str, rest: list[str]) -> int:
    healthy = scenario == "healthy-fake"
    if command == "version":
        server = {"Version": "0.0.0-fake", "Os": "linux", "Arch": "amd64"} if healthy else None
        sys.stdout.write(json.dumps({"Client": {"Version": "0.0.0-fake"}, "Server": server}))
        if not healthy:
            sys.stderr.write(DAEMON_DOWN)
            return 1
        return 0
    if command == "info":
        if not healthy:
            sys.stderr.write(DAEMON_DOWN)
            return 1
        sys.stdout.write(
            json.dumps(
                {
                    "SecurityOptions": ["name=seccomp,profile=builtin"],
                    "Runtimes": {"runc": {}},
                    "DefaultRuntime": "runc",
                }
            )
        )
        return 0
    if command == "compose" and rest[:1] == ["version"]:
        sys.stdout.write(json.dumps({"version": "v2.29.0-fake"}))
        return 0
    sys.stderr.write(f"fake docker: unknown probe {command!r}")
    return 125


def _synthetic_tar(path: str) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        data = b"1\n"
        info = tarfile.TarInfo(posixpath.basename(path.rstrip("/")) or "root")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


Containers = dict[str, dict[str, Any]]


def _load(state: str) -> Containers:
    try:
        with open(state, encoding="utf-8") as handle:
            data: Containers = json.load(handle)
    except FileNotFoundError:
        return {}
    return data


def _save(state: str, containers: Containers) -> None:
    with open(state, "w", encoding="utf-8") as handle:
        json.dump(containers, handle, sort_keys=True)


def _value(rest: list[str], flag: str) -> list[str]:
    return [rest[i + 1] for i, arg in enumerate(rest[:-1]) if arg == flag]


def _find(containers: Containers, ref: str) -> str | None:
    return next((cid for cid, c in containers.items() if ref in (cid, c["name"])), None)


def _containers(state: str, command: str, rest: list[str]) -> int | None:
    """``run``/``inspect``/``rm``/``ps`` over the state file; ``None`` for any other command."""
    containers = _load(state)
    if command == "run":
        name = _value(rest, "--name")[0]
        if _find(containers, name):
            sys.stderr.write(f'Conflict. The container name "/{name}" is already in use')
            return 125
        labels = dict(item.split("=", 1) for item in _value(rest, "--label"))
        cid = hashlib.sha256(f"container:{name}".encode()).hexdigest()
        containers[cid] = {"name": name, "labels": labels}
        _save(state, containers)
        sys.stdout.write(cid + "\n")
        return 0
    if command == "inspect" and rest[:1] == ["--type"]:
        found_id = _find(containers, rest[-1]) if rest[1] == "container" else None
        if found_id is None:
            sys.stdout.write("[]")
            sys.stderr.write(f"Error: No such object: {rest[-1]}")
            return 1
        found = containers[found_id]
        shape = {"Id": found_id, "Name": "/" + str(found["name"]), "State": {"Running": True}}
        sys.stdout.write(json.dumps([{**shape, "Config": {"Labels": found["labels"]}}]))
        return 0
    if command == "rm":
        removed = _find(containers, rest[-1])
        if removed is None:
            sys.stderr.write(f"Error: No such container: {rest[-1]}")
            return 1
        del containers[removed]
        _save(state, containers)
        sys.stdout.write(rest[-1])
        return 0
    if command == "ps":
        wanted = [f.removeprefix("label=").split("=", 1) for f in _value(rest, "--filter")]
        for listed, found in containers.items():
            if all(found["labels"].get(k) == v for k, v in wanted):
                sys.stdout.write(listed + "\n")
        return 0
    return None


def _backend(command: str, rest: list[str]) -> int:
    """Synthetic answers for DockerBackend's commands; received arguments are data, never run."""
    if command == "--state":
        state, args = rest[0], rest[1:]
        command, rest = (args[0], args[1:]) if args else ("", [])
        answered = _containers(state, command, rest)
        if answered is not None:
            return answered
    if command in ("version", "info") or (command == "compose" and rest[:1] == ["version"]):
        return _probe("healthy-fake", command, rest)
    if command == "build":
        iidfile = rest[rest.index("--iidfile") + 1]
        digest = hashlib.sha256(rest[-1].encode("utf-8")).hexdigest()
        with open(iidfile, "w", encoding="ascii") as handle:
            handle.write("sha256:" + digest)
        sys.stderr.write("fake build: synthetic image ID written")
        return 0
    if command == "image" and rest[:1] == ["inspect"]:
        if rest[-1].startswith("missing"):
            sys.stderr.write("Error: No such image: " + rest[-1])
            return 1
        sys.stdout.write("sha256:" + "b" * 64)
        return 0
    if command == "run":
        sys.stdout.write("c" * 64)
        return 0
    if command == "exec":
        sys.stdout.write(json.dumps(rest))
        return 0
    if command == "cp":
        if rest[:1] == ["-"]:
            data = sys.stdin.buffer.read()
            sys.stdout.write(json.dumps({"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}))
            return 0
        sys.stdout.buffer.write(_synthetic_tar(rest[0].partition(":")[2]))
        return 0
    if command == "inspect":
        sys.stdout.write("true")
        return 0
    if command in ("ps", "kill", "rm") or (command in ("network", "volume") and rest[:1] in (["ls"], ["rm"])):
        return 0
    sys.stderr.write(f"fake docker: unknown backend command {command!r}")
    return 125


def main(args: list[str]) -> int:
    if args[:1] == ["--scenario"]:
        scenario, args = args[1], args[2:]
        command, rest = (args[0], args[1:]) if args else ("", [])
        if scenario == "backend":
            return _backend(command, rest)
        return _probe(scenario, command, rest)
    command, rest = (args[0], args[1:]) if args else ("", [])
    if command == "argv-json":
        sys.stdout.write(json.dumps(rest))
        return 0
    if command == "env-json":
        sys.stdout.write(json.dumps(dict(os.environ), sort_keys=True))
        return 0
    if command == "flood":
        total = int(rest[0])
        stream = sys.stderr.buffer if rest[1:] == ["stderr"] else sys.stdout.buffer
        block = b"x" * CHUNK
        while total > 0:
            stream.write(block[: min(CHUNK, total)])
            total -= CHUNK
        stream.flush()
        return 0
    if command == "sleep":
        time.sleep(float(rest[0]))
        return 0
    if command == "spawn-and-sleep":
        child = subprocess.Popen(_grandchild_argv())
        with open(rest[0], "w", encoding="utf-8") as handle:
            handle.write(str(child.pid))
        time.sleep(120)
        return 0
    if command == "stdin-digest":
        data = sys.stdin.buffer.read()
        sys.stdout.write(json.dumps({"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}))
        return 0
    if command == "cwd-json":
        sys.stdout.write(json.dumps({"cwd": os.getcwd()}))
        return 0
    if command == "prefix-json":
        sys.stdout.write(
            json.dumps({"pycache_prefix": sys.pycache_prefix, "dont_write_bytecode": sys.dont_write_bytecode})
        )
        return 0
    if command == "exit":
        if rest[1:]:
            sys.stderr.write(rest[1])
        return int(rest[0])
    sys.stderr.write(f"fake docker: unknown command {command!r}")
    return 125


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
