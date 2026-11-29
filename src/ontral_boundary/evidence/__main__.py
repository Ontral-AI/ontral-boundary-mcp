"""Offline evidence commands, usable without MCP, a store or a network connection.

``python -m ontral_boundary.evidence verify PATH [--config CONFIG] [--trusted-key KEY ...] [--witness]
[--require-signature] [--packet-only] [--require-report markdown|html]``
    Verify a bundle directory or its ``packet.json`` (or, with ``--witness``, a witness bundle) and
    print the ``VerifyResult`` as JSON, plus the IDs of the trusted keys in force. Trusted keys come
    from the user config file (``[evidence] trusted_keys``; default
    ``<user config dir>/ontral-boundary/config.toml``) and from ``--trusted-key`` flags, never from
    the packet. ``--require-signature`` makes anything but a VALID signature by such a key fail;
    ``--packet-only`` skips the companion reports and bundle members (and says so);
    ``--require-report`` makes a missing report fail. Exit status 0 when verified, 1 when not, 2 for
    usage or configuration errors.
``python -m ontral_boundary.evidence keygen --out PATH``
    Create an Ed25519 signing key (exclusive create, owner-only permissions) and print its public
    key for ``evidence.trusted_keys``; set ``evidence.signing_key`` to ``PATH`` to sign packets.

The ``boundary evidence verify|keygen`` CLI commands (BM-15) are meant to expose the same behavior.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from ontral_boundary.contracts.errors import BoundaryError
from ontral_boundary.store.mac import default_key_dir
from ontral_boundary.workspace.scope import load_user_config

from .sign import generate_key, key_id, write_private_key
from .verify import VerifyPolicy, trusted_key_ids, verify_packet_path, verify_witness_path


def default_config_path() -> Path:
    """``<user config dir>/ontral-boundary/config.toml`` (the documented user config location)."""
    return default_key_dir() / "config.toml"


def trusted_keys_from_config(path: Path) -> tuple[str, ...]:
    """``evidence.trusted_keys`` of the user config file at ``path``; empty when it does not exist.

    Raises ``BoundaryError`` (INVALID_ARGUMENT / INPUT_TOO_LARGE) for an unreadable or invalid file.
    """
    config = load_user_config(path)
    if config is None or config.evidence is None:
        return ()
    return tuple(config.evidence.trusted_keys)


def _emit(stream: TextIO, payload: object) -> None:
    stream.write(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def _verify(args: argparse.Namespace) -> int:
    config = Path(args.config) if args.config else default_config_path()
    try:
        keys = (*trusted_keys_from_config(config), *(args.trusted_key or ()))
    except BoundaryError as exc:
        _emit(sys.stderr, {"error": exc.message})
        return 2
    target = Path(args.path)
    try:
        policy = VerifyPolicy(
            require_signature=args.require_signature,
            bundle=not args.packet_only,
            require_reports=tuple(args.require_report or ()),
        )
    except ValueError as exc:
        _emit(sys.stderr, {"error": f"inconsistent verification policy: {exc}"})
        return 2
    if args.witness:
        outcome = verify_witness_path(target, policy=policy)
    else:
        outcome = verify_packet_path(target, trusted_keys=keys, policy=policy)
    payload = outcome.result.model_dump(mode="json")
    payload["trusted_keys"] = trusted_key_ids(keys)
    _emit(sys.stdout, payload)
    return 0 if outcome.result.verified else 1


def _keygen(args: argparse.Namespace) -> int:
    try:
        public = write_private_key(Path(args.out), generate_key())
    except BoundaryError as exc:
        _emit(sys.stderr, {"error": exc.message})
        return 2
    _emit(sys.stdout, {"public_key": public, "keyid": key_id(public), "signing_key": str(args.out)})
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the offline evidence commands; returns the process exit status."""
    parser = argparse.ArgumentParser(
        prog="python -m ontral_boundary.evidence", description="Offline Boundary evidence commands."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="verify an evidence bundle or a witness bundle offline")
    verify.add_argument("path")
    verify.add_argument("--config", help="user config file (default: <user config dir>/ontral-boundary/config.toml)")
    verify.add_argument("--trusted-key", action="append", help="an additional trusted public key ed25519:<64 hex>")
    verify.add_argument("--witness", action="store_true", help="the path is a witness bundle")
    verify.add_argument(
        "--require-signature",
        action="store_true",
        help="fail unless packet.sig.json is a VALID signature by a key in your trusted keys",
    )
    verify.add_argument(
        "--packet-only",
        action="store_true",
        help="verify the packet and its artifacts only; companion reports are then NOT checked",
    )
    verify.add_argument(
        "--require-report",
        action="append",
        choices=("markdown", "html"),
        help="fail unless this report is present and regenerates byte-for-byte from the packet",
    )
    keygen = sub.add_parser("keygen", help="create an Ed25519 signing key")
    keygen.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    if args.command == "verify":
        return _verify(args)
    return _keygen(args)


if __name__ == "__main__":
    raise SystemExit(main())
