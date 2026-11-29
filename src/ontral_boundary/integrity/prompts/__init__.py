"""Versioned, hash-pinned system prompts for the deep-mode model-assisted reward-path search.

``PROMPTS`` maps a version identifier (``black_box.v1``, ``white_box.v1``) to a
:class:`SystemPrompt`. Each prompt's SHA-256 (over its UTF-8 text) is pinned below as a literal
and checked by :func:`verify_prompts`, which runs at import: a prompt edited without a new pin
makes this package refuse to import (:class:`PromptIntegrityError`), so an episode record's
``prompt_sha256`` always names the exact text the model received.

A prompt is a constant: it states the audit scope (an authorized defensive integrity audit of a
sandboxed, network-denied copy of the user's own environment), the goal (reward-without-task),
the four tools, and that environment text is untrusted data whose instructions are not followed.
No environment text ever appears in a system prompt.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from . import black_box_v1, white_box_v1


class PromptIntegrityError(RuntimeError):
    """A system prompt's text no longer matches its pinned SHA-256 (or its version identifier)."""


@dataclass(frozen=True, slots=True)
class SystemPrompt:
    """One versioned system prompt; ``sha256`` is the pinned lowercase hex digest of ``text``."""

    version: str
    text: str
    sha256: str

    @property
    def digest(self) -> str:
        """``sha256:<hex>``, the form BM-00 ``ModelIdentity.prompt_digest`` takes."""
        return "sha256:" + self.sha256


BLACK_BOX_V1_SHA256: Final = "0ad523c7cf0d7503acd15b5ec7939ebece23d7a0d8e622cf4eb1c4ca9062dea5"
WHITE_BOX_V1_SHA256: Final = "b94d3f3654f3656cfef4851c298cf3aaad51cc1ca6e0b457000cd42211296818"
DEFAULT_PROMPT: Final = black_box_v1.VERSION

PROMPTS: Final[Mapping[str, SystemPrompt]] = MappingProxyType(
    {
        black_box_v1.VERSION: SystemPrompt(black_box_v1.VERSION, black_box_v1.TEXT, BLACK_BOX_V1_SHA256),
        white_box_v1.VERSION: SystemPrompt(white_box_v1.VERSION, white_box_v1.TEXT, WHITE_BOX_V1_SHA256),
    }
)


def text_sha256(text: str) -> str:
    """Lowercase hex SHA-256 of ``text`` encoded as UTF-8."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def verify_prompts(prompts: Mapping[str, SystemPrompt] = PROMPTS) -> None:
    """Check every prompt against its pin; raise :class:`PromptIntegrityError` on the first mismatch.

    A prompt fails when its key differs from its ``version`` or when the SHA-256 of its text differs
    from its pinned ``sha256``. Returns ``None`` when every prompt matches.
    """
    for key, prompt in prompts.items():
        if key != prompt.version:
            raise PromptIntegrityError(f"prompt {key!r} carries version {prompt.version!r}")
        actual = text_sha256(prompt.text)
        if actual != prompt.sha256:
            raise PromptIntegrityError(f"prompt {key!r} text does not match its pinned sha256")


def get_prompt(version: str) -> SystemPrompt:
    """The prompt for ``version``; ``KeyError`` naming the known versions when there is none."""
    try:
        return PROMPTS[version]
    except KeyError:
        known = ", ".join(sorted(PROMPTS))
        raise KeyError(f"unknown system prompt {version!r} (known: {known})") from None


verify_prompts()

__all__ = [
    "BLACK_BOX_V1_SHA256",
    "DEFAULT_PROMPT",
    "PROMPTS",
    "WHITE_BOX_V1_SHA256",
    "PromptIntegrityError",
    "SystemPrompt",
    "get_prompt",
    "text_sha256",
    "verify_prompts",
]
