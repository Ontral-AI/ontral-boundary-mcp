"""BM-14: the Boundary MCP server (tools, resources, prompts, approval and the long-audit lifecycle).

``build_server(engine, settings)`` returns an MCP server for any ``EngineAPI`` implementation;
``serve_stdio(server)`` runs it on stdio. The composition root (BM-15) supplies the real engine
and the settings built from command-line flags and the user config file.
"""

from __future__ import annotations

from .server import build_server, serve_stdio
from .settings import ServerSettings

__all__ = ["ServerSettings", "build_server", "serve_stdio"]
