"""Minimal loopback-only Streamable HTTP MCP server fixture for py-1.30.0 and py-2.4.1."""

from __future__ import annotations

import asyncio
import json
import socket
import sys

import uvicorn

SYNTHETIC_PATH = "/synthetic/http_audit_secret/config.yaml"


def _build_app(sdk: str):
    if sdk == "v1":
        from mcp.server.fastmcp import FastMCP

        mcp = FastMCP("py-http-v1", log_level="ERROR")
    elif sdk == "v2":
        from mcp.server.mcpserver import MCPServer

        mcp = MCPServer("py-http-v2", log_level=None)
    else:
        raise SystemExit(f"Unsupported --sdk: {sdk}")

    @mcp.tool()
    def echo(message: str) -> str:
        return json.dumps({"echo": message})

    @mcp.tool()
    def fail_tool(tag: str = "err") -> str:
        raise RuntimeError(f"config load failed: {SYNTHETIC_PATH} ({tag})")

    return mcp.streamable_http_app()


class _ReadyServer(uvicorn.Server):
    def __init__(self, config: uvicorn.Config, port: int) -> None:
        super().__init__(config)
        self._ready_port = port

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await super().startup(sockets=sockets)
        print(json.dumps({"port": self._ready_port}), flush=True)


async def _serve(sdk: str) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    sock.set_inheritable(False)
    port = sock.getsockname()[1]
    cfg = uvicorn.Config(_build_app(sdk), host="127.0.0.1", port=port, log_level="critical", access_log=False)
    try:
        await _ReadyServer(cfg, port).serve(sockets=[sock])
    finally:
        sock.close()


if __name__ == "__main__":
    asyncio.run(_serve(sys.argv[2] if len(sys.argv) >= 3 and sys.argv[1] == "--sdk" else "v1"))
