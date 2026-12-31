"""Official Streamable HTTP Python client runner for cross-language interop."""

from __future__ import annotations

import asyncio
import json
import sys


async def main() -> None:
    sdk, url = sys.argv[1], sys.argv[2]
    try:
        if sdk == "v1":
            from mcp import ClientSession
            from mcp.client.streamable_http import streamable_http_client

            async with streamable_http_client(url) as (r, w, get_sid), ClientSession(r, w) as s:
                init = await s.initialize()
                tools = await s.list_tools()
                call = await s.call_tool("echo", {"message": "http-interop-ok"})
                txt = call.content[0].text if call.content and hasattr(call.content[0], "text") else None
                out = {
                    "ok": True, "negotiated_version": getattr(init, "protocolVersion", None),
                    "server_name": getattr(init.serverInfo, "name", None), "has_session_id": bool(get_sid()),
                    "tool_names": sorted(t.name for t in tools.tools),
                    "call_is_error": bool(getattr(call, "isError", False)),
                    "call_payload": json.loads(txt) if txt else None,
                }
        else:
            from mcp.client.client import Client

            async with Client(url, mode="auto") as c:
                tools = await c.list_tools()
                call = await c.call_tool("echo", {"message": "http-interop-ok"})
                txt = call.content[0].text if call.content and hasattr(call.content[0], "text") else None
                si = getattr(c, "server_info", None)
                out = {
                    "ok": True, "negotiated_version": c.protocol_version, "server_name": si.name if si else None,
                    "tool_names": sorted(t.name for t in tools.tools),
                    "call_is_error": bool(getattr(call, "is_error", False)),
                    "call_payload": json.loads(txt) if txt else None,
                }
        print(json.dumps(out))
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}))
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
