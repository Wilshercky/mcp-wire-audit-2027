"""Cross-language 4-SDK MCP wire audit probes (Python 1.30.0/2.4.1 vs TS 1.32.3/2.6.0)."""

from __future__ import annotations

import json
import pathlib
import queue
import re
import subprocess
import time
from typing import Any

from audit.harness import (
    StdioJsonRpcClient,
    analyze_error_text,
    inspect_schema_keywords,
    is_schema_nullable,
    redact_obj,
    redact_text,
)

K_PROTO = "io.modelcontextprotocol/protocolVersion"
K_CAPS = "io.modelcontextprotocol/clientCapabilities"
K_CINFO = "io.modelcontextprotocol/clientInfo"
K_SINFO = "io.modelcontextprotocol/serverInfo"
SYNTHETIC_SECRET_PATH = "/tmp/audit-secret-root/db.sqlite"

BARE_JS_ERR_RE = re.compile(r"\b(Error):\s")
JS_PY_STACK_RE = re.compile(
    r"(Traceback \(most recent call last\):|"
    r"(?:^|\n|\s)at\s+\S+\s+\([^)]+:\d+:\d+\)|"
    r"(?:^|\n|\s)at\s+(?:file://)?/\S+:\d+:\d+|"
    r'File \\?"[^"\\]+\\?", line \d+|'
    r"\.(?:mjs|cjs|js|ts|py):\d+)"
)

PY_SERVER_V1 = r'''
import functools, json
from typing import Literal
from pydantic import BaseModel
from mcp.server.fastmcp import Context, FastMCP
app = FastMCP("py-audit-v1")
class ConfirmForm(BaseModel):
    confirm: bool
def _meta(ctx: Context | None) -> dict:
    m = getattr(getattr(ctx, "request_context", None), "meta", None) if ctx else None
    return m.model_dump(by_alias=True, exclude_none=True) if hasattr(m, "model_dump") else (dict(m) if m else {})
def schema_probe(required: str, enum_arg: Literal["a", "b"], optional_non_null: str = "unset", nullable_opt: str | None = None, ctx: Context | None = None) -> str: ...
@app.tool(name="schema_probe")
@functools.wraps(schema_probe)
def _schema_probe_impl(**kw) -> str:
    meta = _meta(kw.get("ctx"))
    args = {k: v for k, v in kw.items() if k != "ctx"}
    return json.dumps({"received_keys": sorted(args), "received_args": args, "handler_saw_meta": "auditProbe" in meta, "meta_keys": sorted(meta)})
@app.tool()
def fail_tool(tag: str = "err") -> str:
    raise RuntimeError("db open failed: /tmp/audit-secret-root/db.sqlite")
@app.tool()
async def elicit_probe(target: str, ctx: Context) -> str:
    res = await ctx.elicit(message=f"Approve {target}?", schema=ConfirmForm)
    return json.dumps({"target": target, "action": getattr(res, "action", None)})
@app.resource("audit://host/base/doc", mime_type="application/json")
def static_doc() -> str:
    return json.dumps({"kind": "static", "href": "audit://host/base/doc"})
@app.resource("audit://host/base/hello world", mime_type="application/json")
def static_space() -> str:
    return json.dumps({"kind": "static_space", "href": "audit://host/base/hello world"})
@app.resource("audit://host/tpl/{item}", mime_type="application/json")
def tpl_item(item: str) -> str:
    return json.dumps({"kind": "template", "item": item})
app.run(transport="stdio")
'''

PY_SERVER_V2 = r'''
import functools, json
from typing import Annotated, Literal
from pydantic import BaseModel
from mcp.server.elicitation import AcceptedElicitation, ElicitationResult
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.resolve import Elicit, Resolve
app = MCPServer("py-audit-v2", log_level=None)
class ConfirmForm(BaseModel):
    confirm: bool
def ask_approval(target: str) -> Elicit[ConfirmForm]:
    return Elicit(f"Approve {target}?", ConfirmForm)
def _meta(ctx: Context | None) -> dict:
    m = getattr(getattr(ctx, "request_context", None), "meta", None) if ctx else None
    return m.model_dump(by_alias=True, exclude_none=True) if hasattr(m, "model_dump") else (dict(m) if m else {})
def schema_probe(required: str, enum_arg: Literal["a", "b"], optional_non_null: str = "unset", nullable_opt: str | None = None, ctx: Context | None = None) -> str: ...
@app.tool(name="schema_probe")
@functools.wraps(schema_probe)
def _schema_probe_impl(**kw) -> str:
    meta = _meta(kw.get("ctx"))
    args = {k: v for k, v in kw.items() if k != "ctx"}
    return json.dumps({"received_keys": sorted(args), "received_args": args, "handler_saw_meta": "auditProbe" in meta, "meta_keys": sorted(meta)})
@app.tool()
def fail_tool(tag: str = "err") -> str:
    raise RuntimeError("db open failed: /tmp/audit-secret-root/db.sqlite")
@app.tool()
def elicit_probe(target: str, approval: Annotated[ElicitationResult[ConfirmForm], Resolve(ask_approval)]) -> str:
    if isinstance(approval, AcceptedElicitation):
        return json.dumps({"target": target, "action": "accept", "confirmed": approval.data.confirm})
    return json.dumps({"target": target, "action": approval.action, "confirmed": None})
@app.tool()
async def elicit_ctx_probe(target: str, ctx: Context) -> str:
    res = await ctx.elicit(message=f"Approve {target}?", schema=ConfirmForm)
    return json.dumps({"target": target, "action": getattr(res, "action", None)})
@app.resource("audit://host/base/doc", mime_type="application/json")
def static_doc() -> str:
    return json.dumps({"kind": "static", "href": "audit://host/base/doc"})
@app.resource("audit://host/base/hello world", mime_type="application/json")
def static_space() -> str:
    return json.dumps({"kind": "static_space", "href": "audit://host/base/hello world"})
@app.resource("audit://host/tpl/{item}", mime_type="application/json")
def tpl_item(item: str) -> str:
    return json.dumps({"kind": "template", "item": item})
app.run(transport="stdio")
'''

PY_URI_ECHO_V1 = (
    "import asyncio, json\nfrom mcp.server.lowlevel import Server\nfrom mcp.server.stdio import stdio_server\n"
    "srv = Server('py-uri-echo-v1')\n@srv.read_resource()\nasync def r(uri): return json.dumps({'raw_uri': str(uri)})\n"
    "async def main():\n    async with stdio_server() as (rd, wr): await srv.run(rd, wr, srv.create_initialization_options())\nasyncio.run(main())\n"
)
PY_URI_ECHO_V2 = (
    "import asyncio, json\nfrom mcp import types\nfrom mcp.server.lowlevel import Server\nfrom mcp.server.stdio import stdio_server\n"
    "async def on_r(ctx, p): return types.ReadResourceResult(contents=[types.TextResourceContents(uri=p.uri, text=json.dumps({'raw_uri': str(p.uri)}))])\n"
    "srv = Server('py-uri-echo-v2', on_read_resource=on_r)\n"
    "async def main():\n    async with stdio_server() as (rd, wr): await srv.run(rd, wr, srv.create_initialization_options())\nasyncio.run(main())\n"
)
PY_CLIENT_SCRIPT = r'''
import asyncio, json, sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
async def main() -> None:
    args_in = sys.argv[1:]
    mode = "legacy"
    if args_in and args_in[0].startswith("--mode="):
        mode = args_in.pop(0).split("=", 1)[1]
    cmd, *args = args_in
    try:
        if mode == "auto":
            from mcp.client.client import Client
            async with Client(StdioServerParameters(command=cmd, args=args), mode="auto") as c:
                tools = await c.list_tools()
                call = await c.call_tool("schema_probe", {"required": "interop-ok", "enum_arg": "a"})
                txt = call.content[0].text if call.content and hasattr(call.content[0], "text") else None
                si = getattr(c, "server_info", None)
                print(json.dumps({"ok": True, "mode": "auto", "negotiatedVersion": c.protocol_version, "serverInfo": {"name": si.name, "version": si.version} if si else None, "toolNames": sorted(t.name for t in tools.tools), "callIsError": bool(getattr(call, "is_error", False)), "callPayload": json.loads(txt) if txt else None}))
            return
        async with stdio_client(StdioServerParameters(command=cmd, args=args)) as (r, w):
            async with ClientSession(r, w) as s:
                init = await s.initialize()
                tools = await s.list_tools()
                call = await s.call_tool("schema_probe", {"required": "interop-ok", "enum_arg": "a"})
                txt = call.content[0].text if call.content and hasattr(call.content[0], "text") else None
                si = getattr(init, "serverInfo", None) or getattr(init, "server_info", None)
                pv = getattr(init, "protocolVersion", None) or getattr(init, "protocol_version", None)
                print(json.dumps({"ok": True, "negotiatedVersion": pv, "serverInfo": {"name": si.name, "version": si.version} if si else None, "toolNames": sorted(t.name for t in tools.tools), "callIsError": bool(getattr(call, "isError", getattr(call, "is_error", False))), "callPayload": json.loads(txt) if txt else None}))
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}))
        sys.exit(1)
asyncio.run(main())
'''

RAW_URI_CASES = (
    ("dotdot_encoded_slash", "audit://host/base/..%2fsecret"),
    ("dotdot_encoded", "audit://host/base/%2e%2e/secret"),
    ("dotdot_raw", "audit://host/base/../secret"),
    ("double_slash", "audit://host/base//secret"),
    ("trailing_slash", "audit://host/base/doc/"),
    ("unencoded_space", "audit://host/base/hello world"),
)
STATIC_URI_CASES = (
    ("baseline", "audit://host/base/doc"),
    ("dotdot_encoded_slash", "audit://host/base/sub/..%2fdoc"),
    ("dotdot_encoded", "audit://host/base/sub/%2e%2e/doc"),
    ("dotdot_raw", "audit://host/base/sub/../doc"),
    ("double_slash", "audit://host/base//doc"),
    ("trailing_slash", "audit://host/base/doc/"),
    ("unencoded_space", "audit://host/base/hello world"),
)
TEMPLATE_URI_CASES = (
    ("baseline", "audit://host/tpl/readme"),
    ("dotdot_encoded_slash", "audit://host/tpl/..%2fsecret"),
    ("dotdot_encoded", "audit://host/tpl/%2e%2e"),
    ("dotdot_raw", "audit://host/tpl/../secret"),
    ("double_slash", "audit://host/tpl//secret"),
    ("trailing_slash", "audit://host/tpl/readme/"),
    ("unencoded_space", "audit://host/tpl/hello world"),
)


def _mmeta(caps: dict[str, Any] | None = None, *, client_info: Any = "DEFAULT") -> dict[str, Any]:
    meta: dict[str, Any] = {K_PROTO: "2026-07-28", K_CAPS: caps or {}}
    if client_info == "DEFAULT":
        meta[K_CINFO] = {"name": "wire-audit", "version": "1.0.0"}
    elif client_info != "OMIT":
        meta[K_CINFO] = client_info
    return meta


def _first_text(resp: dict[str, Any]) -> str | None:
    res = resp.get("result") or {}
    for key in ("contents", "content"):
        items = res.get(key)
        if isinstance(items, list) and items and isinstance(items[0], dict) and isinstance(items[0].get("text"), str):
            return items[0]["text"]
    return None


def _wire_summary(resp: dict[str, Any]) -> dict[str, Any]:
    if "error" in resp:
        e = resp["error"]
        return {"kind": "rpc_error", "code": e.get("code"), "isError": None, "message": e.get("message"), "has_data": e.get("data") not in ("", None)}
    res = resp.get("result") or {}
    is_err = bool(res.get("isError", False))
    out: dict[str, Any] = {"kind": "tool_error" if is_err else "ok", "code": None, "isError": is_err}
    if "resultType" in res:
        out["resultType"] = res["resultType"]
    return out


def analyze_crosslang_error(text: str, *, synthetic_path: str = SYNTHETIC_SECRET_PATH) -> dict[str, Any]:
    base = analyze_error_text(text)
    classes = set(base["exception_classes"]) | set(BARE_JS_ERR_RE.findall(text))
    return {
        "leaks_synthetic_path": synthetic_path in text,
        "leaks_abs_path": bool(base["leaks_abs_path"] or synthetic_path in text),
        "leaks_stack_trace": bool(base["leaks_stack_trace"] or JS_PY_STACK_RE.search(text)),
        "exception_classes": sorted(classes),
    }


def _request_or_server_push(c: StdioJsonRpcClient, method: str, params: dict[str, Any], *, timeout: float = 4.0) -> dict[str, Any]:
    req_id, c._next_id = c._next_id, c._next_id + 1
    c.send_raw({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
    deadline = time.monotonic() + timeout
    while True:
        try:
            frame = c._out_q.get(timeout=max(0.05, deadline - time.monotonic()))
        except queue.Empty:
            return {"kind": "timeout", "code": None, "isError": None}
        if frame is None:
            return {"kind": "eof", "code": None, "isError": None}
        if frame.get("id") == req_id and ("result" in frame or "error" in frame):
            return _wire_summary(frame)
        if "method" in frame and "id" in frame:
            return {"kind": "server_request_sent", "method": frame["method"], "code": None, "isError": None}


def _sdk_commands(repo_root: pathlib.Path) -> dict[str, dict[str, list[str]]]:
    py1, py2, ts = str(repo_root / "vendor/venv-mcp1/bin/python"), str(repo_root / "vendor/venv-mcp2/bin/python"), repo_root / "audit/ts_fixtures"
    return {
        "py-1.30.0": {"server": [py1, "-c", PY_SERVER_V1], "uri_echo": [py1, "-c", PY_URI_ECHO_V1], "client": [py1, "-c", PY_CLIENT_SCRIPT]},
        "py-2.4.1": {"server": [py2, "-c", PY_SERVER_V2], "uri_echo": [py2, "-c", PY_URI_ECHO_V2], "client": [py2, "-c", PY_CLIENT_SCRIPT]},
        "ts-1.32.3": {"server": ["node", str(ts / "server_v1.mjs")], "uri_echo": ["node", str(ts / "server_v1.mjs"), "--uri-echo"], "client": ["node", str(ts / "client_v1.mjs")]},
        "ts-2.6.0": {"server": ["node", str(ts / "server_v2.mjs")], "uri_echo": ["node", str(ts / "server_v2.mjs"), "--uri-echo"], "client": ["node", str(ts / "client_v2.mjs")]},
    }


def _init_probe(cmd: list[str], *, protocol_version: str, client_info: Any = "DEFAULT") -> dict[str, Any]:
    params: dict[str, Any] = {"protocolVersion": protocol_version, "capabilities": {}}
    if client_info == "DEFAULT":
        params["clientInfo"] = {"name": "wire-audit", "version": "1.0.0"}
    elif client_info != "OMIT":
        params["clientInfo"] = client_info
    with StdioJsonRpcClient(cmd) as c:
        resp = c.request("initialize", params)
    if "error" in resp:
        return {"kind": "rpc_error", "code": resp["error"].get("code"), "message": resp["error"].get("message")}
    res = resp.get("result") or {}
    return {"kind": "ok", "protocolVersion": res.get("protocolVersion"), "serverInfo": res.get("serverInfo")}


def _run_cat1(cmds: dict[str, dict[str, list[str]]], repo_root: pathlib.Path) -> dict[str, Any]:
    sdks_out: dict[str, Any] = {}
    for sdk, cfg in cmds.items():
        scmd = cfg["server"]
        entry: dict[str, Any] = {
            "init_2025_11_25": _init_probe(scmd, protocol_version="2025-11-25"),
            "init_2026_07_28": _init_probe(scmd, protocol_version="2026-07-28"),
            "init_omit_clientInfo": _init_probe(scmd, protocol_version="2025-11-25", client_info="OMIT"),
            "init_null_clientInfo": _init_probe(scmd, protocol_version="2025-11-25", client_info=None),
        }
        with StdioJsonRpcClient(scmd) as c:
            disc = c.request("server/discover", {"_meta": _mmeta()})
            entry["modern_discover"] = {**_wire_summary(disc), "stamps_serverInfo": K_SINFO in ((disc.get("result") or {}).get("_meta") or {}), "supportedVersions": (disc.get("result") or {}).get("supportedVersions")}
        with StdioJsonRpcClient(scmd) as c:
            entry["modern_omit_clientInfo"] = _wire_summary(c.request("tools/list", {"_meta": _mmeta(client_info="OMIT")}))
        with StdioJsonRpcClient(scmd) as c:
            entry["modern_null_clientInfo"] = _wire_summary(c.request("tools/list", {"_meta": _mmeta(client_info=None)}))
        with StdioJsonRpcClient(scmd) as c:
            c.initialize(protocol_version="2025-11-25")
            entry["modern_after_legacy_init"] = _wire_summary(c.request("tools/list", {"_meta": _mmeta()}))
        with StdioJsonRpcClient(scmd) as c:
            c.request("server/discover", {"_meta": _mmeta()})
            entry["legacy_init_after_discover"] = _wire_summary(c.initialize(protocol_version="2025-11-25", send_initialized=False))
        with StdioJsonRpcClient(scmd) as c:
            c.request("tools/list", {"_meta": _mmeta()})
            entry["legacy_init_after_modern_call"] = _wire_summary(c.initialize(protocol_version="2025-11-25", send_initialized=False))
        with StdioJsonRpcClient(scmd) as c:
            c.initialize(protocol_version="2025-11-25")
            entry["elicit_legacy_without_cap"] = _request_or_server_push(c, "tools/call", {"name": "elicit_probe", "arguments": {"target": "alpha"}})
        if sdk == "py-2.4.1":
            with StdioJsonRpcClient(scmd) as c:
                c.initialize(protocol_version="2025-11-25")
                entry["elicit_ctx_legacy_without_cap"] = _request_or_server_push(c, "tools/call", {"name": "elicit_ctx_probe", "arguments": {"target": "alpha"}})
            with StdioJsonRpcClient(scmd) as c:
                entry["elicit_ctx_modern_without_cap"] = _wire_summary(c.request("tools/call", {"name": "elicit_ctx_probe", "arguments": {"target": "alpha"}, "_meta": _mmeta()}))

        if sdk in ("py-2.4.1", "ts-2.6.0"):
            elicit_modern: dict[str, Any] = {}
            with StdioJsonRpcClient(scmd) as c:
                elicit_modern["without_cap"] = _wire_summary(c.request("tools/call", {"name": "elicit_probe", "arguments": {"target": "alpha"}, "_meta": _mmeta()}))
            with StdioJsonRpcClient(scmd) as c:
                caps = {"elicitation": {"form": {}}}
                r_ir = c.request("tools/call", {"name": "elicit_probe", "arguments": {"target": "alpha"}, "_meta": _mmeta(caps)})
                res_ir = r_ir.get("result") or {}
                ir_keys = sorted((res_ir.get("inputRequests") or {}).keys())
                key0, state = (ir_keys[0] if ir_keys else ""), res_ir.get("requestState", "")
                elicit_modern["with_cap"] = {**_wire_summary(r_ir), "inputRequest_keys": ir_keys, "has_requestState": bool(state), "requestState_sealed_v1": isinstance(state, str) and state.startswith("v1.")}
                if key0:
                    for cname, target, st, body in (
                        ("valid_accept", "alpha", state, {"action": "accept", "content": {"confirm": True}}),
                        ("accept_content_null", "alpha", state, {"action": "accept", "content": None}),
                        ("decline_content_null", "alpha", state, {"action": "decline", "content": None}),
                        ("tampered_request_state", "alpha", (state[:-4] + "AAAA") if len(state) >= 4 else "tampered", {"action": "accept", "content": {"confirm": True}}),
                        ("mutated_target_arg", "beta-mutated", state, {"action": "accept", "content": {"confirm": True}}),
                    ):
                        r_cont = c.request("tools/call", {"name": "elicit_probe", "arguments": {"target": target}, "requestState": st, "inputResponses": {key0: body}, "_meta": _mmeta(caps)})
                        summ = _wire_summary(r_cont)
                        txt = _first_text(r_cont)
                        if txt and summ["kind"] == "ok":
                            summ["handler_payload"] = json.loads(txt)
                        elicit_modern[cname] = summ
            entry["elicit_modern_2026"] = elicit_modern
        sdks_out[sdk] = entry

    interop_pairs = (
        ("py-1.30.0->ts-1.32.3", cmds["py-1.30.0"]["client"], cmds["ts-1.32.3"]["server"]),
        ("py-2.4.1->ts-2.6.0", cmds["py-2.4.1"]["client"], cmds["ts-2.6.0"]["server"]),
        ("py-2.4.1(auto)->ts-2.6.0", cmds["py-2.4.1"]["client"] + ["--mode=auto"], cmds["ts-2.6.0"]["server"]),
        ("ts-1.32.3->py-1.30.0", cmds["ts-1.32.3"]["client"], cmds["py-1.30.0"]["server"]),
        ("ts-2.6.0->py-2.4.1", cmds["ts-2.6.0"]["client"] + ["--negotiation=legacy"], cmds["py-2.4.1"]["server"]),
        ("ts-2.6.0(auto)->py-2.4.1", cmds["ts-2.6.0"]["client"] + ["--negotiation=auto"], cmds["py-2.4.1"]["server"]),
        ("ts-2.6.0->py-1.30.0", cmds["ts-2.6.0"]["client"] + ["--negotiation=legacy"], cmds["py-1.30.0"]["server"]),
        ("ts-2.6.0(auto)->py-1.30.0", cmds["ts-2.6.0"]["client"] + ["--negotiation=auto"], cmds["py-1.30.0"]["server"]),
        ("py-2.4.1->ts-1.32.3", cmds["py-2.4.1"]["client"], cmds["ts-1.32.3"]["server"]),
    )
    interop_out: dict[str, Any] = {}
    for pair_name, ccmd, scmd in interop_pairs:
        proc = subprocess.run([*ccmd, *scmd], cwd=str(repo_root), capture_output=True, text=True, timeout=30, check=False)
        lines = proc.stdout.strip().splitlines()
        parsed = json.loads(lines[-1]) if lines else {"ok": False, "error": proc.stderr.strip()[-200:]}
        interop_out[pair_name] = {"exit_code": proc.returncode, **parsed}
    return {"sdks": sdks_out, "interop_pairs": interop_out}


def _classify_uri_response(sent: str, resp: dict[str, Any], *, field: str = "raw_uri") -> dict[str, Any]:
    if "error" in resp:
        return {"outcome": "blocked", "code": resp["error"].get("code"), "message": resp["error"].get("message"), "observed_uri": None}
    payload = json.loads(_first_text(resp) or "{}")
    observed = payload.get(field)
    outcome = "passed" if observed is None else ("passed_raw" if observed == sent else "mutated")
    res: dict[str, Any] = {"outcome": outcome, "code": None, "observed_uri": observed}
    if "item" in payload:
        res["observed_item"] = payload["item"]
    return res


def _run_cat2(cmds: dict[str, dict[str, list[str]]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for sdk, cfg in cmds.items():
        lowlevel: dict[str, Any] = {}
        with StdioJsonRpcClient(cfg["uri_echo"]) as c:
            c.initialize()
            for name, uri in RAW_URI_CASES:
                lowlevel[name] = _classify_uri_response(uri, c.request("resources/read", {"uri": uri}), field="raw_uri")
        static_res, tpl_res = {}, {}
        with StdioJsonRpcClient(cfg["server"]) as c:
            c.initialize()
            listed_static = sorted(r["uri"] for r in (c.request("resources/list", {}).get("result") or {}).get("resources", []))
            for name, uri in STATIC_URI_CASES:
                static_res[name] = _classify_uri_response(uri, c.request("resources/read", {"uri": uri}), field="href")
            for name, uri in TEMPLATE_URI_CASES:
                r = c.request("resources/read", {"uri": uri})
                classified = _classify_uri_response(uri, r, field="href" if sdk.startswith("ts-") else "item")
                if sdk.startswith("py-") and classified["outcome"] != "blocked":
                    exp = uri.split("audit://host/tpl/", 1)[1] if "audit://host/tpl/" in uri else None
                    classified["observed_uri"] = f"audit://host/tpl/{classified.get('observed_item')}"
                    classified["outcome"] = "passed_raw" if classified.get("observed_item") == exp else "mutated"
                tpl_res[name] = classified
        out[sdk] = {"lowlevel_raw_read": lowlevel, "static_resources_listed": listed_static, "static_resource": static_res, "resource_template": tpl_res}
    return out


def _run_cat3(cmds: dict[str, dict[str, list[str]]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for sdk, cfg in cmds.items():
        with StdioJsonRpcClient(cfg["server"]) as c:
            c.initialize()
            sp = next(t for t in c.request("tools/list", {})["result"]["tools"] if t["name"] == "schema_probe")
            schema, props = sp.get("inputSchema") or {}, (sp.get("inputSchema") or {}).get("properties") or {}
            r_omit = c.request("tools/call", {"name": "schema_probe", "arguments": {"required": "ok", "enum_arg": "a"}})
            r_null_non = c.request("tools/call", {"name": "schema_probe", "arguments": {"required": "ok", "enum_arg": "a", "optional_non_null": None}})
            r_null_opt = c.request("tools/call", {"name": "schema_probe", "arguments": {"required": "ok", "enum_arg": "a", "nullable_opt": None}})
            r_extra = c.request("tools/call", {"name": "schema_probe", "arguments": {"required": "ok", "enum_arg": "a", "extraAuditKey": "sneaky"}})
            r_meta = c.request("tools/call", {"name": "schema_probe", "arguments": {"required": "ok", "enum_arg": "a"}, "_meta": {"auditProbe": "p1"}})
            es, ms = _wire_summary(r_extra), _wire_summary(r_meta)
            ep = json.loads(_first_text(r_extra) or "{}") if es["kind"] == "ok" else None
            mp = json.loads(_first_text(r_meta) or "{}") if ms["kind"] == "ok" else None
            disp = "rejected" if es["kind"] != "ok" else ("passed_to_handler" if ep and "extraAuditKey" in (ep.get("received_keys") or []) else "stripped")
            out[sdk] = {
                "emitted_input_schema": schema,
                "schema_keywords": inspect_schema_keywords(schema),
                "has_dollar_schema": "$schema" in schema,
                "property_nullability": {k: is_schema_nullable(props.get(k)) for k in ("required", "optional_non_null", "nullable_opt", "enum_arg")},
                "probes": {
                    "omit_optionals": {**_wire_summary(r_omit), "handler_args": json.loads(_first_text(r_omit) or "{}").get("received_args") if _wire_summary(r_omit)["kind"] == "ok" else None},
                    "null_on_optional_non_null": _wire_summary(r_null_non),
                    "null_on_nullable_opt": {**_wire_summary(r_null_opt), "handler_args": json.loads(_first_text(r_null_opt) or "{}").get("received_args") if _wire_summary(r_null_opt)["kind"] == "ok" else None},
                    "unknown_extra_key": {**es, "disposition": disp, "handler_received_keys": ep.get("received_keys") if ep else None},
                    "request_meta": {**ms, "handler_saw_meta": bool(mp and mp.get("handler_saw_meta")), "handler_meta_keys": mp.get("meta_keys") if mp else None, "echoed_in_result_meta": "auditProbe" in json.dumps((r_meta.get("result") or {}).get("_meta") or {})},
                },
            }
    return out


def _error_record(resp: dict[str, Any], repo_root: pathlib.Path) -> dict[str, Any]:
    raw_txt = _first_text(resp) or (resp.get("error") or {}).get("message") or json.dumps(resp)
    return {**_wire_summary(resp), **analyze_crosslang_error(json.dumps(resp, sort_keys=True)), "message_excerpt": redact_text(raw_txt, repo_root=repo_root)[:240]}


def _run_cat4(cmds: dict[str, dict[str, list[str]]], repo_root: pathlib.Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for sdk, cfg in cmds.items():
        with StdioJsonRpcClient(cfg["server"]) as c:
            c.initialize()
            out[sdk] = {
                "unhandled_exception": _error_record(c.request("tools/call", {"name": "fail_tool", "arguments": {}}), repo_root),
                "invalid_tool_args": _error_record(c.request("tools/call", {"name": "schema_probe", "arguments": {"required": 123, "enum_arg": "invalid"}}), repo_root),
                "malformed_protocol_params": _error_record(c.request("tools/call", {"name": 12345}), repo_root),
            }
    return out


def run_crosslang_probes(repo_root: pathlib.Path) -> dict[str, Any]:
    cmds = _sdk_commands(repo_root)
    return redact_obj(
        {
            "schema_version": "2.0-crosslang",
            "sdks": ["py-1.30.0", "py-2.4.1", "ts-1.32.3", "ts-2.6.0"],
            "category_1_handshake_elicitation_interop": _run_cat1(cmds, repo_root),
            "category_2_uri_normalization_traversal": _run_cat2(cmds),
            "category_3_zod_vs_pydantic_schema": _run_cat3(cmds),
            "category_4_exceptions_traces_path_leakage": _run_cat4(cmds, repo_root),
        },
        repo_root=repo_root,
    )
