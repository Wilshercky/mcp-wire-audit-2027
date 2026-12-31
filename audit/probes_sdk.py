"""Category 1 (SDK wire drift) and SDK-level checks for Categories 2, 3, and 4."""

from __future__ import annotations

import json
import pathlib
import subprocess
from typing import Any

from audit.harness import StdioJsonRpcClient, analyze_error_text, inspect_schema_keywords

SDK_SERVER_130 = r'''
from mcp import types
from mcp.server.fastmcp import FastMCP
app = FastMCP("sdk-audit-130")
@app.tool()
def echo_opt(msg: str, opt: str | None = None) -> dict: return {"msg": msg, "opt": opt, "received_keys": sorted(locals().keys())}
@app.tool()
def scalar_out(n: int) -> int: return n * 2
@app.tool()
def mixed_surface() -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text="annotated-text", annotations=types.Annotations(audience=["assistant"], priority=0.8)), types.EmbeddedResource(type="resource", resource=types.BlobResourceContents(uri="audit://blob/item", mimeType="application/octet-stream", blob="Y29udGVudA=="))], _meta={"auditTrace": "sdk-130"})
@app.tool()
def raise_err() -> str: raise RuntimeError("boom /private/secret/internal.py")
@app.resource("audit://doc/{name}")
def read_doc(name: str) -> str: return f"doc:{name}"
app.run(transport="stdio")
'''

SDK_SERVER_241 = r'''
from typing import Annotated
from pydantic import BaseModel
from mcp import types
from mcp.server.elicitation import AcceptedElicitation, ElicitationResult
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.resolve import Elicit, Resolve
app = MCPServer("sdk-audit-241", log_level=None)
class ConfirmForm(BaseModel):
    confirm: bool
    note: str | None = None
def ask_approval(target: str) -> Elicit[ConfirmForm]: return Elicit(f"Approve {target}?", ConfirmForm)
@app.tool()
def echo_opt(msg: str, opt: str | None = None) -> dict: return {"msg": msg, "opt": opt, "received_keys": sorted(locals().keys())}
@app.tool()
def scalar_out(n: int) -> int: return n * 2
@app.tool()
def mixed_surface() -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text="annotated-text", annotations=types.Annotations(audience=["assistant"], priority=0.8)), types.EmbeddedResource(type="resource", resource=types.BlobResourceContents(uri="audit://blob/item", mime_type="application/octet-stream", blob="Y29udGVudA=="))], meta={"auditTrace": "sdk-241"})
@app.tool()
def raise_err() -> str: raise RuntimeError("boom /private/secret/internal.py")
@app.tool()
def elicit_action(target: str, approval: Annotated[ElicitationResult[ConfirmForm], Resolve(ask_approval)]) -> dict:
    return {"target": target, "action": "accept", "confirm": approval.data.confirm, "note": approval.data.note} if isinstance(approval, AcceptedElicitation) else {"target": target, "action": approval.action}
@app.tool()
def raw_input_required(tag: str) -> types.InputRequiredResult: return types.InputRequiredResult(request_state=f"state:{tag}")
@app.resource("audit://doc/{name}")
def read_doc(name: str) -> str: return f"doc:{name}"
app.run(transport="stdio")
'''

URI_ECHO_130 = "import asyncio\nfrom mcp.server.lowlevel import Server\nfrom mcp.server.stdio import stdio_server\nsrv = Server('uri-echo-130')\n@srv.read_resource()\nasync def read_res(uri): return str(uri)\nasync def main():\n    async with stdio_server() as (r, w): await srv.run(r, w, srv.create_initialization_options())\nasyncio.run(main())\n"
URI_ECHO_241 = "import asyncio\nfrom mcp import types\nfrom mcp.server.lowlevel import Server\nfrom mcp.server.stdio import stdio_server\nasync def on_read(ctx, params): return types.ReadResourceResult(contents=[types.TextResourceContents(uri=params.uri, text=str(params.uri))])\nsrv = Server('uri-echo-241', on_read_resource=on_read)\nasync def main():\n    async with stdio_server() as (r, w): await srv.run(r, w, srv.create_initialization_options())\nasyncio.run(main())\n"
K_PROTO, K_CAPS, K_CINFO, K_SINFO = (
    "io.modelcontextprotocol/protocolVersion", "io.modelcontextprotocol/clientCapabilities",
    "io.modelcontextprotocol/clientInfo", "io.modelcontextprotocol/serverInfo",
)
URI_SAMPLES = ("file:///tmp/hello world.txt", "file:///tmp/hello%20world.txt", "file:///tmp/%2e%2e/secret.txt", "test://UPPER/with space", "test://host/%2Fslash")


def _mmeta(caps: dict[str, Any] | None = None, *, client_info: Any = "OMIT") -> dict[str, Any]:
    meta: dict[str, Any] = {K_PROTO: "2026-07-28", K_CAPS: caps or {}}
    if client_info != "OMIT":
        meta[K_CINFO] = client_info
    return meta


def _summary(resp: dict[str, Any]) -> dict[str, Any]:
    if "error" in resp:
        e = resp["error"]
        return {"kind": "rpc_error", "code": e.get("code"), "message": e.get("message"), "has_data": e.get("data") not in ("", None)}
    res = resp.get("result", {})
    return {"kind": "tool_error" if res.get("isError") else "ok", "isError": bool(res.get("isError", False)), "resultType": res.get("resultType")}


def _first_text(resp: dict[str, Any]) -> str | None:
    res = resp.get("result") or {}
    for key in ("contents", "content"):
        items = res.get(key)
        if isinstance(items, list) and items and isinstance(items[0], dict) and isinstance(items[0].get("text"), str):
            return items[0]["text"]
    return None


def _py_json(py_bin: pathlib.Path, code: str) -> dict[str, Any]:
    return json.loads(subprocess.check_output([str(py_bin), "-c", code], text=True, timeout=20))


def run_sdk_probes(repo_root: pathlib.Path) -> dict[str, Any]:
    py130, py241 = repo_root / ".venvs/mcp-1.30.0/bin/python", repo_root / ".venvs/mcp-2.4.1/bin/python"
    pairs = (("mcp_1_30_0", py130, SDK_SERVER_130), ("mcp_2_4_1", py241, SDK_SERVER_241))

    proto_neg: dict[str, Any] = {}
    ci_probe: dict[str, Any] = {}
    for label, py_bin, script in pairs:
        for ver, key in (("2025-11-25", "init_2025_11_25"), ("2026-07-28", "init_2026_07_28")):
            with StdioJsonRpcClient([str(py_bin), "-c", script]) as c:
                proto_neg[f"{label}_{key}"] = c.initialize(protocol_version=ver).get("result", {}).get("protocolVersion")
        with StdioJsonRpcClient([str(py_bin), "-c", script]) as c:
            ci_probe[f"{label}_init_omit_clientInfo"] = _summary(c.initialize(omit_client_info=True))
        with StdioJsonRpcClient([str(py_bin), "-c", script]) as c:
            proto_neg[f"{label}_modern_no_init"] = _summary(c.request("tools/list", {"_meta": _mmeta()}))
        with StdioJsonRpcClient([str(py_bin), "-c", script]) as c:
            c.initialize()
            proto_neg[f"{label}_modern_after_init"] = _summary(c.request("tools/list", {"_meta": _mmeta()}))

    with StdioJsonRpcClient([str(py130), "-c", SDK_SERVER_130]) as c:
        proto_neg["mcp_1_30_0_bare_no_init"] = _summary(c.request("tools/list", {}))

    with StdioJsonRpcClient([str(py241), "-c", SDK_SERVER_241]) as c:
        disc = c.request("server/discover", {"_meta": _mmeta()})
        proto_neg["mcp_2_4_1_server_discover_modern"] = {
            "ok": "result" in disc,
            "resultType": disc.get("result", {}).get("resultType"),
            "stamps_serverInfo": K_SINFO in (disc.get("result", {}).get("_meta") or {}),
        }
        ci_probe["mcp_2_4_1_modern_omit_clientInfo"] = {"ok": "result" in disc}
        ci_probe["mcp_2_4_1_modern_null_clientInfo"] = _summary(c.request("tools/list", {"_meta": _mmeta(client_info=None)}))
        proto_neg["mcp_2_4_1_init_after_modern"] = _summary(c.initialize(send_initialized=False))

    ir_probe: dict[str, Any] = {}
    rs_probe: dict[str, Any] = {}
    with StdioJsonRpcClient([str(py241), "-c", SDK_SERVER_241]) as c:
        ir_probe["without_elicitation_capability"] = _summary(c.request("tools/call", {"name": "elicit_action", "arguments": {"target": "alpha"}, "_meta": _mmeta()}))
        caps = {"elicitation": {"form": {}}}
        res_ir = c.request("tools/call", {"name": "elicit_action", "arguments": {"target": "alpha"}, "_meta": _mmeta(caps)}).get("result", {})
        key0, state = min((res_ir.get("inputRequests") or {}).keys()), res_ir.get("requestState", "")
        ir_probe["with_elicitation_capability"] = {"resultType": res_ir.get("resultType"), "key": key0, "sealed_v1": state.startswith("v1.")}
        for name, target, st, resp_body, bucket in (
            ("accept_with_content_null", "alpha", state, {"action": "accept", "content": None}, ir_probe),
            ("decline_with_content_null", "alpha", state, {"action": "decline", "content": None}, ir_probe),
            ("valid_continuation", "alpha", state, {"action": "accept", "content": {"confirm": True, "note": "ok"}}, rs_probe),
            ("mutated_argument_continuation", "beta-mutated", state, {"action": "accept", "content": {"confirm": True}}, rs_probe),
            ("tampered_request_state", "alpha", state[:-4] + "AAAA", {"action": "accept", "content": {"confirm": True}}, rs_probe),
        ):
            bucket[name] = _summary(
                c.request("tools/call", {"name": "elicit_action", "arguments": {"target": target}, "requestState": st, "inputResponses": {key0: resp_body}, "_meta": _mmeta(caps)})
            )
        ir_probe["mcp_2_4_1_param_validation_error"] = _summary(c.request("tools/call", {"name": 12345, "_meta": _mmeta()}))

    with StdioJsonRpcClient([str(py241), "-c", SDK_SERVER_241]) as c:
        c.initialize()
        ir_probe["input_required_on_legacy_2025"] = _summary(c.request("tools/call", {"name": "raw_input_required", "arguments": {"tag": "x"}}))
    with StdioJsonRpcClient([str(py130), "-c", SDK_SERVER_130]) as c:
        c.initialize()
        ir_probe["mcp_1_30_0_param_validation_error"] = _summary(c.request("tools/call", {"name": 12345}))
    ir_probe["client_session_allow_input_required_default"] = _py_json(
        py241, "import inspect, json; from mcp.client.session import ClientSession; print(json.dumps({'default': inspect.signature(ClientSession.call_tool).parameters['allow_input_required'].default}))"
    )["default"]

    rt_probe, sc_probe = {}, {}
    with StdioJsonRpcClient([str(py130), "-c", SDK_SERVER_130]) as c:
        c.initialize()
        r = c.request("tools/call", {"name": "scalar_out", "arguments": {"n": 7}})["result"]
        rt_probe["mcp_1_30_0_legacy_has_resultType"], sc_probe["mcp_1_30_0_scalar_wire"] = "resultType" in r, r.get("structuredContent")
    with StdioJsonRpcClient([str(py241), "-c", SDK_SERVER_241]) as c:
        c.initialize()
        r = c.request("tools/call", {"name": "scalar_out", "arguments": {"n": 7}})["result"]
        rt_probe["mcp_2_4_1_legacy_has_resultType"], sc_probe["mcp_2_4_1_legacy_scalar_wire"] = "resultType" in r, r.get("structuredContent")
    with StdioJsonRpcClient([str(py241), "-c", SDK_SERVER_241]) as c:
        r = c.request("tools/call", {"name": "scalar_out", "arguments": {"n": 7}, "_meta": _mmeta()})["result"]
        rt_probe["mcp_2_4_1_modern_resultType"], sc_probe["mcp_2_4_1_modern_scalar_wire"] = r.get("resultType"), r.get("structuredContent")
    fcode = "import json; from mcp import types; print(json.dumps({k: f.alias for k, f in types.CallToolResult.model_fields.items()}))"
    sc_probe["mcp_1_30_0_model_fields"], sc_probe["mcp_2_4_1_model_fields"] = _py_json(py130, fcode), _py_json(py241, fcode)

    ucode = (
        "import json; from mcp import types; "
        f"xs={list(URI_SAMPLES)!r}; "
        "print(json.dumps({u:{'type':type(types.ReadResourceRequestParams(uri=u).uri).__name__,'model_dump':types.ReadResourceRequestParams(uri=u).model_dump(by_alias=True,mode='json',exclude_none=True)['uri']} for u in xs}))"
    )
    cat2_sdk: dict[str, Any] = {
        "mcp_1_30_0_uri_model": _py_json(py130, ucode),
        "mcp_2_4_1_uri_model": _py_json(py241, ucode),
        "live_raw_wire_uri_handler": {},
        "live_resource_template": {},
    }
    for label, py_bin, echo_script in (("mcp_1_30_0", py130, URI_ECHO_130), ("mcp_2_4_1", py241, URI_ECHO_241)):
        with StdioJsonRpcClient([str(py_bin), "-c", echo_script]) as c:
            c.initialize()
            cat2_sdk["live_raw_wire_uri_handler"][label] = {
                u: _first_text(c.request("resources/read", {"uri": u})) for u in URI_SAMPLES
            }

    cat3_sdk: dict[str, Any] = {}
    cat4_sdk: dict[str, Any] = {}
    for label, py_bin, script in pairs:
        with StdioJsonRpcClient([str(py_bin), "-c", script]) as c:
            c.initialize()
            tpl_res: dict[str, Any] = {}
            for k, uri in (("normal", "audit://doc/readme"), ("encoded_dotdot", "audit://doc/..%2Fsecret"), ("raw_space", "audit://doc/hello world")):
                resp = c.request("resources/read", {"uri": uri})
                tpl_res[k] = {"kind": _summary(resp)["kind"], "received": _first_text(resp)}
            cat2_sdk["live_resource_template"][label] = tpl_res

            echo_t = next(t for t in c.request("tools/list", {})["result"]["tools"] if t["name"] == "echo_opt")
            r_extra = c.request("tools/call", {"name": "echo_opt", "arguments": {"msg": "a", "undeclaredKey": "x"}})
            extra_payload = json.loads(_first_text(r_extra) or "{}")
            r_meta = c.request("tools/call", {"name": "echo_opt", "arguments": {"msg": "a"}, "_meta": {"auditProbe": "p1"}})
            cat3_sdk[label] = {
                "echo_opt_schema_keywords": inspect_schema_keywords(echo_t.get("inputSchema", {})),
                "omit_optional": _summary(c.request("tools/call", {"name": "echo_opt", "arguments": {"msg": "a"}}))["kind"],
                "explicit_null_optional": _summary(c.request("tools/call", {"name": "echo_opt", "arguments": {"msg": "a", "opt": None}}))["kind"],
                "undeclared_extra_key": {
                    "kind": _summary(r_extra)["kind"],
                    "handler_received_keys": extra_payload.get("received_keys"),
                    "extra_delivered_to_handler": "undeclaredKey" in (extra_payload.get("received_keys") or []),
                },
                "request_meta_echoed": "auditProbe" in json.dumps(r_meta.get("result", {}).get("_meta") or {}),
            }
            r_err = c.request("tools/call", {"name": "raise_err", "arguments": {}})
            err_txt = json.dumps(r_err)
            mix = c.request("tools/call", {"name": "mixed_surface", "arguments": {}}).get("result", {})
            cat4_sdk[label] = {
                "tool_exception": {"kind": _summary(r_err)["kind"], **analyze_error_text(err_txt), "leaks_runtime_message": "boom /private/secret/internal.py" in err_txt},
                "mixed_surface": {
                    "content_types": [b.get("type") for b in mix.get("content", [])],
                    "has_annotations": any("annotations" in b for b in mix.get("content", [])),
                    "has_blob": any(isinstance(b.get("resource"), dict) and "blob" in b["resource"] for b in mix.get("content", [])),
                    "response_meta_keys": sorted((mix.get("_meta") or {}).keys()),
                },
            }

    return {
        "category_1_sdk_wire_drift": {"protocol_negotiation": proto_neg, "omitted_client_info": ci_probe, "input_required_wire": ir_probe, "request_state_continuation": rs_probe, "result_type": rt_probe, "structured_content": sc_probe},
        "category_2_sdk_uri_canonicalization": cat2_sdk,
        "category_3_sdk_schema_and_meta": cat3_sdk,
        "category_4_sdk_errors_and_surfaces": cat4_sdk,
    }
