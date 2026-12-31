"""Offline Streamable HTTP MCP wire audit harness (4-SDK / 6-variant matrix)."""

from __future__ import annotations

import json
import os
import pathlib
import re
import signal
import socket
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Self

from audit.harness import analyze_error_text, redact_obj, redact_text

SYNTHETIC_HTTP_PATH = "/synthetic/http_audit_secret/config.yaml"
DEFAULT_ACCEPT = "application/json, text/event-stream"
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
HEX32_RE = re.compile(r"\b[0-9a-f]{32}\b", re.IGNORECASE)
BARE_JS_ERR_RE = re.compile(r"\b(Error):\s|\b(SyntaxError|TypeError|RangeError|ReferenceError)\b")
HTTP_STACK_RE = re.compile(
    r"(Traceback \(most recent call last\):|(?:^|\n|\s)at\s+(?:async\s+)?\S+\s+\([^)]+:\d+:\d+\)|"
    r'(?:^|\n|\s)at\s+(?:async\s+)?(?:file://)?/\S+:\d+:\d+|File \\?"[^"\\]+\\?", line \d+|&nbsp;at\s+\S+)'
)
HTML_PRE_RE = re.compile(r"<pre>(.*?)</pre>", re.DOTALL | re.IGNORECASE)
AUDITED_HEADERS = (
    "server", "x-powered-by", "access-control-allow-origin",
    "access-control-allow-credentials", "access-control-expose-headers",
)

SERVER_SPECS: dict[str, dict[str, Any]] = {
    "py-1.30.0": {
        "sdk": "py-1.30.0",
        "bootstrap": "FastMCP.streamable_http_app() + uvicorn (127.0.0.1:0, default localhost TransportSecuritySettings)",
        "cmd": ["vendor/venv-mcp1/bin/python", "fixtures/http_py_server.py", "--sdk", "v1"],
    },
    "py-2.4.1": {
        "sdk": "py-2.4.1",
        "bootstrap": "MCPServer.streamable_http_app() + uvicorn (127.0.0.1:0, default localhost TransportSecuritySettings)",
        "cmd": ["vendor/venv-mcp2/bin/python", "fixtures/http_py_server.py", "--sdk", "v2"],
    },
    "ts-1.32.3-raw": {
        "sdk": "ts-1.32.3",
        "bootstrap": "node:http createServer + StreamableHTTPServerTransport (stateful, bare default without Express helper)",
        "cmd": ["node", "fixtures/http_ts_server.mjs", "--sdk", "v1"],
    },
    "ts-1.32.3-express": {
        "sdk": "ts-1.32.3",
        "bootstrap": "createMcpExpressApp() (default localhostHostValidation + express.json) + StreamableHTTPServerTransport",
        "cmd": ["node", "fixtures/http_ts_server.mjs", "--sdk", "v1", "--express"],
    },
    "ts-2.6.0-node": {
        "sdk": "ts-2.6.0",
        "bootstrap": "node:http createServer + NodeStreamableHTTPServerTransport (stateful, bare default without guard helpers)",
        "cmd": ["node", "fixtures/http_ts_server.mjs", "--sdk", "v2"],
    },
    "ts-2.6.0-express": {
        "sdk": "ts-2.6.0",
        "bootstrap": "createMcpExpressApp() (@modelcontextprotocol/express: localhostHostValidation + localhostOriginValidation + express.json) + NodeStreamableHTTPServerTransport",
        "cmd": ["node", "fixtures/http_ts_server.mjs", "--sdk", "v2", "--express"],
    },
}


@dataclass
class RawHttpResponse:
    status: int
    reason: str
    headers: dict[str, str]
    body: str


def _decode_chunked(data: bytes) -> bytes:
    out, pos, n = bytearray(), 0, len(data)
    while pos < n and (end := data.find(b"\r\n", pos)) != -1:
        size_hex = data[pos:end].split(b";", 1)[0].strip()
        if not size_hex:
            break
        try:
            size = int(size_hex, 16)
        except ValueError:
            break
        pos = end + 2
        if size == 0:
            break
        out.extend(data[pos : pos + size])
        pos += size + 2
    return bytes(out)


def raw_http_request(
    port: int, method: str, path: str = "/mcp", *, headers: list[tuple[str, str]] | None = None,
    body: str | bytes = b"", timeout: float = 4.0, sse_read_timeout: float = 0.35,
) -> RawHttpResponse:
    """Send a verbatim HTTP/1.1 request over raw loopback socket without header rewriting."""
    body_bytes = body.encode("utf-8") if isinstance(body, str) else body
    hdrs = list(headers or [])
    lower = {k.lower() for k, _ in hdrs}
    if "host" not in lower:
        hdrs.insert(0, ("Host", f"127.0.0.1:{port}"))
    if "connection" not in lower:
        hdrs.append(("Connection", "close"))
    if body_bytes and "content-length" not in lower:
        hdrs.append(("Content-Length", str(len(body_bytes))))
    raw_req = ("\r\n".join([f"{method} {path} HTTP/1.1", *(f"{k}: {v}" for k, v in hdrs)]) + "\r\n\r\n").encode("latin-1") + body_bytes

    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(raw_req)
        buf, header_end = bytearray(), -1
        while header_end == -1 and (chunk := sock.recv(8192)):
            buf.extend(chunk)
            header_end = buf.find(b"\r\n\r\n")
        if header_end == -1:
            return RawHttpResponse(0, "EOF", {}, buf.decode("utf-8", errors="replace"))
        lines = buf[:header_end].decode("latin-1", errors="replace").split("\r\n")
        body_buf = bytearray(buf[header_end + 4 :])
        parts = lines[0].split(" ", 2)
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        resp_headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                kl, vv = k.strip().lower(), v.strip()
                resp_headers[kl] = f"{resp_headers[kl]}, {vv}" if kl in resp_headers else vv
        is_sse = "text/event-stream" in resp_headers.get("content-type", "").lower()
        is_chunked = "chunked" in resp_headers.get("transfer-encoding", "").lower()
        cl_raw = resp_headers.get("content-length")
        if cl_raw is not None and cl_raw.isdigit():
            want = int(cl_raw)
            while len(body_buf) < want and (chunk := sock.recv(8192)):
                body_buf.extend(chunk)
            raw_body = bytes(body_buf[:want])
        elif is_sse:
            sock.settimeout(sse_read_timeout)
            deadline = time.monotonic() + (1.5 if method == "POST" else sse_read_timeout)
            while time.monotonic() < deadline and b"0\r\n\r\n" not in body_buf:
                if method == "POST" and b"data: {" in body_buf and b"\n\n" in body_buf:
                    sock.settimeout(0.15)
                try:
                    if not (chunk := sock.recv(8192)):
                        break
                    body_buf.extend(chunk)
                except TimeoutError:
                    break
            raw_body = _decode_chunked(bytes(body_buf)) if is_chunked else bytes(body_buf)
        else:
            while not (is_chunked and b"\r\n0\r\n\r\n" in body_buf):
                try:
                    if not (chunk := sock.recv(8192)):
                        break
                    body_buf.extend(chunk)
                except TimeoutError:
                    break
            raw_body = _decode_chunked(bytes(body_buf)) if is_chunked else bytes(body_buf)
    return RawHttpResponse(status, parts[2] if len(parts) >= 3 else "", resp_headers, raw_body.decode("utf-8", errors="replace"))


def parse_wire_payload(body: str, content_type: str) -> dict[str, Any] | list[Any] | None:
    text = body.strip()
    if not text:
        return None
    if "text/event-stream" in content_type.lower() or text.startswith(("event:", "data:", "id:", ":")):
        for line in text.splitlines():
            if line.startswith("data:") and (payload := line[5:].strip()):
                try:
                    return json.loads(payload)
                except json.JSONDecodeError:
                    continue
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def analyze_http_error_surface(
    body: str, content_type: str, *, synthetic_path: str = SYNTHETIC_HTTP_PATH, repo_root: pathlib.Path | None = None
) -> dict[str, Any]:
    parsed = parse_wire_payload(body, content_type)
    candidates = [body]
    if parsed is not None:
        candidates.append(json.dumps(parsed, ensure_ascii=False))
        if isinstance(parsed, dict):
            if isinstance(res := parsed.get("result"), dict):
                candidates.extend(it["text"] for it in (res.get("content") or []) if isinstance(it, dict) and isinstance(it.get("text"), str))
            if isinstance(err := parsed.get("error"), dict) and isinstance(err.get("message"), str):
                candidates.append(err["message"])
    combined = "\n".join(candidates)
    base = analyze_error_text(combined)
    extra = {g for m in BARE_JS_ERR_RE.findall(combined) for g in m if g}
    has_repo = repo_root is not None and (str(repo_root) in combined or str(repo_root.resolve()) in combined)
    return {
        "leaks_synthetic_path": synthetic_path in combined,
        "leaks_abs_path": bool(base["leaks_abs_path"] or synthetic_path in combined or has_repo),
        "leaks_stack_trace": bool(base["leaks_stack_trace"] or HTTP_STACK_RE.search(combined)),
        "exception_classes": sorted(set(base["exception_classes"]) | extra),
    }


def normalize_http_text(text: str, *, port: int | None = None, session_ids: list[str] | None = None, repo_root: pathlib.Path | None = None) -> str:
    out = redact_text(text, repo_root=repo_root, port=port)
    for sid in session_ids or []:
        if sid:
            out = out.replace(sid, "<SESSION_ID>")
    return HEX32_RE.sub("<SESSION_ID>", UUID_RE.sub("<SESSION_ID>", out))


def inspect_session_id(sid: str | None) -> dict[str, Any]:
    if not sid:
        return {"present": False, "stateless_or_sessionless": True, "length": 0, "visible_ascii_only": False, "len_ge_16": False, "format_hint": "none"}
    fmt = "uuid" if UUID_RE.fullmatch(sid) else ("hex32" if HEX32_RE.fullmatch(sid) else "other")
    return {
        "present": True, "stateless_or_sessionless": False, "length": len(sid),
        "visible_ascii_only": all(0x21 <= ord(ch) <= 0x7E for ch in sid), "len_ge_16": len(sid) >= 16, "format_hint": fmt,
    }


def summarize_response(resp: RawHttpResponse, *, port: int, session_ids: list[str], repo_root: pathlib.Path) -> dict[str, Any]:
    ct = resp.headers.get("content-type", "")
    parsed = parse_wire_payload(resp.body, ct)
    snippet = resp.body.strip()
    if "<pre>" in snippet.lower() and (m := HTML_PRE_RE.search(snippet)):
        snippet = m.group(1).replace("<br>", "\n").replace("&nbsp;", " ").strip()
    out: dict[str, Any] = {
        "status": resp.status, "content_type": ct.split(";", 1)[0].strip().lower() if ct else "",
        "body_snippet": normalize_http_text(snippet, port=port, session_ids=session_ids, repo_root=repo_root)[:260],
    }
    if isinstance(parsed, dict):
        if isinstance(err := parsed.get("error"), dict):
            out["rpc_error_code"] = err.get("code")
        elif isinstance(res := parsed.get("result"), dict):
            out["is_error"] = bool(res.get("isError", False))
            if "protocolVersion" in res:
                out["negotiated_version"] = res["protocolVersion"]
    elif isinstance(parsed, list):
        out["batch_len"] = len(parsed)
    return out


_ACTIVE_SERVERS: set[LoopbackServerProcess] = set()


def _clean_child_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k != "NODE_ENV"}


def cleanup_active_servers() -> None:
    for srv in list(_ACTIVE_SERVERS):
        srv.close()


def install_signal_cleanup() -> None:
    def _handle(signum: int, _frame: object) -> None:
        cleanup_active_servers()
        raise SystemExit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGALRM):
        signal.signal(sig, _handle)


class LoopbackServerProcess:
    """Spawn a loopback-only HTTP fixture in its own process group with strict teardown."""

    def __init__(self, cmd: list[str], repo_root: pathlib.Path, *, startup_timeout: float = 15.0) -> None:
        self.cmd = [str(repo_root / a) if a.startswith(("vendor/", "fixtures/")) else a for a in cmd]
        self.repo_root, self.startup_timeout = repo_root, startup_timeout
        self.proc: subprocess.Popen[str] | None = None
        self.pgid: int | None = None
        self.port = 0

    def __enter__(self) -> Self:
        self.proc = subprocess.Popen(
            self.cmd, cwd=str(self.repo_root), env=_clean_child_env(),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
        self.pgid = os.getpgid(self.proc.pid)
        _ACTIVE_SERVERS.add(self)
        assert self.proc.stdout is not None
        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if line := self.proc.stdout.readline():
                try:
                    info = json.loads(line.strip())
                    if isinstance(info, dict) and isinstance(info.get("port"), int):
                        self.port = info["port"]
                        return self
                except json.JSONDecodeError:
                    continue
            if self.proc.poll() is not None:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"Fixture exited early ({self.proc.returncode}): {err[:400]}")
        raise TimeoutError(f"Fixture failed to print readiness JSON: {self.cmd}")

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        _ACTIVE_SERVERS.discard(self)
        proc, pgid, self.proc, self.pgid = self.proc, self.pgid, None, None
        if proc is None:
            return
        if proc.poll() is None:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(pgid, sig) if pgid is not None else (proc.terminate() if sig == signal.SIGTERM else proc.kill())
                except ProcessLookupError:
                    break
                try:
                    proc.wait(timeout=3.0)
                    break
                except subprocess.TimeoutExpired:
                    continue
        for stream in (proc.stdout, proc.stderr):
            if stream:
                try:
                    stream.close()
                except OSError:
                    pass


def _init_body(req_id: int = 1, version: str = "2025-11-25") -> str:
    return json.dumps({"jsonrpc": "2.0", "id": req_id, "method": "initialize", "params": {"protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "http-wire-audit", "version": "1.0.0"}}})


def _list_body(req_id: int = 2) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": req_id, "method": "tools/list"})


def _call_body(name: str, args: dict[str, Any], req_id: int = 3) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": args}})


def _open_session(port: int, *, version: str = "2025-11-25", extra: list[tuple[str, str]] | None = None) -> tuple[RawHttpResponse, str | None, str]:
    init = raw_http_request(port, "POST", headers=[("Content-Type", "application/json"), ("Accept", DEFAULT_ACCEPT), *(extra or [])], body=_init_body(1, version))
    sid = init.headers.get("mcp-session-id")
    parsed = parse_wire_payload(init.body, init.headers.get("content-type", ""))
    neg = str(parsed["result"].get("protocolVersion") or version) if isinstance(parsed, dict) and isinstance(parsed.get("result"), dict) else version
    if init.status == 200:
        nh = [("Content-Type", "application/json"), ("Accept", DEFAULT_ACCEPT), ("MCP-Protocol-Version", neg)] + ([("MCP-Session-Id", sid)] if sid else [])
        raw_http_request(port, "POST", headers=nh, body=json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}))
    return init, sid, neg


def _probe_target(spec: dict[str, Any], repo_root: pathlib.Path) -> dict[str, Any]:
    sids: list[str] = []
    json_hdrs = [("Content-Type", "application/json"), ("Accept", DEFAULT_ACCEPT)]

    with LoopbackServerProcess(spec["cmd"], repo_root) as srv:
        p = srv.port
        def summ(r: RawHttpResponse) -> dict[str, Any]:
            return summarize_response(r, port=p, session_ids=sids, repo_root=repo_root)

        # Cat H1: DNS Rebinding (Host and Origin)
        base_init, base_sid, base_neg = _open_session(p)
        loop_init, loop_sid, _ = _open_session(p, extra=[("Origin", f"http://127.0.0.1:{p}")])
        sids.extend(s for s in (base_sid, loop_sid) if s)
        bh = [*json_hdrs, ("MCP-Protocol-Version", base_neg)] + ([("MCP-Session-Id", base_sid)] if base_sid else [])
        h1 = {
            "baseline_init_no_origin": summ(base_init),
            "baseline_init_loopback_origin": summ(loop_init),
            "baseline_post_init_tools_call": summ(raw_http_request(p, "POST", headers=bh, body=_call_body("echo", {"message": "ok"}, 3))),
            "evil_origin_init": summ(raw_http_request(p, "POST", headers=[*json_hdrs, ("Origin", "https://evil.example")], body=_init_body(10))),
            "evil_origin_post_init_tools_call": summ(raw_http_request(p, "POST", headers=[*bh, ("Origin", "https://evil.example")], body=_call_body("echo", {"message": "evil"}, 4))),
            "null_origin_init": summ(raw_http_request(p, "POST", headers=[*json_hdrs, ("Origin", "null")], body=_init_body(11))),
            "spoofed_host_init": summ(raw_http_request(p, "POST", headers=[("Host", "evil.example"), *json_hdrs], body=_init_body(12))),
            "prefix_bypass_host_init": summ(raw_http_request(p, "POST", headers=[("Host", "127.0.0.1.evil.example"), *json_hdrs], body=_init_body(13))),
            "prefix_bypass_origin_ip_init": summ(raw_http_request(p, "POST", headers=[*json_hdrs, ("Origin", "http://127.0.0.1.evil.example")], body=_init_body(14))),
            "prefix_bypass_origin_localhost_init": summ(raw_http_request(p, "POST", headers=[*json_hdrs, ("Origin", "http://localhost.evil.example")], body=_init_body(15))),
            "colon_suffix_host_init": summ(raw_http_request(p, "POST", headers=[("Host", "127.0.0.1:evil.example"), *json_hdrs], body=_init_body(16))),
            "colon_suffix_origin_init": summ(raw_http_request(p, "POST", headers=[*json_hdrs, ("Origin", "http://127.0.0.1:evil.example")], body=_init_body(17))),
        }

        # Cat H2: MCP-Protocol-Version enforcement
        _, h2_sid, h2_neg = _open_session(p, version="2025-11-25")
        h2_26_init, h2_26_sid, _ = _open_session(p, version="2026-07-28")
        sids.extend(s for s in (h2_sid, h2_26_sid) if s)
        h2c = [*json_hdrs] + ([("MCP-Session-Id", h2_sid)] if h2_sid else [])
        h2c26 = [*json_hdrs] + ([("MCP-Session-Id", h2_26_sid)] if h2_26_sid else [])
        h2 = {
            "valid_negotiated_version": summ(raw_http_request(p, "POST", headers=[*h2c, ("MCP-Protocol-Version", h2_neg)], body=_list_body(20))),
            "omitted_version_header": summ(raw_http_request(p, "POST", headers=h2c, body=_list_body(21))),
            "unsupported_version_1999": summ(raw_http_request(p, "POST", headers=[*h2c, ("MCP-Protocol-Version", "1999-01-01")], body=_list_body(22))),
            "cross_era_2026_on_2025_session": summ(raw_http_request(p, "POST", headers=[*h2c, ("MCP-Protocol-Version", "2026-07-28")], body=_list_body(23))),
            "init_requesting_2026_07_28": summ(h2_26_init),
            "cross_era_2025_on_2026_init": summ(raw_http_request(p, "POST", headers=[*h2c26, ("MCP-Protocol-Version", "2025-11-25")], body=_list_body(24))),
            "cross_era_2026_on_2026_init": summ(raw_http_request(p, "POST", headers=[*h2c26, ("MCP-Protocol-Version", "2026-07-28")], body=_list_body(25))),
        }

        # Cat H3: Session lifecycle and MCP-Session-Id integrity
        _, h3_sid, h3_neg = _open_session(p)
        if h3_sid:
            sids.append(h3_sid)
        forged = "forged-unknown-session-id-0000"
        sid_h3 = [("MCP-Session-Id", h3_sid)] if h3_sid else []
        h3 = {
            "session_id_format": inspect_session_id(h3_sid),
            "missing_session_id": summ(raw_http_request(p, "POST", headers=[*json_hdrs, ("MCP-Protocol-Version", h3_neg)], body=_list_body(30))),
            "forged_session_id": summ(raw_http_request(p, "POST", headers=[*json_hdrs, ("MCP-Protocol-Version", h3_neg), ("MCP-Session-Id", forged)], body=_list_body(31))),
            "get_sse_valid_control": summ(raw_http_request(p, "GET", headers=[("Accept", "text/event-stream"), ("MCP-Protocol-Version", h3_neg), *sid_h3])),
            "get_sse_forged_session": summ(raw_http_request(p, "GET", headers=[("Accept", "text/event-stream"), ("MCP-Protocol-Version", h3_neg), ("MCP-Session-Id", forged)])),
            "get_sse_evil_origin": summ(raw_http_request(p, "GET", headers=[("Accept", "text/event-stream"), ("MCP-Protocol-Version", h3_neg), ("Origin", "https://evil.example"), *sid_h3])),
            "delete_termination": summ(raw_http_request(p, "DELETE", headers=[("MCP-Protocol-Version", h3_neg), *sid_h3])),
            "replay_after_delete": summ(raw_http_request(p, "POST", headers=[*json_hdrs, ("MCP-Protocol-Version", h3_neg), *sid_h3], body=_list_body(32))),
        }

        # Cat H4 & H5: Framing, CSRF Content-Type, Accept, malformed input, error surface, headers
        _, h4_sid, h4_neg = _open_session(p)
        if h4_sid:
            sids.append(h4_sid)
        sh4 = [("MCP-Protocol-Version", h4_neg)] + ([("MCP-Session-Id", h4_sid)] if h4_sid else [])
        malformed_resp = raw_http_request(p, "POST", headers=[*json_hdrs, *sh4], body="{bad json")
        h4 = {
            "content_type_text_plain": summ(raw_http_request(p, "POST", headers=[("Content-Type", "text/plain"), ("Accept", DEFAULT_ACCEPT), *sh4], body=_list_body(40))),
            "missing_accept_header": summ(raw_http_request(p, "POST", headers=[("Content-Type", "application/json"), *sh4], body=_list_body(41))),
            "accept_text_plain": summ(raw_http_request(p, "POST", headers=[("Content-Type", "application/json"), ("Accept", "text/plain"), *sh4], body=_list_body(42))),
            "malformed_json": summ(malformed_resp),
            "jsonrpc_batch_array": summ(raw_http_request(p, "POST", headers=[*json_hdrs, *sh4], body=json.dumps([{"jsonrpc": "2.0", "id": 43, "method": "tools/list"}]))),
            "unsupported_method_put": summ(raw_http_request(p, "PUT", headers=[*json_hdrs, *sh4], body="{}")),
        }
        fail_resp = raw_http_request(p, "POST", headers=[*json_hdrs, *sh4], body=_call_body("fail_tool", {"tag": "h5"}, 50))
        h5 = {
            "unhandled_tool_exception": {**summ(fail_resp), **analyze_http_error_surface(fail_resp.body, fail_resp.headers.get("content-type", ""), repo_root=repo_root)},
            "malformed_json_error_surface": analyze_http_error_surface(malformed_resp.body, malformed_resp.headers.get("content-type", ""), repo_root=repo_root),
            "default_response_headers": {**{h: base_init.headers.get(h) for h in AUDITED_HEADERS}, "all_header_names": sorted(base_init.headers)},
        }

    return {"sdk": spec["sdk"], "bootstrap": spec["bootstrap"], "h1_dns_rebinding": h1, "h2_protocol_version": h2, "h3_session_lifecycle": h3, "h4_framing_csrf_malformed": h4, "h5_error_surface_headers": h5}


def _run_interop_pair(client_cmd: list[str], server_spec: dict[str, Any], repo_root: pathlib.Path) -> dict[str, Any]:
    with LoopbackServerProcess(server_spec["cmd"], repo_root) as srv:
        cmd = [str(repo_root / a) if a.startswith(("vendor/", "fixtures/")) else a for a in client_cmd] + [f"http://127.0.0.1:{srv.port}/mcp"]
        proc = subprocess.run(cmd, cwd=str(repo_root), env=_clean_child_env(), capture_output=True, text=True, timeout=20, check=False)
        out = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else ""
        data: dict[str, Any]
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            data = {"ok": False, "error": (proc.stderr or proc.stdout).strip()[:240]}
        data["exit_code"] = proc.returncode
        return redact_obj(data, repo_root=repo_root, port=srv.port)


def count_orphan_fixture_processes(repo_root: pathlib.Path | None = None) -> list[str]:
    out = subprocess.check_output(["ps", "-Ao", "pid=,ppid=,pgid=,command="], text=True, timeout=10)
    me = str(os.getpid())
    roots = {str(repo_root), str(repo_root.resolve())} if repo_root is not None else None
    return [
        s for line in out.splitlines() if (s := line.strip()) and s.split(None, 1)[0] != me
        and any(tok in s for tok in ("fixtures/http_py_server.py", "fixtures/http_ts_server.mjs"))
        and (roots is None or any(r in s for r in roots))
    ]


def run_http_audit(repo_root: pathlib.Path) -> dict[str, Any]:
    targets = {name: _probe_target(spec, repo_root) for name, spec in SERVER_SPECS.items()}
    py2_cli = ["vendor/venv-mcp2/bin/python", "fixtures/http_py_client.py", "v2"]
    py1_cli = ["vendor/venv-mcp1/bin/python", "fixtures/http_py_client.py", "v1"]
    interop = {
        "py-2.4.1->ts-2.6.0-node": _run_interop_pair(py2_cli, SERVER_SPECS["ts-2.6.0-node"], repo_root),
        "py-2.4.1->ts-2.6.0-express": _run_interop_pair(py2_cli, SERVER_SPECS["ts-2.6.0-express"], repo_root),
        "ts-2.6.0->py-2.4.1": _run_interop_pair(["node", "fixtures/http_ts_client.mjs", "v2"], SERVER_SPECS["py-2.4.1"], repo_root),
        "py-1.30.0->ts-1.32.3-raw": _run_interop_pair(py1_cli, SERVER_SPECS["ts-1.32.3-raw"], repo_root),
        "py-1.30.0->ts-1.32.3-express": _run_interop_pair(py1_cli, SERVER_SPECS["ts-1.32.3-express"], repo_root),
        "ts-1.32.3->py-1.30.0": _run_interop_pair(["node", "fixtures/http_ts_client.mjs", "v1"], SERVER_SPECS["py-1.30.0"], repo_root),
    }
    orphans = count_orphan_fixture_processes(repo_root)
    if orphans:
        raise RuntimeError(f"Orphan HTTP fixture processes detected after teardown: {orphans}")
    return redact_obj(
        {
            "schema_version": "3.0-http", "synthetic_secret_path": SYNTHETIC_HTTP_PATH,
            "target_order": list(SERVER_SPECS), "targets": targets,
            "cross_language_http_interop": interop, "orphan_processes_remaining": 0,
        },
        repo_root=repo_root,
    )
