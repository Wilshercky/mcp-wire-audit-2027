"""Deterministic stdio JSON-RPC / NDJSON client, loopback HTTP fixture, and redaction helpers."""

from __future__ import annotations

import http.server
import json
import os
import pathlib
import queue
import re
import subprocess
import threading
import time
from typing import Any, Self

SEALED_TOKEN_RE = re.compile(r"\bv1\.[A-Za-z0-9_-]{20,}\b")
LOOPBACK_PORT_RE = re.compile(r"(127\.0\.0\.1|localhost):\d{2,5}")
ABS_UNIX_PATH_RE = re.compile(r"/(?:Users|home|private|var|tmp|opt|etc)/[^\s\"'<>|]+")
ERROR_CLASS_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]*(?:Error|Exception|Warning))\b")
EXC_REPR_RE = re.compile(r"\b([A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+)\((?=\\*[\"'])")
STACK_TRACE_RE = re.compile(r"(Traceback \(most recent call last\):|\n\s+at\s+\S+\s+\([^)]+:\d+:\d+\)|File \"[^\"]+\", line \d+)")
SCHEMA_KEYWORDS = ("anyOf", "oneOf", "allOf", "format", "patternProperties", "additionalProperties", "$defs", "$ref")


def encode_ndjson(payload: dict[str, Any]) -> bytes:
    return (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def decode_ndjson(line: bytes | str) -> dict[str, Any]:
    raw = line.decode("utf-8", errors="replace") if isinstance(line, bytes) else line
    data = json.loads(raw.strip())
    if not isinstance(data, dict):
        raise TypeError(f"Expected JSON object frame, got {type(data).__name__}")
    return data


def redact_text(
    text: str,
    *,
    tmpdir: pathlib.Path | str | None = None,
    repo_root: pathlib.Path | str | None = None,
    port: int | None = None,
) -> str:
    out, pairs = text, []
    for val, token in ((tmpdir, "<TMPDIR>"), (repo_root, "<REPO>")):
        if val is not None:
            p = pathlib.Path(val)
            pairs.extend((c, token) for c in {str(p), str(p.resolve())})
    home = str(pathlib.Path.home())
    if home and home != "/":
        pairs.append((home, "<HOME>"))
    for src, dst in sorted(pairs, key=lambda kv: len(kv[0]), reverse=True):
        if src:
            out = out.replace(src, dst)
    if port is not None:
        out = out.replace(f"127.0.0.1:{port}", "127.0.0.1:<PORT>").replace(f"localhost:{port}", "localhost:<PORT>")
    return SEALED_TOKEN_RE.sub("v1.<SEALED_TOKEN>", LOOPBACK_PORT_RE.sub(r"\1:<PORT>", out))


def redact_obj(obj: Any, **kw: Any) -> Any:
    if isinstance(obj, str):
        return redact_text(obj, **kw)
    if isinstance(obj, list):
        return [redact_obj(v, **kw) for v in obj]
    if isinstance(obj, dict):
        return {redact_text(str(k), **kw): redact_obj(v, **kw) for k, v in obj.items()}
    return obj


def inspect_schema_keywords(schema: Any) -> dict[str, int]:
    counts: dict[str, int] = {k: 0 for k in (*SCHEMA_KEYWORDS, "anyOf_null")}

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for kw in SCHEMA_KEYWORDS:
                if kw in node:
                    counts[kw] += 1
            if isinstance(node.get("anyOf"), list) and any(isinstance(a, dict) and a.get("type") == "null" for a in node["anyOf"]):
                counts["anyOf_null"] += 1
            for val in node.values():
                walk(val)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(schema)
    return {k: v for k, v in counts.items() if v > 0}


def is_schema_nullable(prop_schema: Any) -> bool:
    """Return True when a JSON Schema property explicitly permits null."""
    if not isinstance(prop_schema, dict):
        return False
    t = prop_schema.get("type")
    if t == "null" or (isinstance(t, list) and "null" in t):
        return True
    return any(
        isinstance(prop_schema.get(kw), list)
        and any(isinstance(a, dict) and a.get("type") == "null" for a in prop_schema[kw])
        for kw in ("anyOf", "oneOf")
    )


def analyze_error_text(text: str, *, tmpdir: pathlib.Path | str | None = None) -> dict[str, Any]:
    has_tmp = tmpdir is not None and (str(tmpdir) in text or str(pathlib.Path(tmpdir).resolve()) in text)
    return {
        "leaks_abs_path": bool(has_tmp or ABS_UNIX_PATH_RE.search(text)),
        "leaks_stack_trace": bool(STACK_TRACE_RE.search(text)),
        "exception_classes": sorted(set(ERROR_CLASS_RE.findall(text)) | set(EXC_REPR_RE.findall(text))),
    }


class StdioJsonRpcClient:
    """Spawn a local stdio MCP server and exchange raw NDJSON JSON-RPC frames."""

    def __init__(self, cmd: list[str], *, cwd: pathlib.Path | str | None = None, env: dict[str, str] | None = None, timeout: float = 15.0) -> None:
        self.cmd, self.cwd, self.env, self.timeout = cmd, (str(cwd) if cwd else None), env, timeout
        self.proc: subprocess.Popen[bytes] | None = None
        self._next_id = 1
        self._out_q: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._stderr: list[str] = []
        self._threads: list[threading.Thread] = []

    def __enter__(self) -> Self:
        merged = dict(os.environ, **(self.env or {}))
        self.proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=self.cwd, env=merged)
        self._threads = [threading.Thread(target=fn, daemon=True) for fn in (self._read_stdout, self._read_stderr)]
        for t in self._threads:
            t.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _read_stdout(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        try:
            for raw in self.proc.stdout:
                if raw.strip():
                    try:
                        self._out_q.put(decode_ndjson(raw))
                    except (ValueError, TypeError, json.JSONDecodeError):
                        self._stderr.append(f"[non-json] {raw.decode('utf-8', 'replace').strip()}")
        finally:
            self._out_q.put(None)

    def _read_stderr(self) -> None:
        assert self.proc is not None and self.proc.stderr is not None
        for raw in self.proc.stderr:
            self._stderr.append(raw.decode("utf-8", errors="replace").rstrip("\n"))

    def send_raw(self, message: dict[str, Any]) -> None:
        assert self.proc is not None and self.proc.stdin is not None
        self.proc.stdin.write(encode_ndjson(message))
        self.proc.stdin.flush()

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        self.send_raw({"jsonrpc": "2.0", "method": method, **({"params": params} if params is not None else {})})

    def request(self, method: str, params: dict[str, Any] | None = None, *, timeout: float | None = None) -> dict[str, Any]:
        req_id, self._next_id = self._next_id, self._next_id + 1
        self.send_raw({"jsonrpc": "2.0", "id": req_id, "method": method, **({"params": params} if params is not None else {})})
        deadline = time.monotonic() + (timeout or self.timeout)
        while True:
            try:
                frame = self._out_q.get(timeout=max(0.05, deadline - time.monotonic()))
            except queue.Empty as exc:
                raise TimeoutError(f"Timeout waiting for {method} (id={req_id})") from exc
            if frame is None:
                raise EOFError(f"EOF before {method} (id={req_id}); stderr={' | '.join(self._stderr[-6:])}")
            if frame.get("id") == req_id and ("result" in frame or "error" in frame):
                return frame

    def initialize(self, *, protocol_version: str = "2025-11-25", capabilities: dict[str, Any] | None = None, omit_client_info: bool = False, send_initialized: bool = True) -> dict[str, Any]:
        params: dict[str, Any] = {"protocolVersion": protocol_version, "capabilities": capabilities or {}}
        if not omit_client_info:
            params["clientInfo"] = {"name": "wire-audit", "version": "1.0.0"}
        resp = self.request("initialize", params)
        if send_initialized and "result" in resp:
            self.notify("notifications/initialized")
        return resp

    def close(self) -> None:
        proc, self.proc = self.proc, None
        if proc is None:
            return
        for s in (proc.stdin,):
            if s:
                try: s.close()
                except OSError: pass
        if proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3.0)
        for s in (proc.stdout, proc.stderr):
            if s:
                try: s.close()
                except OSError: pass
        for t in self._threads:
            t.join(timeout=1.0)


class LocalHttpLoopback:
    """Ephemeral 127.0.0.1 HTTP server for offline fetch probes."""

    def __init__(self) -> None:
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    def __enter__(self) -> Self:
        ok_html = (200, "text/html; charset=utf-8", b"<html><body><h1>OK</h1><p>audit-ok-body</p></body></html>")
        routes = {"/robots.txt": (200, "text/plain", b"User-agent: *\nAllow: /\n"), "/ok": ok_html, "/%6fk": ok_html, "/a/../ok": ok_html, "/err500": (500, "text/plain", b"simulated-internal-failure")}

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/ok")
                    self.end_headers()
                    return
                code, ctype, body = routes.get(self.path, (404, "text/plain", b"not-found"))
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __exit__(self, *_exc: object) -> None:
        if self._server is not None:
            self._server.shutdown(); self._server.server_close(); self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0); self._thread = None
