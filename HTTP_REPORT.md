# Streamable HTTP MCP Wire Audit Report (4-SDK / 6-Variant Matrix)

## Scope, Environment, and Exact Server Bootstraps

This report records deterministic, offline HTTP/1.1 raw-socket measurements across the v1 and v2 lines of the official Python and TypeScript MCP SDKs. All servers bind strictly to `127.0.0.1` on ephemeral port `0` (`port=0`), and every HTTP header (`Host`, `Origin`, `Content-Type`, `Accept`, `MCP-Protocol-Version`, `MCP-Session-Id`) is transmitted verbatim over stdlib loopback sockets without client-library header rewriting.

Package versions pinned by `scripts/setup_http_sdks.sh` and recorded host Python/Node runtime versions in `results/http_matrix.json`:

- Python v1 (`py-1.30.0`): pinned `mcp==1.30.0`, `pydantic==2.14.4`, `starlette==1.11.2`, `uvicorn==0.58.0`; recorded Python `3.12.13`
- Python v2 (`py-2.4.1`): pinned `mcp==2.4.1`, `pydantic==2.14.4`, `starlette==1.11.2`, `uvicorn==0.58.0`; recorded Python `3.12.13`
- TypeScript v1 (`ts-1.32.3`): pinned `@modelcontextprotocol/sdk@1.32.3`, `express@5.3.0`, `zod@4.6.7`; recorded Node `v24.16.0`
- TypeScript v2 (`ts-2.6.0`): pinned `@modelcontextprotocol/{server,client,core}@2.6.0`, `@modelcontextprotocol/node@2.1.3`, `@modelcontextprotocol/express@2.0.3`, `express@5.3.0`, `zod@4.6.7`; recorded Node `v24.16.0`

Exact server bootstrap per measured variant:

| Variant | SDK Line | Server Bootstrap and Default Security Wiring |
| :--- | :--- | :--- |
| `py-1.30.0` | `py-1.30.0` | `FastMCP.streamable_http_app()` + `uvicorn` (`127.0.0.1:0`); auto-enables `TransportSecuritySettings` for localhost (`allowed_hosts` and `allowed_origins` with `:*`) |
| `py-2.4.1` | `py-2.4.1` | `MCPServer.streamable_http_app()` + `uvicorn` (`127.0.0.1:0`); auto-enables `TransportSecuritySettings` for localhost with strict numeric port checks |
| `ts-1.32.3-raw` | `ts-1.32.3` | `node:http` `createServer` + stateful `StreamableHTTPServerTransport` (bare transport default, no Host/Origin middleware) |
| `ts-1.32.3-express` | `ts-1.32.3` | `createMcpExpressApp()` (defaults to `127.0.0.1`, auto-mounts `localhostHostValidation()` + `express.json({ inflate: false })`) + `StreamableHTTPServerTransport` |
| `ts-2.6.0-node` | `ts-2.6.0` | `node:http` `createServer` + stateful `NodeStreamableHTTPServerTransport` (bare transport default; opt-in `localhostHostValidation`/`localhostOriginValidation` guards exist in `@modelcontextprotocol/node`) |
| `ts-2.6.0-express` | `ts-2.6.0` | `createMcpExpressApp()` from `@modelcontextprotocol/express@2.0.3` (defaults to `127.0.0.1`, auto-mounts both `localhostHostValidation()` and `localhostOriginValidation()` + `express.json({ inflate: false })`) + `NodeStreamableHTTPServerTransport` |

Full machine-readable output: `results/http_matrix.json`.

## Cat H1: DNS Rebinding (`Host` and `Origin` Validation)

| Probe | `py-1.30.0` | `py-2.4.1` | `ts-1.32.3-raw` | `ts-1.32.3-express` | `ts-2.6.0-node` | `ts-2.6.0-express` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Baseline `initialize` (no `Origin`) | `200` | `200` | `200` | `200` | `200` | `200` |
| Baseline `initialize` (`Origin: http://127.0.0.1:<PORT>`) | `200` | `200` | `200` | `200` | `200` | `200` |
| Baseline post-init `tools/call` (`echo`) | `200` | `200` | `200` | `200` | `200` | `200` |
| `Origin: https://evil.example` on `initialize` | `403` | `403` | `200` | `200` | `200` | `403` (`-32000`) |
| `Origin: https://evil.example` on post-init `tools/call` | `403` | `403` | `200` | `200` | `200` | `403` (`-32000`) |
| `Origin: null` on `initialize` | `403` | `403` | `200` | `200` | `200` | `403` (`-32000`) |
| Spoofed `Host: evil.example` on `initialize` | `421` | `421` | `200` | `403` (`-32000`) | `200` | `403` (`-32000`) |
| Prefix bypass `Host: 127.0.0.1.evil.example` | `421` | `421` | `200` | `403` (`-32000`) | `200` | `403` (`-32000`) |
| Prefix bypass `Origin: http://127.0.0.1.evil.example` | `403` | `403` | `200` | `200` | `200` | `403` (`-32000`) |
| Prefix bypass `Origin: http://localhost.evil.example` | `403` | `403` | `200` | `200` | `200` | `403` (`-32000`) |
| Colon suffix `Host: 127.0.0.1:evil.example` | `200` | `421` | `400` (`@hono/node-server` URL check, empty body) | `403` (`-32000`) | `400` (`@hono/node-server` URL check, empty body) | `403` (`-32000`) |
| Colon suffix `Origin: http://127.0.0.1:evil.example` | `200` | `403` | `200` | `200` | `200` | `403` (`-32000`) |

Key Cat H1 observations:

- Only `py-2.4.1` and `ts-2.6.0-express` rejected every spoofed `Host`, evil `Origin`, `Origin: null`, prefix-bypass, and colon-suffix probe while passing all three positive baseline controls.
- `Origin: https://evil.example` was tested across `initialize`, post-init `tools/call`, and `GET /mcp` SSE, while `Origin: null`, prefix bypasses, and `Origin: http://127.0.0.1:evil.example` were probed on `initialize`.
- `ts-1.32.3-express` (`createMcpExpressApp()`) validates `Host` (`403`) but performs no `Origin` validation, accepting `Origin: https://evil.example` across `initialize`, post-init `tools/call`, and `GET /mcp` SSE, plus `Origin: null`, prefix bypasses, and colon-suffix `Origin` on `initialize` (`200 OK`). `@modelcontextprotocol/express@2.0.0+` (tested at `2.0.3` in `ts-2.6.0-express`) closes this gap by auto-mounting `localhostOriginValidation()`.
- Bare TS transports apply no `Host` or `Origin` validation by default: `@modelcontextprotocol/sdk@1.32.3` bare transports use `enableDnsRebindingProtection` with `allowedHosts` and `allowedOrigins` (`localhostHostValidation()` in v1 is Express middleware only, and v1 ships no `localhostOriginValidation()`), whereas `@modelcontextprotocol/node@2.1.3` provides `localhostHostValidation()` and `localhostOriginValidation()` helpers.
- `py-1.30.0` `TransportSecurityMiddleware` uses `startswith(base + ":")` for `:*` wildcard patterns in both `_validate_host` (`mcp/server/transport_security.py:68`) and `_validate_origin` (`mcp/server/transport_security.py:90`), so both `Host: 127.0.0.1:evil.example` and `Origin: http://127.0.0.1:evil.example` passed with `200 OK`. `py-2.4.1` fixes both via `port.isascii() and port.isdigit()` (`421` / `403`).

## Cat H2: `MCP-Protocol-Version` Header Enforcement

| Probe | `py-1.30.0` | `py-2.4.1` | `ts-1.32.3` (raw & express) | `ts-2.6.0` (node & express) |
| :--- | :--- | :--- | :--- | :--- |
| Valid negotiated `2025-11-25` on `tools/list` | `200` | `200` | `200` | `200` |
| Omitted `MCP-Protocol-Version` header on `tools/list` | `200` | `200` | `200` | `200` |
| Unsupported `1999-01-01` on `tools/list` | `400` (`-32600`) | `400` (`-32602`, modern envelope required) | `400` (`-32000`) | `400` (`-32000`) |
| `2026-07-28` header on `2025-11-25` session | `400` (`-32600`) | `400` (`-32602`, modern envelope required) | `400` (`-32000`) | `400` (`-32000`) |
| `initialize` requesting `2026-07-28` | `200` (`2025-11-25`) | `200` (`2025-11-25`) | `200` (`2025-11-25`) | `200` (`2025-11-25`) |
| `2025-11-25` header after `2026-07-28` init | `200` | `200` | `200` | `200` |
| `2026-07-28` header after `2026-07-28` init | `400` (`-32600`) | `400` (`-32602`, modern envelope required) | `400` (`-32000`) | `400` (`-32000`) |

Key Cat H2 observations:

- All six variants accept omitted `MCP-Protocol-Version` on post-init `tools/list` (`200 OK`, defaulting to the negotiated/default legacy version) and reject both `1999-01-01` and `2026-07-28` headers on legacy-shaped requests with HTTP `400`.
- Both `py-2.4.1` and TS v2 `createMcpHandler` accept `2026-07-28` on their modern path (carrying the `params._meta` envelope). On `py-2.4.1`, `StreamableHTTPSessionManager` routes any `MCP-Protocol-Version` outside legacy handshake versions (`2024-11-05`..`2025-11-25`) into `handle_modern_request()`, so legacy-shaped requests with `1999-01-01` or `2026-07-28` fail with `400` (`-32602`). On `ts-2.6.0`, bare `NodeStreamableHTTPServerTransport` only accepts legacy `2024-10-07`..`2025-11-25` (`400 -32000` for `2026-07-28`).

## Cat H3: Session Lifecycle and `MCP-Session-Id` Integrity

| Probe | `py-1.30.0` | `py-2.4.1` | `ts-1.32.3-raw` | `ts-1.32.3-express` | `ts-2.6.0-node` | `ts-2.6.0-express` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Session ID format / length / ASCII (`0x21..0x7E`) | `hex32` / `32` / yes | `hex32` / `32` / yes | `uuid` / `36` / yes | `uuid` / `36` / yes | `uuid` / `36` / yes | `uuid` / `36` / yes |
| Missing `MCP-Session-Id` on `tools/list` | `400` (`-32600`) | `400` (`-32600`) | `400` (`-32000`) | `400` (`-32000`) | `400` (`-32000`) | `400` (`-32000`) |
| Forged `MCP-Session-Id` on `tools/list` | `404` (`-32600`) | `404` (`-32600`) | `404` (`-32001`) | `404` (`-32001`) | `404` (`-32001`) | `404` (`-32001`) |
| `GET /mcp` SSE valid control | `200` (`text/event-stream`) | `200` (`text/event-stream`) | `200` (`text/event-stream`) | `200` (`text/event-stream`) | `200` (`text/event-stream`) | `200` (`text/event-stream`) |
| `GET /mcp` SSE with forged session ID | `404` (`-32600`) | `404` (`-32600`) | `404` (`-32001`) | `404` (`-32001`) | `404` (`-32001`) | `404` (`-32001`) |
| `GET /mcp` SSE with `Origin: https://evil.example` | `403` | `403` | `200` (`text/event-stream`) | `200` (`text/event-stream`) | `200` (`text/event-stream`) | `403` (`-32000`) |
| `DELETE /mcp` session termination | `200` | `200` | `200` | `200` | `200` | `200` |
| Replay `POST /mcp` after `DELETE` | `404` (`-32600`) | `404` (`-32600`) | `404` (`-32001`) | `404` (`-32001`) | `404` (`-32001`) | `404` (`-32001`) |

Key Cat H3 observations:

- All six stateful variants mint visible-ASCII session IDs with length `>= 16` (`32`-char hex on Python, `36`-char UUID on TypeScript), reject missing session IDs with `400`, reject forged session IDs on both `POST` and `GET` SSE with `404`, terminate sessions on `DELETE` (`200`), and reject post-`DELETE` replay with `404`.
- On TypeScript, `404` responses for forged and deleted sessions depend on the fixture multi-session routing in `fixtures/http_ts_server.mjs` forwarding unknown or closed session IDs to an initialized or closed transport instance so the SDK transport executes `validateSession()` / `_closed` checks.
- Only `py-1.30.0`, `py-2.4.1`, and `ts-2.6.0-express` block `GET /mcp` SSE carrying `Origin: https://evil.example` (`403`); `ts-1.32.3-express`, `ts-1.32.3-raw`, and `ts-2.6.0-node` open the SSE stream (`200`).

## Cat H4: Framing, CSRF `Content-Type`, `Accept`, and Malformed Input

| Probe | `py-1.30.0` | `py-2.4.1` | `ts-1.32.3-raw` | `ts-1.32.3-express` | `ts-2.6.0-node` | `ts-2.6.0-express` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `Content-Type: text/plain` (JSON-RPC body) | `400` | `400` | `415` (`-32000`) | `415` (`-32000`) | `415` (`-32000`) | `415` (`-32000`) |
| Missing `Accept` header | `406` (`-32600`) | `406` (`-32600`) | `406` (`-32000`) | `406` (`-32000`) | `406` (`-32000`) | `406` (`-32000`) |
| `Accept: text/plain` | `406` (`-32600`) | `406` (`-32600`) | `406` (`-32000`) | `406` (`-32000`) | `406` (`-32000`) | `406` (`-32000`) |
| Malformed JSON `{bad json` | `400` (`-32700`, JSON) | `400` (`-32700`, JSON) | `400` (`-32700`, JSON) | `400` (`text/html`, stack trace) | `400` (`-32700`, JSON) | `400` (`text/html`, stack trace) |
| JSON-RPC batch array `[{...}]` | `400` (`-32602`, Pydantic repr) | `400` (`-32600`, clean) | `200` (executed) | `200` (executed) | `200` (executed) | `200` (executed) |
| Unsupported HTTP method `PUT /mcp` | `405` (`-32600`) | `405` (`-32600`) | `405` (`-32000`) | `405` (`-32000`) | `405` (`-32000`) | `405` (`-32000`) |

Key Cat H4 observations:

- All six variants block the CORS simple-request `Content-Type: text/plain` CSRF vector (`400` on Python, `415` on TypeScript), reject omitted `Accept` and `Accept: text/plain` with `406` (note `py-2.4.1` still accepts `*/*` with `200`), and reject `PUT /mcp` (`405`).
- Under `MCP-Protocol-Version: 2025-11-25`, both TypeScript SDK lines (`ts-1.32.3` and `ts-2.6.0`) still accept and execute JSON-RPC batch arrays `[{...}]` (`200 OK`; upstream PRs `#2698` and `#2717` cap batch size rather than rejecting arrays), whereas Python rejects them (`400 -32602` with Pydantic repr on `py-1.30.0`, clean `400 -32600` on `py-2.4.1`).
- Both Express helper variants (`ts-1.32.3-express` and `ts-2.6.0-express`) let `express.json()` parse errors fall through to Express's default error handler when `NODE_ENV` is unset (the harness strips `NODE_ENV` from child processes for determinism), returning `400 text/html` with a `SyntaxError` stack trace and absolute local module paths instead of a JSON-RPC `-32700` error. Under `NODE_ENV=production`, Express suppresses the stack trace and path but still returns `400 text/html` (`<pre>Bad Request</pre>`) with `X-Powered-By: Express` instead of JSON-RPC `-32700`.

## Cat H5: Error Surface, Stack Traces, and Default Response Headers

| Check | `py-1.30.0` | `py-2.4.1` | `ts-1.32.3-raw` | `ts-1.32.3-express` | `ts-2.6.0-node` | `ts-2.6.0-express` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Unhandled tool exception leaks synthetic path | Yes | No (redacted) | Yes | Yes | Yes | Yes |
| Unhandled tool exception leaks stack trace / class | No / `[]` | No / `[]` | No / `[]` | No / `[]` | No / `[]` | No / `[]` |
| Malformed JSON leaks stack trace / abs path / class | No / No / `[]` | No / No / `[]` | No / No / `[]` | Yes / Yes / `["SyntaxError"]` | No / No / `[]` | Yes / Yes / `["SyntaxError"]` |
| Default `Server` header | `uvicorn` | `uvicorn` | Absent | Absent | Absent | Absent |
| Default `X-Powered-By` header | Absent | Absent | Absent | `Express` | Absent | `Express` |
| Default `Access-Control-*` headers | Absent | Absent | Absent | Absent | Absent | Absent |

Key Cat H5 observations:

- `py-2.4.1` is the only line that redacts unhandled tool exception text (`"Error executing tool fail_tool"`), keeping `/synthetic/http_audit_secret/config.yaml` off the wire; `py-1.30.0`, `ts-1.32.3`, and `ts-2.6.0` echo the exception message inside `isError: true` SSE tool results without stack traces.
- None of the six default configurations emit permissive CORS headers (`Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, `Access-Control-Expose-Headers` are all absent). `uvicorn` emits `Server: uvicorn` by default on Python, and `createMcpExpressApp()` leaves Express's default `X-Powered-By: Express` enabled on both TypeScript lines.

## Cross-Language Streamable HTTP Interop Control

All 6 official client-to-server Streamable HTTP round-trips (`initialize`, `tools/list`, `tools/call` on `echo`) passed (`ok: true`, `exit_code: 0`, `call_is_error: false`, `call_payload: {"echo": "http-interop-ok"}`):

| Client -> Server | Negotiated Version | Tools Listed | Outcome |
| :--- | :--- | :--- | :--- |
| `py-2.4.1` (`Client(url, mode="auto")`) -> `ts-2.6.0-node` | `2025-11-25` | `echo`, `fail_tool` | Pass (`exit_code: 0`) |
| `py-2.4.1` (`Client(url, mode="auto")`) -> `ts-2.6.0-express` | `2025-11-25` | `echo`, `fail_tool` | Pass (`exit_code: 0`) |
| `ts-2.6.0` (`StreamableHTTPClientTransport`) -> `py-2.4.1` | `2025-11-25` | `echo`, `fail_tool` | Pass (`exit_code: 0`) |
| `py-1.30.0` (`streamable_http_client`) -> `ts-1.32.3-raw` | `2025-11-25` | `echo`, `fail_tool` | Pass (`exit_code: 0`) |
| `py-1.30.0` (`streamable_http_client`) -> `ts-1.32.3-express` | `2025-11-25` | `echo`, `fail_tool` | Pass (`exit_code: 0`) |
| `ts-1.32.3` (`StreamableHTTPClientTransport`) -> `py-1.30.0` | `2025-11-25` | `echo`, `fail_tool` | Pass (`exit_code: 0`) |

## Disclosure Triage

Private security disclosure holds: 0. Every finding is either already publicly tracked, fixed on `main` or v2, covered by an existing advisory, a public protocol-conformance item, or the low-impact default `X-Powered-By: Express` framework fingerprint header.

Upstream deduplication and tracking status:

1. `modelcontextprotocol/python-sdk#3463` and `#4147` (open) plus merged PR `#3867` on `main` already track the `_validate_host` (`:68`) and `_validate_origin` (`:90`) `startswith` wildcard bug; only a `v1.x` backport remains open.
2. `modelcontextprotocol/typescript-sdk#3144` (open) plus PR `#3224` (open, `v1.x` only) already track Express malformed JSON HTML stack traces and local paths in `createMcpExpressApp()`; v2 `@modelcontextprotocol/express@2.0.3` remains unfixed and can be referenced on `#3144`. Issue `#3144` shows `X-Powered-By: Express` only incidentally inside pasted response output and PR `#3224` does not mention it; no dedicated upstream issue was found for leaving `X-Powered-By: Express` enabled (low-impact framework fingerprint header, not a private disclosure hold).
3. `modelcontextprotocol/typescript-sdk#2852` (closed) and MCP spec issue `#3370` (open) already cover `createMcpExpressApp()` Origin defaults (`@modelcontextprotocol/express@2.0.0+` adds `localhostOriginValidation()`).
4. `modelcontextprotocol/typescript-sdk` PRs `#2698` and `#2717` cap JSON-RPC batch sizes, with no dedicated upstream issue yet for rejecting batch arrays on `2025-06-18`+ negotiated sessions.
5. `GHSA-w48q-cv73-mx4w` already documents bare TS transport Host/Origin defaults, and `modelcontextprotocol/typescript-sdk#1429` already tracks unhandled tool-exception text echo.
