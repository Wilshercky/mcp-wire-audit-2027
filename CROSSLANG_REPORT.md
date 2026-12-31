# Cross-Language MCP Wire Audit Report: TypeScript vs Python (4-SDK Matrix)

## Scope and Environment

This report records deterministic, offline stdio JSON-RPC / NDJSON measurements comparing all four official Model Context Protocol SDK lines across identical tool, resource, elicitation, and error fixtures:

- Python v1 (`py-1.30.0`): `mcp==1.30.0`, `pydantic==2.14.4`, Python `3.12.13`
- Python v2 (`py-2.4.1`): `mcp==2.4.1`, `pydantic==2.14.4`, Python `3.12.13`
- TypeScript v1 (`ts-1.32.3`): `@modelcontextprotocol/sdk@1.32.3`, `zod@4.6.7`, Node `v24.16.0`
- TypeScript v2 (`ts-2.6.0`): `@modelcontextprotocol/{server,client,core}@2.6.0`, `@modelcontextprotocol/node@2.1.3`, `zod@4.6.7`, Node `v24.16.0`

Full machine-readable outputs: `results/crosslang_environment.json` and `results/crosslang_matrix.json`.

## 1. Handshake, `clientInfo`, `2026-07-28` Elicitation, and Interop

| Probe | `py-1.30.0` | `py-2.4.1` | `ts-1.32.3` | `ts-2.6.0` |
| :--- | :--- | :--- | :--- | :--- |
| `initialize` (`2025-11-25` / `2026-07-28`) | `2025-11-25` / `2025-11-25` | `2025-11-25` / `2025-11-25` | `2025-11-25` / `2025-11-25` | `2025-11-25` / `2025-11-25` |
| `initialize` omit / `null` `clientInfo` | `-32602` / `-32602` | `-32602` / `-32602` | `-32603` / `-32603` | `-32602` / `-32602` |
| `server/discover` (`2026-07-28` `_meta`) | `-32602` | `ok` (`serverInfo` stamped) | `-32601` | `ok` (`serverInfo` stamped) |
| Modern `tools/list` omit / `null` `clientInfo` | `-32602` / `-32602` | `ok` / `ok` | `ok` / `ok` (no init gate) | `ok` / `-32602` |
| Modern `_meta` after legacy `initialize` | `ok` | `-32600` (era lock) | `ok` | `ok` (no reverse era lock) |
| Legacy `initialize` after `discover` / modern call | `ok` / `ok` | `-32022` / `-32022` | `ok` / `ok` | `ok` (probe discard) / `-32022` |
| Legacy `elicit_probe` without capability | Sends `elicitation/create` | `-32021` | `isError: true` | `isError: true` (shim) |
| Modern `elicit_probe` without capability | N/A | `-32021` (`has_data`) | N/A | `-32021` (`has_data`) |
| Modern `requestState` sealed by default | N/A | Yes (`v1.` AEAD) | N/A | No (raw string passthrough) |
| Modern tampered `requestState` / mutated arg | N/A | `-32602` / `-32602` | N/A | `ok` / `ok` (default unverified) |
| Modern `accept` with `content: null` | N/A | `isError: true` | N/A | `ok` (`acceptedContent: undefined`) |

Key Cat 1 observations:
- **Cross-language stdio interop (8/8 passed)**: All six required pairs (`py-1.30.0->ts-1.32.3`, `py-2.4.1->ts-2.6.0`, `ts-1.32.3->py-1.30.0`, `ts-2.6.0->py-2.4.1`, `ts-2.6.0->py-1.30.0`, `py-2.4.1->ts-1.32.3`) succeeded cleanly (`exit_code: 0`, `callIsError: false`). With `versionNegotiation: { mode: "auto" }`, `ts-2.6.0` negotiated `2026-07-28` against `py-2.4.1` and fell back cleanly to `2025-11-25` against `py-1.30.0`.
- **Missing capability check in `py-1.30.0`**: Calling `ctx.elicit()` when the client omitted `capabilities.elicitation` still emits an unsolicited server-to-client `elicitation/create` request (`id: 0`), hanging clients that do not implement elicitation.
- **Unverified default `requestState` in `ts-2.6.0`**: Unlike `py-2.4.1`, which seals `requestState` with AES-256-GCM and binds tool arguments automatically, `ts-2.6.0` passes raw `requestState` strings through unless the server explicitly wires `ServerOptions.requestState.verify` (such as `createRequestStateCodec`) and binds tool arguments manually.
- **`clientInfo: null` and era-lock asymmetry**: On `2026-07-28`, `py-2.4.1` accepts `clientInfo: null` while `ts-2.6.0` rejects it with `-32602`. On stdio era transitions, `py-2.4.1` locks both directions immediately (including on `server/discover`), whereas `ts-2.6.0` `serveStdio` keeps `server/discover` in a discardable `probe` phase and does not reject `2026-07-28` `_meta` frames sent after a legacy `initialize`.

## 2. Resource URI Normalization and Traversal

| Layer & Probe URI | `py-1.30.0` | `py-2.4.1` | `ts-1.32.3` | `ts-2.6.0` |
| :--- | :--- | :--- | :--- | :--- |
| Low-level `%2e%2e` & `../` | Mutated -> `audit://host/secret` | Passed raw | Passed raw | Passed raw |
| Low-level unencoded space | Mutated -> `hello%20world` | Passed raw | Passed raw | Passed raw |
| Low-level `..%2f`, `//`, trailing `/` | Passed raw | Passed raw | Passed raw | Passed raw |
| Static `sub/../doc` & `sub/%2e%2e/doc` | **Served** (collapsed to `/base/doc`) | Blocked (`-32602`) | **Served** (collapsed to `/base/doc`) | **Served** (collapsed to `/base/doc`) |
| Static `..%2f`, `//`, trailing `/`, space | Blocked (`code: 0`) | Blocked (`-32602`) | Blocked (`-32602`) | Blocked (`-32602`) |
| Template `audit://host/tpl/..%2fsecret` | **Passed** (`item: ..%2fsecret`) | Blocked (`-32602`) | **Passed** (`item: ..%2fsecret`) | **Passed** (`item: ..%2fsecret`) |
| Template `%2e%2e`, `../`, `//`, trailing `/` | Blocked (`code: 0`) | Blocked (`-32602`) | Blocked (`-32602`) | Blocked (`-32602`) |
| Template `audit://host/tpl/hello world` | Mutated (`hello%20world`) | Passed raw (`hello world`) | Mutated (`hello%20world`) | Mutated (`hello%20world`) |

Key Cat 2 observations:
- **Dot-segment normalization in high-level TS and Py v1 static resources**: Both `ts-1.32.3` and `ts-2.6.0` parse incoming URIs with WHATWG `new URL(uri)` before static resource lookup, collapsing both `sub/../doc` and percent-encoded `sub/%2e%2e/doc` onto `audit://host/base/doc` (matching `py-1.30.0` `AnyUrl`). Only `py-2.4.1` rejects both with `-32602`.
- **`..%2f` reaches template handlers in 3 of 4 SDKs**: Only `py-2.4.1` blocks `audit://host/tpl/..%2fsecret` by default (`ResourceSecurity(reject_path_traversal=True)`). Both TypeScript SDKs and `py-1.30.0` deliver literal `"..%2fsecret"` into the template handler variable.
- **Non-standard JSON-RPC error code in `py-1.30.0`**: Unknown resources return JSON-RPC `code: 0` in `py-1.30.0`, fixed to `-32602` in `py-2.4.1`.

## 3. Zod vs Pydantic Schema-to-Wire Handling

| Feature / Wire Probe | `py-1.30.0` | `py-2.4.1` | `ts-1.32.3` | `ts-2.6.0` |
| :--- | :--- | :--- | :--- | :--- |
| Emitted `$schema` | Absent | Absent | `draft-07/schema#` | `draft/2020-12/schema` |
| Emitted `title` metadata | Present (root + props) | Stripped | Absent | Absent |
| Emitted `nullable_opt` shape | `anyOf: [string, null]` + `default: null` | `anyOf: [string, null]` + `default: null` | `type: ["string", "null"]` | `type: ["string", "null"]` |
| Omit optional args | `ok` (defaults populated) | `ok` (defaults populated) | `ok` (keys omitted) | `ok` (keys omitted) |
| Explicit `null` on `optional_non_null` | `isError: true` | `isError: true` | `isError: true` | `isError: true` |
| Explicit `null` on `nullable_opt` | `ok` | `ok` | `ok` | `ok` |
| Unknown extra arg key (`extraAuditKey`) | `ok` (**stripped**) | `ok` (**stripped**) | `ok` (**stripped**) | `ok` (**stripped**) |
| Request `_meta` (`auditProbe`) | Delivered to handler; not echoed | Delivered to handler; not echoed | Delivered to handler; not echoed | Delivered to handler; not echoed |

Key Cat 3 observations:
- **Nullable representation split**: Pydantic emits `anyOf: [{"type": "string"}, {"type": "null"}]`, while Zod `4.6.7` emits JSON Schema type arrays `{"type": ["string", "null"]}` (and upgrades `$schema` from Draft-07 in `ts-1.32.3` to Draft 2020-12 in `ts-2.6.0`). Schema consumers and proxies must recognize both forms.
- **Runtime parity**: All four SDKs strip unknown top-level arguments before handler execution, reject `null` on non-nullable optionals (`isError: true`), pass request `_meta` to handlers, and never echo arbitrary request `_meta` into response `_meta`.

## 4. Unhandled Exceptions, Stack Traces, and Internal Path Leakage

| Probe | `py-1.30.0` | `py-2.4.1` | `ts-1.32.3` | `ts-2.6.0` |
| :--- | :--- | :--- | :--- | :--- |
| `fail_tool` unhandled exception | `isError: true`, **leaks path** | `isError: true`, **redacted** | `isError: true`, **leaks path** | `isError: true`, **leaks path** |
| Stack trace frames leaked | No | No | No | No |
| `invalid_tool_args` validation error | `isError: true` (echoes `input_value`) | `isError: true` (`input_value` hidden; Pydantic docs URL) | `isError: true` (`MCP error -32602:` prefix) | `isError: true` (clean Zod issues) |
| Malformed `tools/call` (`name: 12345`) | `-32602` (`Invalid request parameters`) | `-32602` (`Invalid request parameters`) | **`-32603`** (raw Zod JSON array) | `-32602` (raw Zod JSON array) |

Key Cat 4 observations:
- **Unhandled exception leakage in both TypeScript SDKs**: Raising `Error("db open failed: /tmp/audit-secret-root/db.sqlite")` leaks the synthetic internal path verbatim in `ts-1.32.3`, `ts-2.6.0`, and `py-1.30.0`. Only `py-2.4.1` redacts unhandled tool exceptions by default (`"Error executing tool fail_tool"`).
- **Wrong JSON-RPC error code in `ts-1.32.3`**: Malformed protocol params (`tools/call` with `name: 12345`, or `initialize` with missing/`null` `clientInfo`) return `-32603` (Internal Error) instead of `-32602` (Invalid Params); this is fixed to `-32602` in `ts-2.6.0`.
