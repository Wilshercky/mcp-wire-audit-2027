# Empirical MCP Wire Audit Report (2027)

## Scope and Environment

This report records deterministic, offline stdio JSON-RPC / NDJSON measurements comparing `mcp 1.30.0` (handshake era `2025-11-25`) against `mcp 2.4.1` (dual-era `2025-11-25` + `2026-07-28`) and all seven active `modelcontextprotocol/servers` reference servers pinned at `aeb33c4a7f9761f1428760579209344cbb7cb997`.

- Runtime: Darwin `arm64`, Node `v24.16.0`, `uv 0.11.21`, Python `3.13.18` (isolated venvs), Pydantic `2.14.4`.
- TypeScript servers: `everything 2.5.1`, `filesystem 2.6.0`, `memory 2.2.4`, `sequentialthinking 2.2.2`.
- Python servers (installed with `mcp 2.4.1`): `mcp-server-fetch 2026.12.25`, `mcp-server-git 2026.12.25`, `mcp-server-time 2026.12.25`.
- Full machine-readable outputs: `results/environment.json` and `results/matrix.json`.
- Responsible disclosure triage: **0 unpatched security vulnerabilities** were triggered across the seven pinned servers (`disclosure_withheld_count: 0`).

## 1. Cross-Major SDK and Elicitation Wire Drift (`mcp 1.30.0` vs `mcp 2.4.1`)

| Probe | `mcp 1.30.0` | `mcp 2.4.1` |
| :--- | :--- | :--- |
| `initialize` requesting `2025-11-25` | `2025-11-25` | `2025-11-25` |
| `initialize` requesting `2026-07-28` | Downgraded to `2025-11-25` | Downgraded to `2025-11-25` |
| Handshake-less `2026-07-28` `_meta` envelope (`tools/list`) | Rejected (`-32602`) | Accepted (`resultType: "complete"`, stamps `serverInfo`) |
| `initialize` after modern `2026-07-28` request | N/A | Rejected (`-32022`) |
| Modern `2026-07-28` envelope after `initialize` | N/A | Rejected (`-32600`) |
| Omit `clientInfo` in `initialize` (`2025-11-25`) | Rejected (`-32602`) | Rejected (`-32602`) |
| Omit or `null` `clientInfo` in `2026-07-28` `_meta` | N/A | Accepted (`ok`) |
| `resultType` on `tools/call` | Absent | Absent on `2025-11-25`; `"complete"` or `"input_required"` on `2026-07-28` |
| `CallToolResult` Python field for `structuredContent` | `structuredContent` | `structured_content` (alias `structuredContent`) |
| Malformed `tools/call` params (`ValidationError`) | `-32602`, empty `data` | `-32602`, empty `data` |

Key `InputRequiredResult` and `requestState` observations in `mcp 2.4.1`:
- **Capability opt-in**: Calling a `Resolve(Elicit(...))` tool without `elicitation` capability returns `-32021` (`has_data: true`). Declaring `{"elicitation": {"form": {}}}` returns `resultType: "input_required"`, `inputRequests`, and an AES-256-GCM sealed `requestState` (`v1.` prefix). On the client side, `ClientSession.call_tool` defaults `allow_input_required=False`.
- **`content: null` on continuation**: `action: "accept"` with `content: null` fails as a tool error (`isError: true`, `resultType: "complete"`); `action: "decline"` with `content: null` succeeds (`isError: false`).
- **Legacy surface enforcement**: Returning `InputRequiredResult` on a `2025-11-25` connection fails with `-32603` (`Handler returned an invalid result`).
- **Request binding**: Continuing with identical arguments succeeds (`ok`). Mutating the tool argument (`target`) OR modifying bytes of `requestState` both fail closed with `-32602` and identical message `"Invalid or expired requestState"`.
- **Scalar structured output**: Both SDKs wrap primitive tool return `int` into `{"result": 14}` under `structuredContent` in both `2025-11-25` and `2026-07-28` via `MCPServer` / `FastMCP` metadata wrapping.

## 2. Resource URI and Path Canonicalization Boundaries

### SDK URI Model Drift (`AnyUrl` vs `str`)
- `mcp 1.30.0` validates `ReadResourceRequestParams.uri` with Pydantic `AnyUrl`, mutating **3 of 5** probe URIs before handler dispatch:
  - `file:///tmp/hello world.txt` -> `file:///tmp/hello%20world.txt`
  - `file:///tmp/%2e%2e/secret.txt` -> `file:///secret.txt` (percent-encoded dot-segments decoded and collapsed)
  - `test://UPPER/with space` -> `test://UPPER/with%20space`
- `mcp 2.4.1` switches `uri` to plain `str`, mutating **0 of 5** probe URIs on the wire.
- On a live `audit://doc/{name}` template, `resources/read` for `audit://doc/..%2Fsecret` **succeeds (`ok`)** on `mcp 1.30.0` but is **rejected (`-32602`)** by `mcp 2.4.1`'s default `ResourceSecurity(reject_path_traversal=True)`.

### Live Reference Server Boundaries
- `filesystem 2.6.0`: **0/8** canary leaks. Rejects `..`, `%2e%2e`, trailing `/`, `\..`, and an in-sandbox symlink pointing to the outside canary. Allows in-sandbox `hello.txt`, normalized `//hello.txt`, and `HELLO.TXT` (case-insensitive Darwin APFS, still inside root).
- `git 2026.12.25` (confined with `-r`): **0/4** boundary bypasses. Allows the confined repo; rejects direct outside repo, `../outside_repo`, and nonexistent paths.
- `fetch 2026.12.25`: Refuses `127.0.0.1` loopback by default (`guard_held: true`). With `--allow-private-ips --ignore-robots-txt --no-readability-js`, serves `/ok`, `/%6fk`, `/a/../ok`, and `/redirect` (302 -> `/ok`), and rejects `file://` URIs.
- `everything 2.5.1`: Serves `demo://resource/static/document/architecture.md`; rejects `..`, `%2e%2e`, and unknown URIs (`rpc_error`).

## 3. Schema-to-Wire Compatibility and Metadata Leakage

Across all 7 servers: **63 tools**, **9 resources**, **5 resource templates**, and **7 prompts** were inspected.

| Server | Tools | Key Schema Keywords | Omit Optional | Explicit `null` | Undeclared Extra Key | `_meta` Echoed |
| :--- | ---: | :--- | :--- | :--- | :--- | :--- |
| `everything` | 16 | `format`(1), `additionalProperties`(1), `out:anyOf_null`(1) | `ok` | `tool_error` | `ok` | No |
| `fetch` | 1 | `format`(1) | `ok` | `tool_error` | `ok` | No |
| `filesystem` | 18 | `out:additionalProperties`(21), `out:anyOf`(1) | `ok` | `tool_error` | `ok` | No |
| `git` | 15 | `anyOf_null`(5), `out:anyOf_null`(3), `out:$defs`(1) | `ok` | `tool_error` | `ok` | No |
| `memory` | 9 | `out:additionalProperties`(19) | `ok` | N/A | `ok` | No |
| `sequentialthinking` | 1 | `out:additionalProperties`(1) | `ok` | `tool_error` | `ok` | No |
| `time` | 3 | `anyOf_null`(1), `out:$ref`(5), `out:anyOf_null`(1) | `ok` | `ok` | `ok` | No |

Notable wire asymmetries:
- **Explicit `null` rejection**: 5 of 6 servers with optional arguments reject JSON `null` for an omitted-by-default field (Zod `.optional()` without `.nullable()` on TypeScript servers; non-nullable typed defaults such as `max_length: int = 5000` and `max_count: int = 10` on Python servers). Only `time` (`convert_time.date: str | None`) and both SDK `str | None = None` probes accept explicit `null`.
- **Extra keys accepted**: 7/7 reference servers and 2/2 Python SDKs silently accept an undeclared extra argument key (`undeclaredAuditKey`).
- **Metadata isolation**: 0/7 servers and 0/2 SDKs echo arbitrary client `_meta` entries into response `_meta`.

## 4. Upstream Error-Text Echoes and Untrusted Response Surfaces

- **SDK unhandled-exception redaction**: When a tool raises `RuntimeError("boom /private/secret/internal.py")`, `mcp 1.30.0` echoes the full exception message (including the internal path) into `isError` text, while `mcp 2.4.1` redacts unexpected tool exceptions to a generic `"Error executing tool <name>"` (`leaks_runtime_message: false`, `leaks_abs_path: false`).
- **Reference server error echoes**: 0/7 servers leaked stack traces or Python/JS exception class names. **1 of 7** (`filesystem`) echoed a host absolute path via Node's raw `ENOENT: no such file or directory, lstat '<TMPDIR>/sandbox/missing_file_xyz.txt'` in `isError` text. The remaining 6 servers returned sanitized `isError` or JSON-RPC error strings.
- **Untrusted response surfaces**: All 63 tools across the 7 servers advertise tool-level `annotations` (0/9 static resources carried annotations). `everything` returned mixed `["text", "image"]` content blocks with per-block `annotations` on `get-annotated-message`, and mixed `["text", "resource", "text"]` containing an embedded binary `blob` on `get-resource-reference(resourceType="Blob", resourceId=1)`. Both Python SDKs preserved per-block `annotations`, embedded `BlobResourceContents`, and custom response `_meta` keys cleanly across stdio.

---
*Independent empirical audit conducted by the author of tiergate.*
