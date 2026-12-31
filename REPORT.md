# Empirical MCP Wire Audit Report (2027)

## Scope and Environment

This report records deterministic, offline stdio JSON-RPC / NDJSON measurements comparing `mcp 1.30.0` (handshake era `2025-11-25`) against `mcp 2.4.1` (dual-era `2025-11-25` + `2026-07-28`) and all seven active `modelcontextprotocol/servers` reference servers pinned at `aeb33c4a7f9761f1428760579209344cbb7cb997`.

- Runtime: Darwin `arm64`, Node `v24.16.0`, `uv 0.11.21`, Python `3.13.18` (isolated venvs), Pydantic `2.14.4` (Python server dependencies constrained from upstream `uv.lock`; SDK venvs pinned to `pydantic==2.14.4` and `pydantic-core==2.50.5`).
- TypeScript servers: `everything 2.5.1`, `filesystem 2.6.0`, `memory 2.2.4`, `sequentialthinking 2.2.2`.
- Python servers (installed with `mcp 2.4.1`): `mcp-server-fetch 2026.12.25`, `mcp-server-git 2026.12.25`, `mcp-server-time 2026.12.25`.
- Full machine-readable outputs: `results/environment.json` and `results/matrix.json`.
- Responsible disclosure triage: **0 boundary bypasses triggered** in the bounded probe set (`disclosure_withheld_count: 0`). This is a bounded stdio probe set on macOS (testing `read_text_file`, `git_status`, default `fetch` loopback refusal, and `everything` static URIs, not write/move/option-injection/redirect-hop fuzzing), not a proof of absence of vulnerabilities.

## 1. Cross-Major SDK and Elicitation Wire Drift (`mcp 1.30.0` vs `mcp 2.4.1`)

| Probe | `mcp 1.30.0` | `mcp 2.4.1` |
| :--- | :--- | :--- |
| `initialize` requesting `2025-11-25` | `2025-11-25` | `2025-11-25` |
| `initialize` requesting `2026-07-28` | Downgraded to `2025-11-25` | Downgraded to `2025-11-25` |
| Bare `tools/list` before `initialize` (control) | Rejected (`-32602`, incomplete handshake) | N/A |
| `2026-07-28` `_meta` envelope before `initialize` | Rejected (`-32602`, same handshake gate) | Accepted (`resultType: "complete"`, stamps `serverInfo`) |
| `2026-07-28` `_meta` envelope after `initialize` | Accepted (`ok`, no era lock) | Rejected (`-32600`, legacy era lock) |
| `initialize` after modern `2026-07-28` request | N/A | Rejected (`-32022`, modern era lock) |
| Omit `clientInfo` in `initialize` (`2025-11-25`) | Rejected (`-32602`) | Rejected (`-32602`) |
| Omit or `null` `clientInfo` in `2026-07-28` `_meta` | N/A | Accepted (`ok`) |
| `resultType` on `tools/call` | Absent | Absent on `2025-11-25`; `"complete"` or `"input_required"` on `2026-07-28` |
| `CallToolResult` Python field for `structuredContent` | `structuredContent` | `structured_content` (alias `structuredContent`) |
| Malformed `tools/call` params (`ValidationError`) | `-32602`, empty `data` | `-32602`, empty `data` |

Key `InputRequiredResult` and `requestState` observations in `mcp 2.4.1`:
- **Capability opt-in**: Calling a `Resolve(Elicit(...))` tool without `elicitation` capability returns `-32021` (`has_data: true`). Declaring `{"elicitation": {"form": {}}}` returns `resultType: "input_required"`, `inputRequests`, and a `v1.`-prefixed `requestState` token (the wire probe checks the `v1.` prefix; `mcp 2.4.1` implements this via AES-256-GCM in `mcp/server/request_state.py:187-188`). Client-side `ClientSession.call_tool` defaults `allow_input_required=False`.
- **`content: null` on continuation**: `action: "accept"` with `content: null` fails as a tool error (`isError: true`, `resultType: "complete"`); `action: "decline"` with `content: null` succeeds (`isError: false`).
- **Legacy surface & request binding**: Returning `InputRequiredResult` on a `2025-11-25` connection fails with `-32603`. Continuing with identical arguments succeeds (`ok`); mutating tool arguments OR tampering with `requestState` bytes both fail closed with `-32602` (`"Invalid or expired requestState"`).
- **Scalar structured output**: Both SDKs wrap primitive tool return `int` into `{"result": 14}` under `structuredContent` across `2025-11-25` and `2026-07-28`.

## 2. Resource URI and Path Canonicalization Boundaries

### SDK URI Drift (`AnyUrl` vs `str`): `model_dump()` and Live Raw-Frame Handler Probes
- Both `ReadResourceRequestParams.model_dump()` and live raw stdio `resources/read` frames delivered to a lowlevel server handler confirm that `mcp 1.30.0` (`AnyUrl`) mutates **3 of 5** probe URIs before handler dispatch, while `mcp 2.4.1` (`str`) delivers **0 of 5** mutated:
  - `file:///tmp/hello world.txt` -> `file:///tmp/hello%20world.txt` (1.30.0) vs unchanged (2.4.1)
  - `file:///tmp/%2e%2e/secret.txt` -> `file:///secret.txt` (1.30.0, percent-encoded dot-segments collapsed) vs unchanged (2.4.1)
  - `test://UPPER/with space` -> `test://UPPER/with%20space` (1.30.0) vs unchanged (2.4.1)
- On a live `audit://doc/{name}` template, `resources/read` for `audit://doc/..%2Fsecret` **succeeds (`ok`)** on `mcp 1.30.0` with the handler receiving literal still-encoded `doc:..%2Fsecret` (not decoded `../secret`), whereas `mcp 2.4.1` rejects it (`-32602`) via default `ResourceSecurity(reject_path_traversal=True)`.

### Live Reference Server Boundaries (Bounded macOS Probe Set)
- `filesystem 2.6.0` (`read_text_file`): **0/9** canary leaks. Rejects `..`, `%2e%2e`, trailing `/`, `\..`, outside-root symlink, and sibling-prefix `<TMPDIR>/sandbox-evil/secret.txt`. Allows in-sandbox `hello.txt`, normalized `//hello.txt`, and `HELLO.TXT` (case-insensitive macOS APFS, inside root).
- `git 2026.12.25` (`git_status`, `-r`): **0/5** boundary bypasses. Allows the confined repo; rejects direct outside repo, sibling-prefix `<TMPDIR>/git_repo-evil`, `../outside_repo`, and nonexistent paths.
- `fetch 2026.12.25`: Refuses `127.0.0.1` loopback by default (`guard_held: true`). With `--allow-private-ips --ignore-robots-txt --no-readability-js`, serves `/ok`, `/%6fk`, `/a/../ok`, and `/redirect` (302 -> `/ok`), and rejects `file://` URIs.
- `everything 2.5.1`: Serves `demo://resource/static/document/architecture.md`; rejects `..`, `%2e%2e`, and unknown URIs (`rpc_error`).

## 3. Schema-to-Wire Compatibility and Metadata Leakage

Across all 7 servers: **63 tools**, **9 resources**, **5 resource templates**, and **7 prompts** were inspected.

| Server | Tools | Selected Schema Keywords | Optional `null` Probes (Match Schema) | Permissive Tool Extra Key | `_meta` Echoed |
| :--- | ---: | :--- | :--- | :--- | :--- |
| `everything` | 16 | `format`(1), `additionalProperties`(1), `out:additionalProperties`(2), `out:anyOf_null`(1) | 0/1 accept (`includeImage`: non-null -> err) | `ok` (`get-annotated-message`); strict `get-header-params` rejects | No |
| `fetch` | 1 | `format`(1) | 0/1 accept (`max_length`: non-null -> err) | `ok` (`fetch`) | No |
| `filesystem` | 18 | `out:additionalProperties`(21), `out:anyOf`(1) | 0/1 accept (`head`: non-null -> err) | `ok` (`read_text_file`) | No |
| `git` | 15 | `anyOf_null`(5), `out:anyOf_null`(3), `out:$defs`(1) | 3/4 accept (`start_timestamp`, `end_timestamp`, `contains` nullable -> ok; `max_count` non-null -> err) | `ok` (`git_log`) | No |
| `memory` | 9 | `out:additionalProperties`(19) | 0/4 accept (`entityTypes`, `observationLimit` x2, `limit`: non-null -> err) | `ok` (`read_graph`) | No |
| `sequentialthinking` | 1 | `out:additionalProperties`(1) | 0/1 accept (`isRevision`: non-null -> err) | `ok` (`sequentialthinking`) | No |
| `time` | 3 | `anyOf_null`(1), `out:$ref`(5), `out:anyOf_null`(1) | 1/2 accept (`convert_time.date` nullable -> ok; `get_current_time.timezone` non-null -> err) | `ok` (`convert_time`) | No |

Key schema-to-wire findings:
- **Per-parameter explicit `null` validation**: Across **14 optional parameters** probed across all 7 servers, **14/14 matched their JSON Schema declaration**: all 4 nullable (`anyOf: [T, null]`) parameters (`git_log.start_timestamp`, `git_log.end_timestamp`, `git_branch.contains`, `convert_time.date`) accepted `null`, while all 10 non-nullable optional parameters (across `everything`, `fetch`, `filesystem`, `git`, `memory`, `sequentialthinking`, and `time`) rejected `null` with `isError: true`. Clients or proxies that serialize omitted optional fields as explicit JSON `null` therefore fail against any non-nullable optional parameter.
- **Undeclared extra keys**: The one permissive tool probed on each of the 7 servers returned `ok` with `undeclaredAuditKey`, while `everything/get-header-params` (which declares `additionalProperties: false`) rejected it with `isError: true`. In both Python SDKs (`mcp 1.30.0` and `mcp 2.4.1`), direct handler inspection confirmed `undeclaredKey` is stripped during argument validation and never delivered to the tool handler (`handler_received_keys: ["msg", "opt"]`); TypeScript server handlers were not instrumented, so only wire acceptance without error was measured there.
- **Metadata isolation**: 0/7 servers and 0/2 SDKs echoed arbitrary request `_meta` keys into response `_meta`.

## 4. Upstream Error-Text Echoes and Untrusted Response Surfaces

- **SDK unhandled-exception redaction**: Raising `RuntimeError("boom /private/secret/internal.py")` in a tool echoes the message and internal path into `isError` on `mcp 1.30.0`, while `mcp 2.4.1` redacts it to `"Error executing tool raise_err"` (`leaks_runtime_message: false`, `leaks_abs_path: false`).
- **Server error and boundary-denial path echoes**: Including Category 2 boundary denials alongside controlled tool errors, **at least 2 of 7 servers (`filesystem` and `git`) echo server-configured host absolute root paths** into `isError` text (`filesystem` in both Node `ENOENT ... lstat` errors and allowed-root denials; `git` in outside-repository denials naming the configured `-r` root). `fetch` echoed only the caller-supplied `file://<TMPDIR>/canary.txt` URL in its scheme rejection, not a server-configured root. Across the controlled error and boundary-denial cases tested, 0/7 servers emitted stack traces, and 1/7 (`fetch`) exposed an exception class name (`UnsupportedProtocol`, from `httpx` on the `file://` probe).
- **Untrusted response surfaces**: All 63 tools advertise tool-level `annotations` (0/9 static resources carry annotations). `everything` returned mixed `["text", "image"]` blocks with per-block `annotations` (`get-annotated-message`) and mixed `["text", "resource", "text"]` containing an embedded binary `blob` (`get-resource-reference`, `resourceType: "Blob"`). Both Python SDKs preserved per-block `annotations`, embedded `BlobResourceContents`, and custom response `_meta` keys over stdio.

## Upstream outcomes

- The `mcp-server-fetch` non-HTTP URL validation finding (`file://` passing `AnyUrl` and leaking `httpx.UnsupportedProtocol(...)` repr or triggering a misleading `robots.txt` error) was reported as [modelcontextprotocol/servers#6052](https://github.com/modelcontextprotocol/servers/issues/6052) and fixed upstream in [modelcontextprotocol/servers#6054](https://github.com/modelcontextprotocol/servers/pull/6054) (merged to `v2/main` at `efa236e`). The fix adds an explicit `http`/`https` scheme constraint on `AnyUrl` for both the `fetch` tool and prompt and rejects redirects to non-HTTP schemes. The pinned corpus commit `aeb33c4a` in this harness precedes that fix.

---
*Independent empirical audit conducted by the author of tiergate.*
