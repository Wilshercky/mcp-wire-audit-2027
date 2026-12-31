# Cross-Language MCP Wire Audit Report: TypeScript vs Python (4-SDK Matrix)

## Scope and Environment

This report records deterministic, offline stdio JSON-RPC / NDJSON measurements comparing the v1 and v2 lines of the official Python and TypeScript MCP SDKs across equivalent tool, resource, elicitation, and error fixtures (note fixture differences: elicitation uses each SDK's native API, including both `ctx.elicit()` and `Resolve`/`Elicit` on `py-2.4.1`; Python optional tool arguments specify defaults `"unset"` / `None` whereas Zod `.optional()` omits absent keys). Categories 2-4 were measured on the `2025-11-25` legacy era; re-checking Categories 2-4 on `2026-07-28` yields matching URI, argument, and error outcomes on both v2 SDKs.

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
| Modern `tools/list` omit / `null` `clientInfo` | `-32602` / `-32602` (not initialized gate) | `ok` / `ok` | `ok` / `ok` (no init gate) | `ok` / `-32602` |
| Modern `_meta` after legacy `initialize` | `ok` | `-32600` (era lock) | `ok` | `ok` (documented pass-through, no `resultType`) |
| Legacy `initialize` after `discover` / modern call | `ok` / `ok` | `-32022` / `-32022` | `ok` / `ok` | `ok` (probe discard) / `-32022` |
| Legacy `ctx.elicit()` / TS `elicit` without cap | Sends `elicitation/create` | Sends `elicitation/create` (`ctx.elicit()`); `-32021` (`Resolve`/`Elicit`) | `isError: true` (checked pre-send) | `isError: true` (shim, checked pre-send) |
| Modern `elicit` without capability | N/A | `-32021` (`Resolve`); `-32600` no back-channel (`ctx.elicit()`) | N/A | `-32021` (`has_data`) |
| Modern `requestState` default posture | N/A | Sealed `v1.` AEAD + arg binding | N/A | Documented opt-in (raw passthrough by default) |
| Modern tampered `requestState` / mutated arg | N/A | `-32602` / `-32602` | N/A | `ok` / `ok` (unconfigured default) |
| Modern `accept` with `content: null` | N/A | `isError: true` | N/A | `ok` (`acceptedContent: undefined`) |

Key Cat 1 observations:
- **Cross-language stdio interop (9/9 passed)**: All six required pairs plus `ts-2.6.0(auto)->py-2.4.1`, `ts-2.6.0(auto)->py-1.30.0`, and `py-2.4.1(auto)->ts-2.6.0` succeeded (`exit_code: 0`, `callIsError: false`). Both v2 clients in `auto` mode negotiated `2026-07-28` across languages (`ts-2.6.0(auto)->py-2.4.1` and `py-2.4.1(auto)->ts-2.6.0`), and `ts-2.6.0(auto)->py-1.30.0` fell back cleanly to `2025-11-25`.
- **No capability check in `ctx.elicit()` on either Python line (legacy era)**: Both `py-1.30.0` and `py-2.4.1` `ctx.elicit()` emit an unsolicited server-to-client `elicitation/create` request when the client omitted `capabilities.elicitation`. By contrast, `py-2.4.1`'s `Resolve`/`Elicit` resolver (`-32021`) and both TypeScript SDKs (`isError: true` pre-send) enforce capability checks. SDK clients without an elicitation handler reply promptly with an error (`Elicitation not supported` / `Method not found`), surfacing as `isError: true` on `py-1.30.0` and as a top-level JSON-RPC error on `py-2.4.1` (for example `-32601`). On `2026-07-28`, `py-2.4.1` `ctx.elicit()` fails with `-32600` (no back-channel).
- **Documented opt-in `requestState` integrity in `ts-2.6.0`**: Unlike `py-2.4.1` `MCPServer` (which seals `requestState` with AES-256-GCM and binds tool arguments automatically), `ts-2.6.0` documents in its JSDoc that integrity protection is server-owned and opt-in: `createRequestStateCodec` rejects tampered state (`-32602`), while binding tool arguments remains server responsibility.
- **`clientInfo: null` and era-lock asymmetry**: On `2026-07-28`, `py-2.4.1` accepts `clientInfo: null` while `ts-2.6.0` rejects it (`-32602`). `py-2.4.1` locks both directions immediately (including on `server/discover`), whereas `ts-2.6.0` `serveStdio` keeps `server/discover` in a discardable `probe` phase and documents legacy-pin pass-through (serving modern `_meta` frames as legacy without `resultType`).

## 2. Resource URI Normalization and Traversal

| Layer & Probe URI | `py-1.30.0` | `py-2.4.1` | `ts-1.32.3` | `ts-2.6.0` |
| :--- | :--- | :--- | :--- | :--- |
| Low-level `%2e%2e` & `../` | Mutated -> `audit://host/secret` | Passed raw | Passed raw | Passed raw |
| Low-level unencoded space | Mutated -> `hello%20world` | Passed raw | Passed raw | Passed raw |
| Low-level `..%2f`, `//`, trailing `/` | Passed raw | Passed raw | Passed raw | Passed raw |
| Static `sub/../doc` & `sub/%2e%2e/doc` | **Served** (collapsed to `/base/doc`) | Not found (`-32602`) | **Served** (collapsed to `/base/doc`) | **Served** (collapsed to `/base/doc`) |
| Static registered `audit://host/base/hello world` | Served (listed as `hello%20world`) | Served | **Listed, read fails (`-32602`)** | Served (`href: hello%20world`) |
| Static `..%2f`, `//`, trailing `/` | Not found (`code: 0`) | Not found (`-32602`) | Not found (`-32602`) | Not found (`-32602`) |
| Template `audit://host/tpl/..%2fsecret` | **Passed** (`item: ..%2fsecret`) | **Blocked** (`-32602`, `ResourceSecurity`) | **Passed** (`item: ..%2fsecret`) | **Passed** (`item: ..%2fsecret`) |
| Template `%2e%2e`, `../`, `//`, trailing `/` | Not found (`code: 0`) | `%2e%2e` **Blocked** (`ResourceSecurity`); others not found (`-32602`) | Not found (`-32602`) | Not found (`-32602`) |
| Template `audit://host/tpl/hello world` | Mutated (`hello%20world`) | Passed raw (`hello world`) | Mutated (`hello%20world`) | Mutated (`hello%20world`) |

Key Cat 2 observations:
- **Static resource list/read normalization mismatch in `ts-1.32.3`**: Registering `audit://host/base/hello world` exposes a real `ts-1.32.3` bug: `resources/list` advertises the raw URI, but `resources/read` fails with `-32602 Resource audit://host/base/hello%20world not found` because `ts-1.32.3` stores the raw string and looks up via `new URL(uri).toString()`. Fixed in `ts-2.6.0`; `py-1.30.0` (listed percent-encoded) and `py-2.4.1` also serve it.
- **Dot-segment collapsing and `..%2f` policy**: Both TS SDKs (`new URL(uri)`) and `py-1.30.0` (`AnyUrl`) collapse `sub/../doc` and `sub/%2e%2e/doc` onto `audit://host/base/doc` before static lookup and pass undecoded `..%2fsecret` to template handlers. Only `py-2.4.1` enforces default `ResourceSecurity(reject_path_traversal=True)` (`Blocked`, `-32602`).

## 3. Zod vs Pydantic Schema-to-Wire Handling

| Feature / Wire Probe | `py-1.30.0` | `py-2.4.1` | `ts-1.32.3` | `ts-2.6.0` |
| :--- | :--- | :--- | :--- | :--- |
| Emitted `$schema` | Absent | Absent | `draft-07/schema#` | `draft/2020-12/schema` |
| Emitted `title` metadata | Present (root + props) | Stripped | Absent | Absent |
| Emitted `nullable_opt` (`z.string().nullable()`) | `anyOf: [string, null]` + `default: null` | `anyOf: [string, null]` + `default: null` | `type: ["string", "null"]` | `type: ["string", "null"]` |
| Omit optional args (fixture defaults vs `.optional()`) | `ok` (defaults populated) | `ok` (defaults populated) | `ok` (keys omitted) | `ok` (keys omitted) |
| Explicit `null` on `optional_non_null` / `nullable_opt` | `isError: true` / `ok` | `isError: true` / `ok` | `isError: true` / `ok` | `isError: true` / `ok` |
| Unknown extra arg key (default object schemas) | `ok` (**stripped**, `**kw` verified) | `ok` (**stripped**, `**kw` verified) | `ok` (**stripped**) | `ok` (**stripped**) |
| Request `_meta` (`auditProbe`, legacy) | To handler; not echoed | To handler; not echoed | To handler; not echoed | To handler; not echoed |

Key Cat 3 observations:
- **Nullable dialect & default-schema scope**: Pydantic emits `anyOf: [{"type": "string"}, {"type": "null"}]`, while Zod `4.6.7` emits `{"type": ["string", "null"]}` for simple primitives such as `z.string().nullable()` (complex nullable shapes like `z.enum` or `z.object` emit `anyOf`). Extra-key stripping is performed by default Pydantic/Zod object schemas (e.g., `z.looseObject(...)` passes extra keys); Python handlers verify stripping via a `@functools.wraps` `**kw` spy rather than a hardcoded key list.
- **`2026-07-28` `_meta` divergence**: On modern `2026-07-28` calls (`ts-2.6.0(auto)->py-2.4.1` vs `py-2.4.1(auto)->ts-2.6.0`), `py-2.4.1` forwards the 3 reserved `io.modelcontextprotocol/*` keys to tool handlers whereas `ts-2.6.0` strips them (`meta_keys: []`).

## 4. Unhandled Exceptions, Stack Traces, and Internal Path Leakage

| Probe | `py-1.30.0` | `py-2.4.1` | `ts-1.32.3` | `ts-2.6.0` |
| :--- | :--- | :--- | :--- | :--- |
| `fail_tool` unhandled exception | `isError: true`, **leaks path** | `isError: true`, **redacted** | `isError: true`, **leaks path** | `isError: true`, **leaks path** |
| Stack trace frames leaked | No | No | No | No |
| `invalid_tool_args` validation error | `isError: true` (`input_value`, `schema_probeArguments`, Pydantic docs URL) | `isError: true` (`input_value` hidden; `schema_probeArguments`, Pydantic docs URL) | `isError: true` (`MCP error -32602:` prefix) | `isError: true` (clean Zod issues) |
| Malformed `tools/call` (`name: 12345`) | `-32602` (`Invalid request parameters`) | `-32602` (`Invalid request parameters`) | **`-32603`** (raw Zod JSON array) | `-32602` (raw Zod JSON array) |

## Disclosure Triage and Upstream Candidates

- **Private disclosure holds**: **0**. All findings are protocol-conformance, documented opt-in posture, or already publicly tracked upstream issues.
- **Actionable upstream candidates**:
  1. `modelcontextprotocol/python-sdk` (`main` & `v1.x`): `ctx.elicit()` / `elicit_form()` sends `elicitation/create` without checking client capabilities on legacy connections (violates the spec MUST NOT requirement).
  2. `modelcontextprotocol/typescript-sdk` (`v1.x`): static resource with spaces is listed in `resources/list` yet unreadable via `resources/read` due to raw-vs-normalized map lookup (fixed in v2; backport candidate).
  3. `modelcontextprotocol/typescript-sdk` (`v1.x`): malformed params return `-32603` instead of `-32602` (already tracked in `#2916`; comment/offer backport rather than filing a duplicate).
- **Non-duplicate exclusions**: TS thrown error text propagation is already tracked (`#1429`), and Python `v1.x` unknown-resource `code: 0` is already under active upstream tracking (`#4187` / `#4214`).
