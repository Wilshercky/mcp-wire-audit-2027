# MCP Wire Audit (2027)

Local, reproducible empirical study comparing official Model Context Protocol Python SDKs (`mcp 1.30.0` vs `mcp 2.4.1`) and all seven active `modelcontextprotocol/servers` reference servers pinned at commit `aeb33c4a7f9761f1428760579209344cbb7cb997`.

All probes run offline over stdio JSON-RPC / NDJSON against ephemeral local fixtures (temporary sandbox directory, temporary git repositories, temporary JSONL memory graph, and an in-process `127.0.0.1` loopback HTTP server) with zero live third-party targets.

## Repository Layout

- `scripts/setup_corpus.sh`: Clones and detaches `modelcontextprotocol/servers` at the pinned SHA, builds the 4 TypeScript servers (`everything`, `filesystem`, `memory`, `sequentialthinking`) via `npm ci`, installs the 3 Python servers (`fetch`, `git`, `time`) in `.venvs/py-servers` constrained by upstream `uv.lock`, and creates isolated `.venvs/mcp-1.30.0`, `.venvs/mcp-2.4.1`, and `.venv` environments.
- `audit/harness.py`: Stdio NDJSON JSON-RPC client with bounded termination, loopback HTTP fixture, redaction, schema keyword/nullability inspection, and error-echo analysis.
- `audit/probes_sdk.py`: Category 1 SDK wire-drift probes plus SDK-level checks for Categories 2-4.
- `audit/probes_servers.py`: Live Categories 2-4 probes across all 7 reference servers.
- `run_audit.py`: Runs the matrix and writes deterministic, redacted `results/environment.json` and `results/matrix.json` (raw logs stay in gitignored `results/raw_logs/`).
- `tests/test_harness.py`: Unit tests for framing, redaction, schema inspection, and result integrity.
- `REPORT.md`: Empirical findings across all four probe categories (v1 Python + 7-server audit).
- `scripts/setup_ts_sdks.sh`: Idempotent, symlink-safe setup for the v1/v2 Python and TypeScript MCP SDK corpus (`vendor/venv-mcp1`, `vendor/venv-mcp2`, `vendor/ts-sdk-1`, `vendor/ts-sdk-2`).
- `audit/ts_fixtures/`, `audit/crosslang.py`, `scripts/run_crosslang_audit.py`: Deterministic v1/v2 TypeScript vs Python wire audit runner and minimal stdio fixtures.
- `results/crosslang_environment.json`, `results/crosslang_matrix.json`, `CROSSLANG_REPORT.md`, `tests/test_crosslang.py`: Cross-language 4-SDK findings, machine-readable matrix, and verification tests.
- `LICENSE`: MIT License.

## Reproduction

Requirements: Node 24+, `uv`, `git`, and Python 3.11+.

```bash
./scripts/setup_corpus.sh
python3 run_audit.py
.venv/bin/pytest -q
```

For the v1/v2 Python and TypeScript cross-language audit (`CROSSLANG_REPORT.md`):

```bash
./scripts/setup_ts_sdks.sh
python3 scripts/run_crosslang_audit.py
.venv/bin/pytest -q
```

To verify byte-for-byte determinism:

```bash
python3 run_audit.py
cp results/matrix.json /tmp/matrix_run1.json
python3 run_audit.py
cmp -s results/matrix.json /tmp/matrix_run1.json && echo "byte-identical"
```

## Upstream outcomes

The `mcp-server-fetch` non-HTTP URL validation finding from this audit was reported in [modelcontextprotocol/servers#6052](https://github.com/modelcontextprotocol/servers/issues/6052) and fixed in merged PR [modelcontextprotocol/servers#6054](https://github.com/modelcontextprotocol/servers/pull/6054) (`efa236e` on `v2/main`). The pinned corpus commit `aeb33c4a` precedes that fix.

---
*Independent empirical audit conducted by the author of tiergate.*
