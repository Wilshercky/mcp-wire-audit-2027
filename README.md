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
- `REPORT.md`: Empirical findings across all four probe categories.
- `LICENSE`: MIT License.

## Reproduction

Requirements: Node 24+, `uv`, `git`, and Python 3.11+.

```bash
./scripts/setup_corpus.sh
python3 run_audit.py
.venv/bin/pytest -q
```

To verify byte-for-byte determinism:

```bash
python3 run_audit.py
cp results/matrix.json /tmp/matrix_run1.json
python3 run_audit.py
cmp -s results/matrix.json /tmp/matrix_run1.json && echo "byte-identical"
```

---
*Independent empirical audit conducted by the author of tiergate.*
