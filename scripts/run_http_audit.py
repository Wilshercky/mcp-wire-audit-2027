#!/usr/bin/env python3
"""Run the deterministic offline Streamable HTTP MCP wire audit (4-SDK / 6-variant matrix)."""

from __future__ import annotations

import json
import pathlib
import platform
import subprocess
import sys
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from audit.harness import redact_obj
from audit.http_audit import install_signal_cleanup, run_http_audit
from run_audit import format_compact_json


def _cmd(args: list[str]) -> str:
    return subprocess.check_output(args, text=True, timeout=15).strip()


def _npm_ver(sdk_dir: pathlib.Path, pkg: str) -> str:
    return json.loads((sdk_dir / "node_modules" / pkg / "package.json").read_text(encoding="utf-8"))["version"]


def collect_http_metadata(repo_root: pathlib.Path) -> dict[str, Any]:
    ts1, ts2 = repo_root / "vendor/ts-sdk-1", repo_root / "vendor/http-ts-sdk-2"
    py_info = (
        "import importlib.metadata as m, json, platform; "
        "print(json.dumps({'python': platform.python_version(), **{k: m.version(k) for k in ('mcp','pydantic','starlette','uvicorn')}}))"
    )
    ts2_pkgs = ("@modelcontextprotocol/server", "@modelcontextprotocol/client", "@modelcontextprotocol/core", "@modelcontextprotocol/node", "@modelcontextprotocol/express", "express", "zod")
    return redact_obj(
        {
            "host_os": platform.system(), "host_arch": platform.machine(),
            "harness_python": platform.python_version(), "node_version": _cmd(["node", "-v"]),
            "uv_version": _cmd(["uv", "--version"]).split(" (")[0],
            "sdks": {
                "py-1.30.0": json.loads(_cmd([str(repo_root / "vendor/venv-mcp1/bin/python"), "-c", py_info])),
                "py-2.4.1": json.loads(_cmd([str(repo_root / "vendor/venv-mcp2/bin/python"), "-c", py_info])),
                "ts-1.32.3": {p: _npm_ver(ts1, p) for p in ("@modelcontextprotocol/sdk", "express", "zod")},
                "ts-2.6.0": {p: _npm_ver(ts2, p) for p in ts2_pkgs},
            },
        },
        repo_root=repo_root,
    )


def main() -> int:
    install_signal_cleanup()
    results_dir = REPO_ROOT / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    matrix = run_http_audit(REPO_ROOT)
    matrix["metadata"] = collect_http_metadata(REPO_ROOT)
    (results_dir / "http_matrix.json").write_text(format_compact_json(matrix, max_depth=2) + "\n", encoding="utf-8")
    interop = matrix["cross_language_http_interop"]
    print(f"HTTP wire audit complete: targets={len(matrix['targets'])} interop_ok={sum(1 for v in interop.values() if v.get('ok'))}/{len(interop)} orphans={matrix['orphan_processes_remaining']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
