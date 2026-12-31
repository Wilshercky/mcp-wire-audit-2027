#!/usr/bin/env python3
"""Run the deterministic 4-SDK cross-language TypeScript vs Python MCP wire audit."""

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

from audit.crosslang import run_crosslang_probes
from audit.harness import redact_obj
from run_audit import format_compact_json


def _cmd(args: list[str]) -> str:
    return subprocess.check_output(args, text=True, timeout=15).strip()


def _npm_pkg_ver(sdk_dir: pathlib.Path, pkg: str) -> str:
    return json.loads((sdk_dir / "node_modules" / pkg / "package.json").read_text(encoding="utf-8"))["version"]


def collect_crosslang_environment(repo_root: pathlib.Path) -> dict[str, Any]:
    py1 = repo_root / "vendor/venv-mcp1/bin/python"
    py2 = repo_root / "vendor/venv-mcp2/bin/python"
    ts1 = repo_root / "vendor/ts-sdk-1"
    ts2 = repo_root / "vendor/ts-sdk-2"
    py_info = "import importlib.metadata as m, json, platform; print(json.dumps({'python': platform.python_version(), 'mcp': m.version('mcp'), 'pydantic': m.version('pydantic')}))"
    env_data = {
        "host_os": platform.system(),
        "host_arch": platform.machine(),
        "node_version": _cmd(["node", "-v"]),
        "uv_version": _cmd(["uv", "--version"]).split(" (")[0],
        "sdks": {
            "py-1.30.0": json.loads(_cmd([str(py1), "-c", py_info])),
            "py-2.4.1": json.loads(_cmd([str(py2), "-c", py_info])),
            "ts-1.32.3": {
                "@modelcontextprotocol/sdk": _npm_pkg_ver(ts1, "@modelcontextprotocol/sdk"),
                "zod": _npm_pkg_ver(ts1, "zod"),
            },
            "ts-2.6.0": {
                "@modelcontextprotocol/server": _npm_pkg_ver(ts2, "@modelcontextprotocol/server"),
                "@modelcontextprotocol/client": _npm_pkg_ver(ts2, "@modelcontextprotocol/client"),
                "@modelcontextprotocol/core": _npm_pkg_ver(ts2, "@modelcontextprotocol/core"),
                "@modelcontextprotocol/node": _npm_pkg_ver(ts2, "@modelcontextprotocol/node"),
                "zod": _npm_pkg_ver(ts2, "zod"),
            },
        },
        "paths": {
            "repo_root": "<REPO>",
            "py_1_venv": "<REPO>/vendor/venv-mcp1",
            "py_2_venv": "<REPO>/vendor/venv-mcp2",
            "ts_1_dir": "<REPO>/vendor/ts-sdk-1",
            "ts_2_dir": "<REPO>/vendor/ts-sdk-2",
        },
    }
    return redact_obj(env_data, repo_root=repo_root)


def main() -> int:
    results_dir = REPO_ROOT / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    env_data = collect_crosslang_environment(REPO_ROOT)
    matrix = run_crosslang_probes(REPO_ROOT)
    (results_dir / "crosslang_environment.json").write_text(
        format_compact_json(env_data, max_depth=2) + "\n", encoding="utf-8"
    )
    (results_dir / "crosslang_matrix.json").write_text(
        format_compact_json(matrix, max_depth=3) + "\n", encoding="utf-8"
    )
    pairs = matrix["category_1_handshake_elicitation_interop"]["interop_pairs"]
    ok_pairs = sum(1 for v in pairs.values() if v.get("ok"))
    print(f"Cross-lang audit complete: sdks={len(matrix['sdks'])} interop_ok={ok_pairs}/{len(pairs)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
