#!/usr/bin/env python3
"""Run the local empirical MCP wire audit matrix and write deterministic redacted results."""

from __future__ import annotations

import json
import pathlib
import platform
import subprocess
import sys
from typing import Any

from audit.harness import redact_obj
from audit.probes_sdk import run_sdk_probes
from audit.probes_servers import run_server_probes

REPO_ROOT = pathlib.Path(__file__).resolve().parent


def _cmd(args: list[str]) -> str:
    return subprocess.check_output(args, text=True, timeout=15).strip()


def format_compact_json(obj: Any, *, indent: int = 0, max_depth: int = 3) -> str:
    """Deterministic JSON formatter that keeps leaf mappings/lists compact."""
    pad = " " * indent
    if isinstance(obj, dict) and obj and indent // 2 < max_depth and any(isinstance(v, dict) for v in obj.values()):
        items = [f'{pad}  {json.dumps(k)}: {format_compact_json(v, indent=indent + 2, max_depth=max_depth)}' for k, v in sorted(obj.items())]
        return "{\n" + ",\n".join(items) + f"\n{pad}}}"
    return json.dumps(obj, sort_keys=True, ensure_ascii=False)


def collect_environment(repo_root: pathlib.Path) -> dict[str, Any]:
    servers_dir = repo_root / "vendor/servers"
    py130, py241, py_srv = (repo_root / f".venvs/{n}/bin/python" for n in ("mcp-1.30.0", "mcp-2.4.1", "py-servers"))
    ts_versions = {
        n: json.loads((servers_dir / "src" / n / "package.json").read_text(encoding="utf-8"))["version"]
        for n in ("everything", "filesystem", "memory", "sequentialthinking")
    }
    py_srv_versions = json.loads(
        _cmd([str(py_srv), "-c", "import importlib.metadata as m, json; print(json.dumps({k: m.version(k) for k in ('mcp','mcp-server-fetch','mcp-server-git','mcp-server-time','pydantic')}))"])
    )
    env_data = {
        "host_os": platform.system(),
        "host_arch": platform.machine(),
        "node_version": _cmd(["node", "-v"]),
        "uv_version": _cmd(["uv", "--version"]).split(" (")[0],
        "harness_python": platform.python_version(),
        "venv_python": _cmd([str(py241), "-c", "import platform; print(platform.python_version())"]),
        "servers_repo": "modelcontextprotocol/servers",
        "servers_pinned_sha": _cmd(["git", "-C", str(servers_dir), "rev-parse", "HEAD"]),
        "sdk_venvs": {
            "mcp_1_30_0": _cmd([str(py130), "-c", "import importlib.metadata as m; print(m.version('mcp'))"]),
            "mcp_2_4_1": _cmd([str(py241), "-c", "import importlib.metadata as m; print(m.version('mcp'))"]),
        },
        "ts_server_versions": ts_versions,
        "py_server_versions": py_srv_versions,
        "paths": {
            "repo_root": "<REPO>",
            "servers_dir": "<REPO>/vendor/servers",
            "sdk_1_30_0_venv": "<REPO>/.venvs/mcp-1.30.0",
            "sdk_2_4_1_venv": "<REPO>/.venvs/mcp-2.4.1",
            "py_servers_venv": "<REPO>/.venvs/py-servers",
        },
    }
    return redact_obj(env_data, repo_root=repo_root)


def main() -> int:
    results_dir = REPO_ROOT / "results"
    raw_dir = results_dir / "raw_logs"
    raw_dir.mkdir(parents=True, exist_ok=True)

    env_data = collect_environment(REPO_ROOT)
    sdk_res = redact_obj(run_sdk_probes(REPO_ROOT), repo_root=REPO_ROOT)
    srv_res, findings, raw_diag = run_server_probes(REPO_ROOT)
    matrix = {
        "schema_version": "1.0",
        "pinned_servers_sha": env_data["servers_pinned_sha"],
        "disclosure_withheld_count": len(findings),
        "category_1_sdk_wire_drift": sdk_res["category_1_sdk_wire_drift"],
        "category_2_uri_and_path_boundaries": {"sdk_uri_canonicalization": sdk_res["category_2_sdk_uri_canonicalization"], "servers": srv_res["category_2_server_boundaries"]},
        "category_3_schema_and_metadata": {"sdk": sdk_res["category_3_sdk_schema_and_meta"], "servers": srv_res["category_3_server_schema_and_meta"]},
        "category_4_errors_and_surfaces": {"sdk": sdk_res["category_4_sdk_errors_and_surfaces"], "servers": srv_res["category_4_server_errors_and_surfaces"]},
    }
    (results_dir / "environment.json").write_text(format_compact_json(env_data, max_depth=1) + "\n", encoding="utf-8")
    (results_dir / "matrix.json").write_text(format_compact_json(matrix, max_depth=3) + "\n", encoding="utf-8")
    (raw_dir / "last_run_raw.json").write_text(json.dumps({"raw_diag": raw_diag, "security_findings": findings}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Audit complete: disclosure_withheld={len(findings)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
