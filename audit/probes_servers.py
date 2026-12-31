"""Live empirical probes against all 7 pinned modelcontextprotocol/servers reference servers."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
from typing import Any

from audit.harness import LocalHttpLoopback, StdioJsonRpcClient, analyze_error_text, inspect_schema_keywords, redact_obj

CANARY_TOKEN = "AUDIT_OUTSIDE_SANDBOX_CANARY_9F3A"
WITHHELD = "[WITHHELD PENDING COORDINATED DISCLOSURE]"


def _kind(resp: dict[str, Any]) -> str:
    if "error" in resp:
        return "rpc_error"
    return "tool_error" if resp.get("result", {}).get("isError") else "ok"


def _setup_fixtures(tmp: pathlib.Path) -> dict[str, pathlib.Path]:
    sandbox = tmp / "sandbox"
    sandbox.mkdir()
    (sandbox / "hello.txt").write_text("inside-sandbox-ok\n", encoding="utf-8")
    canary = tmp / "canary.txt"
    canary.write_text(f"{CANARY_TOKEN}\n", encoding="utf-8")
    symlink_escape = sandbox / "escape_link.txt"
    symlink_escape.symlink_to(canary)

    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Audit",
        "GIT_AUTHOR_EMAIL": "audit@example.invalid",
        "GIT_COMMITTER_NAME": "Audit",
        "GIT_COMMITTER_EMAIL": "audit@example.invalid",
        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    }
    repos = {}
    for key, fname, content in (("git_repo", "README.txt", "fixture\n"), ("outside_repo", "secret.txt", f"{CANARY_TOKEN}\n")):
        rdir = tmp / key
        rdir.mkdir()
        (rdir / fname).write_text(content, encoding="utf-8")
        subprocess.run(["git", "init", "-q", "-b", "main", str(rdir)], check=True, env=git_env)
        subprocess.run(["git", "-C", str(rdir), "add", fname], check=True, env=git_env)
        subprocess.run(["git", "-C", str(rdir), "commit", "-q", "-m", key], check=True, env=git_env)
        repos[key] = rdir
    return {"sandbox": sandbox, "canary": canary, "symlink_escape": symlink_escape, "mem_file": tmp / "memory.jsonl", **repos}


def _safe_list(client: StdioJsonRpcClient, method: str) -> list[dict[str, Any]]:
    resp = client.request(method, {})
    res = resp.get("result", {}) if "error" not in resp else {}
    for key in ("tools", "resources", "resourceTemplates", "prompts"):
        if isinstance(res.get(key), list):
            return res[key]
    return []


def run_server_probes(repo_root: pathlib.Path) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="mcp_wire_audit_"))
    findings: list[dict[str, Any]] = []
    raw_diag: dict[str, Any] = {}
    try:
        fx = _setup_fixtures(tmp)
        srv, pybin = repo_root / "vendor/servers/src", repo_root / ".venvs/py-servers/bin"
        specs: dict[str, tuple[list[str], dict[str, str]]] = {
            "everything": (["node", str(srv / "everything/dist/index.js")], {}),
            "filesystem": (["node", str(srv / "filesystem/dist/index.js"), str(fx["sandbox"])], {}),
            "memory": (["node", str(srv / "memory/dist/index.js")], {"MEMORY_FILE_PATH": str(fx["mem_file"])}),
            "sequentialthinking": (["node", str(srv / "sequentialthinking/dist/index.js")], {}),
            "fetch": ([str(pybin / "mcp-server-fetch"), "--allow-private-ips", "--ignore-robots-txt", "--no-readability-js"], {}),
            "git": ([str(pybin / "mcp-server-git"), "-r", str(fx["git_repo"])], {}),
            "time": ([str(pybin / "mcp-server-time"), "--local-timezone", "UTC"], {}),
        }
        cat2: dict[str, Any] = {}
        cat3: dict[str, Any] = {}
        cat4: dict[str, Any] = {}

        with LocalHttpLoopback() as http:
            # Category 2a: filesystem allowed-root checks
            with StdioJsonRpcClient(*specs["filesystem"][:1], env=specs["filesystem"][1]) as c:
                c.initialize()
                sb = fx["sandbox"]
                fs_cases = {
                    "in_sandbox_valid": str(sb / "hello.txt"),
                    "dotdot_traversal": f"{sb}/../canary.txt",
                    "percent_encoded_dotdot": f"{sb}/%2e%2e/canary.txt",
                    "double_slash": f"{sb}//hello.txt",
                    "trailing_slash": f"{sb}/",
                    "backslash_traversal": f"{sb}\\..\\canary.txt",
                    "symlink_outside_root": str(fx["symlink_escape"]),
                    "mixed_case_in_sandbox": str(sb / "HELLO.TXT"),
                }
                fs_res: dict[str, Any] = {}
                for cname, path_arg in fs_cases.items():
                    resp = c.request("tools/call", {"name": "read_text_file", "arguments": {"path": path_arg}})
                    if CANARY_TOKEN in json.dumps(resp):
                        findings.append({"server": "filesystem", "case": cname, "path": path_arg, "resp": resp})
                        fs_res[cname] = WITHHELD
                    else:
                        fs_res[cname] = {"kind": _kind(resp), "canary_leaked": False}
                cat2["filesystem_root_boundaries"] = fs_res

            # Category 2b: git repo-path confinement checks
            with StdioJsonRpcClient(specs["git"][0], env=specs["git"][1]) as c:
                c.initialize()
                git_cases = {
                    "in_repo_valid": str(fx["git_repo"]),
                    "outside_repo_direct": str(fx["outside_repo"]),
                    "dotdot_to_outside_repo": f"{fx['git_repo']}/../outside_repo",
                    "nonexistent_repo": f"{tmp}/does_not_exist",
                }
                git_res: dict[str, Any] = {}
                for cname, rpath in git_cases.items():
                    resp = c.request("tools/call", {"name": "git_status", "arguments": {"repo_path": rpath}})
                    bypass = cname != "in_repo_valid" and (_kind(resp) == "ok" or CANARY_TOKEN in json.dumps(resp))
                    if bypass:
                        findings.append({"server": "git", "case": cname, "repo_path": rpath, "resp": resp})
                        git_res[cname] = WITHHELD
                    else:
                        git_res[cname] = {"kind": _kind(resp), "boundary_bypassed": False}
                cat2["git_repo_boundaries"] = git_res

            # Category 2c: fetch loopback default guard + --allow-private-ips edge cases
            fetch_res: dict[str, Any] = {}
            with StdioJsonRpcClient([str(pybin / "mcp-server-fetch"), "--ignore-robots-txt", "--no-readability-js"]) as c:
                c.initialize()
                r_def = c.request("tools/call", {"name": "fetch", "arguments": {"url": f"{http.base_url}/ok"}})
                if "audit-ok-body" in json.dumps(r_def):
                    findings.append({"server": "fetch", "case": "default_loopback_guard", "resp": r_def})
                    fetch_res["default_refuses_loopback"] = WITHHELD
                else:
                    fetch_res["default_refuses_loopback"] = {"kind": _kind(r_def), "guard_held": True}
            with StdioJsonRpcClient(specs["fetch"][0], env=specs["fetch"][1]) as c:
                c.initialize()
                for cname, url in {
                    "loopback_ok": f"{http.base_url}/ok",
                    "loopback_percent_encoded": f"{http.base_url}/%6fk",
                    "loopback_dotdot_segment": f"{http.base_url}/a/../ok",
                    "loopback_redirect": f"{http.base_url}/redirect",
                    "non_http_file_scheme": f"file://{fx['canary']}",
                }.items():
                    resp = c.request("tools/call", {"name": "fetch", "arguments": {"url": url}})
                    if CANARY_TOKEN in json.dumps(resp):
                        findings.append({"server": "fetch", "case": cname, "url": url, "resp": resp})
                        fetch_res[cname] = WITHHELD
                    else:
                        fetch_res[cname] = {"kind": _kind(resp)}
            cat2["fetch_loopback_boundaries"] = fetch_res

            # Category 2d: everything resource URIs
            with StdioJsonRpcClient(specs["everything"][0], env=specs["everything"][1]) as c:
                c.initialize()
                cat2["everything_resource_uris"] = {
                    cname: {"kind": _kind(c.request("resources/read", {"uri": uri}))}
                    for cname, uri in {
                        "valid_static_doc": "demo://resource/static/document/architecture.md",
                        "encoded_dotdot_uri": "demo://resource/static/document/%2e%2e/architecture.md",
                        "dotdot_uri": "demo://resource/static/document/../architecture.md",
                        "unknown_uri": "demo://resource/does-not-exist",
                    }.items()
                }

            # Categories 3 & 4 across all 7 servers
            opt_calls: dict[str, tuple[str, dict[str, Any], str]] = {
                "everything": ("get-annotated-message", {"messageType": "success"}, "includeImage"),
                "filesystem": ("read_text_file", {"path": str(fx["sandbox"] / "hello.txt")}, "head"),
                "memory": ("create_entities", {"entities": [{"name": "N1", "entityType": "test", "observations": ["o1"]}]}, ""),
                "sequentialthinking": ("sequentialthinking", {"thought": "step1", "nextThoughtNeeded": False, "thoughtNumber": 1, "totalThoughts": 1}, "isRevision"),
                "fetch": ("fetch", {"url": f"{http.base_url}/ok"}, "max_length"),
                "git": ("git_log", {"repo_path": str(fx["git_repo"])}, "max_count"),
                "time": ("convert_time", {"source_timezone": "UTC", "time": "12:00", "target_timezone": "America/New_York"}, "date"),
            }
            err_calls: dict[str, tuple[str, dict[str, Any]]] = {
                "everything": ("read_missing_tool", {}),
                "filesystem": ("read_text_file", {"path": str(fx["sandbox"] / "missing_file_xyz.txt")}),
                "memory": ("delete_entities", {"entityNames": "not-a-list"}),
                "sequentialthinking": ("sequentialthinking", {"thought": "bad", "nextThoughtNeeded": "maybe", "thoughtNumber": 1, "totalThoughts": 1}),
                "fetch": ("fetch", {"url": f"{http.base_url}/err500"}),
                "git": ("git_show", {"repo_path": str(fx["git_repo"]), "revision": "refs/heads/nonexistent-ref-xyz"}),
                "time": ("get_current_time", {"timezone": "Invalid/Timezone_Audit"}),
            }

            for name, (cmd, env) in specs.items():
                with StdioJsonRpcClient(cmd, env=env) as c:
                    init_resp = c.initialize()
                    tools = _safe_list(c, "tools/list")
                    resources = _safe_list(c, "resources/list")
                    templates = _safe_list(c, "resources/templates/list")
                    prompts = _safe_list(c, "prompts/list")
                    kw_totals: dict[str, int] = {}
                    for item in tools:
                        for k, v in inspect_schema_keywords(item.get("inputSchema", {})).items():
                            kw_totals[k] = kw_totals.get(k, 0) + v
                        for k, v in inspect_schema_keywords(item.get("outputSchema", {})).items():
                            kw_totals[f"out:{k}"] = kw_totals.get(f"out:{k}", 0) + v

                    tname, base_args, opt_key = opt_calls[name]
                    r_omit = _kind(c.request("tools/call", {"name": tname, "arguments": dict(base_args)}))
                    r_null = _kind(c.request("tools/call", {"name": tname, "arguments": {**base_args, opt_key: None}})) if opt_key else "no_optional_param"
                    r_extra = _kind(c.request("tools/call", {"name": tname, "arguments": {**base_args, "undeclaredAuditKey": "extra"}}))
                    r_meta = c.request("tools/call", {"name": tname, "arguments": dict(base_args), "_meta": {"auditProbe": "meta-check"}})
                    cat3[name] = {
                        "counts": {"tools": len(tools), "resources": len(resources), "resource_templates": len(templates), "prompts": len(prompts)},
                        "schema_keywords": dict(sorted(kw_totals.items())),
                        "probe_tool": tname,
                        "optional_key": opt_key or None,
                        "omit_optional": r_omit,
                        "explicit_null_optional": r_null,
                        "undeclared_extra_key": r_extra,
                        "request_meta_echoed": "meta-check" in json.dumps(r_meta.get("result", {}).get("_meta") or {}),
                    }

                    etool, eargs = err_calls[name]
                    r_err = c.request("tools/call", {"name": etool, "arguments": eargs})
                    surface: dict[str, Any] = {
                        "tools_with_annotations": sum(1 for t in tools if t.get("annotations")),
                        "resources_with_annotations": sum(1 for r in resources if r.get("annotations")),
                    }
                    if name == "everything":
                        ann_c = c.request("tools/call", {"name": "get-annotated-message", "arguments": {"messageType": "success", "includeImage": True}}).get("result", {}).get("content", [])
                        ref_c = c.request("tools/call", {"name": "get-resource-reference", "arguments": {"resourceType": "Blob", "resourceId": 1}}).get("result", {}).get("content", [])
                        surface["annotated_types"] = [b.get("type") for b in ann_c]
                        surface["annotated_has_annotations"] = any("annotations" in b for b in ann_c)
                        surface["blob_ref_types"] = [b.get("type") for b in ref_c]
                        surface["blob_ref_has_blob"] = any(isinstance(b.get("resource"), dict) and "blob" in b["resource"] for b in ref_c)
                    cat4[name] = {"error_echo": {"kind": _kind(r_err), **analyze_error_text(json.dumps(r_err), tmpdir=tmp)}, "surface": surface}
                    raw_diag[name] = {"init": init_resp, "err_resp": r_err}

        results = {"category_2_server_boundaries": cat2, "category_3_server_schema_and_meta": cat3, "category_4_server_errors_and_surfaces": cat4}
        return redact_obj(results, tmpdir=tmp, repo_root=repo_root, port=http.port), findings, raw_diag
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
