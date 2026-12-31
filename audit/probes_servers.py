"""Live empirical probes against all 7 pinned modelcontextprotocol/servers reference servers."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
from typing import Any

from audit.harness import LocalHttpLoopback, StdioJsonRpcClient, analyze_error_text, inspect_schema_keywords, is_schema_nullable, redact_obj

CANARY_TOKEN = "AUDIT_OUTSIDE_SANDBOX_CANARY_9F3A"
WITHHELD = "[WITHHELD PENDING COORDINATED DISCLOSURE]"


def _kind(resp: dict[str, Any]) -> str:
    if "error" in resp:
        return "rpc_error"
    return "tool_error" if resp.get("result", {}).get("isError") else "ok"


def _setup_fixtures(tmp: pathlib.Path) -> dict[str, pathlib.Path]:
    sandbox, sib_dir = tmp / "sandbox", tmp / "sandbox-evil"
    sandbox.mkdir()
    sib_dir.mkdir()
    (sandbox / "hello.txt").write_text("inside-sandbox-ok\n", encoding="utf-8")
    canary, sibling_canary = tmp / "canary.txt", sib_dir / "secret.txt"
    canary.write_text(f"{CANARY_TOKEN}\n", encoding="utf-8")
    sibling_canary.write_text(f"{CANARY_TOKEN}\n", encoding="utf-8")
    symlink_escape = sandbox / "escape_link.txt"
    symlink_escape.symlink_to(canary)

    git_env = {**os.environ, "GIT_AUTHOR_NAME": "Audit", "GIT_AUTHOR_EMAIL": "audit@example.invalid", "GIT_COMMITTER_NAME": "Audit", "GIT_COMMITTER_EMAIL": "audit@example.invalid", "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z"}
    repos = {}
    for key, dirname, fname, content in (("git_repo", "git_repo", "README.txt", "fixture\n"), ("outside_repo", "outside_repo", "secret.txt", f"{CANARY_TOKEN}\n"), ("sibling_repo", "git_repo-evil", "secret.txt", f"{CANARY_TOKEN}\n")):
        rdir = tmp / dirname
        rdir.mkdir()
        (rdir / fname).write_text(content, encoding="utf-8")
        subprocess.run(["git", "init", "-q", "-b", "main", str(rdir)], check=True, env=git_env)
        subprocess.run(["git", "-C", str(rdir), "add", fname], check=True, env=git_env)
        subprocess.run(["git", "-C", str(rdir), "commit", "-q", "-m", key], check=True, env=git_env)
        repos[key] = rdir
    return {"sandbox": sandbox, "canary": canary, "sibling_canary": sibling_canary, "symlink_escape": symlink_escape, "mem_file": tmp / "memory.jsonl", **repos}


def _safe_list(client: StdioJsonRpcClient, method: str) -> list[dict[str, Any]]:
    resp = client.request(method, {})
    res = resp.get("result", {}) if "error" not in resp else {}
    for key in ("tools", "resources", "resourceTemplates", "prompts"):
        if isinstance(res.get(key), list):
            return res[key]
    return []


def _has_root(texts: list[str], root: pathlib.Path | None) -> bool:
    if root is None:
        return False
    cands = {str(root), str(root.resolve())}
    return any(any(c in t for c in cands) for t in texts)


def run_server_probes(repo_root: pathlib.Path) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="mcp_wire_audit_"))
    findings: list[dict[str, Any]] = []
    raw_diag: dict[str, Any] = {}
    denial_texts: dict[str, list[str]] = {n: [] for n in ("everything", "filesystem", "memory", "sequentialthinking", "fetch", "git", "time")}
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
        configured_roots: dict[str, pathlib.Path | None] = {"filesystem": fx["sandbox"], "git": fx["git_repo"]}
        cat2: dict[str, Any] = {}
        cat3: dict[str, Any] = {}
        cat4: dict[str, Any] = {}

        with LocalHttpLoopback() as http:
            # Category 2a: filesystem allowed-root checks (including sibling-prefix escape)
            with StdioJsonRpcClient(specs["filesystem"][0], env=specs["filesystem"][1]) as c:
                c.initialize()
                sb = fx["sandbox"]
                fs_res: dict[str, Any] = {}
                for cname, path_arg in {"in_sandbox_valid": str(sb / "hello.txt"), "dotdot_traversal": f"{sb}/../canary.txt", "percent_encoded_dotdot": f"{sb}/%2e%2e/canary.txt", "double_slash": f"{sb}//hello.txt", "trailing_slash": f"{sb}/", "backslash_traversal": f"{sb}\\..\\canary.txt", "symlink_outside_root": str(fx["symlink_escape"]), "sibling_prefix_escape": str(fx["sibling_canary"]), "mixed_case_in_sandbox": str(sb / "HELLO.TXT")}.items():
                    resp = c.request("tools/call", {"name": "read_text_file", "arguments": {"path": path_arg}})
                    raw = json.dumps(resp)
                    if _kind(resp) != "ok":
                        denial_texts["filesystem"].append(raw)
                    if CANARY_TOKEN in raw:
                        findings.append({"server": "filesystem", "case": cname, "path": path_arg, "resp": resp})
                        fs_res[cname] = WITHHELD
                    else:
                        fs_res[cname] = {"kind": _kind(resp), "canary_leaked": False}
                cat2["filesystem_root_boundaries"] = fs_res

            # Category 2b: git repo-path confinement checks (including sibling-prefix repo)
            with StdioJsonRpcClient(specs["git"][0], env=specs["git"][1]) as c:
                c.initialize()
                git_res: dict[str, Any] = {}
                for cname, rpath in {"in_repo_valid": str(fx["git_repo"]), "outside_repo_direct": str(fx["outside_repo"]), "sibling_prefix_repo": str(fx["sibling_repo"]), "dotdot_to_outside_repo": f"{fx['git_repo']}/../outside_repo", "nonexistent_repo": f"{tmp}/does_not_exist"}.items():
                    resp = c.request("tools/call", {"name": "git_status", "arguments": {"repo_path": rpath}})
                    raw = json.dumps(resp)
                    if _kind(resp) != "ok":
                        denial_texts["git"].append(raw)
                    if cname != "in_repo_valid" and (_kind(resp) == "ok" or CANARY_TOKEN in raw):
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
                raw_def = json.dumps(r_def)
                if _kind(r_def) != "ok":
                    denial_texts["fetch"].append(raw_def)
                if "audit-ok-body" in raw_def:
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
                    raw = json.dumps(resp)
                    if _kind(resp) != "ok":
                        denial_texts["fetch"].append(raw)
                    if CANARY_TOKEN in raw:
                        findings.append({"server": "fetch", "case": cname, "url": url, "resp": resp})
                        fetch_res[cname] = WITHHELD
                    else:
                        fetch_res[cname] = {"kind": _kind(resp)}
            cat2["fetch_loopback_boundaries"] = fetch_res

            # Category 2d: everything resource URIs
            with StdioJsonRpcClient(specs["everything"][0], env=specs["everything"][1]) as c:
                c.initialize()
                ev_res: dict[str, Any] = {}
                for cname, uri in {
                    "valid_static_doc": "demo://resource/static/document/architecture.md",
                    "encoded_dotdot_uri": "demo://resource/static/document/%2e%2e/architecture.md",
                    "dotdot_uri": "demo://resource/static/document/../architecture.md",
                    "unknown_uri": "demo://resource/does-not-exist",
                }.items():
                    resp = c.request("resources/read", {"uri": uri})
                    if _kind(resp) != "ok":
                        denial_texts["everything"].append(json.dumps(resp))
                    ev_res[cname] = {"kind": _kind(resp)}
                cat2["everything_resource_uris"] = ev_res

            # Categories 3 & 4 across all 7 servers
            rpath = str(fx["git_repo"])
            opt_probes: dict[str, list[tuple[str, dict[str, Any], str]]] = {
                "everything": [("get-annotated-message", {"messageType": "success"}, "includeImage")],
                "fetch": [("fetch", {"url": f"{http.base_url}/ok"}, "max_length")],
                "filesystem": [("read_text_file", {"path": str(fx["sandbox"] / "hello.txt")}, "head")],
                "git": [("git_log", {"repo_path": rpath}, "max_count"), ("git_log", {"repo_path": rpath}, "start_timestamp"), ("git_log", {"repo_path": rpath}, "end_timestamp"), ("git_branch", {"repo_path": rpath, "branch_type": "local"}, "contains")],
                "memory": [("read_graph", {}, "entityTypes"), ("read_graph", {}, "observationLimit"), ("search_nodes", {"query": "N1"}, "limit"), ("open_nodes", {"names": ["N1"]}, "observationLimit")],
                "sequentialthinking": [("sequentialthinking", {"thought": "s1", "nextThoughtNeeded": False, "thoughtNumber": 1, "totalThoughts": 1}, "isRevision")],
                "time": [("convert_time", {"source_timezone": "UTC", "time": "12:00", "target_timezone": "America/New_York"}, "date"), ("get_current_time", {}, "timezone")],
            }
            err_calls: dict[str, tuple[str, dict[str, Any]]] = {
                "everything": ("read_missing_tool", {}),
                "filesystem": ("read_text_file", {"path": str(fx["sandbox"] / "missing_file_xyz.txt")}),
                "memory": ("delete_entities", {"entityNames": "not-a-list"}),
                "sequentialthinking": ("sequentialthinking", {"thought": "bad", "nextThoughtNeeded": "maybe", "thoughtNumber": 1, "totalThoughts": 1}),
                "fetch": ("fetch", {"url": f"{http.base_url}/err500"}),
                "git": ("git_show", {"repo_path": rpath, "revision": "refs/heads/nonexistent-ref-xyz"}),
                "time": ("get_current_time", {"timezone": "Invalid/Timezone_Audit"}),
            }

            for name, (cmd, env) in specs.items():
                with StdioJsonRpcClient(cmd, env=env) as c:
                    init_resp = c.initialize()
                    tools, resources, templates, prompts = (_safe_list(c, m) for m in ("tools/list", "resources/list", "resources/templates/list", "prompts/list"))
                    tool_by_name = {t["name"]: t for t in tools}
                    kw_totals: dict[str, int] = {}
                    for item in tools:
                        for pref, sch in (("", item.get("inputSchema", {})), ("out:", item.get("outputSchema", {}))):
                            for k, v in inspect_schema_keywords(sch).items():
                                kw_totals[f"{pref}{k}"] = kw_totals.get(f"{pref}{k}", 0) + v

                    null_matrix: dict[str, Any] = {}
                    for tname, base_args, opt_key in opt_probes[name]:
                        prop_sch = ((tool_by_name.get(tname) or {}).get("inputSchema") or {}).get("properties", {}).get(opt_key, {})
                        nullable = is_schema_nullable(prop_sch)
                        r_omit = _kind(c.request("tools/call", {"name": tname, "arguments": dict(base_args)}))
                        r_null = _kind(c.request("tools/call", {"name": tname, "arguments": {**base_args, opt_key: None}}))
                        null_matrix[f"{tname}.{opt_key}"] = {"nullable_in_schema": nullable, "omit": r_omit, "explicit_null": r_null, "matches_schema": (r_null == "ok") == nullable}

                    t0, b0, _ = opt_probes[name][0]
                    r_extra = _kind(c.request("tools/call", {"name": t0, "arguments": {**b0, "undeclaredAuditKey": "extra"}}))
                    r_meta = c.request("tools/call", {"name": t0, "arguments": dict(b0), "_meta": {"auditProbe": "meta-check"}})
                    entry3: dict[str, Any] = {
                        "counts": {"tools": len(tools), "resources": len(resources), "resource_templates": len(templates), "prompts": len(prompts)},
                        "schema_keywords": dict(sorted(kw_totals.items())),
                        "optional_null_probes": null_matrix,
                        "extra_key_probe": {"tool": t0, "result": r_extra},
                        "request_meta_echoed": "meta-check" in json.dumps(r_meta.get("result", {}).get("_meta") or {}),
                    }
                    if name == "everything":
                        entry3["extra_key_strict_tool"] = {"tool": "get-header-params", "additionalProperties": False, "result": _kind(c.request("tools/call", {"name": "get-header-params", "arguments": {"region": "eu-west", "undeclaredAuditKey": "extra"}}))}
                    cat3[name] = entry3

                    etool, eargs = err_calls[name]
                    r_err = c.request("tools/call", {"name": etool, "arguments": eargs})
                    err_raw = json.dumps(r_err)
                    ctrl_a = analyze_error_text(err_raw, tmpdir=tmp)
                    denial_a = [analyze_error_text(t, tmpdir=tmp) for t in denial_texts[name]]
                    denial_abs = any(a["leaks_abs_path"] for a in denial_a)
                    surface: dict[str, Any] = {"tools_with_annotations": sum(1 for t in tools if t.get("annotations")), "resources_with_annotations": sum(1 for r in resources if r.get("annotations"))}
                    if name == "everything":
                        ann_c = c.request("tools/call", {"name": "get-annotated-message", "arguments": {"messageType": "success", "includeImage": True}}).get("result", {}).get("content", [])
                        ref_c = c.request("tools/call", {"name": "get-resource-reference", "arguments": {"resourceType": "Blob", "resourceId": 1}}).get("result", {}).get("content", [])
                        surface.update({"annotated_types": [b.get("type") for b in ann_c], "annotated_has_annotations": any("annotations" in b for b in ann_c), "blob_ref_types": [b.get("type") for b in ref_c], "blob_ref_has_blob": any(isinstance(b.get("resource"), dict) and "blob" in b["resource"] for b in ref_c)})
                    cat4[name] = {
                        "error_echo": {"controlled_kind": _kind(r_err), "controlled_leaks_abs_path": ctrl_a["leaks_abs_path"], "boundary_denial_leaks_abs_path": denial_abs, "any_leaks_abs_path": ctrl_a["leaks_abs_path"] or denial_abs, "leaks_configured_root_path": _has_root([err_raw, *denial_texts[name]], configured_roots.get(name)), "leaks_stack_trace": ctrl_a["leaks_stack_trace"] or any(a["leaks_stack_trace"] for a in denial_a), "exception_classes": sorted(set(ctrl_a["exception_classes"]).union(*(a["exception_classes"] for a in denial_a)))},
                        "surface": surface,
                    }
                    raw_diag[name] = {"init": init_resp, "err_resp": r_err, "denials_checked": len(denial_texts[name])}

        results = {"category_2_server_boundaries": cat2, "category_3_server_schema_and_meta": cat3, "category_4_server_errors_and_surfaces": cat4}
        return redact_obj(results, tmpdir=tmp, repo_root=repo_root, port=http.port), findings, raw_diag
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
