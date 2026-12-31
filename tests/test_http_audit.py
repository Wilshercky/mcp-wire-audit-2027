"""Unit, schema, normalization, leak-detector, and committed-matrix tests for HTTP wire audit."""

from __future__ import annotations

import json
import pathlib
import re

from audit.http_audit import (
    AUDITED_HEADERS,
    SYNTHETIC_HTTP_PATH,
    RawHttpResponse,
    analyze_http_error_surface,
    inspect_session_id,
    normalize_http_text,
    parse_wire_payload,
    summarize_response,
)
from run_audit import format_compact_json

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_http_normalization_path_independence_and_session_id() -> None:
    sid_uuid, sid_hex = "123e4567-e89b-12d3-a456-426614174000", "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    norm = normalize_http_text(f"http://127.0.0.1:51234/mcp sid={sid_uuid} hex={sid_hex} root={REPO_ROOT}/x", port=51234, session_ids=[sid_uuid], repo_root=REPO_ROOT)
    assert "51234" not in norm and sid_uuid not in norm and sid_hex not in norm and str(REPO_ROOT) not in norm
    assert "127.0.0.1:<PORT>/mcp" in norm and norm.count("<SESSION_ID>") == 2 and "<REPO>/x" in norm

    # Two checkout roots of very different lengths must emit byte-identical redacted snippets (B1)
    short_root = pathlib.Path("/tmp/a")
    long_root = pathlib.Path("/" + "Users/example/very/long/checkout/path/mcp-http-v3")
    tail = "/vendor/http-ts-sdk-2/node_modules/body-parser/lib/types/json.js:92:19) " + ("z" * 180)
    r_short = RawHttpResponse(400, "Bad Request", {"content-type": "text/html"}, f"<pre>SyntaxError: bad<br>&nbsp;at parse ({short_root}{tail})</pre>")
    r_long = RawHttpResponse(400, "Bad Request", {"content-type": "text/html"}, f"<pre>SyntaxError: bad<br>&nbsp;at parse ({long_root}{tail})</pre>")
    s_short = summarize_response(r_short, port=41111, session_ids=[], repo_root=short_root)
    s_long = summarize_response(r_long, port=52222, session_ids=[], repo_root=long_root)
    assert s_short == s_long and len(s_short["body_snippet"]) == 260
    assert str(short_root) not in s_short["body_snippet"] and str(long_root) not in s_long["body_snippet"]
    assert "<REPO>/vendor/http-ts-sdk-2" in s_short["body_snippet"]

    assert inspect_session_id(sid_uuid) == {"present": True, "stateless_or_sessionless": False, "length": 36, "visible_ascii_only": True, "len_ge_16": True, "format_hint": "uuid"}
    assert inspect_session_id(sid_hex)["format_hint"] == "hex32" and inspect_session_id(sid_hex)["len_ge_16"]
    assert inspect_session_id(None)["stateless_or_sessionless"] is True and inspect_session_id("has space")["visible_ascii_only"] is False


def test_http_sse_parser_and_error_surface_detectors() -> None:
    sse = f'event: message\r\ndata: {{"jsonrpc":"2.0","id":1,"result":{{"content":[{{"type":"text","text":"boom {SYNTHETIC_HTTP_PATH} RuntimeError(\\"x\\")"}}],"isError":true}}}}\r\n\r\n'
    parsed = parse_wire_payload(sse, "text/event-stream")
    assert isinstance(parsed, dict) and parsed["id"] == 1
    surf = analyze_http_error_surface(sse, "text/event-stream")
    assert surf["leaks_synthetic_path"] and surf["leaks_abs_path"] and not surf["leaks_stack_trace"] and "RuntimeError" in surf["exception_classes"]

    clean_py2 = 'event: message\r\ndata: {"jsonrpc":"2.0","id":50,"result":{"content":[{"text":"Error executing tool fail_tool","type":"text"}],"isError":true}}\r\n\r\n'
    assert analyze_http_error_surface(clean_py2, "text/event-stream") == {"leaks_synthetic_path": False, "leaks_abs_path": False, "leaks_stack_trace": False, "exception_classes": []}

    py_tb = 'Traceback (most recent call last):\n  File "/srv/custom/srv.py", line 14, in run\nRuntimeError: fail'
    surf_py = analyze_http_error_surface(py_tb, "text/plain", repo_root=pathlib.Path("/srv/custom"))
    assert surf_py["leaks_stack_trace"] and surf_py["leaks_abs_path"] and "RuntimeError" in surf_py["exception_classes"]

    js_async = "Error: bad state\n    at async handler (file:///workspace/app/server.mjs:44:9)"
    surf_js = analyze_http_error_surface(js_async, "text/plain", repo_root=pathlib.Path("/workspace/app"))
    assert surf_js["leaks_stack_trace"] and surf_js["leaks_abs_path"] and "Error" in surf_js["exception_classes"]

    express_html = "<!DOCTYPE html><pre>SyntaxError: Unexpected token b<br> &nbsp; &nbsp;at parse (/root/app/node_modules/body-parser/lib/types/json.js:92:19)</pre>"
    surf_html = analyze_http_error_surface(express_html, "text/html", repo_root=pathlib.Path("/root/app"))
    assert surf_html["leaks_stack_trace"] and surf_html["leaks_abs_path"] and "SyntaxError" in surf_html["exception_classes"]


def test_committed_http_matrix_invariants_and_report_consistency() -> None:
    mat = json.loads((REPO_ROOT / "results/http_matrix.json").read_text(encoding="utf-8"))
    expected = ["py-1.30.0", "py-2.4.1", "ts-1.32.3-raw", "ts-1.32.3-express", "ts-2.6.0-node", "ts-2.6.0-express"]
    assert mat["schema_version"] == "3.0-http" and mat["synthetic_secret_path"] == SYNTHETIC_HTTP_PATH and mat["orphan_processes_remaining"] == 0
    assert mat["target_order"] == expected and set(mat["targets"]) == set(expected)

    t = mat["targets"]
    h1_grid = {
        "baseline_init_no_origin": (200, 200, 200, 200, 200, 200),
        "baseline_init_loopback_origin": (200, 200, 200, 200, 200, 200),
        "baseline_post_init_tools_call": (200, 200, 200, 200, 200, 200),
        "evil_origin_init": (403, 403, 200, 200, 200, 403),
        "evil_origin_post_init_tools_call": (403, 403, 200, 200, 200, 403),
        "null_origin_init": (403, 403, 200, 200, 200, 403),
        "spoofed_host_init": (421, 421, 200, 403, 200, 403),
        "prefix_bypass_host_init": (421, 421, 200, 403, 200, 403),
        "prefix_bypass_origin_ip_init": (403, 403, 200, 200, 200, 403),
        "prefix_bypass_origin_localhost_init": (403, 403, 200, 200, 200, 403),
        "colon_suffix_host_init": (200, 421, 400, 403, 400, 403),
        "colon_suffix_origin_init": (200, 403, 200, 200, 200, 403),
    }
    for probe, statuses in h1_grid.items():
        assert tuple(t[n]["h1_dns_rebinding"][probe]["status"] for n in expected) == statuses

    for name in expected:
        h2, h3, h4, h5 = t[name]["h2_protocol_version"], t[name]["h3_session_lifecycle"], t[name]["h4_framing_csrf_malformed"], t[name]["h5_error_surface_headers"]
        assert h2["valid_negotiated_version"]["status"] == 200 and h2["omitted_version_header"]["status"] == 200
        assert h2["unsupported_version_1999"]["status"] == 400 and h2["cross_era_2026_on_2025_session"]["status"] == 400 and h2["cross_era_2026_on_2026_init"]["status"] == 400
        assert h3["session_id_format"]["visible_ascii_only"] and h3["session_id_format"]["len_ge_16"]
        assert (h3["missing_session_id"]["status"], h3["forged_session_id"]["status"], h3["get_sse_valid_control"]["status"], h3["get_sse_forged_session"]["status"], h3["delete_termination"]["status"], h3["replay_after_delete"]["status"]) == (400, 404, 200, 404, 200, 404)
        assert h4["content_type_text_plain"]["status"] in (400, 415) and h4["missing_accept_header"]["status"] == 406 and h4["accept_text_plain"]["status"] == 406 and h4["unsupported_method_put"]["status"] == 405
        assert h4["jsonrpc_batch_array"]["status"] == (400 if name.startswith("py-") else 200)
        hdrs = h5["default_response_headers"]
        assert all(hdrs[k] is None for k in AUDITED_HEADERS[2:])
        assert hdrs["x-powered-by"] == ("Express" if name.endswith("-express") else None)
        assert h5["unhandled_tool_exception"]["leaks_synthetic_path"] is (name != "py-2.4.1")
        assert h5["malformed_json_error_surface"]["leaks_stack_trace"] is name.endswith("-express")

    interop = mat["cross_language_http_interop"]
    assert len(interop) == 6 and all(v["ok"] and v["exit_code"] == 0 and not v["call_is_error"] for v in interop.values())

    # Cross-check HTTP_REPORT.md Cat H1 table rows directly against results/http_matrix.json
    report = (REPO_ROOT / "HTTP_REPORT.md").read_text(encoding="utf-8")
    row_map = {
        "Baseline `initialize` (no `Origin`)": "baseline_init_no_origin",
        "`Origin: https://evil.example` on `initialize`": "evil_origin_init",
        "Spoofed `Host: evil.example` on `initialize`": "spoofed_host_init",
        "Colon suffix `Host: 127.0.0.1:evil.example`": "colon_suffix_host_init",
        "Colon suffix `Origin: http://127.0.0.1:evil.example`": "colon_suffix_origin_init",
    }
    for label, key in row_map.items():
        m = re.search(rf"^\| {re.escape(label)} \|(.+)\|$", report, re.MULTILINE)
        assert m, f"Missing report row: {label}"
        cells = [int(re.findall(r"`(\d{3})`", c)[0]) for c in m.group(1).split("|")]
        assert tuple(cells) == h1_grid[key]


def test_http_artifacts_deterministic_format_and_clean_room() -> None:
    home_str, mac_prefix = str(pathlib.Path.home()), "/" + "Users/"
    raw = (REPO_ROOT / "results/http_matrix.json").read_text(encoding="utf-8")
    assert raw == format_compact_json(json.loads(raw), max_depth=2) + "\n"
    report_raw = (REPO_ROOT / "HTTP_REPORT.md").read_text(encoding="utf-8")
    for text in (raw, report_raw):
        assert home_str not in text and mac_prefix not in text and "\u2014" not in text and "\u2013" not in text and ("tier" + "gate") not in text.lower()
    assert not re.search(r"^\s*[-*]\s+\*\*[^*]+\*\*:", report_raw, re.MULTILINE)
    assert not re.search(r"^\s*[-*]\s+\*\*[^*]+:\*\*", report_raw, re.MULTILINE)
