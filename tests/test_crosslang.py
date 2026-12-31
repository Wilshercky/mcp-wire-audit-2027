"""Unit, schema/detector, clean-room, and determinism tests for the 4-SDK cross-language audit."""

from __future__ import annotations

import json
import pathlib

from audit.crosslang import SYNTHETIC_SECRET_PATH, analyze_crosslang_error
from audit.harness import is_schema_nullable
from run_audit import format_compact_json

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_crosslang_error_detector_paths_stacks_and_reprs() -> None:
    sample_js = f"Error: db open failed: {SYNTHETIC_SECRET_PATH}\n    at handler (file:///app/server_v2.mjs:24:11)"
    res_js = analyze_crosslang_error(sample_js)
    assert res_js["leaks_synthetic_path"] is True
    assert res_js["leaks_abs_path"] is True
    assert res_js["leaks_stack_trace"] is True
    assert "Error" in res_js["exception_classes"]

    sample_py = 'Traceback (most recent call last):\n  File "srv.py", line 12\nRuntimeError: boom'
    res_py = analyze_crosslang_error(sample_py)
    assert res_py["leaks_stack_trace"] is True
    assert res_py["exception_classes"] == ["RuntimeError"]

    escaped_frame = json.dumps({"text": 'File "/srv/a.py", line 3'})
    assert analyze_crosslang_error(escaped_frame)["leaks_stack_trace"] is True

    camel = json.dumps({"text": 'Failed: UnsupportedProtocol("missing scheme") and ZodError'})
    res_camel = analyze_crosslang_error(camel)
    assert res_camel["exception_classes"] == ["UnsupportedProtocol", "ZodError"]
    assert res_camel["leaks_stack_trace"] is False
    assert res_camel["leaks_synthetic_path"] is False


def test_committed_crosslang_matrix_and_environment_integrity() -> None:
    env_path = REPO_ROOT / "results/crosslang_environment.json"
    mat_path = REPO_ROOT / "results/crosslang_matrix.json"
    env = json.loads(env_path.read_text(encoding="utf-8"))
    mat = json.loads(mat_path.read_text(encoding="utf-8"))

    assert mat["schema_version"] == "2.0-crosslang"
    assert mat["sdks"] == ["py-1.30.0", "py-2.4.1", "ts-1.32.3", "ts-2.6.0"]
    assert env["sdks"]["py-1.30.0"]["mcp"] == "1.30.0"
    assert env["sdks"]["py-2.4.1"]["mcp"] == "2.4.1"
    assert env["sdks"]["ts-1.32.3"]["@modelcontextprotocol/sdk"] == "1.32.3"
    assert env["sdks"]["ts-2.6.0"]["@modelcontextprotocol/server"] == "2.6.0"

    cat1 = mat["category_1_handshake_elicitation_interop"]
    required_pairs = {
        "py-1.30.0->ts-1.32.3",
        "py-2.4.1->ts-2.6.0",
        "ts-1.32.3->py-1.30.0",
        "ts-2.6.0->py-2.4.1",
        "ts-2.6.0->py-1.30.0",
        "py-2.4.1->ts-1.32.3",
    }
    assert required_pairs.issubset(set(cat1["interop_pairs"]))
    assert len(cat1["interop_pairs"]) == 9
    assert all(v["ok"] and v["exit_code"] == 0 and not v["callIsError"] for v in cat1["interop_pairs"].values())
    assert cat1["interop_pairs"]["ts-2.6.0(auto)->py-2.4.1"]["negotiatedVersion"] == "2026-07-28"
    assert cat1["interop_pairs"]["py-2.4.1(auto)->ts-2.6.0"]["negotiatedVersion"] == "2026-07-28"
    assert cat1["interop_pairs"]["py-2.4.1(auto)->ts-2.6.0"]["callPayload"]["meta_keys"] == []
    assert cat1["sdks"]["py-1.30.0"]["elicit_legacy_without_cap"]["kind"] == "server_request_sent"
    assert cat1["sdks"]["py-2.4.1"]["elicit_ctx_legacy_without_cap"]["kind"] == "server_request_sent"
    assert cat1["sdks"]["py-2.4.1"]["elicit_ctx_modern_without_cap"]["code"] == -32600
    assert cat1["sdks"]["py-2.4.1"]["elicit_modern_2026"]["tampered_request_state"]["code"] == -32602
    assert cat1["sdks"]["ts-2.6.0"]["elicit_modern_2026"]["tampered_request_state"]["kind"] == "ok"
    assert cat1["sdks"]["ts-2.6.0"]["elicit_modern_2026"]["mutated_target_arg"]["handler_payload"]["target"] == "beta-mutated"
    assert cat1["sdks"]["ts-2.6.0"]["modern_null_clientInfo"]["code"] == -32602
    assert cat1["sdks"]["ts-2.6.0"]["modern_after_legacy_init"]["kind"] == "ok"
    assert "resultType" not in cat1["sdks"]["ts-2.6.0"]["modern_after_legacy_init"]
    assert cat1["sdks"]["ts-1.32.3"]["init_null_clientInfo"]["code"] == -32603
    assert cat1["sdks"]["py-2.4.1"]["modern_null_clientInfo"]["kind"] == "ok"

    cat2 = mat["category_2_uri_normalization_traversal"]
    for sdk in ("py-1.30.0", "ts-1.32.3", "ts-2.6.0"):
        assert cat2[sdk]["static_resource"]["dotdot_raw"]["outcome"] == "mutated"
        assert cat2[sdk]["static_resource"]["dotdot_encoded"]["outcome"] == "mutated"
        assert cat2[sdk]["resource_template"]["dotdot_encoded_slash"]["outcome"] == "passed_raw"
    assert cat2["py-1.30.0"]["static_resource"]["dotdot_encoded_slash"]["code"] == 0
    assert cat2["py-2.4.1"]["static_resource"]["dotdot_raw"]["outcome"] == "blocked"
    assert cat2["py-2.4.1"]["resource_template"]["dotdot_encoded_slash"]["outcome"] == "blocked"
    assert "audit://host/base/hello world" in cat2["ts-1.32.3"]["static_resources_listed"]
    assert cat2["ts-1.32.3"]["static_resource"]["unencoded_space"]["code"] == -32602
    for sdk in ("py-1.30.0", "py-2.4.1", "ts-2.6.0"):
        assert cat2[sdk]["static_resource"]["unencoded_space"]["code"] is None

    cat3 = mat["category_3_zod_vs_pydantic_schema"]
    assert cat3["ts-2.6.0"]["emitted_input_schema"]["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    for sdk in mat["sdks"]:
        props = cat3[sdk]["emitted_input_schema"]["properties"]
        assert is_schema_nullable(props["nullable_opt"]) is True
        assert is_schema_nullable(props["optional_non_null"]) is False
        assert cat3[sdk]["probes"]["null_on_optional_non_null"]["kind"] == "tool_error"
        assert cat3[sdk]["probes"]["null_on_nullable_opt"]["kind"] == "ok"
        assert cat3[sdk]["probes"]["unknown_extra_key"]["disposition"] == "stripped"
        assert cat3[sdk]["probes"]["request_meta"]["handler_saw_meta"] is True
        assert cat3[sdk]["probes"]["request_meta"]["echoed_in_result_meta"] is False

    cat4 = mat["category_4_exceptions_traces_path_leakage"]
    assert cat4["py-2.4.1"]["unhandled_exception"]["leaks_synthetic_path"] is False
    for sdk in ("py-1.30.0", "ts-1.32.3", "ts-2.6.0"):
        assert cat4[sdk]["unhandled_exception"]["leaks_synthetic_path"] is True
    assert all(not cat4[sdk]["unhandled_exception"]["leaks_stack_trace"] for sdk in mat["sdks"])
    assert cat4["ts-1.32.3"]["malformed_protocol_params"]["code"] == -32603
    assert cat4["ts-2.6.0"]["malformed_protocol_params"]["code"] == -32602


def test_crosslang_artifacts_deterministic_format_and_clean_room() -> None:
    home_str = str(pathlib.Path.home())
    mac_prefix = "/" + "Users/"
    for rel, depth in (("results/crosslang_environment.json", 2), ("results/crosslang_matrix.json", 3)):
        path = REPO_ROOT / rel
        raw = path.read_text(encoding="utf-8")
        assert raw == format_compact_json(json.loads(raw), max_depth=depth) + "\n"
        assert home_str not in raw and mac_prefix not in raw and "\u2014" not in raw and "\u2013" not in raw
    report_raw = (REPO_ROOT / "CROSSLANG_REPORT.md").read_text(encoding="utf-8")
    assert home_str not in report_raw and mac_prefix not in report_raw and "\u2014" not in report_raw and "\u2013" not in report_raw
