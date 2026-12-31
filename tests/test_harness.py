"""Unit and artifact integrity tests for the MCP wire audit harness."""

from __future__ import annotations

import json
import pathlib

import pytest

from audit.harness import (
    analyze_error_text,
    decode_ndjson,
    encode_ndjson,
    inspect_schema_keywords,
    is_schema_nullable,
    redact_obj,
    redact_text,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PINNED_SHA = "aeb33c4a7f9761f1428760579209344cbb7cb997"


def test_ndjson_roundtrip_and_type_check() -> None:
    frame = {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"ok": True}}
    raw = encode_ndjson(frame)
    assert raw.endswith(b"\n") and b"\n" not in raw[:-1]
    assert decode_ndjson(raw) == frame
    with pytest.raises(TypeError):
        decode_ndjson(b"[1, 2, 3]\n")


def test_redaction_paths_ports_and_tokens(tmp_path: pathlib.Path) -> None:
    sample = f"err {tmp_path}/sb/a.txt repo={REPO_ROOT}/x http://127.0.0.1:54321/ok state=v1.AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    redacted = redact_text(sample, tmpdir=tmp_path, repo_root=REPO_ROOT, port=54321)
    assert str(tmp_path) not in redacted and str(REPO_ROOT) not in redacted
    assert "<TMPDIR>/sb/a.txt" in redacted and "<REPO>/x" in redacted
    assert "127.0.0.1:<PORT>/ok" in redacted and "v1.<SEALED_TOKEN>" in redacted
    nested = redact_obj({"p": [str(tmp_path / "f"), str(pathlib.Path.home() / "k")]}, tmpdir=tmp_path)
    assert nested["p"] == ["<TMPDIR>/f", "<HOME>/k"]


def test_schema_keywords_nullability_and_error_analysis(tmp_path: pathlib.Path) -> None:
    schema = {
        "type": "object",
        "$defs": {"Item": {"type": "string", "format": "uri"}},
        "properties": {
            "opt": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            "choice": {"oneOf": [{"$ref": "#/$defs/Item"}, {"type": "integer"}]},
            "dyn": {"type": "object", "patternProperties": {"^x-": {"type": "string"}}},
        },
    }
    assert inspect_schema_keywords(schema) == {"$defs": 1, "$ref": 1, "anyOf": 1, "anyOf_null": 1, "format": 1, "oneOf": 1, "patternProperties": 1}
    assert is_schema_nullable({"anyOf": [{"type": "string"}, {"type": "null"}]}) is True
    assert is_schema_nullable({"type": ["integer", "null"]}) is True
    assert is_schema_nullable({"type": "integer"}) is False
    assert is_schema_nullable(None) is False
    err = analyze_error_text(f"ValueError at {tmp_path}/missing.txt\nTraceback (most recent call last):", tmpdir=tmp_path)
    assert err == {"leaks_abs_path": True, "leaks_stack_trace": True, "exception_classes": ["ValueError"]}
    raw_repr = 'Failed to fetch: UnsupportedProtocol("Request URL is missing an \'http://\' or \'https://\' protocol.")'
    assert analyze_error_text(raw_repr)["exception_classes"] == ["UnsupportedProtocol"]
    assert analyze_error_text(json.dumps({"text": raw_repr}))["exception_classes"] == ["UnsupportedProtocol"]
    assert analyze_error_text('Invalid timezone: echo("hello") (UTC)')["exception_classes"] == []


def test_committed_results_schema_and_clean_room() -> None:
    env_path, matrix_path = REPO_ROOT / "results/environment.json", REPO_ROOT / "results/matrix.json"
    env_data = json.loads(env_path.read_text(encoding="utf-8"))
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    assert env_data["servers_pinned_sha"] == PINNED_SHA
    assert env_data["sdk_venvs"] == {"mcp_1_30_0": "1.30.0", "mcp_2_4_1": "2.4.1"}
    assert matrix["schema_version"] == "1.0" and matrix["disclosure_withheld_count"] == 0
    servers = {"everything", "fetch", "filesystem", "git", "memory", "sequentialthinking", "time"}
    cat3_srv = matrix["category_3_schema_and_metadata"]["servers"]
    cat4_srv = matrix["category_4_errors_and_surfaces"]["servers"]
    assert set(cat3_srv) == servers and set(cat4_srv) == servers
    assert all(p["matches_schema"] for s in cat3_srv.values() for p in s["optional_null_probes"].values())
    assert cat3_srv["everything"]["extra_key_strict_tool"]["result"] == "tool_error"
    assert cat4_srv["filesystem"]["error_echo"]["leaks_configured_root_path"] is True
    assert cat4_srv["git"]["error_echo"]["leaks_configured_root_path"] is True
    assert cat4_srv["fetch"]["error_echo"]["exception_classes"] == ["UnsupportedProtocol"]
    assert all(cat4_srv[s]["error_echo"]["exception_classes"] == [] for s in servers - {"fetch"})
    home_str = str(pathlib.Path.home())
    for path in (env_path, matrix_path):
        raw = path.read_text(encoding="utf-8")
        assert home_str not in raw and "\u2014" not in raw and "\u2013" not in raw
