#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
VENDOR_DIR="${ROOT_DIR}/vendor"
PYTHON_SPEC="${AUDIT_PYTHON:-3.12}"
ZOD_VER="4.6.7"
EXPRESS_VER="5.3.0"
MCP_EXPRESS_VER="2.0.3"
MCP_NODE_VER="2.1.3"
STARLETTE_VER="1.11.2"
UVICORN_VER="0.58.0"
PY_HTTP_PINS=("pydantic==2.14.4" "pydantic-core==2.50.5" "starlette==${STARLETTE_VER}" "uvicorn==${UVICORN_VER}")

mkdir -p "${VENDOR_DIR}" "${ROOT_DIR}/results/raw_logs"

ensure_venv() { [[ -x "$1/bin/python" ]] || uv venv --python "${PYTHON_SPEC}" "$1"; }

install_py_sdk() {
  ensure_venv "$1"
  local want="$2:${STARLETTE_VER}:${UVICORN_VER}"
  local have
  have="$("$1/bin/python" -c "import importlib.metadata as m; print(':'.join(m.version(p) for p in ('mcp','starlette','uvicorn')))" 2>/dev/null || true)"
  if [[ "${have}" != "${want}" ]]; then
    uv pip install --python "$1/bin/python" "mcp==$2" "${PY_HTTP_PINS[@]}"
  fi
}

install_ts_sdk() {
  local tdir="$1" pkg_json="$2" check_js="$3"
  mkdir -p "${tdir}"
  if [[ -d "${tdir}/node_modules" ]] && (cd "${tdir}" && node -e "${check_js}" >/dev/null 2>&1); then
    return 0
  fi
  printf '%s\n' "${pkg_json}" > "${tdir}/package.json"
  if [[ -f "${tdir}/package-lock.json" ]]; then
    npm --prefix "${tdir}" ci --no-audit --no-fund
  else
    npm --prefix "${tdir}" install --no-audit --no-fund
  fi
  (cd "${tdir}" && node -e "${check_js}")
}

install_py_sdk "${VENDOR_DIR}/venv-mcp1" "1.30.0"
install_py_sdk "${VENDOR_DIR}/venv-mcp2" "2.4.1"

TS1_PKG='{"name":"mcp-audit-http-ts-1","private":true,"type":"module","dependencies":{"@modelcontextprotocol/sdk":"1.32.3","express":"'"${EXPRESS_VER}"'","zod":"'"${ZOD_VER}"'"}}'
TS1_CHECK="const fs=require('fs');const v=p=>JSON.parse(fs.readFileSync('node_modules/'+p+'/package.json','utf8')).version;if(v('@modelcontextprotocol/sdk')!=='1.32.3'||v('express')!=='${EXPRESS_VER}'||v('zod')!=='${ZOD_VER}')process.exit(1);"
install_ts_sdk "${VENDOR_DIR}/ts-sdk-1" "${TS1_PKG}" "${TS1_CHECK}"

TS2_PKG='{"name":"mcp-audit-http-ts-2","private":true,"type":"module","dependencies":{"@modelcontextprotocol/client":"2.6.0","@modelcontextprotocol/core":"2.6.0","@modelcontextprotocol/express":"'"${MCP_EXPRESS_VER}"'","@modelcontextprotocol/node":"'"${MCP_NODE_VER}"'","@modelcontextprotocol/server":"2.6.0","express":"'"${EXPRESS_VER}"'","zod":"'"${ZOD_VER}"'"}}'
TS2_CHECK="const fs=require('fs');const v=p=>JSON.parse(fs.readFileSync('node_modules/'+p+'/package.json','utf8')).version;if(v('@modelcontextprotocol/server')!=='2.6.0'||v('@modelcontextprotocol/client')!=='2.6.0'||v('@modelcontextprotocol/core')!=='2.6.0'||v('@modelcontextprotocol/node')!=='${MCP_NODE_VER}'||v('@modelcontextprotocol/express')!=='${MCP_EXPRESS_VER}'||v('express')!=='${EXPRESS_VER}'||v('zod')!=='${ZOD_VER}')process.exit(1);"
install_ts_sdk "${VENDOR_DIR}/http-ts-sdk-2" "${TS2_PKG}" "${TS2_CHECK}"

ensure_venv "${ROOT_DIR}/.venv"
if ! "${ROOT_DIR}/.venv/bin/python" -c "import pytest" 2>/dev/null; then
  uv pip install --python "${ROOT_DIR}/.venv/bin/python" "pytest==9.2.0"
fi

echo "HTTP 4-SDK corpus ready: py=1.30.0,2.4.1 ts=1.32.3,2.6.0 node_pkg=${MCP_NODE_VER} express_pkg=${MCP_EXPRESS_VER} node=$(node -v)"
