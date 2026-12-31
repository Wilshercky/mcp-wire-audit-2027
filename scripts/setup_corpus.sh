#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
PINNED_SHA="aeb33c4a7f9761f1428760579209344cbb7cb997"
SERVERS_DIR="${ROOT_DIR}/vendor/servers"
VENVS_DIR="${ROOT_DIR}/.venvs"
PYTHON_SPEC="${AUDIT_PYTHON:-3.13}"
PYDANTIC_CONSTRAINTS=("pydantic==2.14.4" "pydantic-core==2.50.5")

mkdir -p "${ROOT_DIR}/vendor" "${VENVS_DIR}" "${ROOT_DIR}/results/raw_logs"

if [[ ! -d "${SERVERS_DIR}/.git" ]]; then
  git clone --filter=blob:none --no-checkout \
    https://github.com/modelcontextprotocol/servers.git "${SERVERS_DIR}"
fi
if ! git -C "${SERVERS_DIR}" rev-parse --verify "${PINNED_SHA}^{commit}" >/dev/null 2>&1; then
  git -C "${SERVERS_DIR}" fetch --depth 1 origin "${PINNED_SHA}" || git -C "${SERVERS_DIR}" fetch origin
fi
git -C "${SERVERS_DIR}" checkout -f --detach "${PINNED_SHA}"
ACTUAL_SHA="$(git -C "${SERVERS_DIR}" rev-parse HEAD)"
[[ "${ACTUAL_SHA}" == "${PINNED_SHA}" ]] || { echo "Expected ${PINNED_SHA}, got ${ACTUAL_SHA}" >&2; exit 1; }
[[ -f "${SERVERS_DIR}/package-lock.json" ]] || { echo "Missing ${SERVERS_DIR}/package-lock.json" >&2; exit 1; }

if [[ ! -d "${SERVERS_DIR}/node_modules" ]]; then
  npm --prefix "${SERVERS_DIR}" ci --no-audit --no-fund
fi
for s in everything filesystem memory sequentialthinking; do
  if [[ ! -f "${SERVERS_DIR}/src/${s}/dist/index.js" ]]; then
    npm --prefix "${SERVERS_DIR}" run build
    break
  fi
done

ensure_venv() { [[ -x "$1/bin/python" ]] || uv venv --python "${PYTHON_SPEC}" "$1"; }

CONSTRAINTS_FILE="${VENVS_DIR}/py-servers.constraints.txt"
python3 - "${SERVERS_DIR}" "${CONSTRAINTS_FILE}" <<'PY'
import pathlib, subprocess, sys
sdir, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
pins = {}
for name in ("fetch", "git", "time"):
    raw = subprocess.check_output(
        ["uv", "export", "--frozen", "--no-dev", "--no-hashes", "--no-emit-project", "--no-annotate", "--directory", str(sdir / "src" / name)],
        text=True, stderr=subprocess.DEVNULL,
    )
    for line in raw.splitlines():
        spec = line.split(";", 1)[0].strip()
        if spec and not spec.startswith("#") and "==" in spec:
            pins[spec.split("==", 1)[0].lower()] = spec
out.write_text("\n".join(sorted(pins.values())) + "\n", encoding="utf-8")
PY

ensure_venv "${VENVS_DIR}/py-servers"
if ! "${VENVS_DIR}/py-servers/bin/python" -c "import mcp_server_fetch, mcp_server_git, mcp_server_time" 2>/dev/null; then
  uv pip install --python "${VENVS_DIR}/py-servers/bin/python" -c "${CONSTRAINTS_FILE}" \
    "${SERVERS_DIR}/src/fetch" "${SERVERS_DIR}/src/git" "${SERVERS_DIR}/src/time"
fi

for ver in 1.30.0 2.4.1; do
  vdir="${VENVS_DIR}/mcp-${ver}"
  ensure_venv "${vdir}"
  if [[ "$("${vdir}/bin/python" -c "import importlib.metadata as m; print(m.version('mcp'))" 2>/dev/null || true)" != "${ver}" ]]; then
    uv pip install --python "${vdir}/bin/python" "mcp==${ver}" "${PYDANTIC_CONSTRAINTS[@]}"
  fi
done

ensure_venv "${ROOT_DIR}/.venv"
if ! "${ROOT_DIR}/.venv/bin/python" -c "import pytest" 2>/dev/null; then
  uv pip install --python "${ROOT_DIR}/.venv/bin/python" "pytest==9.2.0"
fi

echo "Corpus ready: servers=${ACTUAL_SHA} node=$(node -v) mcp=1.30.0,2.4.1"
