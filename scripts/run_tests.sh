#!/usr/bin/env bash
# 一条命令跑全部单元测试。
# 默认连 PostgreSQL 16（postgresql+pg8000://postgres:postgres@localhost:5432/rider_hiring），
# 可用 DATABASE_URL 覆盖；PG 不可达时自动降级 SQLite 并打印提示。
# 解释器优先级：$PYTHON > .venv/bin/python > python3
set -euo pipefail
cd "$(dirname "$0")/.."
export DATABASE_URL="${DATABASE_URL:-postgresql+pg8000://postgres:postgres@localhost:5432/rider_hiring}"
PY="${PYTHON:-python3}"
[ -x ".venv/bin/python" ] && PY=".venv/bin/python"
"$PY" -m pytest tests -v
