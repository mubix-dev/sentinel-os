#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${PORT:-8080}"
if [[ ! -x "$ROOT/api/.venv/bin/uvicorn" ]]; then
    echo "Python environment missing - run: sudo ./scripts/install.sh"
    exit 1
fi
echo "Dashboard: http://localhost:${PORT}"
exec "$ROOT/api/.venv/bin/uvicorn" app:app --app-dir "$ROOT/api" --host 127.0.0.1 --port "$PORT" --log-level warning
