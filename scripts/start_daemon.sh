#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ $EUID -ne 0 ]]; then echo "Run with sudo"; exit 1; fi
[[ -x "$ROOT/bin/sentineld" ]] || (cd "$ROOT" && make)
exec "$ROOT/bin/sentineld" -f "$@"
