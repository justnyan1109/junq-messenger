#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PY="${PYTHON:-python3}"

if ! command -v "$PY" >/dev/null 2>&1; then
    echo "junq-web: Python 3 не найден (установите python3 или задайте PYTHON)" >&2
    exit 1
fi

if [ -z "${JUNQ_BIN_DIR:-}" ] && [ -x "$ROOT/bin/junq-client" ]; then
    export JUNQ_BIN_DIR="$ROOT/bin"
fi

DATA="${JUNQ_WEB_DATA:-$ROOT/web-state.json}"
exec "$PY" "$ROOT/tools/junq_web.py" --data "$DATA" "$@"
