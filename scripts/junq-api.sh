#!/usr/bin/env bash
# Small curl helper for the local junq web API.
# Usage:
#   JUNQ_API_TOKEN=jqt_... bash scripts/junq-api.sh state
#   JUNQ_API_TOKEN=jqt_... bash scripts/junq-api.sh send CHAT_ID "text" [instant 0|1]
#   JUNQ_API_TOKEN=jqt_... bash scripts/junq-api.sh events
#   JUNQ_API_TOKEN=jqt_... bash scripts/junq-api.sh metrics
set -euo pipefail

BASE="${JUNQ_API_URL:-http://127.0.0.1:8080}"
TOKEN="${JUNQ_API_TOKEN:-}"
if [ -z "$TOKEN" ]; then
    echo "set JUNQ_API_TOKEN=jqt_..." >&2
    exit 2
fi
AUTH="Authorization: Bearer $TOKEN"

usage() {
    cat >&2 <<'EOF'
usage: junq-api.sh state
       junq-api.sh send CHAT_ID TEXT [0|1]
       junq-api.sh events
       junq-api.sh metrics
EOF
    exit 2
}

cmd="${1:-}"
case "$cmd" in
    state)
        curl -fsS -H "$AUTH" "$BASE/api/state"
        echo
        ;;
    send)
        [ "$#" -ge 3 ] || usage
        chat_id="$2"
        text="$3"
        instant="${4:-0}"
        body="$(python3 - "$text" "$instant" <<'PY'
import json, sys
text = sys.argv[1]
instant = sys.argv[2] == "1"
print(json.dumps({
    "text": text,
    "options": {"pow_bits": 0, "hops": 3, "cover": False, "instant": instant},
}, ensure_ascii=False))
PY
)"
        curl -fsS -X POST -H "$AUTH" -H "Content-Type: application/json" \
            -d "$body" "$BASE/api/chats/$chat_id/messages"
        echo
        ;;
    events)
        curl -fsSN -H "$AUTH" "$BASE/api/events"
        ;;
    metrics)
        curl -fsS -H "$AUTH" "$BASE/api/metrics"
        ;;
    *)
        usage
        ;;
esac
