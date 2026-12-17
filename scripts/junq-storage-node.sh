#!/usr/bin/env bash
# Starts a junq storage node with persistent BS-global/BS-local and a
# current-hour seed snapshot. Restart at the hour boundary to refresh the
# hour-start seed snapshot (or generate snapshots periodically).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
if [ -z "${JUNQ_BIN_DIR:-}" ]; then
    if [ -x "$ROOT/build-check/junq-node" ]; then
        BIN_DIR="$ROOT/build-check"
    elif [ -x "$ROOT/bin/junq-node" ]; then
        BIN_DIR="$ROOT/bin"
    else
        BIN_DIR="$ROOT/build-check"
    fi
fi
DIR="${1:-$ROOT/storage-node}"
PORT="${2:-49731}"
COLUMNS="${3:-8}"
ROWS="${4:-4}"
PASS="${JUNQ_PASS:-}"

if [ -z "$PASS" ]; then
    echo "set JUNQ_PASS to the storage node identity passphrase" >&2
    exit 1
fi
for bin in junq-node junq-seed-snapshot; do
    if [ ! -x "$BIN_DIR/$bin" ]; then
        echo "missing binary: $BIN_DIR/$bin (build project or set JUNQ_BIN_DIR)" >&2
        exit 1
    fi
done

mkdir -p "$DIR" "$DIR/bs"
if [ ! -f "$DIR/jnet.id" ]; then
    JUNQ_PASS="$PASS" "$BIN_DIR/junq-node" --init --dir "$DIR" --name storage \
        > "$DIR/init.txt"
fi
HOUR_EPOCH=$(( $(date +%s) / 3600 * 240 ))
"$BIN_DIR/junq-seed-snapshot" --out "$DIR/snap.jhr" --pub "$DIR/snap.pub" \
    --epoch "$HOUR_EPOCH" > "$DIR/snap.txt" 2>&1
SNAP_ID="$(sed -n 's/^node_id=//p' "$DIR/snap.txt" | head -1)"
if [ -z "$SNAP_ID" ]; then
    cat "$DIR/snap.txt" >&2
    exit 1
fi

echo "junq storage node: dir=$DIR port=$PORT columns=$COLUMNS rows=$ROWS"
echo "hop format: NODE_HEX:$DIR/junq.pub (node_id printed below)"
exec env JUNQ_PASS="$PASS" "$BIN_DIR/junq-node" --run --dir "$DIR" \
    --listen "$PORT" --bind-any --beacon-threshold 1 \
    --bs-dir "$DIR/bs" --bs-columns "$COLUMNS" --bs-rows "$ROWS" \
    --seed-history "$DIR/snap.jhr" --seed-signer "$SNAP_ID:$DIR/snap.pub" \
    --name storage
