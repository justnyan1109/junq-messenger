#!/usr/bin/env bash
# Builds a self-contained tar.gz with junq binaries, web UI and helper scripts.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${1:-$ROOT/dist}"
if [ -z "${JUNQ_BIN_DIR:-}" ]; then
    if [ -d "$ROOT/build-check" ]; then
        BIN_DIR="$ROOT/build-check"
    else
        BIN_DIR="$ROOT/build"
    fi
else
    BIN_DIR="$JUNQ_BIN_DIR"
fi
VERSION="$(sed -n 's/^#define JUNQ_VERSION_STRING "\(.*\)"/\1/p' \
    "$ROOT/include/junq/junq.h" | head -1)"
VERSION="${VERSION:-0.0.0}"
ARCH="$(uname -m)"
NAME="junq-${VERSION}-linux-${ARCH}"
STAGE="$OUT_DIR/$NAME"

rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/tools" "$STAGE/web" \
    "$STAGE/scripts/systemd" "$STAGE/docs"

for bin in junq-node junq-client junq-seed-snapshot junqctl; do
    if [ ! -x "$BIN_DIR/$bin" ]; then
        echo "missing binary: $BIN_DIR/$bin (set JUNQ_BIN_DIR)" >&2
        exit 1
    fi
    cp "$BIN_DIR/$bin" "$STAGE/bin/"
done
cp "$ROOT/tools/junq_web.py" "$STAGE/tools/"
cp "$ROOT/web/index.html" "$ROOT/web/app.js" "$ROOT/web/styles.css" \
    "$STAGE/web/"
cp "$ROOT/scripts/junq-web.sh" "$ROOT/scripts/junq-storage-node.sh" \
    "$ROOT/scripts/junq-web.cmd" "$ROOT/scripts/junq-web.ps1" \
    "$ROOT/scripts/junq-api.sh" "$STAGE/scripts/"
cp "$ROOT/scripts/systemd/"* "$STAGE/scripts/systemd/"
for doc in 27-web-ui.md 28-deployment.md 29-rest-api.md; do
    if [ -f "$ROOT/docs/$doc" ]; then
        cp "$ROOT/docs/$doc" "$STAGE/docs/"
    fi
done
if [ -f "$ROOT/README.md" ]; then
    cp "$ROOT/README.md" "$STAGE/README.md"
fi
cat > "$STAGE/QUICKSTART.txt" <<'EOF'
junq bundle quickstart
======================

1. Linux/WSL: run the web UI
   bash scripts/junq-web.sh --port 8080
   open http://127.0.0.1:8080/

2. Windows: use scripts\junq-web.cmd (Python 3 required; binaries are Linux).

3. Storage node (Blind Storage, offline queue):
   export JUNQ_PASS='...'
   bash scripts/junq-storage-node.sh ./storage-node 49731 8 4

4. Diagnostics:
   python3 tools/junq_web.py --doctor --data web-state.json
   systemd units are in scripts/systemd/ (see docs/28-deployment.md).
EOF
tar -C "$OUT_DIR" -czf "$OUT_DIR/$NAME.tar.gz" "$NAME"
echo "package: $OUT_DIR/$NAME.tar.gz"
echo "size: $(du -h "$OUT_DIR/$NAME.tar.gz" | cut -f1)"
