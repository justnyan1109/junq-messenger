#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

preset="${1:-debug}"
case "$preset" in
    debug|release) ;;
    *)
        echo "usage: $0 [debug|release]" >&2
        exit 2
        ;;
esac

if [ ! -f third_party/jnet/CMakeLists.txt ]; then
    echo "third_party/jnet is missing; initializing submodule..."
    git submodule update --init --recursive
fi

cmake --preset "$preset"
cmake --build --preset "$preset"
ctest --preset "$preset"
