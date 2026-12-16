#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
corpus="$root/fuzz/corpus"
hex="11$(printf '%062d' 0)"

mkdir -p "$corpus/fuzz_config" \
         "$corpus/fuzz_cell" \
         "$corpus/fuzz_envelope" \
         "$corpus/fuzz_descriptor" \
         "$corpus/fuzz_circuit" \
         "$corpus/fuzz_trust" \
         "$corpus/fuzz_onion"

printf 'trust.tofu = 1\ntrust.min_score = 1\ntrust.peer.0 = %s:relay\n' \
    "$hex" > "$corpus/fuzz_config/trust.cfg"
printf 'trust.tofu = 1\ntrust.initial_score = 1\ntrust.min_score = 5\n' \
    > "$corpus/fuzz_config/bad_trust.cfg"
printf 'JRPT1\n%s 2 0 1\n' "$hex" > "$corpus/fuzz_trust/pin.txt"
printf 'JRPT1\nnot-a-line\n' > "$corpus/fuzz_trust/bad.txt"
{ printf 'JCL1'; head -c 4092 /dev/zero; } \
    > "$corpus/fuzz_cell/zero.cell"
{ printf 'JDS1'; head -c 6628 /dev/zero; } \
    > "$corpus/fuzz_descriptor/zero.desc"
{ printf 'JCS1'; head -c 4092 /dev/zero; } \
    > "$corpus/fuzz_circuit/setup.bin"
{ printf 'JCD1'; head -c 4092 /dev/zero; } \
    > "$corpus/fuzz_circuit/data.bin"
{ printf 'JRK1'; head -c 64 /dev/zero; } \
    > "$corpus/fuzz_circuit/rekey.bin"
{ printf '\x03\x01\x02\x01\x00\x00'; head -c 2042 /dev/zero; } \
    > "$corpus/fuzz_envelope/zero.env"
{ printf 'JCL1'; head -c 4092 /dev/zero; } \
    > "$corpus/fuzz_onion/zero.cell"

echo "corpus written to $corpus"
