#!/bin/bash
# Stress producer identity training across a controlled A-to-B base switch.
set -eu
cd "$(dirname "$0")/../../.."

GEM5="${GEM5:-build/RISCV/gem5.opt}"
CC="${CC:-riscv64-linux-gnu-gcc}"
WORK="${WORK:-/tmp/opencode/egdiff_producer_retrain}"
D=tests/test-progs/egdiff_attack
BIN="$D/test_producer_retrain"

"$CC" -static -O1 -fno-pic -no-pie -o "$BIN" "$D/test_producer_retrain.c"
rm -rf "$WORK"
mkdir -p "$WORK"
EGDIFF_TYPE=egdiff EGDIFF_ON=1 EGDIFF_PRODUCER_TAGS=1 \
    timeout 1200 "$GEM5" -d "$WORK" --debug-flags=EgDiffProducer \
    --debug-file="$WORK/producer.trace" configs/example/egdiff.py \
    --cpu-type=O3CPU --caches --cmd="$BIN" > "$WORK/stdout" 2>&1

python3 "$D/check_producer_retrain.py" "$WORK/producer.trace"
