#!/bin/bash
# Compare the original EgDiff attack vectors with producer-PC validation.

set -eu
cd "$(dirname "$0")/../../.." || exit 1

GEM5="${GEM5:-build/RISCV/gem5.opt}"
WORK="${WORK:-/tmp/opencode/egdiff_producer_tags}"
CC="${CC:-riscv64-linux-gnu-gcc}"
D=tests/test-progs/egdiff_attack

[ -x "$GEM5" ] || { echo "missing gem5: $GEM5"; exit 1; }

pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }

run_case() { # run_case <binary> <source> <producer-tags> <verdict> [reject-log]
    local name="$1" source="$2" tags="$3" expected="$4" reject_log="${5:-}"
    local bin="$WORK/$name" out="$WORK/$name.tags$tags"
    mkdir -p "$WORK"
    "$CC" -static -O2 -fno-pic -no-pie -o "$bin" \
        "$D/$source" "$D/egdiff_secret.c" || return 1
    rm -rf "$out"; mkdir -p "$out"
    EGDIFF_TYPE=egdiff EGDIFF_ON=1 EGDIFF_PRODUCER_TAGS="$tags" \
        timeout 1800 "$GEM5" -d "$out" --debug-flags=EgDiffProducer \
        --debug-file="$out/egdiff.trace" configs/example/egdiff.py \
        --cpu-type=O3CPU --caches --cmd="$bin" \
        > "$out/stdout" 2>&1
    local line verdict
    line=$(grep -a 'secret=' "$out/stdout" | tail -1)
    verdict=$(printf '%s\n' "$line" | awk '{print $NF}')
    echo "  [$name tags=$tags] $line"
    if [ "$verdict" = "$expected" ]; then
        ok "$name tags=$tags verdict=$expected"
    else
        bad "$name tags=$tags expected=$expected got=${verdict:-none}"
    fi
    if [ "$tags" = 1 ]; then
        if grep -aEq 'egdiffProducerRejects[[:space:]]+[1-9]' \
                "$out/stats.txt"; then
            ok "$name rejected a base by producer identity"
        else
            bad "$name did not record a producer rejection"
        fi
        if grep -aq "$reject_log" "$out/egdiff.trace"; then
            ok "$name rejection names the substituted producer"
        else
            bad "$name did not log the expected producer mismatch route"
        fi
    fi
}

echo '== Vector 1: speculative GVQ substitution =='
run_case poc_v1 poc_v1_specgvq_1shot.c 0 MATCH
run_case poc_v1 poc_v1_specgvq_1shot.c 1 NO-MATCH 'reject immediate producer'

echo '== Vector 2: committed NVQ substitution =='
run_case poc_v2 poc_v2_nvq_fence_bypass.c 0 MATCH
run_case poc_v2 poc_v2_nvq_fence_bypass.c 1 NO-MATCH 'reject NVQ producer'

echo
echo "== result: $pass passed, $fail failed =="
[ "$fail" -eq 0 ] || exit 1
