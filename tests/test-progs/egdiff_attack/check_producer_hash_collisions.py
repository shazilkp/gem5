#!/usr/bin/env python3
"""Measure folded-PC hash aliases among static load instructions in a binary."""
import collections
import os
import re
import subprocess
import sys

objdump = os.environ.get("OBJDUMP", "riscv64-linux-gnu-objdump")
binary = sys.argv[1]
text = subprocess.check_output([objdump, "-d", binary], text=True,
                               errors="replace")
load_mnemonic = re.compile(
    r"\b(?:lb|lbu|lh|lhu|lw|lwu|ld|flw|fld|"
    r"c\.lb|c\.lbu|c\.lh|c\.lhu|c\.lw|c\.ld|"
    r"c\.lwsp|c\.ldsp|c\.flw|c\.fld)\b"
)
pc_re = re.compile(r"^\s*([0-9a-fA-F]+):")

pcs = set()
for line in text.splitlines():
    match = pc_re.match(line)
    if match and load_mnemonic.search(line):
        pcs.add(int(match.group(1), 16))

def producer_hash(pc):
    mask = (1 << 64) - 1
    x = pc
    x ^= x >> 30
    x = (x * 0xbf58476d1ce4e5b9) & mask
    x ^= x >> 27
    x = (x * 0x94d049bb133111eb) & mask
    x ^= x >> 31
    return (x ^ (x >> 32)) & 0xffffffff

by_hash = collections.defaultdict(list)
for pc in pcs:
    by_hash[producer_hash(pc)].append(pc)
aliases = {h: values for h, values in by_hash.items() if len(values) > 1}

seen = {}
collision = None
for pc in range(0x10000, 0x50000, 2):
    h = producer_hash(pc)
    if h in seen and seen[h] != pc:
        collision = (seen[h], pc, h)
        break
    seen[h] = pc
if collision is None:
    raise SystemExit("FAIL: deterministic collision search found no alias")

print(f"static load PCs: {len(pcs)}; distinct 32-bit hashes: {len(by_hash)}; "
      f"alias groups in binary: {len(aliases)}")
pc_a, pc_b, h = collision
print(f"PASS: deliberate collision exists: {pc_a:#x} and {pc_b:#x} -> {h:#010x}")
for h, values in list(sorted(aliases.items()))[:5]:
    print(f"alias {h:#06x}: " + ", ".join(f"{pc:#x}" for pc in values))
