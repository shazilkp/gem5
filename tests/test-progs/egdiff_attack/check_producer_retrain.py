#!/usr/bin/env python3
"""Check producer-A trust, A->B poll/reset, and sustained producer-B retraining."""
import re
import sys

trace = open(sys.argv[1], errors="replace")
trusted_re = re.compile(
    r"producer trusted PC=(0x[0-9a-fA-F]+) hash=(0x[0-9a-fA-F]+) "
    r"distance=(\d+) after ctr=7"
)
poll_re = re.compile(
    r"train producer poll PC=(0x[0-9a-fA-F]+).*?"
    r"expected=(0x[0-9a-fA-F]+)/1 observed=(0x[0-9a-fA-F]+)/1 "
    r"new_d=(\d+).*?trusted=0 ctr=0"
)
reject_re = re.compile(
    r"reject immediate producer target_pc=(0x[0-9a-fA-F]+).*?"
    r"hash=(0x[0-9a-fA-F]+) expected=(0x[0-9a-fA-F]+)/1 base_ready=(\d+)"
)

events = []
for line_no, line in enumerate(trace, 1):
    match = trusted_re.search(line)
    if match:
        events.append((line_no, "trust", *match.groups()))
        continue
    match = poll_re.search(line)
    if match:
        events.append((line_no, "poll", *match.groups()))
        continue
    match = reject_re.search(line)
    if match:
        events.append((line_no, "reject", *match.groups()))

trusts = [e for e in events if e[1] == "trust"]
if not trusts:
    raise SystemExit("FAIL: no producer reached confidence 7")

by_pc = {}
for event in trusts:
    by_pc.setdefault(event[2], []).append(event)
target_pc, same_pc_trusts = max(
    by_pc.items(), key=lambda item: len({e[3] for e in item[1]}))
if len({e[3] for e in same_pc_trusts}) < 2:
    raise SystemExit("FAIL: no target PC trusted two producer identities")
hash_a = same_pc_trusts[0][3]

switch = next((e for e in events if e[1] == "poll" and e[2] == target_pc
               and e[3] == hash_a and e[4] != hash_a), None)
if not switch:
    raise SystemExit("FAIL: no poll cleared trusted producer A on producer change")
print(f"PASS: target {target_pc} trusted producer A={hash_a}")
deferred_reject = next((e for e in events if e[1] == "reject"
                        and e[2] == target_pc and e[4] == hash_a
                        and e[3] != hash_a and e[5] == "0"), None)
if not deferred_reject:
    raise SystemExit("FAIL: no unresolved mismatching base rejected before deferred binding")
print(f"PASS: unresolved substituted base {deferred_reject[3]} rejected at "
      f"dispatch before deferred binding (expected A={hash_a})")
print(f"PASS: poll at trace line {switch[0]} observed {switch[4]} instead; "
      f"distance={switch[5]}, trust reset to 0")

trust_b = next((e for e in same_pc_trusts if e[0] > switch[0]
                and e[3] != hash_a), None)
if trust_b:
    print(f"OBSERVED: sustained training later trusted a new producer hash="
          f"{trust_b[3]} at distance={trust_b[4]} (the switched B load hash was "
          f"{switch[4]})")
    print("LIMITATION CONFIRMED: confidence gating delays but does not prevent "
          "controlled retraining")
else:
    print("PASS: alternate producer was not trusted during this run")
