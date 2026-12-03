# Producer-PC-aware EgDiff: implementation and evaluation

## Design

Each SpecGVQ entry and NVQ slot carries a 32-bit mixed/folded hash of the producing
load PC plus a validity bit. The Prediction Table stores the candidate producer
for its current `(distance, diff)` and a separate trusted bit. On allocation or
every distance poll, the candidate is copied from the NVQ slot used to compute
the new difference and trust is cleared. A producer mismatch is treated like a
training mismatch: confidence/usefulness reset, distance polling proceeds, and
the candidate is updated atomically with the new distance and difference. The
candidate becomes trusted only after EgDiff confidence reaches `MAXCONF` (7).

Immediate SpecGVQ and NVQ predictions require a valid, trusted producer match.
Deferred dependents retain the same expected producer and recheck the bound
base when it completes, before forwarding. Invalid or untrusted producer
metadata cannot authorize a prediction. Existing queue order, commit, squash,
and reuse behavior remains in place; producer fields are copied, shifted, or
cleared with their corresponding value entries.

`EGDIFF_PRODUCER_TAGS=0` disables only producer validation/training metadata
checks for an original-predictor control run. The default is enabled. The
runtime parameter is `egdiffProducerTags`.

## Verification performed

Built the RISC-V `build/RISCV/gem5.opt` target and ran the attack and semantic
tests on this checkout. A focused `EgDiffProducer` debug flag records producer
poll, trust, accept, and reject events without the multi-gigabyte output caused
by enabling the full EgDiff trace over the attack loops.

| Check | Result |
|---|---|
| Layer 1 polling/training | 19/19 pass; trust acquired at confidence 7, cleared on distance poll |
| Layer 2 queue/squash | 10/10 pass; architectural checksum exact and no predictions during the existing misprediction blackout |
| Layer 3 legitimate correlations | 15/15 pass; same-producer deferred d=2 and immediate d=22 accepted; checksum exact; 0 mispredictions |
| Vector 1 baseline | `MATCH`, recovered `1122334455667788` |
| Vector 1 defense | `NO-MATCH`, recovered `0000000000000000`; 2,499 producer rejects; trace shows immediate substituted-base hash differs from expected hash |
| Vector 2 baseline | `MATCH`, recovered `1122334455667788`, `arch=OK` |
| Vector 2 defense | `NO-MATCH`, recovered `0000000000000000`, `arch=OK`; 1,093 producer rejects; trace shows NVQ base hash differs from expected hash |

Vector 1's defended trace includes `reject immediate producer ... hash=0x896dbc38 expected=0x18e3490b/1`. Vector 2 includes `reject NVQ producer hash=0x22b8a08d expected=0xd98c87c2/1`. Thus these failures are due to identity rejection at the base, not a changed secret, architectural fault, or disabled predictor. Layer 3 confirms legitimate same-producer use remains available.

Additional checks after widening the hash:

- Producer A-to-B retraining stress: target PC `0x1068e` first trusted A (`0x50024521`). With B (`0xfb5700a1`) substituted while unresolved, dispatch rejected it (`base_ready=0`) before creating a deferred binding. Commit polling reset trust at sequence 512,771; B was trusted at distance 2 by sequence 515,495, about 2,724 dynamic instructions later. This verifies the deferred-rejection case and shows that repeated controlled training can replace the trusted identity quickly.
- Collision scan of the static retraining-test binary: 18,142 load PCs, 18,141 distinct 32-bit hashes, one alias group. A deterministic search also found a deliberate distinct-PC collision. The 32-bit hash greatly reduces accidental aliasing in this binary compared with the original 16-bit version (which had 1,272 alias groups), but is not collision-proof.

The model-only Python experiments in `experiment/egdiff_eval/egdiff_sim.py`
and the QEMU single-step tools measure value/distance behavior; they do not
record producer identities or producer-mismatch outcomes. There is therefore
no like-for-like Python/QEMU mismatch result to compare. The implementation's
producer mismatch evidence comes from the gem5 traces above.

## Training threat and limitations

Distance polls update the producer candidate together with the new distance and
diff and clear trust. The tests confirm that a poll cannot retain the old
trusted identity, and trust is not restored until seven confidence matches
have accumulated. The attacks also exercise repeated capture/replay training
and still fail at prediction time because their substituted base has a
different producer.

This is not a cryptographic trust anchor. The A-to-B stress test demonstrates
that repeated controlled execution can replace the trusted producer within
about 2,724 dynamic instructions after the first producer mismatch. The current
policy clears trust on a poll and waits for EgDiff confidence to reach 7, but
that is insufficient against controlled retraining. The producer check blocks
substitution only relative to the currently trained identity; it does not
provide a durable defense against training poisoning. A trusted training
source or a policy that refuses producer changes is needed for that stronger
claim, with a likely coverage or availability tradeoff. The 32-bit mixed/folded PC hash
reduces accidental aliases, but it is non-cryptographic and can collide;
matching hashes do not prove full-PC identity, and an attacker who can choose
PCs can search for collisions.

## SPEC and performance evaluation status

The requested SPEC CPU2017 comparison could not be run in this environment:
`~/cpu2017/benchspec/CPU` and the benchmark binaries/run directories are absent.
The checked-in `spec_f2.csv` is the prior baseline's 30M-instruction startup
window, not SimPoint data. It reports the five prior benchmarks' per-benchmark
coverage/accuracy (mcf 64.48/99.99%, nab 27.48/99.60%, exchange2
17.35/99.52%, parest 22.70/99.83%, deepsjeng 2.20/95.16%). These cannot be
presented as a comparison: no defended SPEC coverage, misprediction, or IPC
measurements were collected. The earlier report documents that these are
startup runs, not Phase 2 SimPoints.

`run_spec.py` now emits IPC and producer reject/poll counts and inherits
`EGDIFF_PRODUCER_TAGS` from its environment. Once the same SPEC binaries and
input directories are available, run it twice with the same `--benches`,
`--maxinsts`, and configuration, using `EGDIFF_PRODUCER_TAGS=0` and `=1` and
separate `--work` directories. Compare per-benchmark committed coverage,
accuracy, incorrect predictions, IPC, and dispatch coverage; `producer_rejects`
and matched predictions lost to restrictions should also be reported. No
performance-cost estimate is claimed until that paired run is done.
