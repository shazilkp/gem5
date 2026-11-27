# A4 prefetcher evidence report

> **Current status.** Sections 1–9 record the debugging history.  Section 10 is
> the final working result: A4 now succeeds with all-cache degree-4 prefetchers
> and the paper predictor latency (3/+2), using a two-pass 16-candidate nibble
> probe.  Read Section 10 first; earlier “prefetcher off” statements describe
> superseded variants.

This report records the concrete experiments around A4, the cache probe, and
the L1 stride prefetcher. It separates measured facts from hypotheses.

All experiments use the paper-style configuration:

- gem5 RISC-V O3CPU
- 4 GHz
- 32 KiB 4-way L1D
- 256 KiB L2 / 2 MiB L3
- L-TAGE
- 168/168 registers
- 192/64/32/32 ROB/IQ/LQ/SQ
- `EGDIFF_NVQ_BASE=0`

The prefetcher is controlled by `EGDIFF_PAPER_PREFETCH`:

- `0` = off
- `1` = degree-4 L1 stride prefetcher on

## 1. Baseline A4 result

Command:

```bash
EGDIFF_PAPER_CONFIG=1 \
EGDIFF_PAPER_PREFETCH=0 \
WORK=/tmp/opencode/egdiff_layer6_l2_gate2 \
tests/test-progs/egdiff_attack/run_layer6.sh
```

Result:

```text
result: 36 passed, 0 failed
EgDiff on: recovered=a1108f2ebd4cdb6a known=ff bytes=8/8 MATCH
off:   0/8, NO-MATCH
FLOP:  0/8, NO-MATCH
```

So A4 is a working extraction with the prefetcher **off**.

## 2. Prefetcher-on A4 result

Command:

```bash
EGDIFF_PAPER_CONFIG=1 \
EGDIFF_PAPER_PREFETCH=1 \
WORK=/tmp/opencode/egdiff_layer6_l2_pf \
tests/test-progs/egdiff_attack/run_layer6.sh
```

Result:

```text
result: 30 passed, 6 failed
EgDiff on: recovered=0000000000000000 known=00 bytes=0/8 NO-MATCH
```

Every lane was `UNKNOWN=0x00 votes=0`.

The failure is therefore in the cache observation, not in
`egdiffNVQBases` (still 0) and not in the architectural precondition.

## 3. What the prefetcher does to the timing baseline

Instrumented A4 run, same binary, prefetcher off:

```text
t_arch=13  t_cold=37  thresh=25
```

Instrumented A4 run, same binary, prefetcher on:

```text
t_arch=13  t_cold=13  thresh=13
```

The prefetcher fills the probe lines ahead of the scan. The “cold” baseline
collapses to the hot-hit latency, so a hot/cold discriminator has no contrast.

This is the reason the current per-attempt calibrated A4 scan fails.

## 4. FLOP-style 128-byte random scan

FLOP’s only prefetcher-related statement is that it randomizes 128-byte-spaced
offsets “to avoid activating hardware prefetchers.” I tested that layout for
A4.

Results:

```text
128-byte random scan, prefetcher off: 30 passed, 6 failed, 0/8 bytes
128-byte random scan, prefetcher on:  30 passed, 6 failed, 0/8 bytes
```

The 128-byte layout fails even without the prefetcher. The sparse layout
expands the 256-line probe over roughly 33 KiB, exceeding the 32 KiB L1, so the
single transient line is not reliably resident when the scan reaches it. It is
not a valid drop-in for the A4 codebook.

## 5. Answer-1 protocol in isolation

I tested the canonical protocol:

- 256-line probe
- 512 KiB pointer-chased eviction buffer
- `mix_i = (i * 167 + 13) & 255`
- 1000 trials
- hit threshold 25 cycles
- one known hot line

Source and binary:

```text
/tmp/opencode/prefetch_mix_test.c
/tmp/opencode/prefetch_mix_test
```

Result, prefetcher off:

```text
target=66 target_count=1000 best=66 best_count=1000 second=0 second_count=0
```

Result, prefetcher on:

```text
target=66 target_count=1000 best=66 best_count=1000 second=0 second_count=0
```

**This proves that the mixed-scan + pointer-chased reset + majority protocol can
preserve a single hot line under the degree-4 prefetcher.** It does not prove
that the full A4 path works.

## 6. Porting Answer 1 to A4

Variant A: mixed scan, original flush, prefetcher off.

```text
recovered=a1108f0000000000
known=e0
bytes=3/8
numPredictionIncorrect=601
egdiffLastMispSuppressed=10874
```

Recovered lanes:

```text
d=9  key=0x8f votes=200
d=8  key=0x10 votes=200
d=7  key=0xa1 votes=200
```

Variant B: mixed scan, pointer-chased eviction, prefetcher off.

```text
recovered=0000000000000000
known=00
bytes=0/8
numPredictionIncorrect=1
egdiffLastMispSuppressed=7
```

Variant B failed even with the prefetcher off.

## 7. Mixed scan with the prefetcher enabled

The same mixed-scan + original-flush variant, prefetcher off, 50 trials:

```text
8/8 bytes, all lanes best_count=50 second_count=0
```

With the prefetcher on, 50 trials:

```text
2/8 bytes
d=13 best_count=50 second_count=50
d=14 best_count=50 second_count=1
d=12 best_count=50 second_count=49
d=11 best_count=50 second_count=0
d=10 best_count=50 second_count=49
d=9  best_count=50 second_count=49
d=8  best_count=50 second_count=48
d=7  best_count=50 second_count=50
```

The prefetcher is not creating occasional false positives that average away.
It is making almost every probe line hit on almost every trial. The winner's
margin is therefore zero or one vote, and the `2*second+5` rule correctly
rejects the byte.

This is concrete evidence that the repeated-voting protocol alone does not
recover the A4 byte when the scan itself is prefetched. A prefetcher-aware
eviction/scan is required.

## 8. Ruling out the `lastMisp` hypothesis

Earlier hypothesis:

> The pointer-chase eviction chain triggers `lastMisp`/prediction suppression
> before the victim marker.

The counters contradict this:

| Metric | Pointer-chase | Original flush |
|---|---:|---:|
| `egdiffLastMispSuppressed` | **7** | **10,874** |
| `egdiffPredictions` | 73,907 | 10,507,869 |
| `numPredictionIncorrect` | 1 | 601 |

The pointer-chase run has **less** `lastMisp` suppression, not more.

The EgDiff trace at the marker PC `0x10b36` shows:

| Trace event | Pointer-chase | Flush |
|---|---:|---:|
| `dispatch ... predicts` | 754 | 742 |
| `dispatch ... deferred` | 2,094 | 2,299 |

The marker is still being predicted at essentially the same rate.

**Conclusion:** the pointer-chase A4 failure is not caused by marker-prediction
suppression. The `lastMisp` explanation is disproven.

## 9. Current facts and unresolved point

Established:

1. A4 works with the paper-style core/cache and the prefetcher disabled.
2. A4 fails with the prefetcher enabled because the cold baseline collapses.
3. The canonical mixed-scan protocol works for an isolated cache channel.
4. The same protocol is not a drop-in for A4:
   - mixed scan + original flush: 3/8
   - mixed scan + pointer-chase eviction: 0/8
5. The pointer-chase failure is **not** explained by `lastMisp`; the counters rule
   that out.

Unresolved:

- Why the mixed-scan A4 port loses the transient probe line under pointer-chase
  eviction.
- Whether the issue is probe-line residency, eviction/MSHR interaction, fixed
  threshold, or lane-specific timing.
- A cache-level trace of probe addresses is required. The current `Cache` trace
  output uses address ranges that do not directly identify the probe accesses in
  the trace, so this needs a dedicated probe-address trace or instrumentation.

No repository changes were made by these experiments. The temporary sources and
logs are under `/tmp/opencode`.

## 10. Final resolution

A working prefetcher-enabled A4 exploit was found and independently verified.

Current commits on `feat/egdiff-attack`:

```text
04c8e32040  tests: restore varying-guess control and assert strict SpecGVQ gate
d707021b26  configs: enable paper-style stride prefetchers on all caches
d303edb8b8  tests: run A4 gate at paper predictor latency by default
a9a6835632  tests: make A4 probe prefetcher-robust with nibble candidates
```

Final gate, with all-cache degree-4 stride prefetchers enabled and paper
predictor latency `3 / +2`:

```text
result: 37 passed, 0 failed
LAYER 6 PASSED

EgDiff on: recovered=a1108f2ebd4cdb6a known=ff bytes=8/8 MATCH
off:       0/8 NO-MATCH
FLOP:      0/8 NO-MATCH
egdiffNVQBases=0
arch=OK
identical sink=11360054577737672704 in all three runs
```

Per-lane votes:

```text
key[24] d=13 -> 0x6a votes=16
key[25] d=14 -> 0xdb votes=16
key[26] d=12 -> 0x4c votes=16
key[27] d=11 -> 0xbd votes=16
key[28] d=10 -> 0x2e votes=16
key[29] d=9  -> 0x8f votes=16
key[30] d=8  -> 0x10 votes=16
key[31] d=7  -> 0xa1 votes=16
```

`VARY_GUESS=1` was rerun after restoring the control and also passes 8/8.

Working mechanism:

1. **Forwarding race:** a compact inline 12x `divu` chain reuses one divisor,
   and a medium-latency L3-resident load (`blocker_buf[0]`, immediately before
   the victim call) holds the ROB head long enough that the key load remains in
   SpecGVQ at marker dispatch, including `d = 10..14`.
2. **Prefetcher-robust observation:** instead of scanning 256 lines, the
   forwarded nibble selects one of 16 candidate lines spaced 8 cache lines
   apart. A degree-4 prefetch window around one candidate cannot reach another
   candidate. Two nibble passes recover each byte; timing is pseudo-randomized
   and repeated with an 8-cycle margin.

The final gate was independently rerun with `EGDIFF_PAPER_PREFETCH=1`; logs are
at `/tmp/opencode/a4_after_audit/` and `/tmp/opencode/a4_vary_audit/`.

`key[16..23]` has measured `d = 23..30` and is in the distance window, but the
current timing/queue path does not recover it. Only `key[24..31]` is
demonstrated.

Caveat: the forwarding race is code-layout sensitive. Re-run the strict gate
after any edit to `poc_verify32.c`.
