# EgDiff attack brief

## Purpose

This note describes the EgDiff predictor architecture and the attack mechanism
well enough for an agent to analyze the mechanism. It is a model description,
not a hardware claim.

## 1. Predictor architecture

EgDiff is a global load-value predictor. For a load `L` at dynamic load index
`k`, the prediction is:

```text
base      = value queue[k - d]
predicted = base.value + diff
```

where `d` is a 5-bit dynamic-load distance (`1..32`) stored in the table entry
for the consumer load's PC.

### Prediction table

Per entry:

- 14-bit PC tag
- 2-bit usefulness (`u`)
- 3-bit forward probabilistic counter (`FPC`)
- 64-bit `diff`
- 5-bit `distance`

The table is indexed by the consumer's PC. A prediction is used when the tag
matches and the FPC has saturated.

### Value queues

The global value queue has 64 entries:

- **SpecGVQ (32 entries):** speculative values, allocated and squashed with the
  load queue. This is the paper's prediction source.
- **NVQ (32 entries):** committed values, used for commit-stage training.

Every dispatched load candidate receives a queue slot. The slot contains:

- value
- distance
- diff
- valid-prediction / misprediction flags
- availability
- a one-to-one deferred `Wake` binding

It does **not** contain the producer's PC or a security/domain tag as part of
the base-selection check.

### Dispatch prediction

At dispatch:

1. Look up the table with the load's PC.
2. If the tag matches and FPC is saturated, read `distance` and `diff`.
3. Read the base from `SpecGVQ[current_index - d]`.
4. Compute `base + diff`.
5. Write the predicted value to the destination PRF and wake dependents.
6. If the base is not ready, bind a `Wake` and publish when it completes.

The predictor is expected to have a normal latency of 3 cycles and a deferred
latency of +2 cycles. Our gem5 model makes this configurable; gates default to
zero latency unless explicitly testing timing.

### Commit update and squash

At commit, Algorithm 1 compares:

```text
actual_stride = actual_value - NVQ[d]
```

against the predicted `diff`. On mismatch it resets confidence, decrements
`distance`, and recomputes `diff`. It also triggers a global 1,024-instruction
prediction blackout (`lastMisp`).

On squash, speculative queue entries younger than the squash point are
discarded. Deferred wake bindings and pending publishes are cancelled.

## 2. Why this creates a security problem

The table is PC-tagged; the **value queue is not**. Once a table entry supplies
`distance = d`, the hardware does not check:

- which instruction produced the base,
- whether it came from another function or trust domain,
- whether the producer's PC is related to the consumer's PC.

PC selects the attacker's table metadata. Distance selects the actual base
value. That is the root cause.

## 3. Attack mechanism

### Requirements

The attacker needs:

1. One load instruction, `L_a`, whose PC it owns.
2. A trained table entry for `L_a` with:
   - `distance = d`
   - `diff = 0`
   - confidence = 7
3. A victim secret load that sits exactly `d` dynamic loads before `L_a`.
4. Enough time to use the predicted value before verification/squash.
5. An observation channel.

### Training

The attacker trains its own table entry with a carrier load and a marker load
exactly `d` dynamic loads apart, with the same value and zero offset. After
saturation:

```text
prediction(L_a) = whatever load sits at distance d + 0
```

The attacker does not train or collide with the victim's table entry.

### Victim and forwarding

The victim runs normally and loads a secret:

```c
secret = key[...];
```

The victim needs no branch on the secret, no secret-dependent memory access,
and no value-to-address gadget. It can even zero its architectural registers
before returning.

The attacker calls the victim and executes `L_a` as the `d`-th dynamic load
after the secret load:

```text
victim secret load
    ... d-1 dynamic loads ...
attacker marker load L_a
```

At dispatch, EgDiff takes the victim load's value as the base and writes:

```text
predicted = secret + 0
```

into `L_a`'s destination register.

Dynamic load count means executed load instructions, not stores, ALU
operations, or cycles. If `n` loads are strictly between the secret and the
marker, `d = n + 1`.

The attacker cannot change the number of loads inside the victim. It can add
padding loads after the call to increase `d`, and it must know a stable `d` for
the target binary. If `d` varies across calls or exceeds 32, the victim's value
falls outside the prediction window. A4 is branchless and its `d` map is
measured from the built binary.

### Observation

The attacker delays `L_a`'s own address calculation with a chain of
register-only divisions. While `L_a` is still unresolved, a dependent probe
uses the predicted value:

```c
probe[predicted_byte] = ...;
```

The probe fills one cache line. Later the real value arrives, EgDiff detects a
misprediction, and the younger window is squashed. The register write is
discarded.

In gem5, the cache fill survives the squash.  The current attack does not
scan 256 lines.  It uses a two-pass nibble codebook after the decisive
`train -> evict -> victim -> probe` sequence is isolated in `bare_attempt()`.
The forwarded low nibble or high nibble selects one of 16 candidate lines
spaced 8 cache lines apart; a degree-4 prefetch window around one candidate
cannot reach another candidate.  The 16 candidates are timed in a fixed
pseudo-random order, and a vote requires an 8-cycle margin over the runner-up.
Two nibble passes recover one byte.

A medium-latency L3-resident load (`blocker_buf[0]`) immediately before the
victim call delays the ROB head.  This keeps the victim's key load in `SpecGVQ`
until the marker dispatches, including distances `d = 10..14`.

### Demonstrations

**Crafted Mode 1:** a victim helper loads a 64-bit value. The attacker recovers
it through the SpecGVQ path. Predictor-off and FLOP controls recover nothing.

**A4 (`crypto_verify32`):** the last 8-byte word of a Monocypher key is at
`d = 7..14`. The attacker recovers `key[24..31]`, 8/8 bytes, with:
- strict `EGDIFF_NVQ_BASE=0`
- `egdiffNVQBases = 0`
- `base = specgvq`
- a nonzero `base_pc` identifying the key load

`base_pc` is trace metadata in our model; it is not a hardware identity check
used by the predictor.

The full 32-byte key is not recovered in one call.

**Mode 2 (extension):** uses the NVQ as a prediction base. It is not the
paper's described SpecGVQ prediction path and is not part of the paper-faithful
claim.

## 4. Assumptions and limits

- Single core, single thread, same address space.
- Same-process non-disclosure convention: the attacker code cannot name the
  victim's key symbol. This is not an MMU, sandbox, or privilege boundary.
- All results are gem5, not hardware.
- The cache observation is a model property.
- A4 is one 8-byte word in one library function.
- A4 uses the paper-style 4 GHz core/cache geometry, all-cache degree-4 stride
  prefetchers, and the paper's 3-cycle normal / +2 deferred predictor latency.
  The nibble codebook is required for the cache observation under those
  prefetchers.
- `EGDIFF_NVQ_BASE=0` is a model-fidelity switch, not an attacker capability;
  our default model can also use NVQ as a base.
- The measured distance map is `key[24..31] = d 7..14`; `key[16..23]` is
  `d 23..30` but is not recovered by the current timing/queue path.

