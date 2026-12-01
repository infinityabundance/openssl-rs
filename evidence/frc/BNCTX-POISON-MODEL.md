# BN_CTX poison encoding — bounded transition-system verification

**Status: bounded, source-level evidence. Not `SAFETY_DISCHARGED`, not a proof
about a compiled artefact.** The claim is exactly what §3–§5 below check, at the
widths stated, under the assumptions in §6. Nothing here is inherited across
widths, targets or build profiles.

## 1. Subject and instrument

| item | value |
|---|---|
| source | `src/bn/ctx.rs`, working tree at `staging` `0651ffa63bb905c585f9aa71f6f8ccefa53dbbe2` plus this change (the orchestrator commits it) |
| mechanism | the poisoned-frame state encoded in `BnCtx::used` rather than in a new field (`BnCtx` keeps its 72-byte `#[repr(C)]` layout) |
| model | `#[cfg(test)] mod poison_model` in `src/bn/ctx.rs` |
| command | `env CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 cargo test --lib bn::ctx -- --test-threads=4` |
| result | 12/12 `bn::ctx` tests pass (8 new); the full library suite is 2670 passed / 0 failed / 56 ignored |

Kani is **not used**, and no Kani result is claimed. Kani 0.68.0/CBMC 6.11.0 is
admitted for source-level bounded model checking in `forensics/frc/TOOLS.json`,
but it is not installed in the admitted court image (`command -v kani` is
absent), and §6.1 forbids running it on the host. An exhaustive bounded model in
the crate is therefore the instrument. It proves the transition system at a
reduced width and over a bounded grid at 64 bits; it does not prove the 64-bit
system universally, and §6 says so.

## 2. The transition system

The state is `(used, pool_len, marks)`, with the poisoned depth **derived**, not
stored:

```
shift(pool_len) = 0 if pool_len == 0 else bit_length(pool_len)
clean(used, pool_len)  <=> used <= pool_len            (always used < 2^shift)
poisoned(used, pool_len) <=> (used >> shift) != 0       (depth = used >> shift)
real_used(used, pool_len) = 0 if shift == 0 else used & ((1 << shift) - 1)
encode(real, depth, pool_len) = (depth << shift) | real
```

The two ranges are disjoint by construction: a clean count is at most
`pool_len < 2^shift`, and a poisoned count is at least `2^shift`. This is the
core of the encode/decode property, and the model checks it directly rather than
relying on the prose.

| transition | precondition | effect |
|---|---|---|
| `StartOk` | mark stack not full | push `used` (clean) or `real_used` (poisoned); `used` unchanged |
| `StartFail` | the mark allocation is refused | `used = encode(real, min(depth+1, field_max), pool_len)` |
| `GetReuse` | not poisoned, `used < pool_len` | `used += 1` |
| `GetGrow` | not poisoned, `used == pool_len` | `pool_len += 1; used += 1` |
| `End` | poisoned | `used = unpoison(used, pool_len)` (depth − 1) |
| `End` | clean, mark stack non-empty | pop the mark into `used` |

`unpoison` is the exact inverse on the representable domain:
`depth <= 1` restores `real`, otherwise `encode(real, depth−1, pool_len)`.

## 3. What was checked, at what width

1. **Encode/decode round trip, and no clean/poison collision.** At width **8**,
   for *every* `pool_len` in `0..=255`, every clean `used` in `0..=pool_len`, and
   every representable depth (`1..=impl_field(pool_len)`); at width **64**, for
   `pool_len` in `0..=63` and depth `1..=64`. Clean states never decode as
   poisoned; a poisoned encoding of `(real, depth)` decodes to exactly that
   pair; depth 0 encodes to `used` itself; and every poisoned encoding is
   strictly above the clean range. The whole arithmetic phase — this round trip,
   the one-step inverse, and the boundary checks — is **57,987 checks at width
   8** and **137,283 at width 64**.
2. **Nested failure.** For every `pool_len <= 4`, every clean `used`, and with
   and without an outer mark: `StartFail` → `GetReuse`/`GetGrow` are refused →
   `StartFail` → one `End` removes exactly one level and preserves the frozen
   real count → the second `End` restores `used` and leaves the outer mark stack
   byte-identical. The real API is driven through the same sequence with the
   allocation seam armed (`a_refused_start_inside_a_frame_unwinds_exactly_one_level`).
3. **Recovery.** Arithmetically for every depth up to the bound: `d` refused
   starts followed by `d` ends restores the exact borrow count, and `d−1` ends
   leave depth 1 with the real count intact. The real API is driven with four
   live outer frames and a non-zero borrow count
   (`recovery_restores_a_nonzero_borrow_count_and_outer_marks`), including the
   assertion that the pool did not grow and every outer mark unwinds.
4. **Pool growth while poisoned.** The implementation has exactly one pool
   grower, `BN_CTX_get`'s `pool.push`, and it is after the `is_poisoned()` early
   return; the model's reachable-graph edge invariant is therefore *no
   transition from a poisoned state changes `pool_len`*, and the real API test
   confirms `pool.len()` is unchanged across a refused get. The mutation in §5
   shows the invariant is load-bearing: a growth while poisoned changes `shift`
   and corrupts the decode.
5. **Saturation.** See §4; the clamp boundary is pinned at both widths, the
   multi-bit small-shift case is checked in the model, and the real arithmetic
   is driven at `shift = 3`.
6. **Reachable state graph.** Exhaustive BFS from all bounded initial states:
   1,824 states and 4,491 transitions, with `max_pool = 4`, `max_used = 8`,
   `max_marks = 4`, `max_depth = 3`. Every state satisfies: `used`/`pool_len`
   inside the word; a clean count `<= pool_len` and below `2^shift`; a poisoned
   count canonical (`used == encode(real, depth)`), with `real <= pool_len`,
   `depth >= 1`, and `depth <= field_max`; the mark stack non-decreasing and
   never above the live borrow count. Every edge satisfies: `StartFail` adds one
   level (or clamps at `field_max`, a depth these bounds never reach), a poisoned
   `End` removes one and preserves the real count, a clean `End` never increases
   the count, and no `get` is taken from a poisoned state.

The model refines the real arithmetic: `the_poison_arithmetic_refines_the_model_at_64_bits`
constructs a `BnCtx` for every `pool_len` in `0..=16`, every clean `used`, and
depth `1..=16`, applies the real `poison_frame`/`unpoison_frame`, and compares
`used`, `poison_shift`, `is_poisoned` and `real_used` against the model at every
step.

## 4. Saturation: the clamp fails closed; reachability is a separate bound

The count field is `word_bits − shift` wide, so the largest representable
poisoned depth is `field_max = (2^word − 1) >> shift = usize::MAX >> shift`.

* **What the code does.** `poison_frame` clamps the count to `field_max` before
  the shift: `next = if count >= field_max { field_max } else { count + 1 }`,
  then `used = (next << shift) | real`. A refused start at the field maximum
  therefore leaves the encoding unchanged: `is_poisoned` stays true and
  `BN_CTX_get` keeps refusing. The failure direction is **closed**.
* **Why the previous form was wrong.** It used `usize::saturating_add(1)`, which
  saturates at the *word* maximum rather than at `field_max`. Only at
  `shift == 0` do those coincide; at `shift > 0` a count one past `field_max`
  shifted out of the word and `used` became `real` — a **clean** state, so a
  later `BN_CTX_get` would hand out a temporary. That is the wrong direction for
  a safety mechanism: an overflow must degrade to "still poisoned", never to
  "clean".
* **The clamp is checked, not assumed.** `check_transition_system` §5 pins the
  boundary at width 8 (`pool_len = 64`, `shift = 7`, `field_max = 1`) and at
  width 64 (`pool_len = 2^62`, `shift = 63`, `field_max = 1`), requiring a full
  field to stay poisoned and canonical; it also drives a multi-bit field at a
  small shift (`pool_len = 4`, `shift = 3`). The real arithmetic is driven by
  `a_full_count_field_stays_poisoned_and_refuses_a_temporary`, which forges
  `used = ((usize::MAX >> shift) << shift) | real` at `shift = 3` and asserts
  `is_poisoned`, the preserved `real_used`, and `BN_CTX_get`'s refusal before
  and after a further `poison_frame`. The forged state is **test-only**
  (`dummy_ctx`) and unreachable through the API: each level costs one refused
  `BN_CTX_start`, so filling the field would need `field_max` failed
  allocations.
* **Reachability is a separate, arithmetic bound — not the safety argument.**
  Filling the field needs `field_max` refused starts in one episode, i.e.
  `2^(word − shift) − 1` (the old wrap needed one more). For width 64 and
  `pool_len <= 2^32 − 1` (32 GiB of pool pointers, already beyond this venue's
  memory), `shift <= 32`, so the field maximum needs at least `2^32 − 1` nested
  refused starts — more than the authority's own `int err_stack` range
  (`2^31 − 1`). Reaching `shift >= 45` needs `pool_len >= 2^44` entries (128 TiB
  of pointer storage); with a bounded thread stack the nesting depth is at most
  about `2^23` (8 MiB at one byte per frame, and realistic frames are at least an
  order of magnitude larger), so this needs `shift >= 41`, i.e.
  `pool_len >= 2^40` entries (8 TiB).
* **The assumption, named.** "Representable in memory" here means *allocatable
  on a machine whose RAM is far below the required 8 TiB*, not "representable in
  the `usize` type". If the latter were meant, `pool_len` up to `2^60 − 1` is a
  valid `Vec` length, `shift` up to 60, and the field maximum is `15` (the old
  wrap took 16 refused starts); that configuration needs 4 EiB and cannot be
  allocated. Either reading puts the boundary out of reach, but the argument is
  arithmetic plus a stack/address-space premise; it is **not** a machine-checked
  64-bit theorem.
* **The repair does not lean on that premise.** At the boundary the context stays
  poisoned whether or not the boundary is reachable. The clamp loses the
  distinction between the field maximum and any larger depth in one episode —
  an accounting loss on the same unreachable path — but it never loses the
  poison itself.

## 5. Mutations, and what each one proves the checker sees

Each row is a model variant run through the same checker; the "observed" text is
the first failure returned.

| mutation | observed failure |
|---|---|
| shift down by one bit (`shift_delta = -1`) | `clean used 1 decodes as poisoned at pool 1` — the clean/poison collision |
| shift up by one bit (`shift_delta = +1`) | `poisoned (real 0, depth 128) at pool 0 decodes clean` — a legal depth falls outside the narrowed field |
| word-saturating count instead of the clamp | `the count field at shift 7 dropped to a clean state at its boundary` — the mutant fails open at the §4 boundary |
| pool grows while poisoned | `clean borrow count 7 exceeds pool 4` — the decode after the shift change is not canonical |
| `end` pops a mark while poisoned | `one end unwound 2 levels instead of one` — nested-failure scoping |
| `get` ignores the poison | `a poisoned frame handed out a temporary` — the refusal transition |

The production variant passes the same checker — it now clamps — while the
`word-saturating-count` row reproduces the pre-repair behaviour the clamp
replaced, so the checks are not vacuous. The shift-up mutation is caught at the
reduced width; at 64 bits within the enumerated depth range it only narrows the
representable field and is not observable, which is stated rather than papered
over.

## 6. What this does not cover

* **No universal 64-bit theorem.** The exhaustive enumeration is at width 8;
  width 64 is a bounded grid (`pool_len <= 63`, depth `<= 64`) plus the
  arithmetic argument in §4. A 64-bit state at a pool length or depth outside
  that grid is not enumerated. Kani did not run (§1).
* **No artefact link.** This is a property of the Rust source, not of any
  compiled DSO; Article 7 of `docs/EARNED-TRUST.md` applies.
* **The allocator is assumed, not modelled.** `StartFail` models "the mark
  allocation was refused". The model explores both `StartOk` and `StartFail`
  from poisoned states, but it does not model whether a real allocator can start
  succeeding mid-episode, nor the `Vec` growth policy.
* **The authority's `err_stack` is not reproduced structurally.** OpenSSL's
  `BN_CTX_start` short-circuits when `err_stack` is non-zero; this code instead
  records the frozen real count as a mark and refuses the temporary. The model
  includes that `StartOk`-while-poisoned transition. Under balanced nesting the
  counts work out — every `StartOk` pushes exactly one mark and exactly that
  many `End`s pop, because `#End − #unpoison = #StartOk` — and the mark invariant
  in §3(6) holds on every reachable state. What differs is the *allocation
  sequence*: a start during an episode may allocate a mark the authority would
  not allocate. That is the compatibility residual already recorded in
  `safe-c33/atlas-refresh/mechanism-sweep-M32.json`; it is not a memory-safety
  defect, and it is not claimed as parity.
* **Concurrency is out of scope.** `BnCtx` has no interior synchronisation and
  the authority's is not thread-safe either; no concurrency property is checked.
* **Authority fields not modelled.** `too_many` and the authority's `flags` are
  outside this transition system.
* **Bounded BFS is bounded.** The reachable-graph result is for the declared
  bounds; it is not a completeness proof for unbounded sequences. The arithmetic
  bijection is complete for the widths and domains stated.

## 7. Standing

This supplies the "bounded state-machine verification" the checkpoint's
`BN_CTX poison encoding` blocked claim asks for, at the width and bounds stated.
It is `OWNERSHIP_RECONSTRUCTED`-level evidence with a checked transition system;
it is **not** `SAFETY_DISCHARGED` (that would additionally require the residual
allocator and authority-divergence obligations to be discharged, and an
independent adjudication). The blocked claim is left for the orchestrator and an
independent reviewer to re-adjudicate; this document does not clear it.
