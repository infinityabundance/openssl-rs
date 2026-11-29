# Handoff — FRC-3, MECH-03 repair (from `338a8c11`)

**Read this instead of reconstructing the reasoning.** It exists because a
thread's accumulated history exceeded the model context limit (3.36 M tokens
against a 1 M limit) and every `spawn_agent` dispatch from that thread failed
with a 400. Start a fresh thread and paste §5 as the first subagent brief.

---

## 1. State

`main` = `staging` = `338a8c11`. Working tree clean.

| item | state |
|---|---|
| published crate | `0.0.53`, tag `v0.0.53` → `f8e74954` |
| shipped DSO | `artifacts/phase2/install/lib/libcrypto.so.3` = `6188dbdc…`, build-id `929a451c…` |
| library suite | 2,610 passed / 0 failed / 56 ignored (at `4d93c937`) |
| Safe-33 | 33/33 L7-functional, 0/33 `SAFE_COMPATIBLE` |
| FRC-3 | **PARTIAL — measurement and classification done, repair not started** |

Two commits landed in this block:

- `04b37451` — T12 secret-taint evidence completed at `--error-limit=no`.
  The earlier "the control adds nothing" was a **truncation artefact of
  valgrind's default 100-error limit**. With the limit off: sign 344 err / 167
  ctx, control 348 / 168, ex 77 / 76. Control-only contexts: **exactly 1** —
  the deliberate branch at `src/ec/ecdsa_ossl.rs` L1270-1279. **The control
  fires.**
- `338a8c11` — the classification: ten mechanisms, deduplicated. See
  `evidence/frc3/CLASSIFICATION.md` and `evidence/frc3/classification.json`,
  reproducible with `evidence/frc3/tools/frc3_classify.py`.

## 2. What the evidence does and does not establish

Establishes: private-scalar `d` and supplied-nonce-inverse taint reaches
variable-time operations **in the debug test binary**
`96ed8327c491e2df2bf683361db64337ce380aa2719e5caa16f208ab5dbc1899`.

Does **not** establish: anything about the shipped DSO `6188dbdc…`; actual
timing; key recoverability; the typed kernel's cleanliness; the nonce
rejection/redraw population. Do not let any of these migrate into a receipt.

## 3. The mechanism queue (from `classification.json`)

| mechanism | ctx | verdict |
|---|---:|---|
| MECH-01 variable-length BIGNUM storage | 12 | 2 prohibited, 10 undetermined |
| MECH-02 generic division/reduction | 22 | prohibited |
| **MECH-03 generic Montgomery scalar arithmetic** | **47** | **prohibited — largest** |
| MECH-04 generic multiplication (verify) | 10 | permitted |
| MECH-05 variable-time predicates | 6 | mixed |
| MECH-06 nonce serialisation/rejection | 8 | prohibited |
| MECH-07 affine Z==1 / infinity | 4 | undetermined (probably masked-constant) |
| MECH-08 typed P-256 kernel | 0 | release status **unestablished** |
| MECH-09 test control / declassification | 2 | permitted |
| MECH-10 truncated-stack `cmp` | 1 | undetermined |

## 4. Routing fact that determines the repair

kG and inversion are **already typed** (`src/ec/mult.rs:787-789` →
`src/ec/p256/fixed_base.rs:598-666`; invert `fixed_base.rs:685-718`). Every
faulting site is in the generic variable-length path, and the typed kernel hands
its result straight back into it (`fixed_base.rs:654-656,714`). So the repair is
not "add a kernel" — it is "stop the typed result from re-entering the
variable-length form for the secret-bearing operations".

Stale apparatus note: PFP-2's `minimal_mul.c` hard-codes BigNum's limb pointer at
byte offset 8; `src/bn/bignum.rs:92-99` now declares `d: Vec<Limb>` first. The
harness fails safe (exit 13) but needs re-derivation before reuse.

## 5. First subagent brief for the fresh thread (paste verbatim)

> You are working in `/home/user/openssl-rs`. Read `AGENTS.md` first and follow
> it. `export OPENSSL_RS_SUBAGENT=1` on every command
> (`tools/agent-interlock/guard.py` returns 99 otherwise). Do not commit or
> push. All builds and tests run inside `docker/openssl-rs-court.sh`; run
> `free -g` first, `cap = min(4g, available - 8g)` floor 2g, one heavy command at
> a time, `CARGO_BUILD_JOBS=4`, `cargo test --lib -- --test-threads=4`.
>
> Read `evidence/frc3/CLASSIFICATION.md` §4–§7 and
> `evidence/frc3/classification.json`.
>
> Task: make the final ECDSA signing scalar arithmetic `s = k⁻¹(m + r·d) mod n`
> run over fixed-width typed `P256Scalar` arithmetic in constant time, instead
> of `BN_to_montgomery` / `BN_mod_mul_montgomery` (`src/bn/mont.rs:784-949`,
> `src/bn/arith.rs:1604-1609`) reached from `src/ec/ecdsa_ossl.rs`.
>
> Constraints: public `BIGNUM` ABI, exported symbols, signatures and
> `#[repr(C)]` layouts unchanged; nonce generation, rejection/redraw and
> allocation-failure semantics unchanged; no secret-dependent branch, memory
> index or length introduced; bit-identical results for all valid inputs.
>
> Steps: (1) write down the exact call chain to each MECH-03 site with file:line
> and which of `d`, `k`, `k⁻¹`, `r`, `m` each carries; (2) inventory
> `P256Scalar` operations and confirm whether `invert` is constant-time by
> construction; (3) design the minimal internal routing change; (4) implement;
> (5) add an old-path vs new-path equality test with a mutation control that can
> fail; (6) FAST/BATCH gate — `cargo fmt --all -- --check`, `cargo clippy
> --all-targets -- -D warnings`, focused tests, then the full library suite,
> reporting actual counts (floor 2,610 passed / 0 failed / 56 ignored, no test
> removed or newly ignored); (7) re-run both taint harnesses with
> `--error-limit=no --track-origins=yes --num-callers=40 --xml=yes`, save to
> `evidence/frc3/raw/*-post-mech03.xml`, regenerate counts with
> `evidence/frc3/tools/frc3_classify.py`, and report the per-mechanism delta —
> **the `CTGRIND_CONTROL=1` control must still fire**.
>
> If the change cannot be made without a wide ripple (visibility refactor, or
> `invert` needing new arithmetic), STOP and report the design and the blocker
> rather than half-landing it. Do not weaken correctness, randomness or
> fault-resistance to make a count fall. A negative result is a valid outcome.
>
> Report: call chain, inventory, design, gate output with real counts, taint
> deltas per mechanism, whether MECH-03 is repaired / partial / blocked, and
> every obligation not discharged.

## 6. After MECH-03

1. MECH-02 (generic division/reduction) and MECH-06 (nonce serialisation) —
   same pattern, smaller.
2. Canonical artefact: one build at `debug = 2`, `objcopy --only-keep-debug`,
   strip, ship the stripped file; then re-run secret-taint against the
   **deployment DSO**. Confirm two same-config `debug=2` builds match — that is
   the actual reproducibility check. `debug = 1` does not emit the inline DIEs.
3. Then PFP-88, PFP-101, PFP-97, PFP-94/95/96.

## 7. Operating rules that have been violated before — do not repeat

- The orchestrator runs **only** `git`, `gh api`, `cargo publish`. Everything
  else is delegated, every time, with no size exemption.
- One subagent at a time. Subagents never commit; the orchestrator commits and
  pushes what a subagent reports.
- Deferred is never PASS. A `SUCCESS` beside a failing unwinding assertion is
  vacuous. Never claim a result from a truncated, vacuous or absent instrument.
- Memory gate: the court's measured build peak was 4.0 GiB. The old 24 GiB
  floor was six times too high and blocked four priorities. Measure before
  gating on a resource.
