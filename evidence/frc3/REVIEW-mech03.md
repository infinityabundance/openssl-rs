# Adversarial review — FRC-3 MECH-03 (`9402e2ce`)

Subject: `9402e2ce` *"FRC-3 MECH-03: sign inside the typed scalar domain (PARTIAL)"*
on `staging`, parent `461474b0`. Files under review: `src/ec/ecdsa_ossl.rs`,
`src/ec/p256/fixed_base.rs` (plus evidence artifacts). The change routes
`s = k⁻¹(m + r·d) mod n` through `P256Scalar`/`OrderDomain` when the group is
admitted, keeping the generic Montgomery sequence as the fallback.

Reviewer role: adversarial reviewer (§15); author of the review is not the author
of the change. No source file was modified except one deliberately-reverted,
recorded mutation experiment (§2 below). This document is the only file created.

Environment and memory discipline (§6.1 / §24): host `available` measured
23–24 GiB before the heavy commands; the court container was **reused**, already
capped at `memory.max = 4294967296` (4 GiB); formula `cap = min(4g, available − 8g)`
= 4 GiB, floor met. Declared peak ≈ 1.2 GiB (`memory.current`) — well under half
of `available`. One heavy command at a time; `CARGO_BUILD_JOBS=4`. The court's
cumulative `memory.events` were `oom=2, oom_kill=2` **before and after** every
command of this review (unchanged), so no OOM occurred in this session; those two
kills predate it and are recorded here rather than attributed.

`docker/openssl-rs-court.sh` is not executable in this checkout (`Permission
denied`, exit 126); every command below was therefore run as
`bash docker/openssl-rs-court.sh exec …`. All commands exported
`OPENSSL_RS_SUBAGENT=1`.

---

## Verdict summary

| # | Item | Verdict |
|---|------|---------|
| 1 | Re-run the gate; counts; test population integrity; non-vacuity of +4 | **CONFIRMED** |
| 2 | `the_scalar_arithmetic_…` fails if the moduli are swapped | **CONFIRMED** (demonstrated by mutation) |
| 3 | Fallback is behaviourally identical to the parent | **CONFIRMED** (token-identical body; read-only `None` path; fallback exercised by P-384/P-521 sign tests) |
| 4 | `import_scalar` correctness for the six operand shapes; secret-length bound | **CONFIRMED** for correctness/safety; **CONFIRMED** the bounds test exists (characterised below); two shapes untested (D1) |
| 5 | Soundness of the typed arm / `admits` / write-back | **CONFIRMED** (no safe-Rust entry; atomic write-back; `mont_data` guard preserves the parent's failure) |
| 6 | Zeroization on success, error, `None` and write-failure paths | **CONFIRMED** at owner granularity; kernel local temporaries are pre-existing and unwiped (D6) |
| 7 | No ABI drift | **CONFIRMED** for the source surface; emitted `.dynsym` not rebuilt (see scope note) |
| 8 | Timing of `try_sign_scalar` / `invert` | **UNDETERMINED as a constant-time claim** (none is made); inspection recorded, residual named |

**Bottom line:** I found **no soundness defect and no demonstrated correctness
defect**. The change can stand as-is as **PARTIAL**, provided the receipt
inaccuracy (D2) is corrected and the missing operand-shape tests (D1) are added.
It must not be promoted beyond PARTIAL: the ingress still branches on a
secret-derived length (D5), and no constant-time claim is supported.

---

## 1. Gate re-run — CONFIRMED

Commands (inside the court, from `/work`):

```
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --lib -- --test-threads=4
cargo test --lib -- --test-threads=1        # BATCH-level second profile
```

Observed:

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit 0, no output |
| `cargo clippy --all-targets -- -D warnings` | exit 0, `Finished dev profile … in 20.48s` |
| `cargo test --lib -- --test-threads=4` | **2614 passed; 0 failed; 56 ignored** (2669 filtered + 1 run = 2670; `finished in 143.64s`) |
| `cargo test --lib -- --test-threads=1` | **2614 passed; 0 failed; 56 ignored** (`finished in 494.38s`) |

The claimed 2614 / 0 / 56 is **reproduced**. The claim "no test removed or newly
ignored" was checked against the parent commit rather than trusted:

- `#[test]` total: `461474b0` = **2546**, `9402e2ce` = **2550** (+4).
- Full multiset of `#[ignore]` lines is **identical** between the two commits.
- The set of test-function names differs by exactly the four additions:
  `the_typed_scalar_path_matches_the_generic_montgomery_sequence`,
  `a_one_limb_perturbation_changes_the_reference`,
  `the_scalar_arithmetic_reduces_mod_order_not_the_field_prime`,
  `the_sign_entry_routes_the_standard_group_through_the_typed_arm`.
- The commit's only other test change is inside the pre-existing ctgrind test
  (`#[inline(never)]` black-box control) and one added refusal assertion inside a
  pre-existing `fixed_base` test; the diff adds no `#[allow]`, `#[ignore]` or
  `#[no_mangle]`.

2614 − 4 = 2610 is consistent with the stated parent baseline; I did not rebuild
`461474b0` to re-execute its suite, so the *parent's* 2610 is arithmetic plus
static test population, not an executed count.

Each of the four new tests was run by name (all `ok`), and each contains real
assertions (below), not scaffolding.

One receipt inaccuracy: the commit message lists
`secret_storage_is_cleansed_on_every_exit` among the **new** tests. It is not new
— it lives at `src/ec/p256/tests.rs:647` from an earlier commit, and
`tests.rs` is unchanged by `9402e2ce`. See D2.

## 2. Non-vacuity — CONFIRMED (mutation demonstrated)

`the_scalar_arithmetic_reduces_mod_order_not_the_field_prime`
(`src/ec/ecdsa_ossl.rs:1456`) runs the production entry
`ECDSA_do_sign_ex` with fixed `d=0x2b`, `kinv=0x1d`, `r=0x07`, asserts the typed
arm ran (`probe::sign_count() == before + 1`), then compares `s` with
`(r·d + m)·kinv mod n` and requires it to differ from the same formula mod `p`.
The probe assertion prevents a silent fallback from making the equality vacuous.

To test the swap, I made **one** temporary edit to `src/ec/p256.rs:1350`:
`const KERNEL: Mont<OrderDomain>` → `const KERNEL: Mont<FieldDomain>` (the exact
behavioural meaning of "reduce mod p instead of n"). Observed:

```
the_scalar_arithmetic_reduces_mod_order_not_the_field_prime ... FAILED
  panicked at src/ec/ecdsa_ossl.rs:1508:
  assertion `left == right` failed: s must be the formula reduced modulo the order n
    left: -1   right: 0

the_typed_scalar_path_matches_the_generic_montgomery_sequence ... FAILED
  panicked at src/ec/ecdsa_ossl.rs:1364:
  case 3: typed s must equal the generic Montgomery sequence
    left: -1   right: 0
```

The file was restored with `git checkout -- src/ec/p256.rs`; the target was
rebuilt; the four new tests were re-run and passed; `git status --porcelain` is
empty and `git diff --stat` is empty. The swap is detected, so the test is not
vacuous. (`a_one_limb_perturbation_changes_the_reference` is a genuine
mutation control for the equality test: it perturbs `d` by one and asserts the
reference changes.)

## 3. Fallback equivalence — CONFIRMED

**(a) Textual identity.** Extracting the parent block from `461474b0` and the
`None` arm from `9402e2ce`, stripping comments and leading whitespace, the only
difference is the two closing braces of the `match` arm (16 vs 18 code lines):
the operation sequence, operand order, `raise_site` sites (`362`, `366`, `375`)
and error returns are identical. There is no reordering.

**(b) The `None` path is side-effect free.** `try_sign_scalar` returns `None`
only from: null checks; `admits(group)` (read-only field comparisons);
`(*group).mont_data.is_null()`; or `import_scalar` refusing `neg != 0` /
`len > LIMBS`. `import_scalar` allocates nothing and performs no writes
(§4); therefore when it returns `None`, `s` and every operand are byte-identical
to their state before the call, and the generic path starts from the same state.

**(c) Behavioural coverage.** The generic ECDSA sign path is still dynamically
exercised on groups `admits` refuses: `src/ec/p384.rs:730` and `src/ec/p521.rs:730`
sign and verify with P-384/P-521 keys, and these tests pass in both suite runs.
The `fixed_base` refusal test additionally covers a modified generator, wrong
order, a custom curve and secp256k1, and asserts `try_sign_scalar` returns `None`
for each (it now also asserts the scalar-sign arm is refused on the same
predicate).

**(d) Error codes / allocation failure.** The four generic error sites are
unchanged. The typed write-back is the one allocation on the typed path; its
failure is mapped to `ECDSA_OSSL_362`, which is also the parent's first
allocation-failure coordinate (`BN_to_montgomery(s, r)`). Under memory exhaustion
the raised site can differ from the parent (the parent has several allocation
points at 362/366/375, the typed path only one, at 362), and the typed path can
succeed where the parent would have failed. This is a real but OOM-only
behavioural delta, documented by the commit. See D4.

## 4. `import_scalar` — CONFIRMED (with two coverage gaps)

Code: `src/ec/p256/fixed_base.rs:763-782`. `as_ref` is null-safe; `neg` is
refused; `src.len() > LIMBS` is refused; otherwise a `SecretLimbs4` is filled in
exactly four iterations, each masked by `constant_time_lt_s(i, n)`, with
`src.get(i).copied().unwrap_or(0)` supplying absent limbs; the value is then
reduced by `P256Scalar::from_canonical_reduced` (REDC over `OrderDomain`).

| Input shape | What the code does | Correctness | Safety |
|---|---|---|---|
| fewer than 4 limbs | zero-padded to 4; exact magnitude | correct | safe |
| more than 4 limbs | `None` → generic fallback | correct (generic handles it) | safe, no OOB |
| non-canonical `top` (leading zero limbs / fixed-top spare length) | value unchanged; `len > 4` → fallback | correct | safe |
| negative `neg` flag | `None` → generic fallback (the generic path uses magnitudes) | output unchanged | safe |
| value ≥ n | `x·R²` REDC with `x < R`, `R² < n` ⇒ `x·R mod n` = `x mod n` | correct; matches Montgomery reduction | safe |
| value ≥ p | same as ≥ n: reduced modulo **n**, never p | correct | safe |

The `x ≥ n` case is the one that could plausibly be wrong, so its bound was
checked explicitly: `wide_mul_into` forms the exact 512-bit product because
`x < 2^256` and `R² < n < 2^256`; `mont_reduce_into(…, subtractions = 1)` is
sound for `T < R·n`, which holds because `x < R` and `R² < n`. The kernel-level
property is also exercised by an existing test (`src/ec/p256/tests.rs:559`), which
asserts `P256Scalar::from_canonical_reduced(&p) == p mod q`.

**Gap (D1):** the *sign entry* is not tested with an operand ≥ n, nor with an
admitted group and a negative / >4-limb operand (the refusal test only uses
non-admitted groups, where `admits` short-circuits first). The behaviours above
are correct by construction, but they are untested at this entry.

**Secret-length bounds test — CONFIRMED, characterised.** The residual is exactly
the one the commit admits: the presence test `i < d.len()` inside
`slice::get` (plus the `src.len() > LIMBS` branch and the `len` operand of
`constant_time_lt_s`). The value select `limb & present` is *not* the leak —
absent limbs already read as `0` from `unwrap_or(0)` and `len ≤ 4` guarantees no
out-of-bounds read; the branch, not the mask, is what depends on the
secret-derived length. The committed taint classification corroborates it:
`classification-post-mech03.json` contains two contexts in
`fixed_base::import_scalar` (`+2` contexts, sign and control) and two in
`<usize as SliceIndex<[u64]>>::get` (`+2` contexts, `+8` occurrences in sign) —
exactly the `+2 contexts / +8 occurrences` the commit reports.

## 5. Soundness — CONFIRMED

- **No safe-Rust entry.** `try_sign_scalar`, `import_scalar`, `admits` and
  `declassify_coordinate` are all `unsafe` with `# Safety` sections;
  `try_sign_scalar` is `pub(crate)` and its only production caller is
  `ossl_ecdsa_simple_sign_sig` (`src/ec/ecdsa_ossl.rs:755`), itself
  `unsafe extern "C"`. There is no safe wrapper that can reach the typed arm.
  `undocumented_unsafe_blocks` and `missing_safety_doc` are `deny` in
  `Cargo.toml`, and clippy passed, so every new unsafe op carries its contract.
- **`admits` cannot admit a different curve.** It structurally pins `p`, `n`,
  `a`, `b`, cofactor and generator coordinates, requires the plain-ladder method
  and compares the ladder-step function pointer. `EC_GROUP_get0_order` returns
  `(*group).order` (the same object `admits` compared), so the typed arm's
  hard-coded `ORDER_MODULUS` is the group's order.
- **`mont_data` guard is correct.** The typed path does not need `mont_data`, but
  it returns `None` when it is null; the caller then runs the generic path, whose
  `BN_to_montgomery` returns 0 on a null mont context → `362`. That is exactly
  the parent's failure, so the guard preserves rather than masks the generic
  answer.
- **Write-back is atomic.** `store_coordinate` (`src/ec/smpl.rs:2643`) first
  ensures capacity; `reserve_cleansed` (`src/bn/limbs.rs:123`) returns `false`
  without touching the vector if `try_zeroed` fails, and only then does
  `store_coordinate` `clear()`/`extend_from_slice(4)`. `Canonical4::as_limbs()`
  is always four limbs; `extend_from_slice` cannot reallocate after the capacity
  check; `normalise_branchless` cannot fail. Therefore `Some(0)` leaves `s`
  unchanged and a *partial* write-back is unreachable. On `Some(0)` the caller
  returns immediately, so the "unchanged" `s` is never read.
- **Aliasing.** The documented obligation "`s_out` may alias none of the
  operands" is satisfied by the sole caller. It is stricter than the
  implementation needs (operands are copied into owned `P256Scalar` before the
  write), so it is a stated, not hidden, obligation.

## 6. Secret lifetime — CONFIRMED at owner granularity

Owners and their `Drop`:

- `P256Scalar` wraps `SecretLimbs4`, whose `Drop` volatile-wipes 32 bytes on
  normal return, early return and unwind (`src/ec/p256.rs:220`).
- `Canonical4` (the declassification hand-off) wipes on `Drop`
  (`src/ec/p256.rs:319`).

Path walk of `try_sign_scalar`:

- success (`Some(1)`): `r_s,d_s,kinv_s,m_s,t,u,out,canonical` all drop → wiped;
- `None` after a partial import: already-created `P256Scalar`s drop via `?`;
- `None` before any import (null / `admits` / `mont_data`): nothing secret was
  staged;
- write failure (`Some(0)`): the locals are still in scope and drop → wiped;
  nothing was written to `s`.

`import_scalar` refuses `neg`/`len > LIMBS` before constructing `SecretLimbs4`,
so there is no secret staging on those refusals; on success the owner is wiped.

Residual: single-limb kernel temporaries (`carry`, `borrow`, `u`, `subtract`,
and `limb`/`present`) are not wiped. These belong to the pre-existing PFP
kernel, are one `u64` each, and are not introduced by this commit (D6).

Dynamic evidence is type-level only: `secret_storage_is_cleansed_on_every_exit`
tests `SecretLimbs4` generically (normal drop, early return, unwind) and is
pre-existing; it does not instrument `try_sign_scalar`'s four exits. See D2.

## 7. No ABI drift — CONFIRMED (source surface)

Cheapest precise check: the multiset of `#[no_mangle]`-adjacent signature lines
is **byte-identical** between `461474b0` and `9402e2ce` (same SHA-256 of the
sorted lines), so no exported symbol was added, removed or re-signed. Supporting
counts are identical at both commits: `#[repr(C)]` = 1024, `extern "C"` = 11343.
The diff adds no `#[no_mangle]`, `#[repr(C)]`, `unsafe impl` or `#[allow]`.
`try_sign_scalar` is `pub(crate)`; the `probe` module and its call are
`#[cfg(test)]`.

Scope limitation: this covers the **source** symbol/layout surface. I did not do
a release build and diff the shipped DSO's emitted `.dynsym`/version nodes; that
would be a SEAL-level check and is not needed to establish that this diff changes
no declaration.

## 8. Timing — UNDETERMINED (no constant-time claim is warranted)

What I inspected (`src/ec/p256/fixed_base.rs:763-870`, `src/ec/p256.rs:1350-1460`):

- **Public-dependent branches:** pointer null checks, `admits`, `mont_data`,
  and the `Some(0)/Some(1)` return are all decided by public data or allocation
  outcome, not by a scalar value.
- **Secret-derived branches:** `if value.neg != 0`, `if src.len() > LIMBS`, the
  bounds test inside `src.get(i)`, and the `n` operand of
  `constant_time_lt_s(i, n)`. The last two depend on a secret-derived **length**.
  This is the admitted residual (D5), and it is not a new leak class: the generic
  `pad_to`/length dispatch it replaces is the same class (MECH-03's own observation
  list names "memory length (copy length = min(secret len, public width))").
- **No secret-dependent branch in the kernel:** `mul`/`add`/`to_canonical` are
  fixed sequences (`wide_mul_into` fixed 16 multiplications, `mont_reduce_into`
  fixed 4+carry passes and a fixed number of masked subtractions, `add_canonical`
  masked), using `wrapping_*` to avoid debug overflow checks and `mask_barrier`
  around secret masks. No loop bound or array index depends on a limb value.
- **`invert`** (`P256Scalar::invert` at `src/ec/p256.rs:1441` and
  `fixed_base::invert` at `src/ec/p256/fixed_base.rs:460`) branch only on the
  fixed public exponent constant with a fixed 256-iteration loop; neither is on
  `try_sign_scalar`'s path (the typed sign uses `mul` with a precomputed `kinv`).

What remains **unproven**: the optimiser's actual lowering of these source
constructs, and the release/Dso attribution (the commit itself says the release
evidence is a release *test* binary, not the shipped DSO, and declines to make a
constant-time claim). I make none either. A zero top-frame count in the recorded
trace is not evidence of constant time (§8, §11).

---

## Defects, ordered by consequence

**D1 — MODERATE (assurance/coverage, not a demonstrated correctness defect).**
The equivalence test (`src/ec/ecdsa_ossl.rs:1305`) exercises operand widths of
1/8/16/24/32 bytes but every value is `< n`; the mod-order test uses tiny values.
The typed *sign entry* is therefore untested for operands `≥ n`, and the
admitted-group refusal path (`neg`, `>4` limbs) is untested (the refusal test
only uses non-admitted groups). The behaviour is correct by construction and the
kernel-level `≥ n` reduction is covered elsewhere, but this entry is not.
*Minimal fix:* add cases to the equivalence test with `r`, `d`, `kinv` in
`[n, 2^256)` (assert typed `==` generic), and one admitted-group case with a
`5`-limb operand (assert `None` and that the generic result is unchanged).

**D2 — LOW (receipt accuracy).**
`secret_storage_is_cleansed_on_every_exit` is claimed as a new test but is
pre-existing (`src/ec/p256/tests.rs:647`, `tests.rs` untouched). It covers
`SecretLimbs4` generically, not `try_sign_scalar`'s exits.
*Minimal fix:* correct the commit receipt; if the claim is to be path-level, add
a `drop_probe`-armed case around `try_sign_scalar`'s three failure exits.

**D3 — LOW (portability).**
`constant_time_lt_s(i, n) as Limb` (Limb = `u64`) truncates the all-ones `usize`
mask to 32 bits on a 32-bit target, which would zero the high half of every
staged limb. The sealed platform is `linux-x86_64` (README / `docs/ABI_POLICY.md`)
and the crate has no non-64-bit guard, so this is latent, not current.
*Minimal fix:* derive the 64-bit mask without a lossy cast (e.g. from a 0/1
`u64` via `wrapping_neg`), or add a `compile_error!` for non-64-bit targets.

**D4 — LOW (compatibility under allocation failure).**
On the typed path the single allocation is the write-back, reported at `362`.
The parent could fail at `362`, `366` or `375` depending on which of several
allocations failed, and could fail where the typed path succeeds (fewer
allocations). This is documented and OOM-only, but it is a real behavioural
delta and is untested.
*Minimal fix:* none required for correctness; record the delta in the receipt
(or add an allocation-failure-injection test at the BATCH/BOUNDARY level).

**D5 — INFORMATIONAL (timing residual, correctly declared).**
The ingress branches on a secret-derived length (`slice::get`'s bounds test, the
`len > LIMBS` test, the `len` operand of `constant_time_lt_s`). Corroborated by
the new MECH-10 contexts. Not a new leak class; the `_ex` population did not fall
(43 → 44 occurrences), as the commit states. Do not describe this change as
constant-time.

**D6 — INFORMATIONAL (zeroization granularity).**
Owner-level wiping is type-enforced; single-limb kernel temporaries are not
wiped. Pre-existing PFP kernel property, not introduced here.

## Evidence the receipt reports that I did **not** independently re-measure

- The valgrind/ctgrind populations. I verified internal consistency instead:
  the committed JSONs reproduce the message's numbers exactly (sign 131→124
  contexts, 308→240 occurrences; control 132→125, 312→244; ex 42→31, 43→44),
  `classification.json` has 47 `MECH-03` contexts and
  `classification-post-mech03.json` has none, and the recorded sign XML contains
  120 `BN_to_montgomery` + 54 `BN_mod_mul_montgomery` occurrences pre-change and
  **0** of either post-change. The underlying valgrind runs themselves are
  `UNDETERMINED` from this review.
- The claim `MECH-03 weight 111 → 0`: the post JSON has no `MECH-03` entry at all,
  so "0" is by absence; `weighted_errors_sign_plus_ex = 111` is present in the
  pre JSON. (Context ids are not stable across the rebuild — 112 pre vs 93 post
  with no shared ids — so membership must not be used to argue the migration;
  the mechanism labelling and symbol absence are the usable evidence.)
- The release-profile control behaviour (the two `#[inline(never)]` arms): I read
  the change and it is a genuine fix to a dead control, but I did not re-run the
  release taint profiles.

## What would change this verdict

A counterexample at the typed entry for `r`, `d`, `kinv` or `m` `≥ n`, or an
admitted-group operand-refusal case that produces a different `s` than the
generic path, would be a correctness defect and would stop the batch. I did not
find one; D1 is the cheapest way to close that uncertainty.

---

*Commands of record (all with `OPENSSL_RS_SUBAGENT=1`, from `/home/user/openssl-rs`):*

```
bash docker/openssl-rs-court.sh exec cargo fmt --all -- --check
bash docker/openssl-rs-court.sh exec cargo clippy --all-targets -- -D warnings
bash docker/openssl-rs-court.sh exec cargo test --lib -- --test-threads=4
bash docker/openssl-rs-court.sh exec cargo test --lib -- --test-threads=1
bash docker/openssl-rs-court.sh exec sh -c 'cargo test --lib -- --test-threads=4 <name>'   # ×4 names
# mutation: src/ec/p256.rs OrderDomain→FieldDomain in P256Scalar::KERNEL, two tests run, then
git checkout -- src/ec/p256.rs && git status --porcelain   # empty
```
