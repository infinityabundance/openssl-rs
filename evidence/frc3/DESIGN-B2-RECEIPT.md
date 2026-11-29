# FRC-3 Design B, step 2 — typed `r = x(k·G) mod n` (working-tree receipt)

This is the conversion receipt for `MECH01-DESIGN.md` §5.3 step 2 (with the part
of step 3 that the step needs: the typed `r` is consumed by the signing arm). It
is written by the conversion subagent; the orchestrator binds it to the landing
commit. It is **not** a safety graduation (§7) and makes no constant-time or
timing claim (§8/§11).

| item | value |
|---|---|
| source identity | `staging` = `42118303d2b19372f903b7a95fc7a7a54a9605c1` **plus the uncommitted working-tree diff this receipt describes**; the orchestrator binds the landing commit (§22 requires the two identities to stay separate) |
| source files | `src/ec/ecdsa_ossl.rs`, `src/ec/p256/fixed_base.rs`, `src/ec/p256.rs` |
| subject binary | `target/debug/deps/openssl_rs-5db681622f212b68`, sha256 `4201c28d521a6f56e6305586e7333f0d48ce7aef01f9ccfcf84571df11ec43d4`, 119 987 520 bytes — **debug test profile, not the shipped DSO** |
| debug identity | rustc 1.98.1 (48a229cea 2026-09-01), cargo 1.98.1 (797e8a9bc 2026-08-05), valgrind 3.19.0 (`openssl-rs-court-tools:1`) |
| baseline for deltas | `classification-e19aa639.json` (subject `28d0e7f0…`) |
| venue | `docker/openssl-rs-court.sh exec` (cargo, cap 4 GiB) and a `…-tools` container of the same cap (valgrind) |
| memory gate | host `available` = **23 GiB** at start, i.e. **below the §6.1 24 GiB floor**; the run proceeded under **§24.4**, which is operative: `cap = min(4g, 23 − 8 = 15g) = 4g`, above the 2 GiB floor. `CARGO_BUILD_JOBS=4`, `--test-threads=4`, one heavy command at a time, `/proc/pressure/io` quiet. |
| AGENTS.md sections applied | §1, §2, §3, §4, §5, §6/§6.1/§24, §7, §9, §10, §15, §17, §22 |

## 1. Call chain, before / after

**Before** (`ecdsa_sign_setup`, per attempt; internal sign path only):

```text
draw k (BIGNUM, non-zero)
EC_POINT_mul(k·G)  -> typed comb, write-back x,y,z into BIGNUMs (store_coordinate)
EC_POINT_get_affine_coordinates -> x(R) as BIGNUM
BN_nnmod(r, x, order)            -> r as BIGNUM
BN_is_zero(r) -> redraw
... typed k⁻¹ hand-off (step 1) or generic inverse ...
[*rp = r]                         published r is the BN_nnmod BIGNUM
```

`ossl_ecdsa_simple_sign_sig` then staged `r` back with `import_scalar(r)` on the
typed arm and used it for `s = k⁻¹(m + r·d)`.

**After** (same conditions; every other input keeps the unchanged generic path):

```text
draw k (BIGNUM, non-zero)
adopt_typed_nonce(group, k)
  import_scalar(k)                       <- the one k ingress
  typed_base_mul_x(typed k)              <- table_mul + to_affine, NO BIGNUM write
    typed_r_from_x(x) = x mod n          <- P256Scalar, order domain
  r_is_zero() -> continue (redraw)       <- branchless mask; same retry coordinate
declassify_coordinate(r, typed r)        <- the ONLY BIGNUM write of r (output boundary)
... typed k⁻¹ (k.invert()) ; typed r handed to sign_sig in one TypedSetup ...
[*rp = r]                                 published r is the declassified value
```

`ossl_ecdsa_simple_sign_sig` consumes the typed `r` and typed `k⁻¹` directly
(`try_sign_scalar_typed`); only `d` and `m` keep the `import_scalar` boundary.

The mixed arm is retained: when the typed comb is refused (non-Montgomery field
kernel, or a method-provided `mul` column) `TypedSetup.r` is `None`, setup runs
the generic `k·G`/`x`/`BN_nnmod` sequence unchanged, and `sign_sig` takes step 1's
`try_sign_scalar_with_typed_inverse` (BIGNUM `r`, typed `k⁻¹`). A non-adopted
private scalar (`> 4` limbs or `d ≥ n`) keeps the whole sign generic, as in §B1.

## 2. Ownership before / after

| | before | after |
|---|---|---|
| `k` | `BN_secure_new`; used for `k·G`, `BN_nnmod`, inverted in place | adopted once at `adopt_typed_nonce`; `k·G` and the inverse both from the `P256Scalar`; the `BIGNUM` is `BN_clear_free`d by setup |
| `x(R)` | `BIGNUM`, written by `get_affine`, then reduced | `Canonical4` inside `typed_base_mul_x` / `to_affine`, wiped on drop |
| `r` | `BN_nnmod` `BIGNUM`, copied to `*rp` | `P256Scalar` (no length) inside the pipeline; one declassified `BIGNUM` at `*rp` |
| `k⁻¹` | step 1: `P256Scalar` on the typed path | unchanged |
| `d`, `m` | `BIGNUM` operands | unchanged `import_scalar` boundary |

`P256Scalar` has no length field; its extent is the public constant `LIMBS = 4`.

## 3. Eliminated / relocated / hidden

* **Eliminated (this step, internal sign path):**
  * `EC_POINT_mul`'s affine write-back of `x,y,z(R)` into `BIGNUM`s
    (`store_coordinate → normalise_branchless`), measured as MECH-01 setup
    contexts;
  * `EC_POINT_get_affine_coordinates` for the sign's `x(R)` (MECH-07);
  * `BN_nnmod(r, x, order)` (MECH-02 setup contexts);
  * `import_scalar(r)` in the typed signing arm (MECH-10), because the typed `r`
    is consumed directly.
* **Relocated:** the one adoption read of `k` into `import_scalar` (MECH-03
  ingress, already step 1's owner). The published `r` write moved from
  `BN_nnmod`'s `store/normalise` to `declassify_coordinate/normalise_branchless`
  — the same output boundary `s` already used. This is a **reattribution of the
  public write**, not a reduction.
* **Hidden:** none found. New obligations are named at their sites: the typed
  comb admission (`admits` + `mul.is_none()` + no method inverse + `mont_data`),
  the unreachable point-at-infinity refusal, and the public-`r` length at the
  declassification boundary. The MECH-04/MECH-05 increase in §6 is an
  instrument-model consequence of that public length and is recorded, not
  reclassified.
* **Retained, documented:** the `r == 0` / `s == 0` / `k == 0` predicates
  (MECH-05); `d`'s `BIGNUM` and its MECH-06 serialisation (step 4); the generic
  fallback for non-P-256 groups, non-Mont kernels, method-provided `mul`, and
  non-canonical/wide `d`; the caller-supplied `(kinv, r)` arm byte-for-byte.

## 4. `r == 0`, retries and error coordinates

* The typed predicate is `P256Scalar::is_zero_mask` (constant-time mask over the
  four limbs) and the accept/redraw decision is the same outer-loop `continue`
  the generic `BN_is_zero(r)` branch selects. No error is raised; the nonce is
  redrawn; `MAX_ECDSA_SIGN_RETRIES` (an `s == 0` bound) is untouched.
* `r` is the published component, so the accept/redraw branch reveals public
  output. The typed test itself is branchless; the branch is the authority's own
  `r == 0` condition.
* `ECDSA_OSSL_221/226/231/238/341/362/366/375/385/390` are unchanged. The one
  new `return` site (a refused declassification write) reports `ECDSA_OSSL_231`,
  the coordinate `BN_nnmod` used, and that branch cannot take its allocation path
  because `r` was pre-grown by `BN_set_bit(r, order_bits)`.

## 5. Secret lifetime

* `Canonical4` (the nonce's canonical bit representation and both affine
  coordinates) scrubs on `Drop`; `P256Scalar`/`SecretLimbs4` wipe on `Drop`
  (success, early return, redraw, unwind).
* `TypedNonce` lives for one setup attempt; a redraw drops and wipes it.
  `TypedSetup` lives for one `sign_sig` attempt; both members wipe.
* `k` is released with `BN_clear_free` inside `ecdsa_sign_setup` on the typed
  path. `x` is still allocated and freed by `setup_err` (its allocation is
  unchanged; it is simply not written on the typed path).
* `r`'s typed value is public output after the declassification, by definition of
  the boundary (§5/§12: `PUBLIC_DATA` after `DECLASSIFICATION_BOUNDARY`).

## 6. Taint re-measurement (both harnesses)

Commands (tools court, cap 4 GiB, one at a time):

```text
valgrind --tool=memcheck --error-exitcode=99 --error-limit=no --track-origins=yes \
  --num-callers=40 --xml=yes --xml-file=…/t12_sign-designB2.xml \
  target/debug/deps/openssl_rs-5db681622f212b68 \
  --exact ec::ecdsa_ossl::tests::ctgrind_ecdsa_sign_taints_nonce_and_key --nocapture
```

and the same with `CTGRIND_CONTROL=1` (control) and
`ctgrind_ecdsa_sign_ex_taints_nonce_inverse` (ex). All three ran to completion;
memcheck exit 99 as expected for a taint harness. The harness is **deterministic**
in this venue: two extra sign repeats produced byte-identical per-mechanism
figures (75 contexts / 131 errors each), so the deltas below are not run noise.

| run | uninit contexts | uninit errors | merged unique full stacks |
|---|---:|---:|---:|
| sign (baseline e19aa639) | 121 | 221 | 95 |
| **sign (Design B2)** | **75** | **131** | **67** |
| control (baseline) | 122 | 225 | (77 sign-sigs + 1) |
| **control (Design B2)** | **76** | **135** | (49 + 1) |
| ex (baseline and Design B2) | 32 | 45 | 18 |

Per mechanism (`frc3_classify.py`, sign / ex occurrence weights):

| mechanism | ctx | sign errs | ex errs | delta |
|---|---:|---:|---:|---|
| MECH-01 variable-length BIGNUM storage | 14 → **5** | 83 → **34** | 17 → 17 | **−9 ctx / −49 sign** |
| MECH-02 generic division/reduction | 23 → **1** | 42 → **2** | 0 → 0 | **−22 ctx / −40 sign** |
| MECH-04 generic multiplication (verify half) | 11 → **16** | 22 → **29** | 0 → 0 | **+5 ctx / +7 sign** (verify over-taint, §6.1) |
| MECH-05 comparison/predicates | 12 → **16** | 27 → **38** | 13 → 13 | **+4 ctx / +11 sign** (verify over-taint + typed `r==0` predicate) |
| MECH-06 nonce KDF | 8 → 8 | 10 → 10 | 0 → 0 | unchanged |
| MECH-07 affine special case | 5 → **0** | 15 → **0** | 0 → 0 | **−5 ctx / −15 sign** |
| MECH-08 typed kernel internals | 0 → 0 | 0 → 0 | 0 → 0 | unchanged (still unobserved in T12) |
| MECH-09 test control/declassification | 3 → 3 | 2 → 2 | 1 → 1 | unchanged |
| MECH-10 unattributed | 19 → **18** | 20 → **16** | 14 → 14 | **−1 ctx / −4 sign** |

Where the movement is, by stack (crate frames):

* **MECH-02 setup (22 ctx / 38 err → 0)** — `divide_fallible`/`rem_fallible`/
  `BN_nnmod`/`store` under `ecdsa_sign_setup`. The `r` reduction is eliminated.
  The remaining MECH-02 context is the **verification** half's
  `BN_nnmod(u1, x, order)`, untouched.
* **MECH-01 setup (10 ctx / 62 err → 2 / 18)** — the `try_fixed_base_mul`
  write-back of `x,y,z` and the `try_inverse_order` write-back are gone. What
  remains is the two declassifications of the published output (`r` in setup,
  `s` in `sign_adopted`), whose lengths are public output.
* **MECH-07 (5 / 15 → 0)** — `get_affine` (`BN_is_zero(Z)`, `BN_is_one(Z)`) is
  not called on the typed path.
* **MECH-10 (−4)** — `stage_limbs ← import_scalar ← try_sign_scalar_with_typed_inverse`
  for `r` is gone; one new context is `typed_base_mul_x` (a stack/size-hint check
  inside the comb), 1 context / 1 error.

### 6.1 Why MECH-04 and MECH-05 rise (recorded, not reclassified)

Every introduced context in those two mechanisms is **verify-side**: its stack
contains `ossl_ecdsa_simple_verify_sig` (the harness verifies the declassified
signature), and the new frames are allocation/branch points in
`BN_mul`/`BN_ucmp` (`reserve`, `grow_exact`, `finish_grow`, `checked_add`,
`unlikely`, `Range::next_back`). `declare_signature_public` marks only
`len * 8` limbs, so the Vec **length** of the published components still carries
whatever definedness its producer installed.

Before this step, the published `r` length came from `BN_nnmod`'s
`store → normalise` (a branch loop; its result is *defined* under valgrind's
data-flow model — `MECH01-DESIGN.md` §1.2). Now the same public `r` is written by
`declassify_coordinate → store_coordinate → normalise_branchless`, whose length
is computed by arithmetic over the (tainted) published limbs, so the length is
*tainted* in the model. `s` already had a branchless length (step 1), so `r` is
the only newly branchless-derived published length, which is why the increase is
confined to verify's `r`-sized allocations and comparisons.

`[inference]` The exact instruction that first consumes the tainted length was
not isolated (no DWARF); the evidence is that the contexts are verify-only,
appear only after the published `r`'s producer changed, and are allocation/size
costs of public components. **`r` is published output** (`PUBLIC_DATA` after the
declassification); the length is public metadata, not a secret. This is not a new
secret-dependent branch, index or length, and no attempt is made to relabel these
contexts as `no`/`undetermined` to make a count fall.

**Control status.** The control-only signature `27fc8d10a8e8c6f0`
(`ctgrind_ecdsa_sign_taints_nonce_and_key`, deliberate branch on a marked key
limb) still fires exactly once: 1 context / 4 errors, in both baseline and B2.
Sign vs control therefore differ by exactly +1 context / +4 errors (48 vs 49
signature sets, 131 vs 135 uninit errors), so the detector is live and the
nonce/typed-`r` reduction removed real contexts rather than silencing the
instrument. The `ex` run is unchanged (32 / 45): the caller-supplied
`(kinv, r)` arm is byte-for-byte the pre-change path.

**Symbolisation.** `frc3_classify.py` records `symbol_resolution_mismatches = 10`
for this candidate; all ten are std-lib frames where valgrind reports an inlined
name (`next<u64>`, `checked_sub`, `unlikely`, `reserve`, `spec_next`) and `nm`
reports the enclosing symbol. Every `openssl_rs::` top frame in the new contexts
resolves to itself or to a name containing it (e.g. `typed_base_mul_x`), so the
crate-frame attribution is not a bias error.

Durable inputs: `evidence/frc3/raw/t12_sign-designB2.xml` (`c9024ba3…`),
`t12_control-designB2.xml` (`bc744f0c…`), `t12_ex-designB2.xml`
(`ef6c9ffa…`); classification `evidence/frc3/classification-designB2.json`
(`2502a227…`). `raw/MANIFEST.json` names the measured subject `4201c28d…` and
lists the three files. `evidence/frc/PACKAGE.json` regenerated with
`forensics/tools/frc_package.py --write`; `--check` exits 0.

## 7. Gate (court, cap 4 GiB, §24.4)

| command | result |
|---|---|
| `cargo fmt --all -- --check` | pass, no output |
| `cargo clippy --all-targets -- -D warnings` | pass |
| `cargo test --lib -- --test-threads=4 ec::` | **126 passed; 0 failed; 1 ignored** (pre-existing `adv_probe`) |
| `cargo test --lib -- --test-threads=4` | **2623 passed; 0 failed; 56 ignored** (floor 2620 + the 3 new tests; nothing removed, `#[ignore]` unchanged) |

The full suite was run on the final tree, and the test binary's sha256 at that
point is the `4201c28d…` the XMLs are bound to.

## 8. Tests and mutations

New tests (none ignored):

1. `ec::ecdsa_ossl::tests::the_typed_r_reduction_matches_bn_nnmod` — fixed `x`
   population: zero and a one-limb value (fewer than four significant limbs), a
   two-limb value, `2^255`, `n − 1`, `n`, `n + 1`, `p − 1`, `2^256 − 1`. Compares
   the typed residue (declassified through the production boundary) with
   `BN_nnmod` on the same `BIGNUM`, on both value (`BN_ucmp`) and the normalised
   limb vector. Asserts `n` reduces to zero, a one-limb case keeps the one-limb
   vector, and `p − 1` really changes, so the cases are not vacuous.
2. `ec::ecdsa_ossl::tests::the_typed_k_times_g_x_matches_the_generic_path` —
   fixed nonce population (1 limb, 8 bytes, 32 bytes, `0x7f…`, `0xff…`): the
   typed comb's `x(k·G) mod n` equals `EC_POINT_mul → get_affine → BN_nnmod`, on
   value and normalised limbs. This pins the composition of §1.
3. `ec::ecdsa_ossl::tests::a_forced_zero_r_redraws_the_nonce` — a
   **`cfg(test)`-only** one-shot seam (`fixed_base::probe::arm_forced_r_zero`)
   makes the first typed `r` take the `r == 0` branch. Asserts two typed nonce
   adoptions, one hand-off, exactly one published `r`, that `r` non-zero, a
   consumed one-shot seam, and a verifying signature.

Extended: `the_typed_inverse_hand_off_matches_the_bignum_path` now also asserts
that the typed `r` equals the setup's published `BIGNUM r`, limb for limb.

**Demonstrated mutations** (each applied, observed, reverted; the focused tests
were re-run on the restored tree and pass):

| mutation | test | observed |
|---|---|---|
| `typed_r_from_x` truncated to two limbs (`[x0,x1,0,0]`) | reduction identity | **FAILED** at `2^255: the typed r must equal BN_nnmod` (`left: -1 right: 0`) |
| `typed_base_mul_x` reads `affine.y` instead of `affine.x` | typed `k·G` vs generic | **FAILED** at `case 0: the typed x(k·G) mod n must equal the generic sequence` (`left: -1 right: 0`) |
| the `r == 0` branch disabled (`if false && …`) | forced zero `r` | **FAILED** at `the forced zero r must redraw the nonce exactly once` (`left: 1 right: 2`) |

Further mutations stated for the properties the suite pins (not separately
demonstrated): reading `affine.y` also fails the end-to-end published-`r`
assertion; writing `k⁻¹` as a `BIGNUM` fails `kinv_bn.is_null()`; admitting a
`d ≥ n` key fails `a_private_scalar_at_or_above_the_order_falls_back_to_the_generic_sequence`.

## 9. Obligations not discharged / `NOT_RUN`

* **Allocation-failure equivalence (`NOT_RUN`).** The typed path removes the
  `x,y,z` coordinate write-backs that the generic path could fail on
  (`ECDSA_OSSL_221/226` are unreachable there) and adds the `r`
  declassification, whose pre-grown capacity cannot allocate. A fault-injection
  differential was not run, so exact equivalence remains `UNDETERMINED`, as in
  §B1.
* **Constant-time / timing:** no claim. `d` and `m` still enter through
  `import_scalar`; `adopts_scalar` still reads `d`'s shape and canonical range;
  the new typed `r → 0` test is a branchless mask whose branch is the authority's
  published-value predicate. No dudect, ctgrind C harness, or optimised-code
  review was run for the new path.
* **MECH-01 residual for `d`:** one `BIGNUM` read per signature
  (`import_scalar`, plus `adopts_scalar`). Design C's residual, not eliminated.
* **MECH-06 (step 4) not done:** `d` is still serialised with `bit_len(d)`.
* **Step 3 residual:** the caller-supplied `(kinv, r)` arm still stages `r` and
  `kinv` from `BIGNUM`s (that is what keeps it byte-for-byte the authority path).
  The internal path reaches the fully typed arm; the mixed arm remains for
  non-Montgomery field kernels and method-provided `mul`.
* **MECH-04/05 increase (§6.1):** explained and recorded; the exact first
  instruction consuming the published `r`'s branchless length was not isolated.
* **Independent review (§15):** none yet for this step. The receipt author wrote
  the change and its tests.
* **Shipped DSO:** nothing here is evidence about `libcrypto.so.3`; the subject
  is a debug test binary.
* **Manifest identity:** `source_commit` names `42118303`, but the measured
  candidate is that commit plus this uncommitted diff; the orchestrator must bind
  the landing commit and, if the diff changes before landing, re-measure (§22).
