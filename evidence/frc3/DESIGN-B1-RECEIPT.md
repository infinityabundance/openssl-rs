# FRC-3 Design B, step 1 — typed `k⁻¹` hand-off (working-tree receipt)

This is the conversion receipt for the first reducing step of `MECH01-DESIGN.md`
§5.3 step 1. It is written by the conversion subagent; the orchestrator binds it
to the landing commit. It is **not** a safety graduation (§7) and makes no
constant-time claim (§8/§11).

| item | value |
|---|---|
| source identity | B1 candidate = `c00be941` (independently reviewed); this revision = `staging` `4fa4a570` (the review commit) **plus the uncommitted working-tree diff** it describes; the orchestrator binds the landing commit |
| source files | `src/ec/ecdsa_ossl.rs`, `src/ec/p256/fixed_base.rs` |
| subject binary | debug test binary `target/debug/deps/openssl_rs-5db681622f212b68`, sha256 `7f337b00f48668bcc2d02298a2e3adc158ed3a1f8a5d8340582d39d0bcc7f76b` — **debug test profile, not the shipped DSO**; the taint XMLs are from this digest (the revised tree's gate rebuild has a different digest and carries no taint claim) |
| baseline for deltas | the committed post-MECH-03 XMLs (`t12_sign-post-mech03.xml`, `t12_control-post-mech03.xml`, `t12_ex-post-mech03.xml`) re-classified with the same tool and binary |
| venue | `docker/openssl-rs-court.sh exec` (cargo) / `…-tools` (valgrind 3.19.0); cap 4 GiB, `CARGO_BUILD_JOBS=4`, host `available` 22–24 GiB |
| AGENTS.md sections applied | §1, §2, §4, §5, §6/§6.1/§24, §7, §9, §10, §17, §22 (identity) |

## 1. The boundary drawn, and why (`ABI first`)

`ECDSA_sign_setup` → `ossl_ecdsa_simple_sign_setup` → `ecdsa_sign_setup`
**always** materialises the `BIGNUM` `k⁻¹` exactly as before. So does
`ossl_ecdsa_deterministic_sign`, which hands `kinv` on to `ECDSA_do_sign_ex` as
the caller-supplied `in_kinv`. Both pass `typed_kinv = NULL`.

The typed hand-off is reachable **only** from `ossl_ecdsa_simple_sign_sig`'s
internal setup call (`typed_kinv != NULL`), where the `BIGNUM` `k⁻¹` is created
and destroyed inside that one function and no ABI caller can observe it. At that
call the conditions for using it are exactly the conditions under which the
pre-change inverse would have reached the typed order kernel:

* `admits(group)` — the same public P-256 predicate the typed arms use;
* no method-provided `field_inverse_mod_ord` (`ossl_ec_group_do_inverse_ord`
  gives such a method precedence);
* `mont_data != NULL` (`ec_field_inverse_mod_ord` refuses without it);
* the nonce `k` is non-negative and at most four limbs (the `import_scalar`
  shape refusal);
* the **private scalar** `d` is non-negative, at most four limbs, **and
  numerically below the group order `n`** (`fixed_base::adopts_scalar`), so the
  typed signing entry cannot later refuse (or silently reduce) an operand for
  which no `BIGNUM` `k⁻¹` exists. The range half was added in the
  review-integration revision; see §10.

If any condition fails, the generic `BIGNUM` inverse runs unchanged, so a
non-adoptable private scalar keeps the *whole* sign on the pre-change path.

`try_sign_scalar_with_typed_inverse` is a separate typed entry that consumes the
`P256Scalar` inverse and never constructs a `BIGNUM` `k⁻¹`. `try_sign_scalar`
(the `BIGNUM` entry) remains for the caller-supplied arm and for every refusal.
The dispatch is: typed inverse present → typed entry; otherwise the unchanged
`BIGNUM` entry.

## 2. Ownership before / after

| | before | after |
|---|---|---|
| `k` | `BN_secure_new`, used for `k·G` and `BN_nnmod`, inverted in place | same, then adopted once and wiped at setup exit |
| `k⁻¹` | written into the `k` `BIGNUM` by `store_coordinate`; returned as `*kinvp`; re-staged by `import_scalar(kinv)` | `P256Scalar` produced by `P256Scalar::invert`, owned by `typed_kinv` in `sign_sig`, wiped on drop |
| `r` | unchanged `BN_nnmod` into `(*ret).r` | unchanged |
| `d`, `m` | unchanged `BIGNUM` operands | unchanged `import_scalar` boundary |

`P256Scalar` has no length field and no capacity; its extent is the public
constant `LIMBS = 4`.

## 3. Eliminated / relocated / hidden

* **Eliminated (this step):** `store_coordinate`'s write of `k⁻¹` into a
  `BIGNUM` (whose `normalise_branchless` installed a value-derived `len`), and
  `import_scalar(kinv)` / its `slice::get` presence test, on the internal sign
  path. The taint delta (§6) confirms both.
* **Relocated:** the one adoption read of `k` (`neg`, normalised length, masked
  limb staging) into `fixed_base::typed_order_inverse` → `import_scalar`, the
  MECH-03 ingress. Unchanged in kind; it was already the owner of that read.
* **Hidden:** none found. The new obligations are the private-scalar
  adoptability precheck (§1), now shape **and canonical range** (`d < n`), the
  defensive stop (§5), and — recorded, not claimed constant-time — the
  value-dependent `d` comparison at that precheck. All are named at their sites.
* **Retained, documented:** `r` still through `BN_nnmod` (step 2);
  `d` still a `BIGNUM` with the MECH-06 serialisation residual (step 4); the
  `k == 0` / `r == 0` / `s == 0` predicates (MECH-05); the generic fallback for
  every other group/method/key shape; teardown wipe by capacity.

## 4. Rejection, redraw, error coordinates

Unchanged: the inner `k == 0` redraw, the `r == 0` redraw, the outer
`MAX_ECDSA_SIGN_RETRIES` loop, the immediate refusal for a caller-supplied
`(kinv, r)`, and the error sites `341`, `362`, `366`, `375`, `385`, `390` in the
same order. `362` is still the typed entry's only failure coordinate.

## 5. Secret lifetime

* `P256Scalar`/`Canonical4`/`SecretLimbs4` wipe in `Drop`
  (`src/ec/p256.rs:220-247`, `:319-324`) — success, early return, retry and
  unwind.
* `typed_kinv` is scoped to one loop attempt in `ossl_ecdsa_simple_sign_sig`, so
  a redraw cannot reuse it and the value is wiped at the end of the attempt.
* `k` is `BN_secure_new` and is released with `BN_clear_free` inside
  `ecdsa_sign_setup` on the typed path (earlier than before; no observable
  difference).
* The caller-supplied arm still frees its `kinv` through `sign_sig_err`.

**Defensive stop:** if the typed entry ever returned `None` while a typed inverse
was handed off, `ckinv` would be `NULL`. The generic arm now checks
`ckinv.is_null()` and returns at `362` instead of dereferencing it. The case is
unreachable by the preconditions in §1; this is a soundness guard, not a
reachable behaviour change.

## 6. Taint re-measurement (both harnesses)

Commands: `valgrind --tool=memcheck --error-exitcode=99 --error-limit=no
--track-origins=yes --num-callers=40 --xml=yes --xml-file=…` on the debug test
binary above; `ctgrind_ecdsa_sign_taints_nonce_and_key` (sign), the same with
`CTGRIND_CONTROL=1` (control), and `ctgrind_ecdsa_sign_ex_taints_nonce_inverse`
(ex). All three tests passed; memcheck exit 99 as expected for a taint harness.

| run | uninit contexts | uninit errors | unique full stacks |
|---|---:|---:|---:|
| sign (post-MECH-03 baseline) | 124 | 240 | 75 |
| **sign (Design B1)** | **118** | **218** | **74** |
| control (baseline) | 125 | 244 | 76 |
| **control (Design B1)** | **119** | **222** | **75** |
| ex (baseline and Design B1) | 31 | 44 | 17 |

Per mechanism (`frc3_classify.py --summary`):

| mechanism | baseline ctx / sign errs / ex errs | Design B1 ctx / sign errs / ex errs | delta |
|---|---|---|---|
| MECH-01 | 15 / 100 / 17 | **14 / 83 / 17** | −1 ctx, −17 sign |
| MECH-02 | 23 / 42 / 0 | 23 / 42 / 0 | unchanged (`r` still `BN_nnmod`) |
| MECH-05 | 12 / 26 / 13 | 12 / 26 / 13 | **unchanged** |
| MECH-10 | 16 / 23 / 13 | **16 / 18 / 13** | −5 sign |
| MECH-04/06/07/08/09 | — | — | unchanged |

Attribution (per context, `--sig`):

* MECH-01 −17: the `normalise_branchless` context under
  `store_coordinate ← try_inverse_order` (sign-setup-inverse), weight 4
  contexts / 16 errors, is **gone**; one further weight unit moved.
* MECH-10 −5: `import_scalar` 2 ctx / 2 err → 1 / 1 (−1);
  `SliceIndex::get` 2 ctx / 8 err → 1 / 4 (−4). Both are the `kinv` operand
  disappearing; `r`, `d`, `m` still enter through the same boundary.
* MECH-05 unchanged: the `k == 0` / `r == 0` / `s == 0` predicates are untouched.
* **ex unchanged (31/44)**: the caller-supplied `in_kinv` arm is byte-for-byte
  the pre-change path — the ABI guarantee.
- **`CTGRIND_CONTROL=1` still fires**: control-only context
  `27fc8d10a8e8c6f0` (`ctgrind_ecdsa_sign_taints_nonce_and_key`, deliberate
  branch on a marked key limb), 1 context / 4 errors, in both baseline and
  Design B1. Sign vs control still differ by exactly +1 context / +4 errors.

Durable inputs: `evidence/frc3/raw/t12_sign-designB1.xml` (`06facd01…`),
`t12_control-designB1.xml` (`47765399…`), `t12_ex-designB1.xml` (`9bc09daa…`);
classification `evidence/frc3/classification-designB1.json` (`6b4c0382…`).
`raw/MANIFEST.json` was corrected in the review-integration revision: its
subject is now the measured binary `7f337b00…` and it lists all 22 raw files
except itself (see §8 and §10).

## 7. Gate (court, cap 4 GiB)

| command | result |
|---|---|
| `cargo fmt --all -- --check` | pass, no output |
| `cargo clippy --all-targets -- -D warnings` | pass |
| `cargo test --lib -- --test-threads=4 ec::` | **121 passed; 0 failed; 1 ignored** (pre-existing `adv_probe`) |
| `cargo test --lib -- --test-threads=4` | **2618 passed; 0 failed; 56 ignored** (floor 2616 + 2 new tests; nothing removed, `#[ignore]` unchanged) |

Review-integration revision (§10): `cargo test --lib -- --test-threads=4 ec::`
**123 passed; 0 failed; 1 ignored**; full `cargo test --lib --
--test-threads=4` **2620 passed; 0 failed; 56 ignored** (the two review tests
added; nothing removed or newly ignored). `cargo fmt --all -- --check` and
`cargo clippy --all-targets -- -D warnings` both exit 0 on the revised tree.

## 8. Tests and mutations

New tests (neither ignored):

1. `ec::ecdsa_ossl::tests::the_typed_inverse_hand_off_matches_the_bignum_path`
   — fixed synthetic population (`k` = 1 limb, 2 limbs, 4 limbs, `≥ n`)
   compares `typed_order_inverse` byte-for-byte with
   `ossl_ec_group_do_inverse_ord` on the same `k`; compares the typed arm, the
   pre-change `BIGNUM` arm and the defining formula; verifies the typed
   signature end to end; and exercises the internal hand-off
   (`typed_kinv` advanced, `kinvp` NULL) and the ABI path
   (`ECDSA_sign_setup` with non-NULL `kinvp`, `typed_kinv` **not** advanced,
   non-NULL `BIGNUM`, formula-equal `(r, s)`, verifies).
2. `ec::ecdsa_ossl::tests::a_non_adopted_private_scalar_falls_back_to_the_generic_sequence`
   — a five-limb private scalar must keep `typed_kinv` unchanged and still sign
   on the pre-change path.
3. `ec::ecdsa_ossl::tests::a_private_scalar_at_or_above_the_order_falls_back_to_the_generic_sequence`
   — a four-limb `d = 2^256 − 1 ≥ n` keeps both the typed `k⁻¹` hand-off and the
   typed sign arm off; the caller-supplied arm's `s` equals the authority's
   unreduced-`d` formula and verifies. Added by the review-integration revision
   for the `d ≥ n` compatibility edge.
4. `ec::ecdsa_ossl::tests::a_forced_redraw_does_not_reuse_the_previous_typed_inverse`
   — through a strictly **`cfg(test)`-only** seam
   (`fixed_base::probe::arm_forced_redraw`), forces the `s == 0` redraw after a
   successful typed attempt; asserts two typed hand-offs, two typed sign
   executions, a fresh public `r` per attempt, both attempts' typed slots
   starting `None`, and a verifying final signature.

**Demonstrated mutations** (each applied, observed, reverted):

* `.invert()` removed from `typed_order_inverse` → test 1 fails at
  `case 1: the typed inverse must equal the pre-change inverse`
  (`left: -1 right: 0`). A first version of the test that derived its reference
  from the typed value **did not** catch this; the fixed-population reference
  was added because of that finding.
* `adopts_scalar` precheck removed → test 2 fails at
  `the pre-change path must still sign` (the defensive stop returns an error
  where the pre-change path signs). This is the soundness gap the precheck
  exists to prevent.
* `adopts_scalar`'s range half disabled (`Some(_ordinary) => true`) → test 3
  fails at `a private scalar >= n must not take the typed arm`
  (`left: 1 right: 0`). The shape-only precheck admits the non-canonical scalar.
* `typed_kinv` hoisted outside the retry loop → test 4 fails at
  `the typed slot must be re-created None at the start of every attempt`
  (`left: [true, false] right: [true, true]`). The per-attempt scope is
  load-bearing and regression-tested.

Each mutation was applied, observed, and reverted by restoring the exact
original text; `cargo fmt --all -- --check` and the focused tests were re-run
on the restored tree.

## 9. Obligations not discharged / `NOT_RUN`

* **Allocation-failure semantics (D4, corrected from the review).**
  **Correction (source: `REVIEW-designB1.md` §3 “Correction 1”, independent
  reviewer, not this receipt's author).** The earlier draft of this receipt
  claimed an OOM *widening* (`238` → success). Source analysis of the reviewed
  candidate does not support that: `ecdsa_sign_setup` pre-grows `k` with
  `BN_set_bit(k, order_bits)` (`:434-436`); for P-256 `order_bits = 256`, i.e.
  limb index 4, so `k`'s allocation has 5 limbs of capacity. The parent inverse
  write-back (`try_inverse_order` → `store_coordinate`) therefore cannot take
  its `reserve_cleansed` allocation path there (`Canonical4::len() = 4 < 5`),
  so `238` is **not** an OOM coordinate on the admitted P-256 path. The only
  allocation either path performs is the final `declassify_coordinate(s)`
  (shared, because `s` starts empty). The allocation-failure coordinate
  therefore appears **unchanged** (the output write, reported at `362`); the
  typed path neither adds nor removes one. Exact equivalence remains
  `UNDETERMINED` because allocation-failure injection is `NOT_RUN`; the prior
  “widened” statement is withdrawn.
* **Constant-time / timing:** no claim. `import_scalar`/`slice::get` remain on
  `r`, `d`, `m`; `adopts_scalar` reads `d`'s normalised length and now its
  canonical range (`d < n`), and that outcome selects the typed-vs-generic path.
  No dudect or optimised-code review was run for the new path.
* **MECH-01 residual for `d`:** one boundary read per signature (`import_scalar`,
  plus the `adopts_scalar` shape-and-range read). Design C's residual, not
  eliminated.
* **Step 2 not done:** `r` still `BN_nnmod` (MECH-02 unchanged); `k·G` still the
  generic entry (MECH-01 kG contexts unchanged).
* **Independent review (§15):** `evidence/frc3/REVIEW-designB1.md`
  independently reviewed `c00be941`, and its verdicts are folded in §10. The
  revision's two new tests and the `d < n` gate were written by this receipt's
  author and have not themselves had a separate review; that remains a §15
  obligation, not a discharged one.
* **Shipped DSO:** nothing here is evidence about `libcrypto.so.3`; the subject
  is a debug test binary.
* **Raw manifest (corrected in the review-integration revision):**
  `evidence/frc3/raw/MANIFEST.json` now names the measured subject
  `7f337b00…` and lists all 22 raw files except the manifest itself, including
  the three `-designB1` and six `-post-mech03` XMLs. The reviewer identified the
  earlier stale identity and omission (§22). Re-classification from those listed
  files reproduces the figures above (`frc3_classify.py --summary`: 92 contexts,
  0 symbol mismatches).

## 10. Review integration (revision after `REVIEW-designB1.md`)

Independent review: `evidence/frc3/REVIEW-designB1.md` (the reviewer did not
write the change). Its verdicts are reproduced here so this receipt is
self-contained; they are the reviewer's findings, not this author's.

| # | question | reviewer verdict |
|---|---|---|
| 1 | stale typed `k⁻¹` across a redraw | REFUTED (no defect) — slot is per-attempt; every exit wipes |
| 2 | is “unreachable by construction” true | CONFIRMED (for every C-valid input); guard is defense-in-depth and load-bearing only if the precheck is removed |
| 3 | ABI equivalence | CONFIRMED for reachable behaviour; allocation-failure sub-question `UNDETERMINED` (injection `NOT_RUN`); the receipt's D4 direction is contradicted by source |
| 4 | secret lifetime on every path | CONFIRMED (success / retry / error; unwind note) |
| 5 | re-run the gate; are the +2 tests non-vacuous | CONFIRMED — counts reproduced; both mutations fail the tests |
| 6 | evidence-package integrity | REFUTED — package check failed (root drift) and `raw/MANIFEST.json` was a stale honesty gap |
| 7 | timing / constant-time | CONFIRMED (no claim made); what remains unproven is stated |

**Bottom line (reviewer):** no memory-safety or ownership defect; items 1 and 2
do not yield a defect. Item 6 was an evidence/honesty defect, not soundness.

This revision closes review items without claiming a safety graduation:

* **`d ≥ n` compatibility (review item 3, correction 2).** The typed admission
  now requires `d < n`; a non-canonical private scalar keeps the whole sign on
  the pre-change generic sequence, so the authority's unreduced value is what a
  caller observes. No silent reduction. Tests 3 and 4 in §8.
* **Redraw regression (review item 1 residual).** Test 4 forces a redraw and
  records the per-attempt slot state. The seam is `cfg(test)`-only.
* **Manifest identity (review item 6.2).** Corrected as described in §8.
* **Package root (review item 6.1).** Regenerated with
  `forensics/tools/frc_package.py --write`; `--check` exits 0.
* **D4 wording (review item 3, correction 1).** Corrected in §9, with the
  reviewer named as the source of the correction.
