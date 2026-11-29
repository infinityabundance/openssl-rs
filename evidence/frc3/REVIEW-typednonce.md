# Adversarial review — FRC-3 Design B3 (`844230e1`): the nonce on the admitted P-256 path

Independent review of commit
`844230e1a2638781190c6e7faa6c622e1c4fb2fc` (tree
`6bf16bc6ac9709cdda7b31065031ff2c6cf7801c`, `staging` = `origin/staging`,
parent `2cac334c`), "FRC-3 Design B3: the nonce is never a BIGNUM on the
admitted P-256 path".

The reviewer did not write the change and does not rely on the commit message,
`classification-typednonce-*.json`, or the raw XMLs as *evidence of execution*:
every numeric claim below is either re-derived from source at `844230e1`,
re-executed in the court, or explicitly marked `NOT_RUN` / `UNDETERMINED`.
This is nonce generation, so the review was run to refute.

| item | value |
|---|---|
| subject | `844230e1a2638781190c6e7faa6c622e1c4fb2fc` |
| changed source | `src/bn/rand.rs` (+299), `src/ec/ecdsa_ossl.rs`, `src/ec/p256.rs`, `src/ec/p256/fixed_base.rs`, `src/rand/rand_lib.rs` |
| changed evidence | `evidence/frc3/classification-typednonce-r{1,2,3}.json`, `raw/t13_*`, `raw/MANIFEST.json`, `evidence/frc/PACKAGE.json` |
| venue | `bash docker/openssl-rs-court.sh exec …`, court `openssl-rs-court` (image `openssl-rs-court:1`, cgroup `memory.max=4294967296`) and `openssl-rs-frc3len-tools` (valgrind 3.19.0, same cap) |
| cap decision | host `free -g` reported `Mem: 45 23 20 / available 21`, swap 45/45 used. §6.1 rule 2 (`available < 24 GiB → do not build`) would refuse; **§24.4 is declared to govern where they differ** and permits `cap = min(4g, 21 − 8) = 4g` (floor met). Every command ran with an explicit 4 GiB cgroup cap and `RLIMIT_DATA` = 4 GiB. One heavy command at a time; no new court created. |
| AGENTS.md applied | §0, §5, §6.1, §7, §11, §15, §17, §22, §24 |

## Verdict summary

| # | question | verdict |
|---|---|---|
| 1 | nonce reuse (rejection/redraw/retry/error/caller-supplied/re-entrant/test seam) | **CONFIRMED** — no reuse path; `k` cannot outlive one signature attempt |
| 2 | bias: same range test / zero handling / mask / extraction / loop bounds / off-by-one | **CONFIRMED** — statement-for-statement equal to the crate's authority ports; bounds verified |
| 3 | RNG stream equivalence | **CONFIRMED** for request sequence/size/order; a non-RNG (allocator) divergence exists and is disclosed |
| 4 | KDF input identity `to_be_bytes()` vs `BN_bn2binpad(d, 96)[64..96]` | **CONFIRMED** — by construction *and* by an independent probe on all seven named `d` values |
| 5 | zeroization on success / rejection / retry / error / unwind | **CONFIRMED** for every reachable exit; **REFUTED for unwind** (new stack temporaries are not cleanse-on-unwind) — unreachable in this code, stated as a residual |
| 6 | non-admitted paths byte-for-byte unchanged | **CONFIRMED** by source/structural argument and existing tests; one evidence gap (no dedicated refusal test for `typed_nonce_admits`) |
| 7 | only the authority's secret-dependent branch added | **CONFIRMED** for production source; residual-context attribution is inference, not a witnessed line |
| 8 | re-run the gate (fmt, clippy, full library) | **CONFIRMED** — 2633 / 0 / 56, twice, on two independent builds |
| 9 | re-run the control (`27fc8d10a8e8c6f0`, 1 context / 1 error) | **CONFIRMED** — fresh valgrind execution on a rebuilt identical-source binary reproduces it exactly |
| 10 | re-derive one equivalence claim independently, mutate, restore | **CONFIRMED** — mutation of the KDF private-scalar placement fails the equivalence test; tree restored, hashes match |

**No item 1, 2 or 4 is REFUTED. There is no STOP.**

## Bottom line

**The commit may stand.** I could not construct a path by which the typed draw
uses one `k` for two signatures or reuses a `k` after a failure, and the
acceptance rule (range test, zero handling, mask, byte extraction, 64-candidate
KDF bound and 100-draw range bound with the decrement before the compare) is the
authority's own decision reproduced statement-for-statement; the KDF's
private-scalar input is the same 32 bytes `BN_bn2binpad(d, 96)` wrote, verified
on `d = 1, 2^32, 2^64, 2^128, 2^255, n−1` and a zero-top-limb scalar. **Its taint
reduction may be cited** — MECH-06 8 contexts / 40 weight → 1 context / 4 weight
was independently reproduced from a *fresh* valgrind execution on a rebuilt
identical-source binary, not merely re-read from the committed JSON — **but only
within its stated scope**: a debug test binary (not the shipped DSO), no release
profile, no OOM differential, and the survivor's *characterisation* ("the
candidate acceptance branch") is an inference because the committed binary has no
line information. Three evidence-quality defects are recorded in §E below; none
changes the security verdict, and none is a reason to revert.

Two venue facts must accompany any quotation of this review: an LLVM allocation
failure occurred in the court during the review (§I), and the court launcher's
pre-run hygiene deleted `target/debug` (§V), including the author's measured
binary. Both are recorded rather than smoothed over.

---

## 1. Nonce reuse — CONFIRMED (no reuse)

**Lifetime of the drawn value.** On the admitted path `ecdsa_sign_setup`
(`src/ec/ecdsa_ossl.rs:486-537`) does:

```text
loop {
    if let Some(d) = typed_private.as_ref() {
        let Some(k_scalar) = draw_typed_nonce(d, dgst, …, nonce_type, ctx) else { error };
        if k_scalar.is_zero_mask() != 0 { continue; }          // authority's k == 0 redraw
        let Some(r_typed) = typed_base_mul_x(&k_scalar) else { error };
        if r_typed.is_zero_mask() != 0 { continue; }           // authority's r == 0 redraw
        typed_nonce = Some(TypedNonce::new(k_scalar, r_typed));
        break;
    }
    … generic draw …
}
```

`k_scalar` is moved into `TypedNonce` and then into `TypedSetup` in the *same*
function call; `TypedNonce`, `TypedSetup` and `P256Scalar` all wipe on `Drop`.
Every `continue` drops the candidate before the next draw. There is no field that
survives the call and no `k` cache in `EcKey`.

**Retry.** The only redraw that happens *outside* `ecdsa_sign_setup` is the
`s == 0` retry in `ossl_ecdsa_simple_sign_sig` (`:1114-1135`). `typed_setup` is a
per-iteration local of the retry loop; the retry calls `ecdsa_sign_setup` again,
which draws a fresh nonce. `a_forced_redraw_does_not_reuse_the_previous_typed_inverse`
asserts two distinct `r`, two typed `k⁻¹` hand-offs and `slot_states == [true,
true]`; it passes.

**Caller-supplied nonce.** `ECDSA_do_sign_ex` with `in_kinv != NULL && in_r !=
NULL` bypasses `ecdsa_sign_setup` entirely (`:947-976`), leaving `typed_setup`
`None`; the generic `BIGNUM` path is used. The public ABI entry points
`ossl_ecdsa_simple_sign_setup` (`:775`) and `ossl_ecdsa_deterministic_sign`
(`:258`) both pass `typed_setup = ptr::null_mut()`, so a caller that receives
`(kinv, r)` gets a real `BIGNUM` exactly as before.

**Error / failure.** A draw failure, a `k == 0`, an `r == 0`, a
`typed_base_mul_x` refusal or a `declassify_coordinate` failure all drop the
nonce and return an error; neither `*rp` nor `*kinvp` is published before the
successful hand-off (`:692-710`).

**Re-entrancy.** The draw is a pure function of `d`, `dgst`, the RNG and the
`BN_CTX`; it calls no application callback that could re-enter signing. The only
`EVP_*` calls are the digest front, as in the authority.

**Test-only seam.** `typed_nonce_test_force` and the `probe::*forced*` seams are
inside `#[cfg(test)]` modules and `#[cfg(test)]` blocks; `typed_disabled` is a
`false` constant outside `cfg(test)` (`:428-431`). The forced zero is one-shot and
the caller redraws (verified by `a_forced_zero_nonce_redraws_the_typed_draw`,
which checks the redraw's `r` against a reference stream). Nothing in the seam can
make two signatures share a `k`.

*Not observed / not claimed:* a same-chance RNG repeat, which is outside the
protocol's control in both implementations.

## 2. Bias — CONFIRMED

Structurally compared against this crate's own authority ports
`ossl_bn_gen_dsa_nonce_fixed_top` (`src/bn/rand.rs:905-1132`) and
`ossl_bn_priv_rand_range_fixed_top` (`:788-856`), which are the reference the
generic path actually executes.

| element | authority | typed (`be32`, `:1187-1389`) |
|---|---|---|
| KDF draw size | `random_bytes[64]`, one `RAND_priv_bytes_ex(.., 64, 0)` per candidate | same |
| KDF transcript | `SHA512(i ‖ private_bytes[96] ‖ message ‖ random[64])` | same |
| KDF `i` | reset to 0 **per candidate** | reset to 0 per candidate |
| KDF fill | `done = 1`, copy `min(num_k_bytes−done, 64)` | `done = 1`, copy `min(33−done, 64)` = 32 |
| `k_bytes[0]` | pinned `0xff` | pinned `0xff` |
| extraction | `BN_bin2bn(33)` then `mask_bits(…, 256)` → low 32 bytes | `k_bytes[1..33]` (identical low 32 bytes) |
| range test | `BN_ucmp(candidate, order) < 0` | `be32_lt(candidate, order)` |
| zero | passes the range test; redrawn by caller's `k == 0` | same (`k_scalar.is_zero_mask()`) |
| KDF bound | `for _n in 0..64`, every candidate compared | same |
| range draw | `bnrand(Private, r, 257, TOP_ONE, BOTTOM_ANY, 0)`: 33 bytes, one call | 33 bytes, one call |
| range bound | `count = 100`; draw → `count -= 1` → fail if 0 → mask → compare | identical order |
| "100th draw" | the 100th draw is performed, then `count == 0` returns **without comparing** | identical (`:1376-1387`) |

Consequences checked, not assumed:

* `bit = (257−1)%8 = 0`, `mask = 0xfe`; `bnrand` then sets `buf[0] |= 1` and
  masks with `!0xfe`, so `buf[0]` is always `1` and is discarded by the 256-bit
  mask. The accepted value is RNG bytes `[1..33]` in both implementations, so a
  fixed stream maps to the same accepted value *and* the same draw count.
* `be32_lt` (`:1145-1158`) is a full-width borrow chain
  (`borrow = borrow_a | borrow_b`, 32 iterations, no early exit). It returns
  `rare < b` exactly: `a<b ⇒ partial = 256+a−b ≥ 1` so `borrow_b = 0` and
  `borrow_a = 1`; `a≥b ⇒ borrow_a = 0` and the borrow is `borrow_b`.
* Boundary re-derived **through the production KDF path** (test-only forced
  candidate, probe removed afterwards): `n−1` accepted on the first draw (1
  draw); `n` refused and the next candidate used (2 draws); `0` passes the range
  test (accepted by the draw, redrawn by the caller); `2^256−1` refused (2
  draws). The committed test `the_typed_nonce_range_check_matches_bn_ucmp` does
  **not** exercise `be32_lt` (see §E1), so this was re-derived independently.

Bounds re-executed: `the_typed_nonce_draws_stop_at_the_authority_bounds` (KDF
`draws() == 64`, range `draws() == 100`), `a_forced_out_of_range_nonce_redraws_within_the_kdf`
(64 forced rejects exhaust the KDF) — both pass.

## 3. RNG stream equivalence — CONFIRMED (with a disclosed non-RNG divergence)

Exact calls, in order:

* KDF: one `RAND_priv_bytes_ex(libctx, random_bytes.as_mut_ptr(), 64, 0)` per
  candidate, before the digest — byte-identical to
  `RAND_priv_bytes_ex(libctx, random_bytes, sizeof random_bytes, 0)` in the
  authority.
* Range: one `RAND_priv_bytes_ex(libctx, slice, 33, strength)` with `strength = 0`
  from `draw_typed_nonce` — the authority's `bnrand(…, 257, …, 0)` computes
  `bytes = 33` and makes one call with the same `libctx` and strength.

The end-to-end test `the_typed_nonce_signature_matches_the_pre_change_path`
(same key, digest and seeded stream, typed vs `set_typed_disabled(true)`) yields
identical `(r, s)`; the KDF and range unit tests additionally require identical
`draws()` counts. The stream cannot diverge.

**Divergence that is not RNG:** on the admitted path the nonce `BIGNUM` and its
length-derived write disappear, `BN_bin2bn` per candidate is gone, and the typed
KDF fetches SHA-512 *before* allocating the 33-byte key buffer where the authority
allocates first. Allocator traces therefore differ; the commit says so
("Allocator-observable behaviour changes on the admitted path"). This is a
behavioural difference, not a nonce defect. OOM differential `NOT_RUN`.

## 4. KDF input identity — CONFIRMED

By construction: admission (`adopts_scalar`) requires `d < n`, so
`P256Scalar::from_canonical_reduced` is the identity; `to_be_bytes()` is
`limbs_to_be(to_canonical())`, i.e. the 32-byte big-endian `d` zero-padded on the
left; `private_bytes[64..96]` receives it, with `[0..64]` zero. The authority's
`BN_bn2binpad(d, private_bytes, 96)` writes exactly that for any `d < 2^256`.

Independently re-derived with a temporary probe (removed; §10) on the exact
committed source, for `d` = **1, 2^32, 2^64, 2^128, 2^255, n−1, and
0x00…001122334455667788** (top 24 bytes zero):

```text
adopts_scalar(d)                         = true          (all seven)
to_be_bytes()                            == d            (all seven)
BN_bn2binpad(d, pad96)                   == 96
pad96[64..96]                            == d
pad96[0..64]                             all zero
```

and the committed test `the_typed_nonce_kdf_matches_the_bignum_kdf` (16 cases:
`d = 1`, canonical, `n−1`, 8-byte; two digests; two streams) passes with
identical draw counts. **No difference.**

## 5. Zeroization — CONFIRMED for reachable exits; REFUTED for unwind

| buffer | contains | success | rejection/retry | error | unwind |
|---|---|---|---|---|---|
| `k_bytes` (33 B, both functions) | nonce candidate | `OwnedBuf` Drop = `OPENSSL_clear_free` | same | same | **wiped** (Drop) |
| `random_bytes[64]`, `digest[64]`, `private_bytes[96]` | RNG bytes, digest, **`d`** | explicit `OPENSSL_cleanse` after the closure | same | same | **not wiped** |
| `candidate[32]` (KDF) | accepted/`≥n` candidate | cleanse before `return 1` | cleanse before the next iteration | n/a | **not wiped** |
| `candidate[32]` (`draw_typed_nonce`) | accepted nonce | unconditional `OPENSSL_cleanse` | same | same | **not wiped** |
| range-draw candidate | borrows `buf` | `buf` Drop clears | `buf` Drop clears each attempt | `buf` Drop clears | **wiped** (Drop) |
| `d_bytes` (`Canonical32`) | `d` | Drop wipe | Drop wipe | Drop wipe | **wiped** |
| `P256Scalar` / `TypedNonce` / `TypedSetup` / `typed_private` | `k`, `k⁻¹`, `r`, `d` | Drop wipe | Drop wipe | Drop wipe | **wiped** |

The unwind column is the only gap. It is **not reachable**: the new code performs
no panicking operation (`overflowing_sub`, constant-length `copy_from_slice`,
`OwnedBuf::new`), and the `EVP_*`/`RAND_*` calls are plain `extern "C"` functions,
which abort rather than unwind into these frames. The pre-change authority had
the same explicit-`end:`-label (not unwind-safe) treatment of `private_bytes`,
`random_bytes` and `digest`, so this is a retained residual, not a regression.
It is recorded rather than called a pass.

## 6. Non-admitted paths — CONFIRMED (source); evidence gap noted

`typed_private` is `Some` only when **all** of: `typed_setup != NULL` (internal
`sign_sig`, no caller-supplied `kinv/r`, not the ABI `ECDSA_sign_setup` /
deterministic entry), `typed_disabled == false` (test-only; production constant
`false`), `adopts_scalar(priv_key)` (non-negative, ≤ 4 limbs, `d < n`), and
`typed_nonce_admits(group)`:

```text
admits(group)  — field, a, b, order, cofactor == 1 and generator all equal the
                 standard P-256 values; group method is the plain ladder
&& (*group.meth).mul.is_none()
&& (*group.meth).field_inverse_mod_ord.is_none()
&& !group.mont_data.is_null()
&& select_field_kernel() == Mont
```

When any condition fails, `k = BN_secure_new()` is taken, `BN_set_bit(k, …)` runs,
and the loop's first statement is a false `if let Some(d)`. The rest of the
function — draw, `k == 0`, `EC_POINT_mul`, `BN_nnmod`, `r == 0`, inverse,
hand-off — is the pre-change sequence. Confirmed by the passing tests
`a_non_adopted_private_scalar_falls_back_to_the_generic_sequence` and
`a_private_scalar_at_or_above_the_order_falls_back_to_the_generic_sequence`, and
by reading the diff (the only edits on this path are the two
`typed_private.is_none() &&` guards, which are true when `typed_private` is
`None`, and a pure admission computation moved earlier).

`EC_KEY_METHOD` has no `mul`/`field_inverse_mod_ord` columns (checked in
`src/ec/mod.rs:791-824`); the columns are on the group method, and those are
checked. A custom `sign_setup`/`sign_sig` bypasses this function entirely.

**Evidence gap:** no committed test forces a method-provided `mul`, a
`field_inverse_mod_ord`, or an absent `mont_data` and asserts the generic nonce
path is taken. The claim rests on source inspection; it is a simple predicate
read, but it is not a directly tested refusal.

## 7. Secret-dependent branch — CONFIRMED for production source, with a caveat

New branches in the production typed path:

* `if k_scalar.is_zero_mask() != 0` — the authority's `k == 0` redraw;
* `if r_typed.is_zero_mask() != 0` — the authority's `r == 0` redraw (`r` is
  published output);
* `if accepted` in the KDF, i.e. `candidate < n` — the authority's own
  `BN_ucmp(out, range) < 0`; rejection probability ≈ `2^-32`;
* `if !ok` / `Option` on `EVP_*` and `RAND_*` return values (public success/error).

No new index, length, loop bound or error-text dependence was introduced:
`be32_lt` is full-width and branchless; the digest and random lengths are public
constants; the KDF/range bounds are constants; the error sites (`BN_RAND_338`,
`BN_RAND_385`, `BN_RAND_271`, `ECDSA_OSSL_214`, `ECDSA_OSSL_221`) are the
authority's own coordinates. `typed_base_mul_x`'s `affine.infinity` branch is
secret-derived but unreachable (`k ≠ 0`, `n` prime).

**Caveat (evidence, not source):** the single surviving MECH-06 context
(`a6c5be1b92c44c06`, top frame
`ossl_bn_gen_dsa_nonce_fixed_top_be32::{closure#0}`, 1 context / 4 errors for 4
sign attempts) is consistent with the acceptance branch, but the committed
classification has no line witness (the binary has no `.debug_info`) and its
MECH-06 `root_cause`/`repair` text still describes the removed `BN_bn2binpad`
path. "The survivor is the acceptance branch" is therefore an **inference**, not
a witnessed fact. No constant-time claim is made by the commit, correctly.

## 8. Gate re-run — CONFIRMED

All in the court, one heavy command at a time, `CARGO_BUILD_JOBS=4`,
`--test-threads=4`.

| command | result |
|---|---|
| `cargo fmt --all -- --check` | exit 0, no output |
| `cargo clippy --all-targets -- -D warnings` | exit 0, `Finished dev profile … in 20.62s` |
| `cargo test --lib -- --test-threads=4` (author's binary) | **2633 passed; 0 failed; 56 ignored; 0 measured; finished in 143.12s** |
| `cargo test --lib -- --test-threads=4` (second build, §24-reduced) | **2633 passed; 0 failed; 56 ignored; finished in 128.53s** |
| `cargo test --lib -- --test-threads=4 nonce` | 19 passed; 0 failed |
| `cargo test --lib -- --test-threads=4 forced` | 6 passed; 0 failed |
| `python3 forensics/tools/frc_package.py --check` | `ok: the FRC evidence matches its content-addressed package` |

Honesty note: the first full-suite invocation exported `CARGO_BUILD_JOBS=4` on the
host, which `docker exec` does not propagate. It does not affect the result — the
crate is a single compilation unit — and `--test-threads=4` is an argument and was
effective. Later commands pass `env CARGO_BUILD_JOBS=4` explicitly. The second
full-suite run was made on a fresh `-C debuginfo=0` build because the court's
hygiene step had removed `target/debug` (§V); both runs report the same totals.

## 9. Control re-run — CONFIRMED

Two independent derivations:

1. **Reclassification from the committed XMLs.** Running
   `frc3_classify.py --raw-dir evidence/frc3/raw --sign t13_sign-typednonce-r1.xml
   --control t13_control-typednonce-r1.xml --ex t13_ex-typednonce-r1.xml
   --binary target/debug/deps/openssl_rs-5db681622f212b68 --subject-sha 9114cc5f…`
   produced a JSON **identical** to `classification-typednonce-r1.json`, with
   `dedup.control_only == ["27fc8d10a8e8c6f0"]` and that context's
   `runs.control == {contexts: 1, errors: 1}`. The canonical digest
   `c3308bfa2d6c6b78d098841bfdb65b7a167b74a0c0c82e32cd62223643be1945` is
   reproduced by `json.dumps(sort_keys=True)` after removing
   `inputs_sha256`, `runs.*.file`, `top.ip`, `top.ips`, `ip_by_run` — for all
   three repeats.
2. **Fresh execution.** Valgrind 3.19.0 (`openssl-rs-frc3len-tools`, 4 GiB)
   was run on a rebuild of the exact committed source
   (`sha256 6da2fdef4640cd92c5285cc20d63d098099c5717ff2833bcc2cee235878728ed`,
   `-C debuginfo=0`, `CARGO_INCREMENTAL=0`, separate target dir) for sign,
   control (`CTGRIND_CONTROL=1`) and ex. Result:

   | run | contexts / uninit contexts / uninit errors / errors |
   |---|---|
   | sign | 54 / 18 / 172 / 208 |
   | control | 55 / 19 / 173 / 209 |
   | ex | 42 / 8 / 80 / 114 |

   `dedup.control_only == ["27fc8d10a8e8c6f0"]`;
   `27fc…` → `UninitCondition`, `{control: {contexts: 1, errors: 1}}`;
   MECH-06 → 1 context, weights sign 4 / control 4 / ex 0. These are the
   committed run totals exactly. The rebuild's merged-signature counts differ
   (14 vs 16) because codegen/inlining differs; the control signature and the
   per-run totals do not.

The author's measured binary was verified present earlier in this session with
`sha256 9114cc5f035d92d07ca7fc865a2574917bfa3f0a569ccc60a145189ba307b058` (the
hash recorded in the manifest). It was later deleted by the court launcher (§V),
so the fresh run uses the rebuild.

## 10. Independent equivalence re-derivation and mutation — CONFIRMED

* Temporary probe test (added to the test module, run, removed): the seven-value
  KDF-input identity check and the `be32_lt` boundary check of §2/§4. Result:
  `1 passed; 0 failed; 2689 filtered out`.
* Mutation: `private_bytes[64..].copy_from_slice(priv_be)` →
  `private_bytes[32..64].copy_from_slice(priv_be)` in
  `ossl_bn_gen_dsa_nonce_fixed_top_be32`. The committed test then failed:

  ```text
  assertion `left == right` failed: the typed KDF must equal the BIGNUM KDF byte for byte
  test result: FAILED. 0 passed; 1 failed; …
  ```

  The mutation was reverted and the same test passed
  (`1 passed; 0 failed`).
* Restoration: `git checkout -- src/ec/ecdsa_ossl.rs src/bn/rand.rs`;
  `git status --porcelain` is empty, `git diff --stat` is empty, and all five
  source files hash to the values in `raw/MANIFEST.json`
  (`src/bn/rand.rs 1e2c950b…`, `src/ec/ecdsa_ossl.rs ccf7adf8…`,
  `src/ec/p256.rs 9faed5c8…`, `src/ec/p256/fixed_base.rs 1bddbe26…`,
  `src/rand/rand_lib.rs 501043b6…`).

---

## E. Evidence-quality findings (non-blocking)

**E1. The committed "range check" test does not test the range check in use.**
`the_typed_nonce_range_check_matches_bn_ucmp` (`:3188-3244`) compares
`P256Scalar::admit_be_bytes` (which uses `ct_ge`) against `BN_ucmp`. The nonce
draw calls `be32_lt` (`src/bn/rand.rs:1145`), which that test never reaches. The
commit's sentence "the range check matches `BN_ucmp` on 0, 1, n−1, n, n+1 and
2^256−1" is therefore not established for the predicate the KDF/range draw
actually use. The predicate is correct (verified independently in §2), but the
claim's attribution is wrong. Minimal correction: either retarget that test at
`be32_lt` (it is private to `bn::rand`; the forced-candidate seam can drive it
through the production path, as this review did) or reword the claim to name
`admit_be_bytes`.

**E2. The residual MECH-06 attribution is an assertion.** As in §7: the committed
classification has no line information, and the MECH-06 `root_cause`/`repair`/
`control` text still describes `BN_bn2binpad`/`padded_bytes`, i.e. the code this
commit removes. Citing "the survivor is the candidate acceptance branch" should be
marked as inference; the mechanism text should be refreshed at the next evidence
commit (it is not source, so §22 says that does not invalidate the candidate).

**E3. No refusal test for the nonce admission.** `typed_nonce_admits` has no test
that forces a method-provided `mul`, a `field_inverse_mod_ord`, or an absent
`mont_data` and asserts the generic path. The code is a direct predicate read, but
item 6 rests on inspection rather than execution.

## I. §24 incident — LLVM allocation failure in the court

Per §24.1 a compile killed by memory exhaustion is an incident, even without a
cgroup OOM. Recorded here; the brief permits exactly one document, so the
separate `evidence/incidents/<date>-<n>/RECEIPT.md` required by §24.6 was **not**
created — that is a deviation from §24.6, stated plainly rather than omitted.

| field | value |
|---|---|
| date | 2026-11-29 |
| command | `bash docker/openssl-rs-court.sh exec cargo test --lib -- --test-threads=4 review_typednonce_probe` (temporary probe test, default `/work/target`, incremental on) |
| host `available` before | 21 GiB (`Mem: 45 23 20 …`; swap 45/45 used) |
| cap | 4 GiB cgroup, `RLIMIT_DATA` 4 GiB (court defaults), derived per §24.4 |
| observed failure | `rustc-LLVM ERROR: out of memory / Allocation failed`; `signal: 6, SIGABRT`; no cgroup OOM (`memory.events` `oom=2 oom_kill=2` before and after, unchanged from the committed `RECEIPT.md` record) |
| what was lost | one compile; no source or evidence loss |
| reduced unit that replaced it | same test with `-C debuginfo=0`, `CARGO_INCREMENTAL=0`, `CARGO_TARGET_DIR=/tmp/review-tn-target`; succeeded in 20.22 s, probe passed |
| subsequent runs | the reduced build was reused for the mutation experiment and the second full-suite run; no command was retried at the same or a larger size |

The cgroup's `memory.events` also shows `max 9774072` (reclaim hits at the 4 GiB
cap), consistent with a per-process/LLVM limit binding before the cgroup OOM
counter. This is the same class as incidents `2026-11-25-4` and `2026-11-27-1`.

## V. Venue notes

* **`target/debug` was removed by the court launcher.** `do_exec` deletes
  `/work/target/debug` when `target/flycheck0` exists or `target/debug` contains
  non-root-owned files (the host editor's `cargo check` debris). Between the
  focused-test runs and the probe build, that condition became true and
  `target/debug` — including the author's measured binary
  `openssl_rs-5db681622f212b68` (`sha256 9114cc5f…`) — was deleted. The committed
  evidence is unaffected (it records the hash, and the source hashes match the
  manifest), but a reviewer cannot re-run valgrind against the author's exact
  artifact; the §9 execution uses a rebuild from the identical source. This is an
  infrastructure observation, not a defect in the commit, and it is not
  `docker/`-scope conversion work.
* **OOM state of the court.** `docker inspect` reports `OOMKilled=true` for the
  25-hour-old `openssl-rs-court` container, but the cgroup counter
  (`oom=2 oom_kill=2`) is unchanged from the committed receipt and did not move
  during this review; the flag is historical, not this session's. Host
  `available` stayed at 20–21 GiB and `memory.current` peaked around 0.6 GiB in
  the court for the suite.

## What I could not determine

1. **The exact source line of the surviving MECH-06 context.** The committed and
   rebuilt binaries carry no `.debug_info`; the attribution to the acceptance
   branch is consistent (4 events for 4 sign attempts; the only tainted branch
   in that closure) but unwitnessed.
2. **Release-profile / shipped-DSO taint and constant-time behaviour.** `NOT_RUN`.
   The taint reduction is a debug test binary measurement; no release rebuild,
   no dudect/ctgrind on the DSO. No constant-time claim is made or implied.
3. **Allocation-failure differential.** `NOT_RUN` (the commit says so too).
4. **The precise trigger of the `target/debug` deletion.** The mechanism is the
   launcher's documented hygiene block; which host process wrote the debris in
   that window was not observed.
5. **The author's exact binary for re-execution.** Deleted (§V); the fresh run
   uses a rebuild with a different hash that reproduces the measured totals and
   the control signature but not the merged-signature count.
