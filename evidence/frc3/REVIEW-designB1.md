# Adversarial review — FRC-3 Design B1 (`c00be941`)

Independent review of commit `c00be941` ("FRC-3 Design B1: keep k^-1 typed from
inversion to use") on `staging`. The reviewer did **not** write the change and
does not rely on the commit message or `DESIGN-B1-RECEIPT.md` as evidence; every
claim below is either re-derived from the source at `c00be941`, re-measured in
the court, or explicitly marked `NOT_RUN` / `UNDETERMINED`.

| item | value |
|---|---|
| subject | `c00be941bb5cf4285904fda3f568f0aa00cc21c7` (`staging`, `origin/staging`) |
| changed source | `src/ec/ecdsa_ossl.rs` (+528/−25), `src/ec/p256/fixed_base.rs` (+156/−25) |
| changed evidence | `DESIGN-B1-RECEIPT.md`, `classification-designB1.json`, 3 raw XMLs |
| venue | `bash docker/openssl-rs-court.sh exec …`, existing court `openssl-rs-court` (`--memory=4g`, `memory.max=4294967296`) |
| cap decision | host `available` 22 GiB; `cap = min(4g, 22−8) = 4g` (floor 2g met). Reused the already-running, already-capped court per §24.4 (declared peak < half of available); no new court started; `CARGO_BUILD_JOBS=4`, `--test-threads=4`; `/proc/pressure/{memory,io}` = 0; no OOM event during this review |
| AGENTS.md applied | §0, §1, §5, §7, §15, §21, §22, §24 |

## Verdict summary

| # | question | verdict |
|---|---|---|
| 1 | stale typed `k⁻¹` across a redraw | **REFUTED (no defect)** — slot is per-attempt; every exit wipes |
| 2 | is "unreachable by construction" true | **CONFIRMED** (for every C-valid input); guard is defense-in-depth and load-bearing only if the precheck is removed |
| 3 | ABI equivalence | **CONFIRMED** for reachable behaviour; allocation-failure sub-question **UNDETERMINED** (injection `NOT_RUN`), and the receipt's D4 *direction* is contradicted by source |
| 4 | secret lifetime on every path | **CONFIRMED** (success / retry / error; unwind note) |
| 5 | re-run the gate; are the +2 tests non-vacuous | **CONFIRMED** — counts reproduced; both mutations fail the tests |
| 6 | evidence-package integrity | **REFUTED** — `frc_package.py --check` fails (package-root drift) **and** `raw/MANIFEST.json` is a stale honesty gap |
| 7 | timing / constant-time | **CONFIRMED** (no claim made); what remains unproven is stated |

**Bottom line:** no memory-safety or ownership defect was found; items 1 and 2 do
**not** yield a defect, so the commit may stand on safety grounds. It must not be
presented as evidence-complete: item 6 is a real package-check failure the
receipt does not disclose, and item 3's D4 statement is not supported. Those are
evidence/honesty defects, not soundness defects.

---

## Gate re-run (independent)

All in the court, one command at a time; `OPENSSL_RS_SUBAGENT=1`,
`OPENSSL_RS_COURT_MEM=4g`, `OPENSSL_RS_COURT_MEMSWAP=4g`, `CARGO_BUILD_JOBS=4`.

| command | result |
|---|---|
| `cargo fmt --all -- --check` | exit 0, no output |
| `cargo clippy --all-targets -- -D warnings` | exit 0, `Finished dev profile … in 19.22s` |
| `cargo test --lib -- --test-threads=4` | **2618 passed; 0 failed; 56 ignored; 0 measured; 0 filtered out; finished in 131.11s** |
| `cargo test --lib -- --test-threads=4 ecdsa_ossl::tests::the_typed_inverse_hand_off_matches_the_bignum_path ecdsa_ossl::tests::a_non_adopted_private_scalar_falls_back_to_the_generic_sequence` | **2 passed; 0 failed; 0 ignored; 2672 filtered out** |

This matches the receipt's claim (2616 + 2 = 2618; 56 ignored). The diff adds
exactly two `#[test]` items and changes no `#[ignore]` attribute:

```
$ git show c00be941 -- src/ | grep -E '^[+-]\s*#\[(test|ignore)' | sort | uniq -c
      2 +    #[test]
```

The rebuilt debug test binary is byte-identical to the receipt/classification
subject, which independently binds the source to the measurements:

```
$ sha256sum target/debug/deps/openssl_rs-5db681622f212b68
7f337b00f48668bcc2d02298a2e3adc158ed3a1f8a5d8340582d39d0bcc7f76b
```

The committed XMLs also re-classify consistently (dump only, nothing written):

```
$ python3 evidence/frc3/tools/frc3_classify.py --summary \
    --sign t12_sign-designB1.xml --control t12_control-designB1.xml --ex t12_ex-designB1.xml \
    --subject-sha 7f337b00f48668bcc2d02298a2e3adc158ed3a1f8a5d8340582d39d0bcc7f76b
contexts=92 merged=92 mismatches=0
MECH-01 ctx=14 errs={'sign':83,'control':83,'ex':17}
MECH-02 ctx=23 errs={'sign':42,'control':42,'ex':0}
MECH-05 ctx=12 errs={'sign':26,'control':26,'ex':13}
MECH-10 ctx=16 errs={'sign':18,'control':18,'ex':13}
```

(The receipt's per-mechanism figures reproduce. I did **not** re-run valgrind;
the taint *measurement* itself is `NOT_RUN`, only the classification is
independently reproduced.)

---

## Item 1 — stale typed `k⁻¹` across a redraw: REFUTED (no defect)

### Lifetime trace

* The typed slot is declared **inside** the sign retry loop:
  `src/ec/ecdsa_ossl.rs:769` — `let mut typed_kinv: Option<P256Scalar> = None;`
  inside `loop {` opened at `:762`. A Rust `let` binding in a loop body is
  dropped at the end of each iteration and re-initialised `None` on the next, so
  a redraw cannot observe the previous attempt's inverse.
* The only writer is the internal setup call at `:774-788`, which passes
  `&raw mut typed_kinv`. `ecdsa_sign_setup` writes it **once**, after *both* of
  its own loops (`k == 0` inner loop `:443-477`, `r == 0` outer loop `:441-500`),
  in the typed hand-off block `:523-541`:
  ```rust
  *typed_kinv = Some(inverse);   // assignment drops (wipes) any previous value
  r = ptr::null_mut();
  BN_clear_free(k); k = ptr::null_mut();
  ret = 1;
  return setup_err(...);         // typed path has no post-assignment failure
  ```
  Because the inverse is written only after the final `k` and `r` are chosen, the
  inverse is always paired with the `r` stored in the same call (`*rp = r` at
  `:529`).
* Every exit drops the slot:
  * success → `break` at `:931` ends the loop scope, slot dropped;
  * `s == 0` retry → end of loop body, slot dropped before the next iteration;
  * `MAX_ECDSA_SIGN_RETRIES` / caller-supplied refusal → `return` at `:919` /
    `:926`, slot dropped;
  * setup failure → `return` at `:792`, slot dropped;
  * `None`-from-typed guard → `return` at `:866`, slot dropped.
* `P256Scalar` has no `Copy`/`Clone` and its only field is `SecretLimbs4`, whose
  `Drop` calls the volatile `cleanse` (`src/ec/p256.rs:220-247`). So each drop is
  a wipe.

### Why a redraw cannot reuse a stale inverse

For a fixed `(eckey, group, priv_key)`, the typed-vs-generic decision is
deterministic: `adopts_scalar(priv_key)` is constant, `admits(group)` and the
method/`mont_data` checks are constant, and the fresh `k` from
`ossl_bn_priv_rand_range_fixed_top` is always non-negative and ≤ 4 limbs
(`k < order`, `k != 0`). So every retry takes the **same** arm, and even a
hypothetical mixed arm would be safe because the slot is re-created `None` each
iteration. A redraw therefore always gets a fresh `k`, a fresh `r`, and (when the
typed arm is taken) a freshly overwritten typed inverse from the same call.

**Verdict: REFUTED.** No stale-`k⁻¹` defect exists. There is no clearing
statement to point at because the scoping *is* the clearing; that is stronger
than a manual clear.

Residual test gap (not a defect): no test drives `ossl_ecdsa_simple_sign_sig`
through a forced `s == 0` / `r == 0` redraw and inspects the probe, so the
per-attempt lifetime is correct by construction but not regression-tested.
A forced-redraw test would make this property durable.

---

## Item 2 — "unreachable by construction": CONFIRMED

The claim is that a `None` from `try_sign_scalar_with_typed_inverse` while
`typed_kinv.is_some()` cannot happen, so the `ckinv.is_null()` guard at `:864`
is a soundness guard rather than a behaviour change.

The typed entry (`src/ec/p256/fixed_base.rs:946-976`) returns `None` only if:
`s_out`/`r`/`d`/`m` is null, `!admits(group)`, `(*group).mont_data.is_null()`, or
`import_scalar` refuses `r`, `d`, or `m`.

* The slot can be `Some` only when the setup took the typed hand-off, which
  required `adopts_scalar(priv_key)` (i.e. `neg == 0 && d.len() <= 4`),
  `admits(group)`, no method `field_inverse_mod_ord` override, non-null
  `mont_data`, and successful `import_scalar(k)`.
* `adopts_scalar` (`:755-763`) uses exactly `import_scalar`'s shape predicate
  (`:836-846`: `neg == 0`, `d.as_slice().len() <= LIMBS`), so `import_scalar(d)`
  cannot later refuse an `adoptable` `d`.
* `r` is `BN_nnmod(x(R), order)` (`:492`) and `m` is `BN_nnmod(dgst, order)`
  (`:757`): both non-negative with ≤ 4 limbs, so `import_scalar` accepts them.
* `s_out = (*ret).s` was allocated and checked non-null at `:694-700`; `group`,
  `mont_data`, `admits` are unchanged between setup and use in the same call.

Enumerated cases:

| input | arm taken | guard reached? |
|---|---|---|
| `d` 5 limbs | generic (setup precheck false) | no |
| negative `d` | generic (`adopts_scalar` false) | no |
| `d ≥ n`, 4 limbs | typed (`import_scalar` reduces mod n) | no — see item 3 edge |
| `d` with an internal zero limb | typed (zeros are copied) | no |
| `d` normalised with a high zero limb but len 5 | generic | no |
| method `field_inverse_mod_ord` override | generic (`typed_order_inverse` None) | no |
| `mont_data` absent | generic inverse fails at 238 (same as parent) | no |
| `k` shape adopter rejects | generic (`typed_order_inverse` None) | no |

**Verdict: CONFIRMED** for every C-valid input through the public API and the
method tables.

The guard was empirically shown to be load-bearing when the precheck is removed:
mutation 2 below makes `adoptable = true` and the test fails at
`the pre-change path must still sign` (the 362 guard fires instead of the NULL
`ckinv` being dereferenced by the generic Montgomery sequence). That is exactly
the hazard the commit names. It is not reachable while the precheck is present.

---

## Item 3 — ABI equivalence: CONFIRMED (with two corrections)

Call chains re-derived at `c00be941`:

| entry point | path | `typed_kinv` |
|---|---|---|
| `ECDSA_sign_setup` | key-method `sign_setup` → `ossl_ecdsa_simple_sign_setup` (`:606`) → `ecdsa_sign_setup(..., ptr::null_mut())` | NULL |
| `ECDSA_do_sign` / `ECDSA_do_sign_ex` (NULL kinv/r) | `sign_sig` → `ossl_ecdsa_simple_sign_sig` → internal setup `&raw mut typed_kinv` | typed |
| `ECDSA_do_sign_ex` (non-NULL kinv/r, "ex") | `in_kinv != NULL` branch `:797-804`, `typed_kinv` stays `None` | NULL |
| `ECDSA_sign` / `ECDSA_sign_ex` | `ossl_ecdsa_sign` → `ECDSA_do_sign_ex` → `sign_sig` | as above |
| `ossl_ecdsa_sign_sig` | pure dispatch (`:132-156`), unchanged | — |
| deterministic | `ossl_ecdsa_deterministic_sign` → `ecdsa_sign_setup(..., NULL)` (`:288-302`) then `ECDSA_do_sign_ex(kinv, r)` | NULL |

* **`kinvp` filling**: the ABI path is byte-for-byte the parent path — the typed
  condition `!typed_kinv.is_null()` is false, so `ossl_ec_group_do_inverse_ord`
  runs (`:544`) and `*kinvp = k` (`:555`). Verified by the live-population part
  of the new test (`ECDSA_sign_setup` leaves `typed_kinv` unadvanced, `kinv_abi`
  non-NULL, signature formula-equal and verifying).
* **No caller can observe the typed detour**: the typed inverse is consumed only
  as `&P256Scalar` inside `ossl_ecdsa_simple_sign_sig`; the value written to
  `(*ret).r`/`(*ret).s` is the same BIGNUM output. `try_sign_scalar`'s
  BIGNUM-entry behaviour is unchanged (the diffusion into `sign_adopted` keeps
  the same sequence and the same `record_sign`/`Some(0)` semantics), verified by
  reading both the parent function (`git show c00be941^:…`) and the new one.
* **Error order/codes**: `341`, `362`, `366`, `375`, `385`, `390` unchanged; the
  typed entry's only failure is still `362` (`:844-853`, `:864-866`). For an
  admitted P-256 group the typed path cannot turn a parent `238` into a
  success (see below), and the caller-supplied arm is the unchanged generic
  sequence (the `ex` taint run is unchanged at 31/44).
* **Signature value**: the fixed-population test compares the typed inverse to
  `ossl_ec_group_do_inverse_ord` on the same `k` (1, 2, 4 limbs and `≥ n`) and
  compares both signing entries and the defining formula, then verifies against
  `Q = d·G`. I re-ran it (passes).

### Correction 1 — the D4 "widening" is not supported

The receipt/commit say the parent could fail at `238` (inverse write-back) under
OOM and B1 now succeeds. Source says otherwise:

* `ecdsa_sign_setup` pre-grows `k`, `r`, `x` with `BN_set_bit(_, order_bits)`
  (`:434-436`). For P-256 `order_bits = 256`, which is limb index 4, so
  `k`'s `Vec<Limb>` capacity is 5 limbs.
* The parent inverse writes into `k` via `try_inverse_order` → `store_coordinate`
  (`src/ec/smpl.rs:2643`), whose only allocation path is
  `reserve_cleansed` when `capacity < src.len()`. Here `src.len() = 4`
  (`Canonical4`) and capacity is 5, so it **cannot allocate**, and `238` is not
  an OOM coordinate on the P-256 admitted path.
* The only allocation on either path is the final `declassify_coordinate(s)`
  (empty `s` on the first attempt), which both paths share.

So the correct statement is: the allocation-failure coordinate *appears
unchanged* (both at `362`), and the receipt's claimed widening direction is
wrong. Allocation-failure injection is `NOT_RUN`, so exact equivalence is
`UNDETERMINED`; but the receipt records a compatibility delta that the code does
not exhibit. This is an evidence-accuracy defect, not a safety defect.

### Correction 2 — unrecorded `d ≥ n` value edge (UNDETERMINED)

`adopts_scalar` checks only *shape*, not range, and `import_scalar` reduces `d`
modulo `n` (`from_canonical_reduced`). The parent's generic arm passes `d`
unreduced to `BN_mod_mul_montgomery` (`src/bn/mont.rs:888-948`), whose
fixed-pattern branch is documented for operands below the modulus. For a
four-limb non-canonical private scalar `d ≥ n` the two arms may therefore differ
(B1 reduces; the parent does not), although both should be congruent mod `n` and
`EC_KEY_check_key` would reject such a key. No test covers this and the receipt
does not record it. Marked **UNDETERMINED**; low severity (invalid-key input
only). If strict equivalence for every C-valid `BIGNUM` is required, add a
`d < n` check to the precheck (which would also keep such a key on the parent
path) or add a fixed `d ≥ n` case to the test.

**Verdict:** CONFIRMED for reachable, valid-key behaviour; allocation-failure
coordinate `UNDETERMINED` and two receipt corrections recorded.

---

## Item 4 — secret lifetime on every path: CONFIRMED

| path | `k` | `k⁻¹` |
|---|---|---|
| success (typed) | `BN_clear_free(k)` + null inside setup (`:534-535`); `setup_err` does not re-free (ret==1) | `P256Scalar` dropped at loop `break`; `SecretLimbs4::drop` wipes |
| `s == 0` retry | previous `k` already wiped in setup; fresh `k` drawn; new inverse overwrites the dropped slot | previous slot dropped/wiped at end of iteration before the next setup |
| `r == 0` redraw | inside setup, `k` reused only until the final draw; no typed value exists yet | not yet produced |
| error return | setup `setup_err` `BN_clear_free(k)` (`:584-587`); sign `sign_sig_err` `BN_clear_free(m)`/`BN_clear_free(kinv)` (`:962-964`) | slot dropped on every `return`; `m`, `ctx`, `ret` released by `sign_sig_err` |
| caller-supplied arm | not generated | `typed_kinv` is `None`; caller's `kinv` is not freed by this function (parent behaviour) |
| unwind | `Drop` wipes; but `ossl_ecdsa_simple_sign_sig` is `extern "C"`, so a panic aborts rather than unwinding across the FFI boundary (unchanged from parent) | same |

No path copies a typed scalar into non-wiping storage: `P256Scalar` is neither
`Copy` nor `Clone`, `Canonical4` has a wiping `Drop`, and the typed inverse is
only borrowed (`&P256Scalar`) into `sign_adopted`. `invert`/`sign_adopted`
temporaries (`squared`, `product`, `t`, `u`, `out`, `canonical`) all wipe.

**Verdict: CONFIRMED.**

---

## Item 5 — gate and non-vacuity: CONFIRMED

Counts are in the gate table above: **2618 / 0 / 56**, plus **2 / 0** for the
named pair. Both new tests are present, non-ignored, and pass.

I verified non-vacuity by applying each mutation, running the test, and
restoring (`git checkout --`), then confirming the tracked tree is clean
(`git --no-optional-locks status --porcelain` empty; a subsequent rebuild re-runs
both tests green):

| # | mutation | observed failure |
|---|---|---|
| 1 | `Some(import_scalar(x)?.invert())` → `Some(import_scalar(x)?)` in `typed_order_inverse` | `the_typed_inverse_hand_off_matches_the_bignum_path` FAILED at `case 1: the typed inverse must equal the pre-change inverse` (`left: -1 right: 0`) |
| 2 | `… && adopts_scalar(priv_key)` → `… && true` in `ecdsa_sign_setup` | `a_non_adopted_private_scalar_falls_back_to_the_generic_sequence` FAILED at `the pre-change path must still sign` (the typed entry refuses `d`, the 362 guard fires, `ECDSA_do_sign` returns NULL) |

Both mutations are detected, at the assertion that names the property. Note that
mutation 2 also demonstrates the `ckinv.is_null()` guard converting what would
be a NULL dereference into a `362` error — the guard is exercised, not dead code,
but only when the precheck is wrong.

**Verdict: CONFIRMED.**

---

## Item 6 — evidence package integrity: REFUTED (package check fails)

Two distinct inventories are involved; both are stale, at different levels.

### 6.1 The package check does not pass

```
$ python3 forensics/tools/frc_package.py --check
[FRC_PACKAGE_DRIFT] the package no longer matches the evidence:
  evidence/frc3/CLASSIFICATION.md (added), evidence/frc3/DESIGN-B1-RECEIPT.md (added),
  evidence/frc3/MECH01-DESIGN.md (added), evidence/frc3/RECEIPT.md (changed),
  evidence/frc3/REVIEW-mech03.md (added), evidence/frc3/classification-designB1.json (added),
  evidence/frc3/classification-post-mech03-release.json (added),
  evidence/frc3/classification-post-mech03.json (added) …
exit=1
```

This is a **package-root failure**: `evidence/frc/PACKAGE.json` (the
content-addressed root over `evidence/frc*`) was not regenerated. It was written
at 06:23, before the post-MECH-03 outputs (07:23) and this commit (08:38). At the
parent commit 13 `evidence/frc3` files were already unlisted; this commit adds
**5 more**: `DESIGN-B1-RECEIPT.md`, `classification-designB1.json`, and the three
`-designB1` XMLs. The drift is therefore not created solely here, but this
commit increases it and the receipt does not disclose it.

### 6.2 `raw/MANIFEST.json` is an honesty gap, not just "unextended"

`evidence/frc3/raw/MANIFEST.json` is not read by any checker (only bound as one
file by `PACKAGE.json`), so it is not a gate. But it is now factually wrong in
two ways:

* its `files[]` omits the three `-designB1` XMLs (and the six post-MECH-03 XMLs);
* its `subject.sha256` is `96ed8327…` — the **parent** binary — while the
  reviewed subject is `7f337b00…`. Under §22 (two identities, never conflated),
  a reader taking the raw manifest as the identity would bind the wrong binary.

The classification JSON does record the correct identity and matching input
hashes (`7f337b00…`; `06facd01…`, `47765399…`, `9bc09daa…`, all re-hashed here
and equal), so the data is not lost — but the raw manifest is a stale, unlisted
inventory and the package root does not bind the new files.

**Verdict: REFUTED.** Package check fails; classify it as *both* a package-root
failure (`PACKAGE.json` drift) and an honesty gap (`MANIFEST.json` unlisted +
wrong subject). Not fixed here, per instructions. It should be corrected before
any FRC-7/seal reliance on this evidence, and the receipt's §8 should have said
the package root was not regenerated.

---

## Item 7 — timing: CONFIRMED (no claim), residuals unproven

The commit and receipt make **no** constant-time claim, and I make none.

Inspected (source only):

* `P256Scalar::invert` (`src/ec/p256.rs:1441-1456`) uses the compile-time public
  exponent `ORDER_MINUS_2`, a fixed 256-iteration square-and-multiply schedule,
  and the Mont kernel's fixed-pattern `sqr`/`mul`; the branch is on a public bit.
* `sign_adopted` (`fixed_base.rs:988-1014`) is a fixed sequence
  (`r·d`, `+m`, `·kinv`, one declassification).
* `declassify_coordinate` → `store_coordinate` writes a fixed four-limb
  `Canonical4` with `normalise_branchless`, so the output length arithmetic is
  width-fixed (the declassified length itself is observer-visible output).
* `import_scalar` (`:836-858`) still has the documented residual:
  `src.get(i)` / `constant_time_lt_s(i, n)` presence test is a function of the
  secret operand's **normalised length**, and `adopts_scalar` adds one more
  length predicate on `d` (`value.d.len() <= LIMBS`) whose outcome selects the
  typed-vs-generic path.

Remains unproven:

* constant-time behaviour after optimisation (no dudect, no generated-code
  review) for `invert`, `sign_adopted`, or the typed-vs-generic dispatch;
* whether `adopts_scalar`'s extra `d`-length branch is folded or remains a
  secret-length-dependent control-flow difference (the parent already branched
  on `d`'s length inside `import_scalar`, so this is not a new *class* of
  observation, but it is a new *site*);
* `import_scalar`'s `slice::get` residual on `r`, `d`, `m` (and it remains on `r`
  and `m` in the typed entry);
* all allocator/runtime-driven timing (`BN_clear_free`, `reserve_cleansed`).

**Verdict: CONFIRMED** as "no claim made"; a constant-time claim would be
unsupported on this evidence.

---

## Defects, ordered by consequence

1. **Evidence package is not verifiable as committed (medium; not memory
   safety).** `frc_package.py --check` fails with `FRC_PACKAGE_DRIFT`; the five
   files this commit adds under `evidence/frc3` are unlisted. The receipt
   discloses only the raw-manifest omission, not the package-root failure.
   Required before FRC-7/seal reliance: regenerate `evidence/frc/PACKAGE.json`
   and either extend `raw/MANIFEST.json` or replace it with a correct subject
   and file list.
2. **`raw/MANIFEST.json` names the wrong subject binary (medium; evidence
   identity, §22).** `subject.sha256 = 96ed8327…` (parent) vs the reviewed
   `7f337b00…`; the files list omits all new XMLs. This is an honesty gap: files
   present but unlisted, and a stale identity.
3. **Receipt D4 is unsupported / direction likely wrong (low; evidence
   accuracy).** The parent's inverse write-back targets a `k` pre-grown to 5
   limbs, so `store_coordinate` cannot allocate there; the only shared
   allocation is the final declassification. The claimed `238`→success widening
   is not demonstrated. Allocation-failure injection remains `NOT_RUN`.
4. **Unrecorded `d ≥ n` value edge (low; compatibility scope, invalid-key
   only).** Typed path reduces `d` mod `n`; the parent's Montgomery arm consumes
   it unreduced. `UNDETERMINED`; add a `d < n` precheck or a fixed test if exact
   equivalence for every C-valid `BIGNUM` is required.
5. **Test-coverage gap for the redraw lifetime (informational).** No test forces
   an `s == 0` / `r == 0` redraw through `ossl_ecdsa_simple_sign_sig` and
   inspects the probe; the per-attempt lifetime is correct by construction but
   not regression-tested.

No STOP-class defect (confirmed UB, ABI regression, weakened detector, new
hidden obligation, or unsafe safe-API) was found.

## What I could not determine

* Allocation-failure behaviour of either path (`NOT_RUN`): no injection harness
  was run. Static analysis indicates the coordinate is unchanged, contradicting
  the receipt's D4 direction, but this is not an empirical result.
* Exact signature-value equivalence for a non-canonical `d ≥ n` (four limbs), and
  whether the parent's Montgomery arm is correct or merely congruent for it.
* The taint numbers themselves: I reproduced the **binary** (`7f337b00…`) and the
  **classification** (92 contexts, 0 symbol mismatches, per-mechanism counts
  match), but did not re-run valgrind/ctgrind. The measurement is `NOT_RUN`; the
  classification is independently reproduced.
* Constant-time behaviour under optimisation (no dudect / codegen review), as
  stated in item 7.
* Anything about the shipped `libcrypto.so.3`; the subject here is the debug test
  binary only.

## Commands of record

All from `/home/user/openssl-rs`, with `OPENSSL_RS_SUBAGENT=1`; heavy commands in
`bash docker/openssl-rs-court.sh exec …` with
`OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g CARGO_BUILD_JOBS=4`.

```
free -g
docker inspect openssl-rs-court --format '{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.State.Status}}'
cat /proc/pressure/memory ; cat /proc/pressure/io
git --no-pager show --stat c00be941
git --no-pager show c00be941 -- src/ec/ecdsa_ossl.rs src/ec/p256/fixed_base.rs
git --no-pager show c00be941^:src/ec/p256/fixed_base.rs   # parent try_sign_scalar
grep -n … (call sites, drop impls, import_scalar, admits, inverse, mont)
bash docker/openssl-rs-court.sh exec cargo fmt --all -- --check
bash docker/openssl-rs-court.sh exec cargo clippy --all-targets -- -D warnings
bash docker/openssl-rs-court.sh exec cargo test --lib -- --test-threads=4
bash docker/openssl-rs-court.sh exec cargo test --lib -- --test-threads=4 \
  ecdsa_ossl::tests::the_typed_inverse_hand_off_matches_the_bignum_path \
  ecdsa_ossl::tests::a_non_adopted_private_scalar_falls_back_to_the_generic_sequence
sha256sum target/debug/deps/openssl_rs-5db681622f212b68 evidence/frc3/raw/*-designB1.xml evidence/frc3/classification-designB1.json
python3 evidence/frc3/tools/frc3_classify.py --summary --sign … --control … --ex … --subject-sha 7f337b00…
python3 forensics/tools/frc_package.py --check
# temporary mutations 1 and 2, each reverted with `git checkout -- <file>` and
# verified by `git --no-optional-locks status --porcelain` (empty), then rebuilt
```

The review added only this document; no tracked source was modified (verified
clean after each temporary mutation).
