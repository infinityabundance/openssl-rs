# RSA ctgrind with blinding enabled

> **2026-12-05 — width-slice invariant NOT enforceable here (finding, not a fix).**
> The proposed caller-side `&d[..width]` repair cannot be applied to the non-CRT
> unblinding operands. `store`/`store_consttime` leave them normalised
> (`d.len()` is the secret-derived `top`), so `&d[..width]` is out of bounds and
> the spare capacity is not proven zero-initialised. Zero-above-`top` is
> guaranteed only for fixed-width storage (`store_consttime_fixed` /
> `grow_cleansed` / `zero_extend_storage`). The smallest sound design is to make
> the producers width-defined. Details:
> `forensics/ct-rsa-blinding/WIDTH-SLICE-FINDING-2026-12-05.md`. The
> `fixed_mont_mul` CARRIER and six `memmove` contexts remain.

Measurement of the three recorded RSA constant-time cases with OpenSSL's
built-in RSA blinding **on**, against the same candidate DSO, fixture and driver
as the recorded blinding-off result.

This is a **ctgrind (valgrind/memcheck) context count**, not a statistical timing
result. It records taint-context cardinality only.

## Identity

- Candidate DSO: `artifacts/phase2/install/lib/libcrypto.so.3`
  sha256 `0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d`
- Fixture: `courts/phase18/timing/fixtures/rsa2048.der`
  sha256 `e21dc60477d01d7524cbeb840f15f6d03abf043adebff811d0ad2a9d8fa4e4f1`
- Key: RSA-2048 (DER `RSAPrivateKey`; modulus 2048 bits, primes p,q 1024 bits,
  `top` limb counts p=q=dmp1=dmq1=iqmp=16, d=32).
- Instrument: valgrind 3.19.0, `--tool=memcheck --error-exitcode=99
  --leak-check=no --error-limit=no --num-callers=8`.
- Driver: `courts/phase18/timing/ct_rsa.c`, compiled with
  `cc -D_GNU_SOURCE -O1 -g -Wno-deprecated-declarations`, linked against the
  candidate `libcrypto.so.3` with an rpath to it.
- Blinding implementation: the **built-in `BN_BLINDING`** transcribed in
  `src/bn/blinding.rs`, reached from `rsa_get_blinding` /
  `rsa_blinding_convert` / `rsa_blinding_invert` in `src/rsa/ossl.rs`. No custom
  blinding method.
- Court: `openssl-rs-court-58-tools` (valgrind 3.19.0). Host `available` = 24 GiB
  at start; cgroup cap `4294967296` B (4 GiB); cgroup `memory.peak`
  `145084416` B; `memory.events` oom=0, oom_kill=0; `OOMKilled=false`.

## What changed in the harness

Blinding support did **not** exist. `ct_rsa.c` unconditionally called
`RSA_blinding_off`. The minimal change: `run_crt` and `run_noncrt` take a
`blind` flag; when set, the `RSA_blinding_off` call is skipped (OpenSSL's
default for a private operation is blinding on). Three mode names were added:
`crt_blind`, `crt_exp_blind`, `crt_dec_blind`, plus `noncrt_blind`. Every
existing mode passes `blind = 0` and is behaviourally unchanged. The gate
(`forensics/tools/ct_release_gate.py`) was **not** modified: no witness, no
acceptance data, no hard-coded unblinded assumption changed.

## Results (same DSO, fixture, binary)

| case | blinding off | contexts | blinding on | contexts | delta |
|---|---|---|---|---|---|
| CRT sign (`RSA_private_encrypt`) | `crt` | **4** | `crt_blind` | **5** | **+1** |
| CRT decrypt (`RSA_private_decrypt`) | `crt_dec` | **1** | `crt_dec_blind` | **2** | **+1** |
| exponent-only, CRT (`d,dmp1,dmq1`) | `crt_exp` | **4** | `crt_exp_blind` | **5** | **+1** |
| (extra) non-CRT, `n,e,d` only | `noncrt` | 9 | `noncrt_blind` | 23 | +14 |

The blinding-off column reproduces the recorded **4 / 1 / 4**, so the comparison
is same-identity. All six runs returned `returned=1` and produced the identical
`ctrsa.out=e6333307e55a0325`, i.e. blinding preserved the value. Raw logs are in
`raw/<mode>.log` and driver stdout in `raw/<mode>.stdout`.

## The context added by blinding (all three requested cases)

Every requested case gains exactly one context, and it is the same shape:

```
Conditional jump or move depends on uninitialised value(s)
   at 0x4D6C006: BN_mod_mul_montgomery (libcrypto.so.3)
   by 0x4C90402: openssl_rs::rsa::ossl::rsa_ossl_private_encrypt (libcrypto.so.3)
   by 0x109C92: run_crt (ct_rsa.c:189)
   by 0x10A07E: main (ct_rsa.c:315)
```

For `crt_dec` the caller is `rsa_ossl_private_decrypt`. The offset is identical
in all three (`+0x4D6C006`).

### Classification from the source

- Call site: `rsa_blinding_invert` (`src/rsa/ossl.rs:597-601`) →
  `BN_BLINDING_invert_ex` (`src/bn/blinding.rs:500`), Montgomery arm
  (`src/bn/blinding.rs:520-523`) → `BN_mod_mul_montgomery`
  (`src/bn/mont.rs:1210`). This path runs only when blinding is active:
  `rsa_blinding_invert` is guarded by `blinding != null`
  (`src/rsa/ossl.rs:1208`, `:2325`), and `RSA_blinding_off` makes the getter
  return null.
- What the branch observes: the final `store(...)` in
  `BN_mod_mul_montgomery` (`src/bn/mont.rs:1269`) calls `store`
  (`src/bn/bignum.rs:751-752`), which calls `limbs::normalise`
  (`src/bn/limbs.rs:41-44`): `while v.last() == Some(&0) { v.pop(); }`. The loop
  trip count is the number of leading zero limbs of the Montgomery product.
- Is the dependent value secret? The product is `(blinded_result * Ai) mod n`.
  `blinded_result` is the modexp output, tainted here from `d,dmp1,dmq1` (and, in
  `crt`/`crt_dec`, from `p,q`). So the branch condition is a function of a
  **secret-derived value** in the ctgrind model.
- Does the authority also branch there? Per the crate's own authority
  transcription note (`src/bn/blinding.rs:486-493`), upstream
  `BN_BLINDING_invert_ex`'s Montgomery arm uses `bn_mul_mont_fixed_top` plus a
  fix-up and a closing **`bn_correct_top_consttime`** — i.e. branchless
  normalisation. The crate substitutes `BN_mod_mul_montgomery`, "which
  normalises the top itself", and that normalisation is variable-time. So at
  this exact operation the authority does **not** branch; the crate does.

**Finding (STOP-and-report), not an authorisation.** This is a new
secret-dependent branch introduced relative to the authority's own constant-time
treatment of the unblinding multiply, and it is unreachable unless blinding is
on. It is **not** labelled authorised, and no witness or acceptance record was
added. A fix would use the fixed-top + constant-time-normalise shape that
`src/bn/blinding.rs` already documents, followed by a separately reviewed rebind.

Caveat, stated rather than hidden: the pre-unblinding operand is randomised by
the per-operation blinding factor `r`, so its limb pattern is not a direct
function of the long-term key or message. Whether that randomisation makes the
branch unexploitable is **not** established here; a context count cannot decide
it, and this note does not claim it.

### Non-CRT case (extra, not one of the recorded three)

`noncrt` gains 14 contexts (9 → 23). Several are further
`BN_mod_mul_montgomery` offsets plus `malloc`/`memmove`/`RawVecInner::finish_grow`
frames. Only the shared `BN_mod_mul_montgomery` unblinding context has been
classified; the remainder are **PARTIAL / unclassified** and are recorded, not
asserted safe.

## Call paths

- CRT sign: `RSA_private_encrypt` → `rsa_ossl_private_encrypt`
  (`src/rsa/ossl.rs:1046`) → `rsa_blinding_convert` → `rsa_ossl_mod_exp`
  (`BN_mod_exp_mont_consttime`) → `rsa_blinding_invert` → `BN_bn2binpad`.
- CRT decrypt: `RSA_private_decrypt` → `rsa_ossl_private_decrypt`
  (`src/rsa/ossl.rs:2156`) → same blinding pair → `rsa_ossl_mod_exp` →
  `BN_bn2binpad`.
- Exponent-only (`crt_exp`): the CRT sign path with only `d,dmp1,dmq1` tainted.

## What this does and does not establish

- **Establishes**: with identical DSO/fixture/binary, enabling built-in blinding
  adds exactly one ctgrind context to each recorded case (4/1/4 → 5/2/5); that
  context is the blinding-inversion Montgomery multiply's variable-time
  normalisation, absent without blinding; and the values are unchanged.
- **Does not establish**: a statistical timing result (that needs dudect, not
  memcheck); exploitability; other key sizes; other builds or digests; the
  authority's own binary behaviour (the authority comparison is the crate's
  transcription note, not an authority run); or a full classification of the 14
  additional non-CRT contexts.
- Blinding changes the scalar path (adds convert/invert and RNG traffic), so
  blind-off vs blind-on is **not** a regression comparison; only the off column's
  agreement with 4/1/4 is a same-identity check.

## Reproduction

Inside `openssl-rs-court-58-tools` (`sh docker/openssl-rs-court.sh exec ...`):

```
cc -D_GNU_SOURCE -O1 -g -Wno-deprecated-declarations \
   -I/work/artifacts/phase2/install/include \
   /work/courts/phase18/timing/ct_rsa.c \
   -L/work/artifacts/phase2/install/lib -Wl,-rpath,/work/artifacts/phase2/install/lib \
   -l:libcrypto.so.3 -ldl -o /work/forensics/ct-rsa-blinding/raw/ct_rsa
LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib \
valgrind --tool=memcheck --error-exitcode=99 --leak-check=no --error-limit=no \
   --num-callers=8 --log-file=raw/<mode>.log \
   raw/ct_rsa <mode> /work/courts/phase18/timing/fixtures/rsa2048.der
```

Modes: `crt`, `crt_dec`, `crt_exp`, `noncrt` (off); `crt_blind`,
`crt_dec_blind`, `crt_exp_blind`, `noncrt_blind` (on).

## Fixed state (2026-12-04)

**Status: FIXED at `staging` HEAD `416ccd04c` plus this change.** The
variable-time normalisation found above is gone from the unblinding multiply.
The numbers below are a **ctgrind context count**, still not a statistical
timing result.

### Identity

- Pre-fix distribution DSO (the negative-control artefact above):
  `0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d`.
- Post-fix distribution DSO (rebuilt from the changed tree, same shell, version
  script and `[profile.release]`):
  `e52f6893f3043d58ef929db301f7a7353fb441270e1d09c6194722933bd652e3`.
- Same driver `ct_rsa.c`, same fixture `rsa2048.der`, same valgrind
  (`--tool=memcheck --error-exitcode=99 --leak-check=no --error-limit=no
  --num-callers=8`).

### Before / after

| case | mode | pre-fix contexts | post-fix contexts | target |
|---|---|---|---|---|
| CRT sign (`RSA_private_encrypt`) | `crt_blind` | **5** | **4** | 4 |
| CRT decrypt (`RSA_private_decrypt`) | `crt_dec_blind` | **2** | **1** | 1 |
| exponent-only, CRT | `crt_exp_blind` | **5** | **4** | 4 |
| blinding off (control) | `crt` / `crt_dec` / `crt_exp` | 4 / 1 / 4 | 4 / 1 / 4 | unchanged |

Top frames make the attribution explicit. Pre-fix `crt_blind` was 3
`BN_bn2binpad` + 1 `BN_mod_mul_montgomery` + 1 `rsa_ossl_mod_exp`; post-fix it is
3 `BN_bn2binpad` + 1 `rsa_ossl_mod_exp`, i.e. exactly the blinding-off baseline.
The `BN_mod_mul_montgomery` context is removed, not reclassified. All six modes
returned `returned=1` and produced the unchanged `ctrsa.out=e6333307e55a0325`.

### Mechanism

`src/bn/mont.rs` adds `bn_mod_mul_montgomery_fixed_top` (reusing the existing
`fixed_mont_mul` / `mod_mul_montgomery_fixed_width` fixed-top multiply and its
`SecretBuf` scratch) and `BN_BLINDING_invert_ex`'s Montgomery arm calls it. The
product is stored through `store_consttime_fixed`, so the result keeps the
modulus' public limb count and no limb value reaches a control-flow decision.

Recorded, not hidden: a literal `bn_correct_top_consttime`-shaped branchless
**trim** (via `limbs::normalise_consttime`) was implemented and measured first.
It removed the multiply branch but computed the result **length** from the
secret limbs, and the caller's `BN_bn2binpad` then branched on that length:
`crt_blind` went to **10** contexts (9 `BN_bn2binpad`), not 4. The leak was
relocated, not eliminated. Keeping the fixed width keeps the length public and
matches the crate's existing RSA strategy (`rsa_ossl_mod_exp` and
`export_decrypted_fixed` already retain the public width to avoid exactly that
`BN_bn2binpad` scan). This is therefore a deliberate representation divergence
from the authority's trim: the value is identical, `d.len()` is the modulus
width.

### Negative control

The pre-fix DSO was preserved before the rebuild and re-run with the same harness
and fixture: it still reports `crt_blind` **5**, `crt_dec_blind` **2**,
`crt_exp_blind` **5**. The delta is attributable to the source change, not to the
harness or fixture.

### Byte identity

`pfp5_diff` against the OpenSSL 3.6.4 authority prefix: **161/161** transcript
lines identical, **RSA 8/8** identical, `sig-crt-blinded` == `sig-crt-unblinded`
== `sig-noncrt`, decrypt round-trip 1. Full library gate: fmt clean, clippy
`-D warnings` clean, **2804 passed / 0 failed / 56 ignored** (no new ignores).

### Not established

A context count is not statistical timing evidence (dudect remains `NOT_RUN`).
The pre-unblinding operand is randomised by the per-operation blinding factor, so
exploitability was never established. This fixes one multiply site, not the whole
blinding path (`BN_BLINDING_update`/`convert_ex` still use
`BN_mod_mul_montgomery`; the `noncrt` residue is unchanged). `ct_release_gate.py`
was **not** modified: no witness or acceptance data was added, and re-binding the
gate to the new DSO is a separate, human-reviewed step.

## Repeated-operation follow-up (2026-12-04)

**Status: measured negative, not a fix.** The one-operation fixture above could
not reach `BN_BLINDING_update`, because a fresh blinding context takes the
`counter == -1` arm of `BN_BLINDING_convert_ex` and no update runs. This
follow-up adds `crt_blind_repeat` to `courts/phase18/timing/ct_rsa.c`: eight
private operations on **one** `RSA` object with blinding on, so the same
`BN_BLINDING` is reused and rounds 1..7 run `BN_BLINDING_update`. Every existing
mode, including `crt_blind`, is untouched.

- DSO rebuilt from `staging@1136a2e8c` plus this harness/test change:
  `92d6d2543d2d753cbfa0c17bd8bf1877ad2cd1fd110ebc48803451a5a71b315a`
  (build-id `6fa9424a3947444f8cea5717156e8003ba2560d3`). This digest differs
  from the earlier `e52f6893…` recorded above; the numbers in this section are
  bound to `92d6d254…` and no byte-reproducibility claim is made here.
- Output word: `ctrsa.out=e6333307e55a0325` for `crt_blind` and for every one
  of the eight `crt_blind_repeat` rounds (`ctrsa.repeat=identical`).
- ctgrind contexts: `crt_blind` **4**, `crt_blind_repeat` **4** — the same
  three `BN_bn2binpad` frames and one `rsa_ossl_mod_exp` frame, at identical
  offsets. **No context appears on `BN_BLINDING_update` or
  `BN_BLINDING_convert_ex`.**
- Callgrind confirms the path actually ran: `BN_BLINDING_update` **7** calls
  (rounds 1..7), `BN_BLINDING_convert_ex` **8**, `BN_BLINDING_invert_ex` **8**.

### Why the update/convert sites are silent here

`BN_BLINDING_update` multiplies `a*a` and `ai*ai`; `BN_BLINDING_convert_ex`
multiplies the message by `a` (all on `BN_mod_mul_montgomery`, whose
`store → limbs::normalise` is the same value-dependent loop the invert fix
removed). In this fixture only `p,q,d,dmp1,dmq1` are tainted. The blinding
factor `a` (and `ai`) is drawn from the DRBG by `BN_BLINDING_create_param` and
is **not** derived from the key, and the convert operand `n` is the defined
message, so none of those multiply operands carries the taint. The absence is a
property of the fixture's taint set, not evidence that the multiplies are
constant-time for a secret-derived operand. They remain latent mechanisms and
are not claimed clean; no source change was made to the update/convert path.

### Regression contract

`bn::blinding::tests::repeated_operations_on_one_blinded_key_match_a_fresh_blinding_each_time`
pins the contract this measurement relies on: eight corrected operations on one
shared (update-driven, Montgomery) blinding context are byte-identical to a
fresh blinding per operation. A future change to the update path that alters a
result fails that test rather than silently changing a ciphertext.

### Gate at this identity

`cargo fmt --all -- --check` clean; `cargo clippy --all-targets -- -D warnings`
clean; **2805 passed / 0 failed / 56 ignored**; `pfp5_diff` **161/161** lines
identical, **RSA 8/8**. `ct_release_gate.py` was **not** modified.

### Not established

No context count is statistical timing evidence. The negative above does not
establish that `BN_BLINDING_update`/`convert_ex` are constant-time if their
operands become secret-derived, nor does it classify the `noncrt` residue. The
harness reuse of one `RSA` object is not an authority differential.

## Authority-side harness repair (2026-12-05)

The authority half of `ct_rsa.c` used to hard-code this crate's BIGNUM layout, so
its runs marked nothing and were void. The driver now detects the header at run
time and aborts if it would mark nothing; a `cmpnaive` positive control fires on
the authority. Authority `noncrt`/`noncrt_blind` now report **2/3** contexts
(`bn_correct_top`, `bn2binpad`), while the crate stays **9/11**. The repair, the
positive control and the resulting correction to
`forensics/ct-residue-ranking/RANKING.md` A.4/A.5 are in
`forensics/ct-authority-harness/README.md` (ledger
`CT-AUTHORITY-TAINT-HARNESS`).

## Blinding factor taint — BLOCKED (not reachable from the harness)

Goal: taint the `BN_BLINDING` factor `a`/`ai` (the per-op multiply operands
`a^2` in `update` and `message * a` in `convert_ex`) and re-measure. No run was
taken: the factor is not reachable from the external C driver without either an
in-crate change or internal-layout surgery, and the one non-invasive route is
provably inert against this DSO. Approximating it (e.g. preloading the RNG shim,
or tainting a harness-built `BN_BLINDING`) would produce a misleading count, not
this measurement.

| route | available to an external harness? | why not used |
|---|---|---|
| `BN_BLINDING` field access (`a`, `ai`) | no | DSO exports only `new/free/update/convert[_ex]/invert[_ex]/create_param/get_flags/set_flags/current_thread/lock/unlock`; no `get0`/`set0` for the factor (`nm -D`). |
| install a caller-built `BN_BLINDING` on the `RSA` | no | `RSA_setup_blinding` returns the object the DSO installed but offers no way to substitute one; `BN_BLINDING_new(a,ai,m)` duplicates the factor into a *different* object the private op never uses. |
| taint the DRBG draw (RNG interposition) | no | `evidence/frc3/RECEIPT.md:370-378`: `LD_PRELOAD` shim was **never entered**; this DSO calls `RAND_priv_bytes_ex` in-crate, not through the PLT, so a preload cannot mark the factor. |
| reconstruct `Rsa` → `OpenSslSa` → `Blinding` layout | technically possible | a large, per-build layout dependency; outside a minimal change, so not attempted. |

Verdict: `BLOCKED`. No new context counts, no per-context table, and no claim
about `BN_BLINDING_update`/`convert_ex`. The existing `crt_blind` 4 /
`crt_blind_repeat` 4 counts stand unchanged; those multiplies remain
**unclassified against a secret-derived factor** (not clean). The candidate DSO
examined is `artifacts/phase2/install/lib/libcrypto.so.3`, sha256
`a6d21fec003ee670a076ff53407994730393dff0b420636ee44733b734f5149f`; it was not
rebuilt and ctgrind was not run. Unblocking needs a small in-crate test-only
hook (or setter) that lets an external harness mark the installed blinding's
`a`/`ai` limbs undefined; that is a `src/` change and out of this batch.

## Blinding factor taint, in-crate (2026-12-05)

The external route above stays blocked. The in-crate route needs no setter:
`src/bn/blinding.rs` now carries a `#[cfg(test)]` `Blinding::factor_pair()` view,
so a test in `src/rsa/ossl.rs` can mark the **installed** context's own `a`/`ai`
limbs with the existing `valgrind_make_mem_undefined` client request.

Identity: source `ff539ad19`; test binary
`target/debug/deps/openssl_rs-bbd926a658e09206` (sha256 `faa681ad…`), built
with `CARGO_PROFILE_TEST_DEBUG=0`; valgrind 3.19.0 in the 4 GiB tools court.

| test | what it runs |
|---|---|
| `rsa::ossl::tests::ctgrind_rsa_blinding_factor` | warm-up private op installs the per-thread blinding; mark its `a`/`ai`; CRT sign then CRT decrypt on the same object (the sign advances counter 0, so `BN_BLINDING_update` runs). |
| `rsa::ossl::tests::ctgrind_rsa_blinding_factor_repeated` | warm-up, then 4 private ops, re-tainting the current factor before each (update replaces it with its square). |
| `rsa::ossl::tests::ctgrind_rsa_blinding_factor_branch_control` | warm-up, mark `a`, deliberately branch on a marked limb. |

Gate shape:

```
valgrind --tool=memcheck --error-exitcode=99 --error-limit=no --leak-check=no \
  --num-callers=12 --log-file=<log> \
  <test-bin> --exact <test-name> --test-threads=1 --nocapture
```

### Results

| test | contexts | errors |
|---|---|---|
| `ctgrind_rsa_blinding_factor` | **22** | 1833 |
| `ctgrind_rsa_blinding_factor_repeated` | **13** | 3668 |
| `ctgrind_rsa_blinding_factor_branch_control` | **1** | 32 |

Raw logs: `raw/incrate_measure.log`, `raw/incrate_repeat.log`,
`raw/incrate_control.log`.

### Per-context classification (measurement test)

| count | top frame → caller | observes | what an observer learns per occurrence |
|---|---|---|---|
| 8 | `limbs::mul_fixed_top_into` → `rsa_crt_recombine_smooth` | message × factor (blinded CRT recombination operands) | top-zero-limb / limb count of the blinded recombination values |
| 1 | `limbs::normalise` → `store` → `BN_mod_mul_montgomery` → `BN_BLINDING_update` | **the factor's square** (`a²`, `ai²`) | bit-length band of the secret factor, from the square's top limb |
| 1 | `limbs::normalise` → `store` → `BN_to_montgomery` | message × factor | top/limb count of the blinded base entering Montgomery |
| 1 | `limbs::normalise` → `store` → `BN_from_montgomery` | message × factor | top/limb count of the blinded result leaving Montgomery |
| 1 | `limbs::normalise` → `store` → `from_bytes`/`BN_bin2bn` | blinded output re-read as a message | top/limb count of the tainted output bytes |
| 2 | `limbs::cmp` → `BN_ucmp` | message × factor vs modulus | whether the blinded message is `>= n` |
| 2 | `rsa_ossl_mod_exp` | blinded base/result | top/limb count inside the exponentiation |
| 2 | `limbs::bit_len` → `padded_bytes` → `BN_bn2binpad` | tainted result | byte length of the result |
| 1 | `usize::div_ceil` → `padded_bytes` | tainted result | length rounding |
| 1 | `padded_bytes` → `BN_bn2binpad` | tainted result | length decision |
| 1 | `rposition` → `bit_len` | tainted result | top-limb position |

Total 22. `BN_BLINDING_update` appears in the stack of **1** measurement
context and **3** repeated contexts; `BN_BLINDING_convert_ex` appears in **0**.

### Verdict — FINDING

`BN_BLINDING_update` squares the blinding factor through
`BN_mod_mul_montgomery`, whose store calls `limbs::normalise`, which pops
trailing zero limbs in a value-dependent loop. With the factor tainted, that
loop branches on the secret, so the factor's square top limb leaks. Site:
`src/bn/blinding.rs:727,736` (the two squares) → `src/bn/mont.rs:1288`
(`BN_mod_mul_montgomery`) → `src/bn/bignum.rs:752` (`store`) →
`src/bn/limbs.rs:41` (`normalise`). `BN_BLINDING_convert_ex` shows no context
under this taint set. **Not fixed in this batch** — recorded for a follow-up
of the same shape as the earlier invert fix (`bn_mod_mul_montgomery_fixed_top`).

The other 21 contexts are the blinded message/product and its output top or
length on the CRT recombination, `BN_ucmp`, Montgomery convert and
`BN_bn2binpad`; they are the same class as `CT-RSA-NONCRT-BLIND-RESIDUE` and
are not new.

### Control

`ctgrind_rsa_blinding_factor_branch_control` marks the installed factor and
branches on its low limb; memcheck fires (**1 context / 32 errors**), so the
instrument sees a branch on this marking and the zero `convert_ex` result is
not a silent instrument failure.

### What this does and does not establish

- Establishes: under the installed-factor taint set, `update` observably leaks
  the factor's square top limb; `convert_ex` produces no context.
- Does not establish: that the other operations are constant time; that the
  authority behaves the same; statistical timing (dudect `NOT_RUN`); that the
  symbol-level attribution survives a different build profile (`debug=0`
  carries no line numbers); or a fix. No gate witness was added and
  `ct_release_gate.py` is unchanged.

## Update-site follow-up (2026-12-05) — attempted, relocated, not eliminated

`BN_BLINDING_update`'s two factor squares (`src/bn/blinding.rs:727,736`) were
repointed from `BN_mod_mul_montgomery` to
`bn_mod_mul_montgomery_fixed_top`. The helper fits the site: both operands
(`a` and `ai`) are reduced residues in `[0, mont->n)`, the modulus width is
public, it returns the same `c_int` 0/1, and each output is a fresh `TempBn`
(no aliasing with the inputs). The value is unchanged; only the stored
representation keeps the public width instead of the normalised length.

Measured with the same harness, fixture and gate shape (`memcheck`,
`--error-limit=no --num-callers=12`):

| test | before contexts | after contexts | before errors | after errors |
|---|---|---|---|---|
| `ctgrind_rsa_blinding_factor` | 22 | **22** | 1833 | 1829 |
| `ctgrind_rsa_blinding_factor_repeated` | 13 | **13** | 3668 | 3660 |
| `ctgrind_rsa_blinding_factor_branch_control` | 1 | **1** | 32 | 32 |

`BN_BLINDING_update` no longer appears in any stack (before: 1 measurement
context and 1 repeated context). **The context is not removed; it relocates.**
`BN_BLINDING_convert_ex` now appears in 1 measurement and 1 repeated context
(before: 0), and `limbs::normalise` remains a top frame (4 and 3 contexts,
unchanged). The chain moves from
`normalise → store → BN_mod_mul_montgomery → BN_BLINDING_update` to
`normalise → store → BN_mod_mul_montgomery → BN_BLINDING_convert_ex`
(`src/bn/blinding.rs:831`): the fixed-width square from `update` leaves
trailing zero limbs, and the next `convert` multiply's `store` trims the
result in the same value-dependent loop. The top-frame tallies are otherwise
identical before and after. Raw logs: `raw/incrate_{measure,repeat}.after.log`,
`raw/incrate_control.after.log`.

Top frames after (measurement): 8 `limbs::mul_fixed_top_into`, 4
`limbs::normalise`, 2 `rsa_ossl_mod_exp`, 2 `limbs::cmp`, 2 `limbs::bit_len`,
and one each of `div_ceil`, `padded_bytes`, `BN_ucmp::{closure#0}`,
`rposition`.

The negative control still fires (**1 context / 32 errors**), so the
instrument is intact and the unchanged total is not a silent measurement
failure. In-crate RSA byte-identity regression tests pass as part of the
library suite (**2813 passed / 0 failed / 56 ignored**); `fmt` and
`clippy -D warnings` are clean. `pfp5_diff` was **NOT_RUN** because the
distribution DSO was not rebuilt.

**Disposition: NOT DONE.** A relocation is not a discharge (§0/§7). The
remaining observable is `BN_BLINDING_convert_ex`'s `BN_mod_mul_montgomery` on
the fixed-width factor; closing it needs the same fixed-top treatment there
(or a representation that does not feed trailing zero limbs into the next
normalising store), re-measured with this taint set.

## Convert-site fix (2026-12-05) — blinding-path residue closed

**Status: DONE.** (The NOT DONE disposition above is preserved as the earlier
measurement it was; this section supersedes it.) The update-site relocation
recorded above — one
`limbs::normalise → store → BN_mod_mul_montgomery → BN_BLINDING_convert_ex`
context — is removed at its new site. `BN_BLINDING_convert_ex`'s Montgomery
multiply (`src/bn/blinding.rs:840`) now calls
`bn_mod_mul_montgomery_fixed_top(n, n, (*bp).a, (*bp).m_ctx)`. The destination
`n` aliases the input, which the helper's contract explicitly permits (both
shared reads end before the product is stored), and the helper derives the
modulus width itself, so no width fix-up is needed — the same form as the
`invert` and `update` sites. The now-unused `BN_mod_mul_montgomery` import was
removed.

Same test binary (`target/debug/deps/openssl_rs-bbd926a658e09206`), harness and
fixture:

| test | before (contexts / errors) | after | top-frame change |
|---|---|---|---|
| `ctgrind_rsa_blinding_factor` | 22 / 1829 | **21 / 1827** | `limbs::normalise` 4 → 3 |
| `ctgrind_rsa_blinding_factor_repeated` | 13 / 3660 | **12 / 3656** | `limbs::normalise` 3 → 2 |
| `ctgrind_rsa_blinding_factor_branch_control` | 1 / 32 | **1 / 32** (fires) | unchanged |

`BN_BLINDING_convert_ex`, `BN_mod_mul_montgomery` and
`bn_mod_mul_montgomery_fixed_top` appear in **0** contexts; every other top
frame is unchanged, so the dropped context is **not relocated**. Raw logs:
`court/tmp/after.{measure,repeat,control}.log` (this run; the committed
`raw/incrate_*.after.log` are the pre-change update-site state).

Byte identity: distribution DSO rebuilt by `forensics/tools/build_phase2.sh`,
`artifacts/phase2/install/lib/libcrypto.so.3` sha256
`9434e81f1579d96475c3fc9ddfd6d50a4380aafc8e52f76ae45c08c620c9c190`; phase-2 ABI
courts **11/11** pass; `pfp5_diff` **161/161** transcript lines identical,
**RSA 8/8**, DH 2. Gates: `cargo fmt --all -- --check` exit 0, `cargo clippy
--all-targets -- -D warnings` exit 0, `cargo test --lib -- --test-threads=4`
**2813 passed / 0 failed / 56 ignored**. Memory: host `available` 24–25 GiB,
derived cap 4g; both courts (`openssl-rs-court`, `openssl-rs-court-58-tools`)
`4294967296` B; `memory.events` oom=0, oom_kill=0.

### Not established

A context count is not statistical timing evidence; dudect remains `NOT_RUN`.
This removes the last normalising store on the blinding multiply path, but the
`noncrt` residue is a separate classification (`CT-RSA-NONCRT-BLIND-RESIDUE`,
`RANKING.md` A.4/A.5), and the authority-boundary and gate re-binding questions
are unchanged. The tripwire does not see this site (destination is the unmarked
message, factor is only an operand); that is the recorded limitation and was not
extended.

## Non-CRT blinded producer fix (2026-12-05) — carrier and memmoves removed

Status: the `fixed_mont_mul` operand-length carrier and the six `memmove`
contexts are gone from `noncrt_blind`; the three `BN_bn2binpad` contexts (the
export class) remain. This closes the source-side blocker recorded in
`CT-GATE-NONCRT-BLIND-MATRIX`. The release-gate matrix entry itself is
deliberately **not** added in this batch.

Mechanism (three producers write width at creation):

- `fixed_mont_mul` now takes an explicit public `width`. Width-defined operands
  (`a.len() == width`, the representation `store_consttime_fixed` leaves) go
  straight to the kernel through `&a[..width]` with no `pad_to` and no
  length-dependent copy; shorter public-length operands keep the general
  zero-extend path; an oversized operand is refused on the public limb count.
  Call sites `mont.rs:1049,1069` pass `mc.n.len()`;
  `bn_mod_mul_montgomery_fixed_top` passes its computed `width`.
- RSA non-CRT private encrypt/decrypt run the built-in `BN_mod_exp_mont`
  through the new internal `bn_mod_exp_mont_fixed_top_secret`, which stores the
  ladder result through `store_consttime_fixed_secret` at the modulus width. A
  method-supplied hook is still called verbatim and the public
  `BN_mod_exp_mont` output representation is unchanged.
- `BN_BLINDING_create_param`'s built-in path stores `a` width-defined
  (fixed-top modexp) and `ai` width-defined (`int_bn_mod_inverse` now uses
  `store_consttime_fixed`; both inverse routes return the modulus width), then
  converts each with `to_montgomery_fixed_width_store`.

Measurement (rebuilt DSO `artifacts/phase2/install/lib/libcrypto.so.3` sha256
`cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5`,
`ctrsa.out=e6333307e55a0325`):

| mode | before | after |
|---|---|---|
| `noncrt_blind` | 11 contexts (3 `BN_bn2binpad`, 1 `bn_mod_mul_montgomery_fixed_top`, 1 `fixed_mont_mul` CARRIER, 6 `memmove`) | **3 contexts, all `BN_bn2binpad`** |
| errors | 18 | 3 |

Full context list: three `Conditional jump or move depends on uninitialised
value(s)` at `BN_bn2binpad`, each called from
`rsa_ossl_private_encrypt` → `run_noncrt` (`ct_rsa.c:535`). No `fixed_mont_mul`,
no `bn_mod_mul_montgomery_fixed_top`, no `memmove`, and no residual at
`bignum.rs:864`/`grow_cleansed`: the fix removes, it does not relocate.

In-crate blinding ctgrind tests, same gate shape (test binary
`target/debug/deps/openssl_rs-873c01b0ce841882`, `CARGO_PROFILE_TEST_DEBUG=0`):

| test | contexts / errors |
|---|---|
| `ctgrind_rsa_blinding_factor` | 21 / 1827 |
| `ctgrind_rsa_blinding_factor_repeated` | 12 / 3656 |
| `ctgrind_rsa_blinding_factor_branch_control` | **1 / 32 (fires)** |

The CRT tests are unchanged from the convert-site closure; their remaining
contexts are CRT recombination, Montgomery convert and `BN_bn2binpad`, not the
non-CRT carrier.

Courts: full suite **2813 passed / 0 failed / 56 ignored**; `pfp5_diff`
**161/161** identical (RSA 8, DH 2); phase-2 ABI courts **11/11**; `fmt` exit 0;
`clippy -D warnings` exit 0. The line-keyed implicit-flow whitelist was updated
for the two shifted `mont.rs` sites (`1155→1216`, `1347→1408`).

Memory: host `available` 26–30 GiB, cap 4 GiB; both courts `4294967296` B;
`memory.events` oom=0, oom_kill=0.

### Not established

The three `BN_bn2binpad` length-dependent branches on the secret-derived result
remain (the export class); this is not statistical timing evidence (dudect
`NOT_RUN`); the non-CRT blinded authority comparison here is the `pfp5_diff`
C-ABI transcript, not a ctgrind differential; and the release-gate witness for
`rsa-noncrt-blind` is not added, so the gate matrix still does not list the
path.
