# RSA ctgrind with blinding enabled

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
