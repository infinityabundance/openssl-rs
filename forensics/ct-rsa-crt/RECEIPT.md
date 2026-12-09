# CT-RSA-CRT — artefact-level ctgrind for the RSA private operation

**Status: MEASURED. Carrier clean; non-carrier residue remains and is not claimed
clean.** This closes the `rsa-crt` artefact-level `NOT_RUN` left open by
`forensics/ct-current-digest/RECEIPT.md` §9 and answers its specific question:
the shared window selector **is** on the RSA CRT path at this digest, and it is
barrier-fixed there.

The candidate is the release `libcrypto.so.3` at source HEAD `0b79d849`, whose
901-file `src` fingerprint is identical to the candidate already gated in
`forensics/ct-current-digest` (`5b5ec747…`). No source changed in this batch.

## 1. Identity

| item | value |
|---|---|
| source commit (`git rev-parse HEAD`) | `0b79d84961434e4238ef106709b08a91cd8743eb` |
| `src` tree fingerprint (901 `.rs`) | `5b5ec74721ffea04e74dfc0ee2bf9c55785b9a328a954cd93cbd197d051ea43a` |
| `src` diff sha256 / tracked dirty | empty / 0 lines |
| `src/bn/arith.rs` | `3ab8fee520ca2a13a98b06abafca57adbd9b084930edc77bd5ef0bd273128128` |
| `src/rsa/ossl.rs` | `efaf986c308494d2aa6153eb6814dba47dab30b36a1b3f0289c52ee58cceeeac` |
| `libopenssl_rs.a` | `2992622f68beb845b5e918d0766dda238f06e8ff0e5ab2b0c8697f06ac311b2d` |
| **distribution DSO** | **`d848e17338b3e9d3684d87f8ac25d525091e00b644a0db95b80c10896497e69a`** (17,275,744 B) |
| build-id | `3a4ce6e90ddaa87f239f11efbc769ea66aa07497` |
| RSA fixture (`rsa2048.der`) | `e21dc60477d01d7524cbeb840f15f6d03abf043adebff811d0ad2a9d8fa4e4f1` |
| pre-fix DSO (contrast) | `708eea8c300d826b5797617f88dbd3004e03ab928b4b4b053527d13aa807aa3c` |

rustc `1.98.1 (48a229cea 2026-09-01)`, cargo `1.98.1 (797e8a9bc 2026-08-05)`,
cc `Debian 12.2.0-14+deb12u1`, `x86_64-unknown-linux-gnu`;
`cargo build --release --lib --offline`, `[profile.release]` =
`overflow-checks=true`, panic `unwind`. The build is reproducible: it produced
the same `d848e173…` DSO recorded by the current-digest receipt from the same
source tree.

**Venue / OOM.** Build in `openssl-rs-court:1`, run in
`openssl-rs-court-tools:1` (valgrind 3.19.0), both cgroup `memory.max =
4294967296` (4 GiB), `RLIMIT_DATA` 6 GiB, `CARGO_BUILD_JOBS=4`, one heavy
command at a time. Host `available` 30 GiB before each command. Build
`memory.peak` **2,362,851,328 B** (2.20 GiB); run `memory.peak`
**190,943,232 B** (182 MiB); `memory.events` `oom=0 oom_kill=0`.
The image lacked the locked `loom` dev-dependency's index metadata, so
`build_candidate.sh` installs the vendored index (`forensics/repro/crates-index`)
into `CARGO_HOME` — the declared F1 input family — before the offline build.

## 2. Instrument (one new sibling driver, no new technique)

`courts/phase18/timing/ct_rsa.c` (source `530b35e6…`, binary `95077d46…`) is a
sibling of `ct_bn.c`, not a new instrument: it uses the **same** `BIGNUM` mirror
(limb pointer `+0x8`, normalised length `+0x10`, re-verified against
`BN_num_bits` in this DSO) and the **same** `mark_secret` discipline
(`VALGRIND_MAKE_MEM_UNDEFINED` over `top × 8` bytes; the length stays defined).
It drives the C ABI private operation, so the run is bound to the loaded DSO.

Modes and tainted operands:

| mode | tainted | purpose |
|---|---|---|
| `crt` | `p, q, d, dmp1, dmq1` | the PFP-5 source case, at the DSO |
| `crt_exp` | `d, dmp1, dmq1` | carrier attribution (exponents only) |
| `crt_primes` | `p, q` | residue attribution (primes only) |
| `crt_ctl` | none | arithmetic control |
| `noncrt` | `d` | key rebuilt from `n, e, d` only |
| `noncrt_ctl` | none | arithmetic control |

Blinding is off (`RSA_blinding_off`), so the DRBG is out and the operation is
deterministic; the message is defined. The operation's output is declassified
before the correctness digest, so the harness's own formatting is not counted as
residue. Origin of every taint report is the `mark_secret` call site
(`ct_rsa.c:57`, checked in the logs), not an unrelated allocation.

Supporting instruments, unchanged: `ct_bn.c` (source `9a3f5a04…`) for the
`cmpcmp`/`cmpnaive` controls; `courts/performance-frontier/pfp5/pfp5_diff.c` for
the authority differential; valgrind callgrind for execution counts.

## 3. Taint result — carrier split

Carrier = a context whose **top frame** is `run_mont_ladder`,
`select_window_digit` (inlined into `run_mont_ladder` in this DSO) or
`mont_mul_*`. Everything else is non-carrier residue.

| DSO | case | mode | errors | contexts | **carrier** | non-carrier |
|---|---|---|---:|---:|---:|---:|
| `d848e173` | `crt` | p,q,d,dmp1,dmq1 | 49,226 | 241 | **0** | 241 |
| `d848e173` | `crt_exp` | d,dmp1,dmq1 | 49,203 | 220 | **0** | 220 |
| `d848e173` | `crt_primes` | p,q | 49,226 | 241 | **0** | 241 |
| `d848e173` | `noncrt` | d | 263 | 9 | **0** | 9 |
| `d848e173` | `crt_ctl` | none | 0 | 0 | 0 | 0 |
| `d848e173` | `noncrt_ctl` | none | 0 | 0 | 0 | 0 |
| `708eea8c` | `crt` | p,q,d,dmp1,dmq1 | 62,314 | 242 | **1** | 241 |
| `708eea8c` | `crt_exp` | d,dmp1,dmq1 | 13,088 | 1 | **1** | 0 |

Controls in the same run (candidate DSO): `cmpcmp` 0 errors / 0 contexts (silent,
as required); `cmpnaive` 4,096 / 1 (fires). The instrument is live.

**Carrier-clean at `d848e173`.** No top frame in any candidate run is
`run_mont_ladder`, `select_window_digit` or `mont_mul_*`; the strings do not
appear anywhere in the after logs, not even as caller frames.

## 4. The selector question — answered

At the pre-fix DSO `708eea8c` the **same driver**, with **only the private
exponents** tainted (`crt_exp`), reports exactly one context:

```
Conditional jump or move depends on uninitialised value(s)
   at 0x4DAD216: openssl_rs::bn::arith::run_mont_ladder
   by ... mod_exp_core_consttime_prepared
   by ... mod_exp_core_consttime_from_parts_prepared
   by ... BN_mod_exp_mont_consttime
   by ... openssl_rs::rsa::ossl::rsa_ossl_mod_exp
   by ... rsa_ossl_private_encrypt
   by run_crt (ct_rsa.c:174)
 Uninitialised value was created by a client request
   at mark_secret (ct_rsa.c:57)  by run_crt (ct_rsa.c:167)
```

`0x4DAD216 − 0x4852000 = 0x55B216`, and the DSO disassembles to:

```
55b213: cmp %rcx,%rbx
55b216: jne 55b1c5      ; j != digit -> skip the row
55b242: orps %xmm0,%xmm2 ; out |= row, only on the equality path
```

This is byte-for-byte the branch `forensics/ct-current-digest/RECEIPT.md` §4
recorded for the BN path (`run_mont_ladder+0x1076`). The RSA source is identical
between the two commits (`git diff 1decab43 876a72179 -- src/rsa` is empty), so
the selector is executed by the RSA CRT operation, not only by BN. At
`d848e173` the same exponent-only run has **0 carrier contexts**, and the
selector compiles branch-free. **Answer: yes, the shared window selector is on
the RSA path at this digest, and it is barrier-fixed there.**

Execution counts (callgrind, `crt_ctl`, so no taint): `mont_mul_ladder_into`
11,913,928 Ir (56.29 %), `run_mont_ladder` 1,327,460 Ir (6.27 %),
`mont_mul_fallible` 102,147 Ir. `select_window_digit` has no separate symbol; it
is inlined into `run_mont_ladder`, which is why the taint frame and the branch
are attributed there.

## 5. Non-carrier residue — recorded, not claimed clean

The 241 non-carrier contexts at `crt` are the PFP-7 class, not a new carrier
finding. Top frames (candidate, `crt`): `limbs::mul_fallible` 32,
`limbs::divide_fallible` 32, `memmove` 30, `memset` 23, `BN_sub` 22,
`RawVecInner::finish_grow` 14, `limbs::add_fallible` 9, `BN_bn2binpad` 9,
`limbs::sub_fallible` 8, `arith::mod_exp_core` 8, `BN_MONT_CTX_set` 6,
`BN_mod_exp_mont_consttime` 6, `mod_exp_core_consttime_from_parts_prepared` 4,
and smaller entries. Attribution by mode:

* `from_parts` (4), `BN_mod_exp_mont_consttime` (6) and `BN_MONT_CTX_set` (6)
  appear only when the **primes** are tainted: the top-limb/parity scans and the
  Montgomery setup read the secret modulus (`crt_primes` reproduces them;
  `crt_exp` does not).
* `mod_exp_core` (8) appears with **exponent-only** taint and its caller chain is
  `BN_mod_exp_mont` ← `rsa_ossl_mod_exp`: the result/fault-check exponentiation
  with the public `e`, branching on the tainted private result.
* `BN_bn2binpad` (9) in `noncrt` is the output conversion reading the tainted
  result.

This is larger than PFP-7's ~117 contexts (different DSO, tainting the primes
before the first cache-building operation, release inlining). It is reported as
residue, not as a pass; `rsa-crt` is **not** presented as a clean result. §8
resolves the residue class by class: the "PFP-7 class" is not public metadata —
six classes are `SECRET_DEPENDENT` — and it records the CRT-recombination
mechanism as a separate finding.

## 6. Correctness — the DSO does the right arithmetic

* **C ABI transcript** (`pfp5_diff`), authority `611e511d…` vs candidate
  `d848e173…`: **161/161 lines identical**, of which **RSA 8/8** (CRT blinded,
  CRT unblinded, non-CRT, ciphertext, decrypt round trips). Raw:
  `raw/diff-authority.txt`, `raw/diff-candidate.txt`, `raw/rsa-*.txt`.
* **Tainted output is unchanged**: `crt`, `crt_ctl` and `noncrt` all print the
  same signature digest `e6333307e55a0325` (`raw/output-digests.txt`). Taint is
  memcheck metadata, not arithmetic.
* `pfp5_diff` also prints `RSA blinding-off-equal=1` and
  `RSA crt-equals-noncrt=1` (in both transcripts).

## 7. What is established / NOT established

**Established at `d848e173…` (this DSO only)**

* The RSA-2048 CRT operation, with `p,q,d,dmp1,dmq1` marked secret, produces
  **0** contexts on the modular-exponentiation carrier.
* The shared window selector is on the RSA CRT path: the same operation on the
  pre-fix DSO fires at the recorded selector branch
  (`run_mont_ladder+0x1076`, `cmp %rcx,%rbx; jne`) with only the exponents
  tainted, and is silent on the carrier at `d848e173`.
* The ladder executes (callgrind) and the output equals the authority (161/161)
  and its own control.

**NOT established / NOT_RUN**

* Non-carrier residue is **not** clean (241 contexts, §5); PFP-7's warning
  stands.
* dudect/statistical timing — `NOT_RUN` for this DSO. A taint run is not a
  timing measurement.
* BINSEC `-checkct` — `NOT_RUN`; the ML-KEM receipt's static-executable/solver
  blocker applies.
* Physical/microarchitectural channels — not modelled by memcheck.
* These readings transfer to `d848e173…` and the recorded toolchain/target only.

## 8. Non-carrier residue — per-class classification (241 contexts)

**Method.** Every context in `raw/ct-after_crt.log` was grouped by top frame and
caller chain, and each reported instruction address was resolved against the
*same* candidate DSO (`d848e173…`; run address − `0x4852000` = file vaddr) and
disassembled with `objdump`. No rebuild was needed. Verdicts: `SECRET_DEPENDENT`
(the branch/address depends on a secret *value*, or on a length derived from
one); `PUBLIC_METADATA` (it depends only on representation geometry the caller
already knows — a normalised top limb, odd parity, limb counts);
`RESULT_DECISION` (it depends on the private operation's *result*, which in this
`rsa_ossl_private_encrypt` run is the public signature — the declassification
boundary); `UNRESOLVED`.

| class | n | branch/address condition (assembly or source) | verdict |
|---|---:|---|---|
| `limbs::mul_fallible` | 32 | `x == 0` skip (`0x27066b je`), carry-propagation `while carry != 0` (`0x2706b1 je`), `normalise` top-limb zero (`0x2706e4`/`0x2706fc cmpq $0` + `0x2706ed`/`0x270705 jcc`); 4 via `BN_mul` (operands `r1`, prime `q`), 28 via `mod_exp_core` (base = result) | **SECRET_DEPENDENT** (4 key-bearing; 28 result-derived) |
| `limbs::divide_fallible` | 32 | `significant_len`/`cmp(a,b)` on secret (`0x2710b9`, `0x2710f6`, `0x2710fa`), D1 `shift = leading_zeros(top divisor)`, qhat-correction loop, `t < 0` add-back; tainted length used as an **address/index** (`0x2714ac`, `0x271987`); 10 via `BN_nnmod`, 22 via `mod_exp_core` | **SECRET_DEPENDENT** |
| `memmove` | 30 | length argument is a normalised `Vec::len`; `normalise` (`src/bn/limbs.rs:41`) pops while `v.last()==0`, so the copy length depends on secret top limbs | **SECRET_DEPENDENT** (length-from-secret) |
| `memset` | 23 | same: `try_zeroed(a.len())` → `memset(ptr,0,a.len()*8)` with tainted `a.len()` (`sub_fallible+0xdd`, `0x270e86`) | **SECRET_DEPENDENT** (length-from-secret) |
| `BN_sub` | 22 | `significant_len` scans (`0x446bf7`, `0x446c17`), full magnitude `cmp` (`0x446c3a`/`0x446c3e`/`0x446c42`), `normalise` (`0x446cab`/`0x446cb6`); operands are secret CRT residues / `p` | **SECRET_DEPENDENT** |
| `RawVecInner::finish_grow` | 14 | allocation size = tainted `a.len()`; overflow test `mul %rcx; je` (`0x162798`). Outcome is fixed for feasible lengths, but the size operand is secret-derived | **SECRET_DEPENDENT** (length-from-secret; branch outcome fixed) |
| `limbs::add_fallible` | 9 | top-limb/carry test (`0x163321 test %rdx,%rdx; jne`, `carry` = top limb of a secret sum) then `normalise` scan (`0x163339 je`); via `BN_mod_add` on secret residues | **SECRET_DEPENDENT** |
| `BN_bn2binpad` | 9 | reads the result's limbs/top (`0x290db1`/`0x290db5`, `bsr` at `0x290e0b`) to emit bytes; output conversion, no accept/reject | **RESULT_DECISION** |
| `limbs::sub_fallible` | 8 | borrow is branchless (`sbb`/`shr` at `0x270eda`/`0x270eed`); `normalise` (`0x270f01 cmpq $0; je 0x270f11`) and length checks (`0x270dc1`, `0x270e6a`) | **SECRET_DEPENDENT** |
| `arith::mod_exp_core` | 8 | `Option` discriminant / `Vec`-len checks after `mul`/`rem` (`0x455134`, `0x45524d`, `0x455280`, `0x455328 je`; `0x4552a7`/`0x455382`/`0x4553a5 test len; je`) — length of result-derived buffers. The exponent-bit branch (`0x45521c bt`) is on public `e` and is **not** reported | **RESULT_DECISION** (result-length) |
| `BN_MONT_CTX_set` | 6 | `significant_len` top-limb-zero scan (`0x43cf0f`/`0x43cf4e je`), parity `test $1,%al; je` (`0x43cf5a`), length range (`0x43cf63 jne`) — on a normalised, odd modulus, so each outcome is a public invariant | **PUBLIC_METADATA** |
| `BN_mod_exp_mont_consttime` | 6 | parity (`0x441810 je`), `significant_len` (`0x44184b je`), full-modulus context-equality test (`0x441a5b je`) | **PUBLIC_METADATA** |
| `mod_exp_core_consttime_from_parts_prepared` | 4 | `significant_len` (`0x45a24b je`) and parity (`0x45a27e jne`) of the modulus — `ladder_geometry` (`src/bn/arith.rs:2384`) | **PUBLIC_METADATA** |

Remainder (38): `BN_to_montgomery` 7 and `BN_nnmod` 5 are the same mix
(length-from-secret plus `normalise` on secret residues → `SECRET_DEPENDENT`);
`rsa_ossl_mod_exp` 3, `bn_mod_exp_mont_impl` 3, `BN_from_montgomery` 2,
`BN_mod_mul_montgomery` 1, `BN_mul` 1, `store` 1, `SecretBuf` drop 3,
`alloc`/`malloc` 6, `BN_free` 1 are downstream length/geometry checks of the same
two mechanisms. No class is `UNRESOLVED` for this run.

**The path behind the non-limb classes.** `limbs::normalise` trims trailing
zero limbs with a loop whose trip count depends on the secret value, so the
resulting `Vec::len` carries that dependence into every later size: allocation
(`finish_grow`), bulk fill/copy (`memset`/`memmove`), `Option<Vec>`'s
`usize::MAX` niche, loop bounds, and — at `divide_fallible+0x43c` (`0x2714ac`)
and `+0x917` (`0x271987`) — the *address* of `un[a.len()]`. Tainting operand
*contents only* therefore reaches lengths and addresses through `normalise`, not
through `mark_secret` directly. The leak is low-entropy (it reveals the
significant-limb count, i.e. a 64-bit bit-length bucket of an intermediate) but
it is real, and no report is an invalid access: the `size 8` messages are tainted
limb loads feeding a comparison, or tainted lengths indexing `un`.

**Status and finding.**

* The carrier conclusion of `CT-RSA-CRT-DSO` is unchanged: no top frame is
  `run_mont_ladder`, `select_window_digit` or `mont_mul_*`; the ladder is
  carrier-clean at `d848e173`. The item stays DONE for the claim it makes.
* The residue must **not** be read as public metadata or result conversion. Six
  classes are `SECRET_DEPENDENT`, and in the smooth CRT path the operands are
  private-key material: `BN_sub`/`BN_add`/`BN_mod_add`/`BN_mul` are the
  recombination of `m1`, `r1` with the primes `p`/`q` and `iqmp`
  (`src/rsa/ossl.rs:2580-2602`). The module note (`src/rsa/ossl.rs:35-43`)
  replaces the authority's `BN_mod_sub_fixed_top` with public `BN_sub` +
  conditional `BN_add` because `_fixed_top` differs "only in representation";
  that is true of the *value* and false of the *timing* — `BN_sub` is the
  crate's own documented variable-time path (`src/bn/limbs.rs:578-585`). This is
  a **new finding**, not merely PFP-7 residue, and should be opened as its own
  item: *F-CT-RSA-CRT-RECOMB — variable-time CRT recombination over private-key
  limbs, plus `normalise`-derived lengths reaching allocation sizes and
  addresses.*
* `mod_exp_core` is `RESULT_DECISION` only because this harness signs
  (`rsa_ossl_private_encrypt`, result = public signature). The same tail
  verification runs inside `rsa_ossl_private_decrypt`, where the result is the
  plaintext (secret); that path is **not measured** and is retained. Resolving
  it needs one new driver mode, `crt_dec`, tainting `p,q,d,dmp1,dmq1` and
  driving `RSA_private_decrypt` with the same `ct_rsa.c` mirror, then re-reading
  the `mod_exp_core` / `BN_bn2binpad` / length contexts.

## 9. Files

* `courts/phase18/timing/ct_rsa.c` — new sibling driver (six modes).
* `forensics/ct-rsa-crt/build_candidate.sh`, `run_ctrsa.sh` — build + run,
  campaign-local output (`court/tmp/ctrsa`, `forensics/ct-rsa-crt/raw`), no
  overwrite of the current-digest campaign.
* `forensics/ct-rsa-crt/raw/`: `build-inputs.txt`, `harness-identity.txt`,
  `ct-summary.tsv`, `ctl-summary.tsv`, `ct-*.{log,stdout}`, `ctl-*.{log,stdout}`,
  `callgrind-ladder.txt`, `callgrind-crt.out`, `diff-authority.txt`,
  `diff-candidate.txt`, `rsa-authority.txt`, `rsa-candidate.txt`,
  `output-digests.txt`, `origins.txt`, `run-meta.txt`.
* `docs/KERNEL-VERIFICATION.md` §3/§5.1, `docs/TODO-LEDGER.md`/`.json`
  (`CT-RSA-CRT-DSO`).

## 10. F-CT-RSA-CRT-RECOMB — fixed-width recombination (2026-12-03)

**Status: REPAIRED at the source and measured at one digest. The recombination's
six variable-time classes are no longer top frames; the pre-existing non-carrier
residue is not claimed clean.**

### 10.1 Change

`rsa_ossl_mod_exp`'s smooth tail now calls `rsa_crt_recombine_smooth`
(`src/rsa/ossl.rs`), which computes the whole tail over fixed public widths and
stores once through `store_consttime`:

* `limbs::mod_sub_fixed_top_into` — `bn_mod_sub_fixed_top`'s masked subtraction
  plus two conditional additions; no trim, no allocation.
* `limbs::mul_fixed_top_into` — `bn_mul_fixed_top`'s fixed-pattern product at
  `a.len() + b.len()`; the carry loop is bounded by the public width.
* `arith::mod_add_reduced_ct_limbs` (existing fixed-width helper) —
  `bn_mod_add_fixed_top`'s masked conditional subtraction.
* `mont::to_montgomery_fixed_width` / `mod_mul_montgomery_fixed_width` — the
  existing constant-time REDC without the intermediate `store`/`normalise`.
* `bignum::copy_magnitude_fixed_width` — branch-free expansion of `r1`/`m1`
  (whose stored lengths are secret-derived, T8) into public-width buffers.

LLVM was observed lowering the two-round borrow select and the T8 mask select
back to branches; the masks now pass through `value_barrier`. No private-key
intermediate is normalised before the final store.

### 10.2 Identity

| item | before (`d848e173`) | after (`75d1740c`) |
|---|---|---|
| source commit | `0b79d849` | `a9cbd614` (working tree; `src` fingerprint `83d08614…`) |
| DSO sha256 | `d848e17338b3e9d3684d87f8ac25d525091e00b644a0db95b80c10896497e69a` | `75d1740cbc34a52fa1c5d13576f2d02cd2be7504732eb5f6beb1db0be081ecd8` |
| build-id | `3a4ce6e9…` | `2180b37ecc3b3dd54c7a90034c283e28ece96216` |
| `rsa/ossl.rs` | `efaf986c…` | `54169a8a…` |
| `bn/arith.rs` | `3ab8fee5…` | `071356ab…` |

The after build is `cargo build --release --lib --offline`, `CARGO_BUILD_JOBS=4`,
8 GiB cgroup, `RLIMIT_DATA` 8 GiB; build cgroup `memory.peak` 5,717,975,040 B
(5.33 GiB), `oom=0 oom_kill=0`. Instrument run `memory.peak` 271,990,784 B.

### 10.3 ctgrind, same driver, taints `p,q,d,dmp1,dmq1`

| case | mode | before errors / contexts | after errors / contexts | carrier |
|---|---|---:|---:|---:|
| `crt` | `p,q,d,dmp1,dmq1` | 49,226 / 241 | **48,906 / 180** | 0 |
| `crt_exp` | `d,dmp1,dmq1` | 49,203 / 220 | 48,883 / 162 | 0 |
| `crt_primes` | `p,q` | 49,226 / 241 | 48,906 / 180 | 0 |
| `crt_ctl` | none | 0 / 0 | 0 / 0 | 0 |
| `crt_dec` | `p,q,d,dmp1,dmq1` | 49,226 / 241 | **48,906 / 180** | 0 |
| `crt_dec_ctl` | none | — | 0 / 0 | 0 |
| `noncrt` | `d` | 263 / 9 | 263 / 9 | 0 |

Controls: `cmpcmp` 0 errors / 0 contexts; `cmpnaive` 4,096 / 1 (fires).

**Per-class change at `crt` (top frames, §8 classes).** Removed entirely:
`limbs::add_fallible` 9, `limbs::sub_fallible` 8, `BN_nnmod` 5, `BN_add` 4,
`BN_mul` 1, `BN_mod_mul_montgomery` 1, `BN_free` 1. Fallen: `BN_sub` 22→6,
`BN_to_montgomery` 7→2, `mul_fallible` 32→28, `memmove` 30→24, `memset` 23→15,
`finish_grow` 14→12, `mod_exp_core` 8→6. No fixed-width helper appears as a top
frame (the first builds showed `mod_sub_fixed_top_into` 4, `mod_add…` 3 and
`copy_magnitude_fixed_width` 8; the barriers removed them). `divide_fallible`
rose 32→42 through symbol/attribution shift, not new work; it is the same
pre-existing result-length class.

**`crt_dec` classification.** The class table is byte-identical to `crt`, but the
verdicts change where the result is secret: `arith::mod_exp_core` (6) and
`BN_bn2binpad` (9), `RESULT_DECISION` for the public signature in `crt`, are
`SECRET_DEPENDENT` in `crt_dec` (secret plaintext). The remaining classes keep
§8's verdicts: `divide_fallible`/`mul_fallible`/`memmove`/`memset`/`finish_grow`/
`BN_sub` and the allocation/drop entries are `SECRET_DEPENDENT`; the Montgomery
setup and parity/length checks are `PUBLIC_METADATA`. No class is `UNRESOLVED`.

### 10.4 Correctness and timing

* C ABI differential: **161/161 lines identical**, RSA **8/8**, authority vs
  candidate (`raw-recomb/diff-*.txt`, `rsa-*.txt`). `bench_api` prints
  `CHECK rsa2048 verify=1` for both libraries.
* Output digest `e6333307e55a0325` for `crt` before and after, `crt_ctl`, and
  `crt_dec`/`crt_dec_ctl`; taint is metadata, not arithmetic.
* Wall clock, `bench_api` RSA-2048 CRT, 20 iters × 5 runs: before
  **596.249 µs** median (546.392–597.155), after **595.513 µs** median
  (545.613–596.641): **−0.12 %**, inside the 8.5 % spread. No regression.
* Callgrind total Ir for `ct_rsa crt_ctl`: 21,168,479 → 21,138,707 (−0.14 %).

### 10.5 Files and residual

* `forensics/ct-rsa-crt/run_recomb.sh`, `raw-recomb/` (summaries, logs, class
tables, bench, callgrind, identity). The six classes §8 attributed to the
recombination are gone; the non-carrier residue listed above is retained and
not presented as clean. `mod_exp_core`/`BN_bn2binpad` in `crt_dec` are now
recorded as secret-dependent, which is a stronger finding than the encrypt-only
run could make.

## 11. F-CT-RSA-CRT-TAIL — fixed-schedule tail verification (2026-12-03)

**Status: MEASURED at one digest. The tail's result-derived base no longer
reaches the variable-time core: RSA contexts fall 180 → 43 (exponent-only
162 → 20), carrier 0, and `ct_release_gate.py` PASSes on the rebuilt pair. The
staging's own length reads are new T8 residue and are not claimed clean.**

### 11.1 Change

* `bn::mont::bn_mod_exp_mont_public_exponent` — a `pub(crate)` entry used only by
the RSA tail (`rsa_ossl_mod_exp`, the `is_mont_bn_mod_exp` arm). It runs the
fixed-pattern ladder at `LadderWidth::PublicExponent` (the public limb count of
`e`; one limb for 65537) and does **not** need a `BN_FLG_CONSTTIME` operand.
`LadderWidth::PublicExponent` now selects the constant-time path itself; the
three existing selectors (blinding refresh, SP 800-56B pairwise public step,
new tail) already ran the ladder.
* `bignum::zero_extend_storage` — zero-extends the base's storage to the
modulus' public limb count in place, leaving value and normalised length
unchanged; the entry then copies the base through
`copy_magnitude_fixed_width`. Without this, routing the result-derived `r0`
through `run_mont_ladder` made its `if ad.len() <= n` test (and the
`pad_secret` copy length) a tainted branch — the first build of this batch
produced exactly that carrier (`run_mont_ladder+0x4b`, static `0x56416b`).
* `bn_mod_exp_mont_impl` gains a `stage_fixed_base` flag (internal only; the
exported `BN_mod_exp_mont` signature is unchanged); every other caller passes
`false` and keeps its previous path.

### 11.2 Identity

| item | value |
|---|---|
| source | `81c858d94` + working tree (`src` fingerprint `34b522b3…`, 5 dirty files) |
| `bn/mont.rs` / `rsa/ossl.rs` | `96338e08…` / `ca60cb11…` |
| **candidate libcrypto** | **`67b1a25ef085539a6431810210822e3a6b248cd30ce525901d1c7308a0bfd404`** (17,294,480 B) |
| candidate libssl | `5185669486ca90d50dd6075b197ec01afe962931d7544437e8e1b9de41d59377` |
| build-id | `ba214ca4b9e6a0d5ad853fec55fd2bac7f4dc103` |
| before DSO (§10) | `75d1740c…` |
| canary-B (memory) | `9905dc99…` |

Venue: build in `openssl-rs-court:1`, run in `openssl-rs-court-tools:1`, both
8 GiB; build `memory.peak` 5,851,033,600 B, run `memory.peak` 271,990,784 B,
`oom=0 oom_kill=0`. Host `available` 26–27 GiB. The first `cargo test --lib`
of this batch aborted with rustc `SIGABRT` at `RLIMIT_DATA` 4 GiB (`memory.events`
shows no cgroup OOM); the direct rerun completed, so the suite result below is
from the completed run.

### 11.3 ctgrind, taints `p,q,d,dmp1,dmq1`

| case | before (75d1740c) | after (67b1a25e) | carrier |
|---|---:|---:|---:|
| `crt` | 180 | **43** | 0 |
| `crt_exp` | 162 | **20** | 0 |
| `crt_primes` | 180 | **43** | 0 |
| `crt_dec` | 180 | **43** | 0 |
| `crt_ctl` / `crt_dec_ctl` | 0 | 0 | 0 |
| `noncrt` | 9 | 9 | 0 |

Controls: `cmpcmp` 0/0; `cmpnaive` 4,096/1. Top-frame classes at `crt`: the
variable-time tail is gone (`divide_fallible` 42, `mul_fallible` 28, `memmove`
24, `memset` 15, `finish_grow` 12, `mod_exp_core` 6, `malloc` 4 and the drop glue
no longer appear). Remaining 43: `BN_bn2binpad` 9, `BN_sub` 8,
`BN_mod_exp_mont_consttime` 6, `BN_MONT_CTX_set` 6,
`mod_exp_core_consttime_from_parts_prepared` 4, `rsa_ossl_mod_exp` 3,
`normalise_consttime` 2, `BN_to_montgomery` 2, `BN_from_montgomery` 2, and
`bn_mod_exp_mont_public_exponent` 1. The last three are the **new** staging
read of `r0`'s normalised length (the T8 channel); they are residue, not carrier,
and are not claimed clean.

### 11.4 Correctness, timing, gate

* 161/161 authority lines identical, RSA 8/8; round-trip `CHECK rsa2048 verify=1`
hex byte-identical before/after; digest `e6333307e55a0325` for `crt`,
`crt_ctl`, `crt_dec` and `crt_dec_ctl`.
* `bench_api` RSA-2048 CRT, 20 iters × 5 runs: **632.732 µs → 654.117 µs
(+3.38 %)** median. Callgrind total Ir 21,140,262 → 22,362,894 (+5.78 %).
* `forensics/tools/ct_release_gate.py`: **PASS, exit 0** on
`67b1a25e` / libssl `51856694` / canary `9905dc99`; rsa rows 43/20/43/9,
carrier 0 in every row; canary fired 2 `key::decap` contexts.
* Local gate: `cargo fmt --check` clean, `cargo clippy --all-targets -- -D warnings`
clean, **2746 passed / 0 failed / 56 ignored** (floor 2745).

### 11.5 Files and residual

`forensics/ct-rsa-crt/build_tail_candidate.sh`, `run_tail.sh`, `raw-tail/`.
Residual: the T8 length channel is now touched at the staging entry (3 contexts);
the other 40 contexts are the §10 residue (result encoding, `BN_sub`,
`BN_MONT_CTX_set`, and the consttime pair exponentiation). No constant-time
claim is made for the staging length reads, and no physical/dudect channel was
measured.

## 12. Fixed-width storage initialisation (soundness, 2026-12-03)

**Status: obligation eliminated at the source level; local gate recorded below.**
This section corrects a *soundness* defect in the §10/§11 helpers, not their
timing claim. It adds no cryptographic result and does not change the §11
residue count.

### 12.1 The gap

`copy_magnitude_fixed_width` read `out.len() == width <= b.d.capacity()` and
then `*src.add(i)` for every `i in 0..width`. Capacity establishes allocation
extent, **not** initialisation: a `Vec` can have `capacity() >= width` while
`len() < width`, and the spare limbs are uninitialised. The old contract
therefore required the magnitude to have come from `store_consttime` at a width
at least `width`; that `resize(width, 0)` is what made the read defined. The
requirement lived only in a `# Safety` comment — the runtime capacity check
could not enforce it, and a safe-looking helper could read uninitialised
capacity. `zero_extend_storage` had the same documented-only postcondition.

### 12.2 The change

* `bignum::FixedWidth<'a>` — a borrowed magnitude whose storage is initialised
across a public width. It exposes `limbs() -> &'a [Limb]` (exactly `width`) and
`stored_len()`.
* `bignum::zero_extend_storage` now returns `Option<FixedWidth>` and is the only
constructor: it runs `grow_cleansed` (whose `resize(width, 0)` initialises every
admitted limb; allocation-free when capacity already covers `width`), trims via
`normalise_consttime`, and only then forms the slice. The initialisation is
**performed by the constructor**, not asserted by the caller.
* `bignum::copy_magnitude_fixed_width(out, &FixedWidth)` is now a **safe**
function. It indexes the initialised slice (`limbs[i]`, `i < out.len() ==
limbs.len()`); there is no raw read and no capacity precondition to discharge.
The constant-time `stored_len` mask is retained.
* `mont::bn_mod_exp_mont_public_exponent` builds the view and passes it to
`bn_mod_exp_mont_impl`; the impl copies into the staging buffer and drops the
view before the body can store through `r` (which may alias `a`).
`bn_mod_exp_mont_impl`'s `stage_fixed_base: bool` becomes
`staged_base: Option<FixedWidth<'_>>`; the other callers (`BN_mod_exp_mont`,
policy, blinding, SP 800-56B, tests) pass `None`.
* `rsa::rsa_crt_recombine_smooth` builds one view each for `r1` and `m1`
(`m1` becomes `*mut`, the temporary is exclusively borrowable) and scopes each
borrow so the final `store_consttime(r0, ...)` can still alias `r1`.

Allocation ordering is unchanged: the staging buffer is still allocated inside
`bn_mod_exp_mont_impl` after the even-modulus refusal. No allocation was added
to either call path; the `grow_cleansed` call is in-place because the producers
(`store_consttime`, or the prior extension) already sized the storage.

### 12.3 Mutation and tests

* `zero_extend_storage_initialises_the_whole_public_width` fills a "short value,
wide allocation" vector's spare capacity with `0xDEADBEEFCAFEBABE`, extends it,
and asserts `limbs()[1..]` is zero and `dst.d` is unchanged. Mutation: replace
`grow_cleansed`'s `v.resize(new_len, 0)` with `unsafe { v.set_len(new_len) }`;
the sentinel survives and the test fails.
* `fixed_width_copy_masks_spare_capacity_by_the_stored_length` constructs a
`FixedWidth` with residue past `stored_len` and asserts the copy returns zeros
there (the branch-free mask).

### 12.4 Obligation accounting

Eliminated: the uninitialised-capacity read in `copy_magnitude_fixed_width` (the
raw read and its `unsafe fn` are gone). Relocated: none. Hidden: 0. The T8
length residual is unchanged; this section makes no new timing claim.

> **Corrected 2026-12-03 — see §13.** The residue count is *not* unchanged by
> this refactor: the same harness and fixture report `crt` 52 / `crt_exp` 29 at
> the refactored tree, not 43 / 20. The sentence above is preserved as what was
> believed at the time; §13 measures and attributes the increase.

Files: `src/bn/bignum.rs`, `src/bn/mont.rs`, `src/rsa/ossl.rs`,
`src/bn/blinding.rs`, `src/rsa/sp800.rs`.

## 13. Correction — the FixedWidth refactor raises the residue count (2026-12-03)

**Status: measured. Not a cryptographic regression and not a carrier; a
nine-context residue regression, attributed entirely to `5920a6e98`, with the
width-derivation working-tree change proven neutral.**

### 13.1 Identity and comparability

| item | value |
|---|---|
| pre-refactor source | `f146e2ada` (parent of `5920a6e98`), `src` fingerprint **`34b522b3…`** |
| pre-refactor candidate | DSO `67b1a25e` (§11): `crt` **43** / `crt_exp` **20** |
| refactored source | `5920a6e98` (HEAD), `src` fingerprint **`279610f0…`** |
| refactored candidate | DSO `9a9f6a2c`: `crt` **52** / `crt_exp` **29** |
| width-derivation candidate | working tree over `5920a6e98`, DSO `ba10171c`: `crt` **52** / `crt_exp` **29** |
| harness source | `courts/phase18/timing/ct_rsa.c` = `6d91f56e…` (identical to §11) |
| fixture | `courts/phase18/timing/fixtures/rsa2048.der` = `e21dc604…` (identical to §11) |
| taint modes | `crt` = `p,q,d,dmp1,dmq1`; `crt_exp` = `d,dmp1,dmq1` (identical to §11) |

The parent's whole `src` tree fingerprints to `34b522b3…`, the exact source
recorded for `67b1a25e` in §11.2, and HEAD's fingerprints to `279610f0…`, the
tree that built `9a9f6a2c`. The harness source, fixture and taint modes are
byte-identical to §11, so the counts **are** comparable: the only changed input
is the refactor. A rebuild of the parent was therefore unnecessary — it is the
same source, not a different one. `court/tmp/measure/{before,after}` hold the
replayed logs.

### 13.2 Counts at `9a9f6a2c`

| case | 67b1a25e | 9a9f6a2c | carrier | errors |
|---|---:|---:|---:|---:|
| `crt` | 43 | **52** | 0 | 492 |
| `crt_exp` | 20 | **29** | 0 | 469 |
| `crt_primes` | 43 | **52** | 0 | 492 |
| `crt_dec` | 43 | **52** | 0 | 492 |
| `noncrt` | 9 | 9 | 0 | 263 |

The width-derivation change (`ba10171c`) reports the same 52 / 29 / 52 / 52, so
it changes no context count.

### 13.3 Per-class delta (identical for `crt` and `crt_exp`)

| class | 67b1a25e | 9a9f6a2c | delta | run addresses at `9a9f6a2c` |
|---|---:|---:|---:|---|
| `bn::bignum::zero_extend_storage` | 0 | 6 | **+6** | `0x4B46BAB`, `0x4B46B9A` (3 each) |
| `bn::limbs::normalise_consttime` | 2 | 6 | **+4** | `0x49E62B3`, `0x49E61F8` (3 each) |
| `bn::mont::bn_mod_exp_mont_public_exponent` | 1 | 0 | **−1** | (was `0x4AA696D` at `67b1a25e`) |
| every other class | — | — | 0 | unchanged |
| **total** | **43 / 20** | **52 / 29** | **+9** | |

`zero_extend_storage` (`src/bn/bignum.rs:511`) now performs the extension through
`limbs::grow_cleansed` (`:522`) and `limbs::normalise_consttime` (`:527`), so the
taint that previously surfaced once in `bn_mod_exp_mont_public_exponent` surfaces
six times in the constructor; `normalise_consttime` (`src/bn/limbs.rs:241`) gains
the four extra invocations. This is the T8 secret-derived-length channel relocated
from the caller into the constructor, not a new carrier: `carrier_contexts` is 0
in both runs and the width derivation does not move the number.

### 13.4 Consequence

`43 / 20` remains the correct count for the pre-refactor candidate `67b1a25e` and
is authoritative only for that candidate. The authoritative count for HEAD
`5920a6e98` / DSO `9a9f6a2c`, and for the width-derivation working tree, is
**`crt` 52, `crt_exp` 29** (primes/dec 52), carrier 0. The obligation stays OPEN
and no constant-time claim is made for the 52.

## 14. F-CT-RSA-CRT-FIXEDWIDTH — direct view from `store_consttime` storage (2026-12-03)

**Status: the §13 regression is defeated. The constructor no longer grows or trims
on the CRT path, both relocated classes are gone, and the totals fall to
`crt` 34 / `crt_exp` 11 (≤ 43 / 20) at carrier 0.**

### 14.1 Change

The durable fix the §13.4 note named: a consumer takes its view of a magnitude
that [`store_consttime_fixed`] already left at the public width, instead of
extending and re-trimming it.

* `bignum::store_consttime_fixed` is `store_consttime` without the trim: it
grows a shorter magnitude with zeros through `grow_cleansed` and leaves exactly
`width` limbs, every one initialised. Its only branches are on the producer's
**public** limb count.
* `bignum::FixedWidth::from_stored` is a **safe** constructor: it borrows the
magnitude's own `as_slice()`, which is already exactly `width` limbs and
initialised by the store; it returns `None` for any other length, so a
normalised magnitude cannot be read past its length. No raw pointer, no
`unsafe`, no capacity precondition.
* `zero_extend_storage` takes that fast path first and keeps the old growing
fallback only for a magnitude that is **not** at the width.
* `mont::bn_mod_exp_mont_consttime_x2_fixed` (crate-internal) stores the RSA CRT
halves fixed-width; the exported `BN_mod_exp_mont_consttime_x2` keeps the
normalised output contract. `rsa_crt_recombine_smooth` stores `r0` the same way.

### 14.2 Identity

| item | value |
|---|---|
| source | `2fcbfc028` + this working tree, `src` fingerprint **`0b27c633…`** (901 files) |
| candidate DSO | `d6e78597da188020e16c34b986d834ce906aa7c923d85c9f61c82e507d84e69d`, build-id `21fa52f6…` |
| candidate libssl | `d508e2a4954e044c79e6a40850d3b16614c2f8ccdea9aff8f32e290ae5953e0c` |
| harness / fixture | `courts/phase18/timing/ct_rsa.c` and `rsa2048.der` (`e21dc604…`), unchanged from §11 |
| taint modes | `crt` = `p,q,d,dmp1,dmq1`; `crt_exp` = `d,dmp1,dmq1` |

### 14.3 ctgrind at `d6e78597`

| case | §13 (`9a9f6a2c`) | `d6e78597` | carrier | errors |
|---|---:|---:|---:|---:|
| `crt` | 52 | **34** | 0 | 159 |
| `crt_exp` | 29 | **11** | 0 | 136 |
| `crt_primes` | 52 | **34** | 0 | 159 |
| `crt_dec` | 52 | **34** | 0 | 159 |
| `crt_ctl` / `crt_dec_ctl` | 0 | 0 | 0 | 0 |

### 14.4 Per-class delta (`crt`; `crt_exp` identical deltas)

| class | §13 | `d6e78597` | delta |
|---|---:|---:|---:|
| `bn::bignum::zero_extend_storage` | 6 | **0** | **−6** |
| `bn::limbs::normalise_consttime` | 6 | **0** | **−6** |
| `bn::mont::bn_mod_exp_mont_public_exponent` | 0 | 0 | 0 |
| **total** | **52 / 29** | **34 / 11** | **−18** |

The six `zero_extend_storage` contexts and all six `normalise_consttime` contexts
are gone: the constructor does no length-dependent work on these paths. The
remaining top frames are `BN_sub` 8, `bn::mont::bn_mod_exp_mont_consttime_stored`
6, `BN_MONT_CTX_set` 6, `mod_exp_core_consttime_from_parts_prepared` 4,
`rsa_ossl_mod_exp` 3, `BN_bn2binpad` 3, `BN_to_montgomery` 2, `BN_from_montgomery`
2. The `bn_mod_exp_mont_consttime_stored` six are the modulus-content admission
checks on `p`/`q` (the T6 residual), not length reads: they appear in `crt` and
vanish in `crt_exp`, where only the exponents are tainted.

### 14.5 Correctness and gate

* Authority differential: **161/161 lines identical**; **RSA 8/8** (round-trip
included).
* Output digest `e6333307e55a0325`, **identical** to §10/§11 (taint is metadata,
not arithmetic).
* `forensics/tools/ct_release_gate.py`: **PASS, exit 0** on this pair, memory-borne
canary **FIRED** (2 decap contexts), carrier 0 in every entry point.
* Local gate: `cargo fmt --all -- --check` clean; `cargo clippy --all-targets --
-D warnings` clean; `cargo test --lib -- --test-threads=4` **2749 passed / 0 failed /
56 ignored** (floor 2748; one new test).

### 14.6 Obligation accounting

Eliminated: the grow/trim work on the CRT path and both relocated length-read
classes. No UB traded back: the direct view is a **safe** borrow of the
magnitude's own `width`-limb slice, and the fixed store initialises every limb it
admits. The non-smooth path's `r0` is still produced by ordinary BN operations,
which do not guarantee width-initialised storage, so **that path keeps the
growing `zero_extend_storage`** — it is the path that genuinely needs extension.
The T6 modulus-content residue and the T8 normalised-length residual on public
outputs are unchanged and remain OPEN.

Files: `src/bn/bignum.rs`, `src/bn/mont.rs`, `src/rsa/ossl.rs`.

## 15. CRT private-component admission moved to ingestion (2026-12-03)

**Status: MEASURED at one candidate. `crt` 34→11, `crt_dec` 31→8; the six
modulus-admission classes are gone from the measured private operation, carrier
0, gate PASS. The item stays OPEN: `BN_sub` and `BN_bn2binpad` remain.**

### 15.1 Check inventory and decision

Checks reached from `rsa_ossl_private_encrypt`/`decrypt` (not from import):

| # | check | decision | action |
|---|---|---|---|
| 1 | `smooth` arm: `bitlen(p)==bitlen(q)` (`rsa_ossl_mod_exp`) | admission (balanced primes) | derived once at ingestion into `MontCtx.geometry_bits`; the operation reads the stored public value (live bit lengths only if the key was re-set) |
| 2 | `rsa_crt_recombine_smooth`: `pd.len()==pw`, `qd.len()==pw`, `iqmp` non-empty/`<=pw` | admission (CRT shape) | removed from the operation; `RSA_check_key` (`n=p*q`, primes) and the fixed-width helpers' geometry refusals establish it; `iqmp==0` now falls back like the authority |
| 3 | `BN_MONT_CTX_set`/`mont_set`: `significant_len` + parity on `p`,`q` | admission (odd, public width) | `mont_set_admitted()` at import/prewarm; cache reused, no per-operation scan |
| 4 | `bn_mod_exp_mont_consttime_stored`: `context_matches` width/content | consistency admission | skipped only for the key's own cache tagged by `dirty_cnt`; exported API unchanged |
| 5 | `ladder_geometry`: `significant_len`/parity/one on the modulus | admission (odd, width) | admitted-width path skips it; generic API unchanged |
| 6 | `n_bits<=0`, `pw==0`, `nn>prod_len` | per-operation public bounds | kept |
| 7 | `BN_sub` (tail verify/fallback), `BN_bn2binpad` (export) | per-operation result paths | kept |

`RSA_set0_key`/`RSA_set0_factors` now drop the ingestion caches at the mutation
boundary (`rsa_clear_cached_mont`), so a re-set key never reuses a context
prepared for its old value.

### 15.2 ctgrind before/after (`courts/phase18/timing/ct_rsa.c`)

| case | before | after | carrier |
|---|---:|---:|---:|
| `crt` | 34 | **11** | 0 |
| `crt_exp` | 11 | **11** | 0 |
| `crt_dec` | 31 | **8** | 0 |
| `crt_primes` | 34 | **11** | 0 |
| `crt_ctl` / `crt_dec_ctl` | 0 | 0 | 0 |

Six removed classes at `crt` (23 contexts): `BN_MONT_CTX_set` 6,
`bn_mod_exp_mont_consttime_stored` 6, `mod_exp_core_consttime_from_parts_prepared`
4, `rsa_ossl_mod_exp` 3, `BN_to_montgomery` 2, `BN_from_montgomery` 2. Remaining:
`BN_sub` 8 and `BN_bn2binpad` 3 in `crt` (`BN_bn2binpad` 0 in `crt_dec`, whose
export already uses the fixed-width path). Output digest `e6333307e55a0325`
unchanged for all four modes.

### 15.3 Compatibility (valid, malformed, boundary keys)

`raw-admission/crt_admission_diff.c` loads one DSO per process and edits a key
through `RSA_set0_*` before any operation. Against the 3.6.4 authority:
**valid, `p_even`, `iqmp_wide`, `n_plus2` identical; `iqmp_zero` now identical**
(previously the candidate refused it). Three divergences are **unchanged and
pre-existing** — `p_small`, `p_short`, `q_small` (unbalanced primes take the slow
path; the candidate rejects, the authority falls back to `d`); they reproduce at
`d848e173` and `75d1740c`, so this batch introduced none. `RSA_check_key` still
rejects every malformed shape at the boundary with the existing `RSA_CHK` family.

### 15.4 Identity and gate

| item | value |
|---|---|
| source commit | `76f49e5c8` |
| `src` tree fingerprint | `bc72475b…` (901 files) |
| libcrypto `sha256` | `67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57` |
| libssl `sha256` | `ba27da95ad80d0d2b9556644bbb94dcb978513d0583d2f9b9807ae2b97c7e3fd` |

`forensics/tools/ct_release_gate.py`: **PASS, exit 0**, carrier 0 in every entry
point, memory-borne canary FIRED (2 `key::decap` contexts). Local gate:
`cargo fmt --all -- --check` clean; `cargo clippy --all-targets -- -D warnings`
clean; `cargo test --lib -- --test-threads=4` **2753 passed / 0 failed / 56
ignored** (floor 2752). Build `memory.peak` 5,851,033,600 B at an 8 GiB cap.

Files: `src/bn/mont.rs`, `src/bn/arith.rs`, `src/rsa/ossl.rs`, `src/rsa/asn1.rs`,
`src/rsa/object.rs`; raw evidence `forensics/ct-rsa-crt/raw-admission/`.

### 15.5 Tail congruency at a fixed width (2026-12-03)

**Status: MEASURED at one candidate. The last `BN_sub` is gone from the measured
private operation. `crt` 11→4 (3 `BN_bn2binpad` public-signature export + 1
decision), `crt_exp` 11→4, `crt_dec` 8→1; carrier 0, gate PASS. The item stays
OPEN only for the single congruency decision and the public output conversion.**

The eight `BN_sub` contexts were all `BN_sub(vrfy, vrfy, i)` in
`rsa_ossl_mod_exp` (`rsa_ossl_private_encrypt ← run_crt`): three
significant-length scans of `vrfy` (`0x5098E7/8E9/8EE` in the `67371d71` DSO),
one trimmed-length compare (`0x509913`), four magnitude-compare contexts
(`0x509924/92A/92E/932`); no `normalise` (the operands are equal, so `BN_sub`
stores an empty defined magnitude and `sub_fallible` is not reached).

Replacement: `bn_mod_exp_mont_public_exponent` stores `vrfy` at the modulus'
public limb count (`fixed_top`); `zero_extend_storage_mut` exposes that storage
(no allocation); `mod_sub_fixed_top_in_place` (the in-place core of the audited
`mod_sub_fixed_top_into`) computes `(vrfy - i) mod n` branch-free, and a
branchless OR fold is zeroed. A public top-bit/width guard retains the
`BN_sub` path for a representation outside the geometry (custom method table,
unusual modulus).

The single after-context is `rsa_ossl_mod_exp`'s `test; jne` after the fold:
the congruent/fallback decision, one bit, always congruent in a correct
operation. It is not a residue trim and is not claimed clean. `BN_bn2binpad` 3
in `crt` is the public-signature output boundary (`rsa_ossl_private_encrypt`),
retained; `crt_dec` is 0.

`crt_admission_diff.c`: identical to the authority except the three unchanged
pre-existing divergences (`p_small`, `p_short`, `q_small`). Digest
`e6333307e55a0325`. Local gate: fmt/clippy clean, `cargo test --lib --
--test-threads=4` **2755 passed / 0 failed / 56 ignored**.

Identity: source `1d162c791`, libcrypto `a64e009e…`, before `67371d71…`.
Files: `src/bn/mont.rs`, `src/bn/limbs.rs`, `src/bn/bignum.rs`, `src/bn/blinding.rs`,
`src/rsa/ossl.rs`, `src/rsa/sp800.rs`; raw evidence
`forensics/ct-rsa-crt/raw-tailsub/` (`RESULT.md`, `IDENTITY.txt`).

## 16. F-CT-RSA-CRT-RECOMB closure adjudication (2026-12-03)

**Status: DONE (ledger) — decision (a), closed within the stated scope.** Evidence
identity: source `282f21615` (src fingerprint `ff4760bb…`), libcrypto
`a64e009e…`, build-id `d8b55dbc…`, harness `6d91f56e…` / binary `d53765e0…`,
fixture `e21dc604…`, digest `e6333307e55a0325`; raw evidence `raw-tailsub/`.
Final state: `crt` 4, `crt_exp` 4, `crt_primes` 4, `crt_dec` 1, carrier 0,
gate PASS.

| remaining context | count / modes | final classification | evidence |
|---|---|---|---|
| `BN_bn2binpad` | 3 in `crt`, `crt_exp`, `crt_primes`; 0 in `crt_dec` | **AUTHORISED OUTPUT (declassification boundary)** | Call chain `BN_bn2binpad ← rsa_ossl_private_encrypt` (`ct_rsa.c:181`). Contexts at `BN_bn2binpad+0x69/0x96/0xB4` (VMA `0x22E779/7A6/7C4`): the `limbs::bit_len` top-limb zero scan and the two `div_ceil(8) > tolen` fit checks. The only tainted reads are the result's significant length and the bytes emitted; the result is the public signature the function returns. |
| `rsa_ossl_mod_exp` | 1 in every mode (`crt`, `crt_exp`, `crt_primes`, `crt_dec`) | **INHERENT FAULT DECISION** | `jne` at VMA `0x57539B` (log `0x4DC739B`), after the branchless OR fold of the fixed-width `(vrfy - I) mod n`. It reveals one bit: whether the CRT result re-encrypts to the input modulo `n`. Correct operations are always congruent (branch not taken); a mismatch triggers the unblinded `d` recomputation. The authority performs the same check (`BN_sub`/`BN_nnmod` + `BN_is_zero`, then fallback), so the decision is inherent to the fault check and carries no private-value information beyond that signal. |
| `crt_dec`'s single context | 1 | **same INHERENT FAULT DECISION** | Same VMA and call chain, `rsa_ossl_mod_exp ← rsa_ossl_private_decrypt`. It is not the plaintext export; the export is fixed-width and contributes 0 contexts. The comparison is against the public ciphertext, and its correct-operation outcome is invariant. |

**Decision (a): the original claim is discharged.** No context remains whose
branch is a function of a private intermediate's length or magnitude: the
recombination and tail verify are fixed-width, the only output-value reads are
the public signature's serialization, and the only other branch is the one-bit
congruent/fallback decision the authority also makes. The residue is classified,
not claimed clean; the decision is not claimed constant-time.

**Scope.** Modes `crt` (`p,q,d,dmp1,dmq1`), `crt_exp` (`d,dmp1,dmq1`),
`crt_primes` (`p,q`), `crt_dec` (`p,q,d,dmp1,dmq1`); pinned 2048-bit two-prime
`rsa2048.der`; builtin method table (`is_mont_bn_mod_exp` true); smooth
equal-width-prime CRT arm (`ex_primes == 0`); odd modulus with its top bit set;
`RSA_blinding_off` in the harness.

**Not covered.** Custom method tables (`meth->bn_mod_exp != BN_mod_exp_mont`,
which keep the authority's `BN_sub` + reduction path), unusual moduli (no top
bit / non-generated geometry; the public guard falls back), non-smooth
(unbalanced-prime) CRT combine, multiprime / extra-prime CRT, the
fault-triggered fallback computation (the harness measures correct operations
only), `noncrt` (separate item: 263 errors / 9 contexts), and physical timing
(dudect/BINSEC), which remains `NOT_RUN`.
