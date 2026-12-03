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
residue, not as a pass; `rsa-crt` is **not** presented as a clean result.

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

## 8. Files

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
