# Machine-code relational timing — do two signs that differ only in a secret execute the same instructions?

**Verdict.** On the deployment candidate's fixed-nonce P-256 signing region,
every tested pair of secret classes is **instruction-identical in the
per-address sense**: for each ELF object and object-relative instruction
address, the self execution count is the same, and every collected branch has
the same executed/taken counts. That is stronger than equal totals. It is a
checked property over the declared class population, not a cycle-level proof and
not a proof over all inputs. The calibration pair (P-256 vs P-384) and a
public-data control (a one-limb vs four-limb digest) both **do** differ, so the
method is shown to detect real differences.

This report is deliberately separate from the statistical dudect work
(`KEYCLASS.md`) and the aggregate instruction counts (`KEYCLASS-OUTLIER.md`): the
claim here is relational and per-instruction, not a total and not a wall-clock
statistic.

---

## 1. Summary table

| population | classes | pairs | every pair `ndiff = 0`? | every pair `jdiff = 0`? |
|---|---:|---:|---|---|
| `d` significant limbs (1,2,3,4) | 4 | 6 | **yes** | **yes** |
| `d` Hamming weight (2,64,129) at bit length 256 | 3 | 3 | **yes** | **yes** |
| caller-supplied nonce (5 range/shape classes) | 5 | 10 | **yes** | **yes** |
| public digest control (3 four-limb, 1 one-limb) | 4 | 6 | 3 of 6 (the three involving the one-limb digest differ) | 3 of 6 |
| negative control (same key object) | 2 | 1 | **yes** | **yes** |
| calibration (P-256 vs P-384) | 2 | 1 | **no — must differ** | **no** |
| determinism (same class, repeated run) | — | 3 | **yes** | **yes** |

`ndiff` is the number of instruction addresses whose execution count differs.
`jdiff` is the number of `(branch source, target)` arcs whose executed/taken
counts differ. Total instruction counts are reported only as context; they are
not the claim.

The calibration pair `calib_c0` (P-256) vs `calib_c1` (P-384) differs at **3,542
instruction addresses** and **119 jump arcs**, with `Δtotal = −46,370` Ir. The
method therefore detects a genuinely different code path.

---

## 2. Subject identity

Measured artifact — the actual deployment candidate DSO, loaded at run time:

```
stripped   court/frc4/canddf59/lib/libcrypto.so.3
sha256     642d3e74955112149bf0a74eb6968a9f74106cf0242943c12133690e3098bb52
build-id   d4d2ffc5e70e2ee0fc6e7f4123c5ef84c9eabf35
source     df5952ee512fc09400c4b36dbc6ac386002cbd87
```

`df5952ee` is a descendant of `eea6f810` ("the private scalar now enters at
fixed width"), so this candidate contains the staging repair.

The digest was checked before and after the whole matrix (and before and after
the build); it was unchanged. The unstripped companion
`court/frc4/canddf59/candidate/libcrypto.so.3.unstripped`
(`68e753ee…`, same build-id, identical `.text` per the candidate receipt) was
used **only** to attribute file/line to addresses; the callgrind function names
come from the stripped DSO's retained `.symtab` (the "stripped" artifact removes
`.debug_*`, not `.symtab`).

Harness: a purpose-built C program, one binary, class selected by an argument:

```
court/frc4/mrt/mrt_sign
sha256  a8ba4e3014679fbf69916cdcbe65c0115663297e6e9be4e7c165b005eedbfd40
NEEDED  libcrypto.so.3, libc.so.6
source  evidence/frc3/dso/machine-relational/harness/mrt_sign.c
```

The same binary was used for every class. It was built once (after the class
list was final), and it was not rebuilt or modified between classes. It links
`libcrypto.so.3` by SONAME; the DSO actually loaded is selected with
`LD_LIBRARY_PATH` pointing at the retained deployment directory above.

---

## 3. Method

### 3.1 Workload and region

Each run performs exactly `K = 5` signs of a fixed 32-byte message digest with a
caller-supplied `(kinv, r)` pair:

```
ECDSA_do_sign_ex(msg, 32, kinv, r, EC_KEY)
```

`ECDSA_do_sign_ex` consumes a caller nonce only when both `in_kinv` and `in_r`
are non-NULL. Supplying both fixes the nonce, so the only inputs that vary
between classes are the ones named by the class. The `(kinv, r)` pair is derived
once per class, before instrumentation.

Instrumentation covers **only** the five signing calls plus `ECDSA_SIG_free`.
Key construction/import, nonce derivation, and sign+verify validation all happen
before `CALLGRIND_START_INSTRUMENTATION`. This is the per-signature region: it
excludes the one-time key-import cost (which is where `new_fixed_width_private`
stages `d` once; see §8/§9).

```
CALLGRIND_ZERO_STATS;
CALLGRIND_START_INSTRUMENTATION;
for 5 signs { ECDSA_do_sign_ex(...); ECDSA_SIG_free(...); }
CALLGRIND_STOP_INSTRUMENTATION;
CALLGRIND_DUMP_STATS;
```

### 3.2 Per-instruction collection

```
valgrind --tool=callgrind --instr-atstart=no \
    --dump-instr=yes --collect-jumps=yes \
    --callgrind-out-file=<run>.data  mrt_sign bench EXP CLASS 5
```

`--dump-instr=yes` records a **self (exclusive) count for every instruction
address**; `--collect-jumps=yes` records the branch associations (`jump=`,
`jcnd=`). Instruction addresses in the callgrind dump are **object-relative**
(the same value as the ELF symbol's `st_value`), which is what makes addresses
comparable across runs and directly resolvable against the ELF.

### 3.3 Parser and its validation

`scripts/compare_instr.py` parses the dump per the Callgrind Format
Specification:

* regular cost lines are self costs;
* the cost line immediately after a `calls=` line is the **call-arc inclusive**
  cost and is **not** added to the caller's self count (the parser skips exactly
  that line);
* `jump=`/`jcnd=` lines are associations, not self costs;
* `*`, `+N`, `-N` subpositions are resolved against the last cost line's
  subposition;
* object/function/file name compression (`ob=(id)`, `cob=(id)`, …) is resolved
  through shared ID maps.

Validation: for all 22 runs, the parser's summed self count equals
`callgrind_annotate`'s `PROGRAM TOTALS` exactly (see the
"Parse/validation" table in `logs/compare.txt`). The parser reproduces the
valgrind log's `I refs` value for the pilot run (16,313 for `K=2`) as well.

The comparison key is `(ELF object, instruction address) -> self count`, not the
total. A pair is instruction-identical **only if every key has the same count**,
including keys present in one run and absent (count 0) in the other.

Jumps: for each `(source address, target address)` the parser records
`(executed, taken)` from `jump=`/`jcnd=`. A pair is branch-identical only if
every arc has the same pair.

Determinism: `limbs_c3` was run three times (the matrix run plus `repeatA`,
`repeatB`). All three are identical in both counts and jumps (`ndiff = 0`,
`jdiff = 0`), so cross-run address comparison is sound under this valgrind.

### 3.4 What the region contains

For the P-256 runs the region executes 40,775 instructions (8,155 per sign) over
3,268 distinct addresses and 80 jump arcs. The largest self-cost functions are
the expected signing path:

```
10,360  openssl_rs::ec::p256::mont_reduce_into
 4,640  <P256Scalar>::from_canonical_reduced
 3,570  openssl_rs::bn::bignum::from_bytes          (BN_bin2bn of the digest)
 3,200  _int_free
 2,345  openssl_rs::ec::p256::fixed_base::sign_adopted
 2,240  <P256Scalar>::mul
 2,050  malloc
 1,960  openssl_rs::ec::p256::fixed_base::try_sign_scalar
 1,200  free
   960  openssl_rs::ec::ecdsa_ossl::sign_sig_impl
   815  openssl_rs::ec::p256::fixed_base::admits
   535  openssl_rs::ec::p256::fixed_base::import_scalar
   415  BN_nnmod
   370  openssl_rs::bn::limbs::divide_fallible
```

---

## 4. Class populations

Exact per-class values (`d`, `k`, derived `k`, `r`, `kinv`, digest) are recorded
verbatim in `logs/classes.txt`, produced by `mrt_sign describe EXP CLASS` before
the matrix. Every class validates by sign+verify outside the region.

### 4.1 Private scalar `d` — significant limbs

All four classes have Hamming weight 2; only the normalised limb count and bit
length change. All are canonical (`d < n`).

| class | `d` | bit length | 64-bit limbs | weight |
|---|---|---:|---:|---:|
| `limbs_c0` | `2^63 + 1` | 64 | 1 | 2 |
| `limbs_c1` | `2^127 + 1` | 128 | 2 | 2 |
| `limbs_c2` | `2^191 + 1` | 192 | 3 | 2 |
| `limbs_c3` | `2^255 + 1` | 256 | 4 | 2 |

### 4.2 Private scalar `d` — Hamming weight at matched length

Bit length 256 and four limbs in every class; only the weight changes. The top
byte is below the order's `0xFF`, so every value is canonical.

| class | `d` pattern | bit length | limbs | weight |
|---|---|---:|---:|---:|
| `weight_c0` | `0x8000…0001` | 256 | 4 | 2 |
| `weight_c1` | `0x8000…7fff…ff` (63 low bits set) | 256 | 4 | 64 |
| `weight_c2` | `0xd555…5555` | 256 | 4 | 129 |

### 4.3 Caller-supplied nonce

`d` is fixed at `2^255 + 1` and the digest is fixed. Classes 0–2 vary the nonce
`k`'s range; classes 3–4 supply a **short secret `kinv`** directly (so the
normalised limb count of the operand actually consumed varies) and derive
`k = kinv⁻¹ mod n`. In every class `r = x(k·G) mod n` is a full four-limb
residue.

| class | `k` | `kinv` limbs | `r` limbs | what varies |
|---|---|---:|---:|---|
| `nonce_c0` | `2^63 + 1` (one limb) | 4 | 4 | nonce range |
| `nonce_c1` | `2^191 + 1` (three limbs) | 4 | 4 | nonce range |
| `nonce_c2` | `n − 2` (high range) | 4 | 4 | nonce range |
| `nonce_c3` | `kinv⁻¹`, with `kinv = 2^63 + 1` | **1** | 4 | secret-kinv limb count |
| `nonce_c4` | `kinv⁻¹`, with `kinv = 2^191 + 1` | **3** | 4 | secret-kinv limb count |

Example values (full hex in `logs/classes.txt`):

```
nonce_c0  kinv = AD2DB572AF62724FF64222C9FDCB4323E617D6DE81976BBBE756C9A6B813F483
          r    = C20431C40BA25E0A9FC50F97219772C0D950C96FFC6ED1A7C6B951B716A86CB0
nonce_c2  kinv = 7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8
          r    = 7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978
nonce_c3  kinv = 8000000000000001                                  (one limb)
          r    = 587ED6C7D9B95E7A34BF0950FC02F74269F24D53AA7B24F7DC9837E82D6D93FB
nonce_c4  kinv = 800000000000000000000000000000000000000000000001  (three limbs)
          r    = 5B10E35446E79639509460683BE119921FD2BEA89DAADF920C49ED3C2E78EEF6
```

### 4.4 Message digest — public control

`d` and the nonce are fixed. The digest is `PUBLIC_DATA` (the source itself
classifies it so at `src/ec/ecdsa_ossl.rs`). Three classes are four-limb values
below `n`; one is a one-limb value.

| class | digest | limbs |
|---|---|---:|
| `digest_c0` | `030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc` | 4 |
| `digest_c1` | `400a1118…c7ced5dc` | 4 |
| `digest_c2` | `7f0a1118…c7ced5dc` | 4 |
| `digest_c3` | `0000…0001` | **1** |

### 4.5 Calibration and negative control

| class | curve | `d` | nonce |
|---|---|---|---|
| `calib_c0` | P-256 | `2^255 + 1` | `k = 0x5a…5a` (32 bytes) |
| `calib_c1` | P-384 | `2^383 + 1` | `k = 0x5a…5a` (48 bytes) |
| `negctl_c0/1` | P-256 | same **EC_KEY object** | same `(kinv, r)` |

`calib` must differ: P-384 leaves the typed P-256 fixed-base path and takes the
generic curve path. `negctl` must not differ.

---

## 5. Results

Full pairwise tables are in `logs/compare.txt`; the machine record of every
differing address and jump arc is in `logs/differing-addresses.json`.

### 5.1 Secret private scalar — limbs

| pair | total A | total B | Δtotal | **ndiff** | **jdiff** |
|---|---:|---:|---:|---:|---:|
| `limbs_c0` vs `limbs_c1` | 40,775 | 40,775 | 0 | **0** | **0** |
| `limbs_c0` vs `limbs_c2` | 40,775 | 40,775 | 0 | **0** | **0** |
| `limbs_c0` vs `limbs_c3` | 40,775 | 40,775 | 0 | **0** | **0** |
| `limbs_c1` vs `limbs_c2` | 40,775 | 40,775 | 0 | **0** | **0** |
| `limbs_c1` vs `limbs_c3` | 40,775 | 40,775 | 0 | **0** | **0** |
| `limbs_c2` vs `limbs_c3` | 40,775 | 40,775 | 0 | **0** | **0** |

### 5.2 Secret private scalar — Hamming weight

| pair | Δtotal | **ndiff** | **jdiff** |
|---|---:|---:|---:|
| `weight_c0` vs `weight_c1` | 0 | **0** | **0** |
| `weight_c0` vs `weight_c2` | 0 | **0** | **0** |
| `weight_c1` vs `weight_c2` | 0 | **0** | **0** |

### 5.3 Secret nonce (all 10 pairs)

Every pair among `nonce_c0 … nonce_c4` has total 40,775, `Δtotal = 0`,
**`ndiff = 0`**, **`jdiff = 0`**. That includes the pairs whose secret `kinv`
has 1 limb vs 3 limbs vs 4 limbs.

### 5.4 Public digest control

| pair | total A | total B | Δtotal | ndiff | jdiff |
|---|---:|---:|---:|---:|---:|
| `digest_c0` vs `digest_c1` | 40,775 | 40,775 | 0 | **0** | **0** |
| `digest_c0` vs `digest_c2` | 40,775 | 40,775 | 0 | **0** | **0** |
| `digest_c1` vs `digest_c2` | 40,775 | 40,775 | 0 | **0** | **0** |
| `digest_c0` vs `digest_c3` | 40,775 | 40,735 | +40 | **34** | **7** |
| `digest_c1` vs `digest_c3` | 40,775 | 40,735 | +40 | **34** | **7** |
| `digest_c2` vs `digest_c3` | 40,775 | 40,735 | +40 | **34** | **7** |

The three same-shape four-limb digests are identical. The one-limb digest
differs. This is a **public-data** difference and is analysed in §6.1. It is also
a sensitivity control: the method is not reporting equality for all differing
inputs.

### 5.5 Negative control and determinism

| pair | **ndiff** | **jdiff** | Δtotal |
|---|---:|---:|---:|
| `negctl_c0` vs `negctl_c1` (same key object) | **0** | **0** | 0 |
| `limbs_c3` vs `limbs_c3_repeatA` | **0** | **0** | 0 |
| `limbs_c3` vs `limbs_c3_repeatB` | **0** | **0** | 0 |
| `limbs_c3_repeatA` vs `limbs_c3_repeatB` | **0** | **0** | 0 |

No pair was observed with equal totals but differing addresses. The comparison
is nevertheless per-address; a differing address is reported even if the total
would cancel.

---

## 6. Differing-address analysis

### 6.1 The public digest control (34 addresses, 7 jump arcs)

`digest_c3` (one-limb digest) vs `digest_c0` (four-limb). Counts are self
instruction counts for `K = 5` signs. `A` = four-limb digest, `B` = one-limb
digest.

| object | address | function (symbol containing the instruction) | A | B | Δ |
|---|---|---|---:|---:|---:|
| libcrypto.so.3 | `0x163450` | `bn::bignum::from_bytes` | 5 | 20 | −15 |
| libcrypto.so.3 | `0x163456` | `bn::bignum::from_bytes` | 5 | 20 | −15 |
| libcrypto.so.3 | `0x163458` | `bn::bignum::from_bytes` | 0 | 15 | −15 |
| libcrypto.so.3 | `0x16345b` | `bn::bignum::from_bytes` | 0 | 15 | −15 |
| libcrypto.so.3 | `0x3c8190` | `ec::ecdsa_ossl::sign_sig_err` | 20 | 5 | +15 |
| libcrypto.so.3 | `0x3c8198` | `ec::ecdsa_ossl::sign_sig_err` | 20 | 5 | +15 |
| libcrypto.so.3 | `0x3c819b` | `ec::ecdsa_ossl::sign_sig_err` | 20 | 5 | +15 |
| libcrypto.so.3 | `0x3c819e` | `ec::ecdsa_ossl::sign_sig_err` | 20 | 5 | +15 |
| libcrypto.so.3 | `0x4aa745` | `bn::limbs::divide_fallible` | 5 | 0 | +5 |
| libcrypto.so.3 | `0x4aa750` | `bn::limbs::divide_fallible` | 5 | 0 | +5 |
| libcrypto.so.3 | `0x4aa754` | `bn::limbs::divide_fallible` | 5 | 0 | +5 |
| libcrypto.so.3 | `0x4aa756` | `bn::limbs::divide_fallible` | 5 | 0 | +5 |
| libcrypto.so.3 | `0x4aa75a` | `bn::limbs::divide_fallible` | 5 | 0 | +5 |
| libcrypto.so.3 | `0x4aa75e` | `bn::limbs::divide_fallible` | 5 | 0 | +5 |
| libc.so.6 | `0x9895d` | `malloc` | 50 | 45 | +5 |
| libc.so.6 | `0x98961` | `malloc` | 50 | 45 | +5 |
| libc.so.6 | `0x98965` | `malloc` | 50 | 45 | +5 |
| libc.so.6 | `0x152a89` | `__memcpy_avx_unaligned_erms` | 10 | 5 | +5 |
| libc.so.6 | `0x152a8d` | `__memcpy_avx_unaligned_erms` | 10 | 5 | +5 |
| libc.so.6 | `0x152a91` | `__memcpy_avx_unaligned_erms` | 10 | 5 | +5 |
| libc.so.6 | `0x152a97` | `__memcpy_avx_unaligned_erms` | 10 | 5 | +5 |
| libc.so.6 | `0x152a9d` | `__memcpy_avx_unaligned_erms` | 10 | 5 | +5 |
| libc.so.6 | `0x152aa1` | `__memcpy_avx_unaligned_erms` | 10 | 5 | +5 |
| libc.so.6 | `0x152aa7` | `__memcpy_avx_unaligned_erms` | 10 | 5 | +5 |
| libc.so.6 | `0x152aaa` | `__memcpy_avx_unaligned_erms` | 10 | 5 | +5 |
| libc.so.6 | `0x152ab0` | `__memcpy_avx_unaligned_erms` | 5 | 10 | −5 |
| libc.so.6 | `0x152ab3` | `__memcpy_avx_unaligned_erms` | 5 | 10 | −5 |
| libc.so.6 | `0x152ab5` | `__memcpy_avx_unaligned_erms` | 5 | 10 | −5 |
| libc.so.6 | `0x152ab8` | `__memcpy_avx_unaligned_erms` | 5 | 10 | −5 |
| libc.so.6 | `0x152b00` | `__memcpy_avx_unaligned_erms` | 0 | 5 | −5 |
| libc.so.6 | `0x152b05` | `__memcpy_avx_unaligned_erms` | 0 | 5 | −5 |
| libc.so.6 | `0x152b08` | `__memcpy_avx_unaligned_erms` | 0 | 5 | −5 |
| libc.so.6 | `0x152b0b` | `__memcpy_avx_unaligned_erms` | 0 | 5 | −5 |
| libc.so.6 | `0x152b10` | `__memcpy_avx_unaligned_erms` | 0 | 5 | −5 |

`logs/symbolize.txt` resolves each of these against the unstripped companion
with inline frames. The difference is entirely public-data handling:

* `from_bytes` → inlined `bn::limbs::normalise`: `BN_bin2bn` stores four
  limbs for a 32-byte input and `normalise` trims the zero high limbs. The
  one-limb digest (three zero high limbs) enters the trim body three times per
  sign; the four-limb digest never does;
* `divide_fallible` → inlined `limbs::cmp`: `BN_nnmod(m, m, order)` divides a
  four-limb numerator vs a one-limb numerator, taking a different comparison
  loop;
* `sign_sig_err` → inlined `BN_clear_free` → `limbs::cleanse_storage`: the
  cleansing loop iterates over the digest BIGNUM's **stored** limbs (4 for the
  four-limb digest, 1 after the one-limb digest's trim);
* `malloc`/`free`/`memcpy` follow from the different allocation size/path.

There is **no** private-key or nonce input in this comparison; `d` and `(kinv, r)`
are identical. The source classifies the digest as `PUBLIC_DATA`, so this is not
a secret-dependent difference. It is reported in full because the rule is that a
differing address is stated, not suppressed.

### 6.2 Calibration (P-256 vs P-384): 3,542 addresses, 119 jump arcs

`calib_c0` (P-256, 40,775 Ir, 3,268 addresses, 80 jump arcs) vs `calib_c1`
(P-384, 87,145 Ir, 2,440 addresses, 158 jump arcs): `Δtotal = −46,370`,
`ndiff = 3,542`, `jdiff = 119`, max per-address |Δ| = 720.

Top functions by number of differing addresses (net Δ = B − A):

| differing addresses | net Δ | function |
|---:|---:|---|
| 469 | −2,345 | `ec::p256::fixed_base::sign_adopted` |
| 392 | −1,960 | `ec::p256::fixed_base::try_sign_scalar` |
| 312 | +36,320 | `bn::arith::mont_mul_fallible` |
| 296 | −10,360 | `ec::p256::mont_reduce_into` |
| 232 | −4,640 | `<P256Scalar>::from_canonical_reduced` |
| 224 | −2,240 | `<P256Scalar>::mul` |
| 205 | +2,050 | `BN_mod_mul_montgomery` |
| 171 | +2,345 | `bn::arith::mod_add_reduced_ct` |
| 163 | −815 | `ec::p256::fixed_base::admits` |
| 148 | +855 | `_int_malloc` |
| 145 | +1,430 | `BN_to_montgomery` |
| 107 | −535 | `ec::p256::fixed_base::import_scalar` |
| 94 | +8,515 | `_int_free` |
| 67 | −335 | `ec::p256::fixed_base::stage_limbs` |

P-384 leaves the typed fixed-base path and runs the generic curve arithmetic;
the two code paths share almost no instruction addresses. The calibration
therefore demonstrates that this method reports differences when they exist. The
full 3,542-address list is in `logs/differing-addresses.json`
(`experiments.calib`).

---

## 7. Inlining and shared address ranges — effect on interpretation

Several facts limit what a single address may be attributed to. None of them
weakens the count comparison; all of them matter for reading the function names.

1. **Inlining.** The stripped DSO retains `.symtab`, so callgrind names the
   symbol that contains an address. That symbol is often the **enclosing**
   function, while the instruction belongs to an **inlined** callee. The
   supplement shows this directly: every differing digest address has an inline
   chain, e.g. `limbs::normalise` inside `from_bytes`,
   `BN_clear_free`/`cleanse_storage` inside `sign_sig_err`, `limbs::cmp` inside
   `divide_fallible`. `--dump-instr` names the containing function; file/line and
   the inline frames come from the unstripped companion. So "address in
   `from_bytes`" must not be read as "the `from_bytes` body executed"; it is a
   machine instruction in that function's extent, possibly an inlined helper.
2. **Out-of-line copies.** `stage_limbs` has its own out-of-line symbol
   (`0x2e3720`) and is called by `import_scalar`; small helpers (`as_ref`,
   `constant_time_lt_s`, `value_barrier`) are inlined into it. Both patterns
   coexist, so attribution cannot assume either.
3. **Identical-code folding / symbol aliases.** The binary contains many
   addresses that carry more than one symbol name. Examples from
   `logs/symbolize.txt`:
   `0x161ea0` = `BN_CTX_new` and `BN_CTX_secure_new`; `0x163650` and `0x1636c0`
   are each shared by many distinct `RawVec::<T>::grow_one` instantiations.
   A single address can therefore correspond to several source-level functions
   (they compiled to the same instructions).

**Interpretation.** The property is about **machine instructions**: the same
instruction at the same address executed the same number of times. Two distinct
source-level paths that compile to the same address are indistinguishable by
this property, and that is correct — they execute the same machine instruction.
Conversely, a function-level summary derived from `fn=` is an attribution aid,
not a claim that a particular source function ran. The per-address claim does
not depend on either attribution.

---

## 8. What the property establishes — and what it does not

**Established, for the declared class population on this candidate.**

* Across `d` limb counts 1/2/3/4 (weight matched), `d` Hamming weights 2/64/129
  (length matched), and five nonce classes including a one-limb and a three-limb
  secret `kinv`, the fixed-nonce P-256 signing region executes the **same
  dynamic instruction multiset**: every `(object, address)` has the same self
  count (6 + 3 + 10 pairs, `ndiff = 0`).
* Every collected branch arc has the same executed/taken counts (`jdiff = 0`), so
  branch-direction dependence is also ruled out at the granularity of the
  collected `jump=`/`jcnd=` arcs.
* The negative control (same key object) and the determinism repeats are
  identical, so the equalities are not an artefact of the harness or of run-to-run
  drift.
* The calibration (P-384) and the one-limb public digest differ, so the method
  detects real differences.

**Not established — the scope of the claim.**

* **Not cycle-level.** Equal instruction counts and equal branch decisions do not
  establish equal cycles. Memory latency, cache/TLB behaviour, store-to-load
  forwarding, speculation and branch-predictor state, port contention, frequency
  and voltage are not observed by callgrind.
* **Not address-independent.** Callgrind counts instructions, not memory
  addresses. In particular `stage_limbs` (`src/ec/p256/fixed_base.rs:935` in this
  candidate) selects the source index with a presence mask: an absent limb reads
  `d[0]` rather than a fixed offset. Its **instruction count** is constant (our
  nonce and digest classes confirm this), but the **selected address** still
  depends on the operand's normalised length. That residual is documented by the
  source and is not closed by this experiment. The same applies to any
  value-dependent memory access that does not change the instruction stream.
* **Not a proof over all inputs.** This is a checked property over a declared
  class population: four limb counts, three weights, five nonce classes, four
  digests. It says nothing about a `d` or nonce outside those classes, about
  invalid/non-canonical representations, or about a five-limb `d` that takes the
  generic path.
* **Not the nonce-generation phase.** The caller supplies `(kinv, r)`, so
  `BN_rand_range`, `k·G`, and `k⁻¹` are not in the region. The production
  `ECDSA_do_sign` (fresh nonce) path is a different, nonce-dominated workload and
  is not covered here.
* **Not key import.** Key construction and the one-time fixed-width staging
  (`new_fixed_width_private` → `stage_limbs`) happen before instrumentation. The
  per-signature region is what is compared; the one-time import-time residual
  (LEAKAGE-MODEL §3.8) is outside it.
* **Not other platforms.** One DSO build, one compiler, one CPU, one valgrind.
  No claim is made for another target, feature dispatch, or optimisation level.

**One-sentence scope.** For the tested secret classes, the deployment
candidate's fixed-nonce P-256 signing region is instruction-identical and
branch-identical; identical instruction counts rule out control-flow and
instruction-count dependence, but they do not establish cycle-level or
address-level independence, and they are a checked property over a declared
class population, not a proof over all inputs.

---

## 9. What remains unmeasured

1. Production `ECDSA_do_sign` with a fresh nonce (nonce draw, `k·G`, `k⁻¹`) —
   the workload that dominates a real signature.
2. Memory-address / cache / TLB traces (e.g. a memory-access or cachegrind
   counter) for the `stage_limbs` selected-address residual and for the
   modular-arithmetic operands.
3. Cycle-level and micro-architectural timing (dudect on the same candidate
   covers wall-clock statistically; this report does not).
4. `d` classes outside the population: non-canonical / four-limb `d ≥ n`,
   negative or five-limb `d` (generic path), zero, and `d` with other weights.
5. Nonce classes where `r` itself has fewer than four limbs. `r` is a uniform
   residue, so such a class cannot be constructed without solving a discrete log;
   only `kinv`'s limb count was varied directly.
6. P-521 and other curves; other DSO builds, compilers, CPUs, feature dispatch,
   and optimisation levels.
7. Miri/sanitizer/leakage-model checks; this is compatibility of the machine
   code, not a soundness or constant-time proof.

---

## 10. Retained evidence

Under `evidence/frc3/dso/machine-relational/` (all bound by the FRC package):

```
harness/mrt_sign.c                     harness source (one binary, class = argv)
scripts/build.sh                       build + identity checks + per-class validate
scripts/run_callgrind.sh               the 22-run matrix (sequential)
scripts/compare_instr.py               self-cost parser, vector + jump comparison
scripts/symbolize.py                   inline-frame and ICF/alias attribution
logs/build.identity                    subject/toolchain identity
logs/build.binary                      harness sha256 and NEEDED
logs/classes.txt                       every class's d/k/k_used/r/kinv/msg, verbatim
logs/run_index.txt                     22 runs: exp, class, K, rc
logs/run.identity                      subject + harness digest at run time
logs/compare.txt                       parse validation + every pairwise table
logs/differing-addresses.json          every differing address and jump arc
logs/symbolize.txt                     differing addresses with inline chains; ICF aliases
callgrind/<tag>.data                   raw callgrind dump (program-termination part)
callgrind/<tag>.data.1                 raw per-instruction region dump (the measured part)
callgrind/<tag>.log                    valgrind log (I refs, rc)
callgrind/<tag>.annotate.txt           callgrind_annotate cross-check
```

The harness binary itself lives under the gitignored `court/frc4/mrt/mrt_sign`
(sha256 `a8ba4e30…`) and is rebuilt deterministically by `scripts/build.sh`.

Subject digest `642d3e74…` was checked before the build, after the build, before
the matrix and after the matrix: unchanged.

---

## 11. Commands (inside the memory-capped court)

```sh
# 2 GiB court (cap = min(4g, available-8g) = 2g; available was 10 GiB)
export OPENSSL_RS_COURT_NAME=openssl-rs-mrt
export OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1
export OPENSSL_RS_COURT_MEM=2g OPENSSL_RS_COURT_MEMSWAP=2g OPENSSL_RS_COURT_MEMRES=2g
sh docker/openssl-rs-court.sh up

# build once (checks subject digest + build-id; validates every class)
sh docker/openssl-rs-court.sh exec \
   sh evidence/frc3/dso/machine-relational/scripts/build.sh

# 22 callgrind runs, one process at a time
sh docker/openssl-rs-court.sh exec \
   sh evidence/frc3/dso/machine-relational/scripts/run_callgrind.sh 5

# parse + compare (+ jump arcs)
sh docker/openssl-rs-court.sh exec sh -c 'cd /work && \
   python3 evidence/frc3/dso/machine-relational/scripts/compare_instr.py \
     evidence/frc3/dso/machine-relational/callgrind'

# inline-frame / alias attribution
sh docker/openssl-rs-court.sh exec sh -c 'cd /work && \
   python3 evidence/frc3/dso/machine-relational/scripts/symbolize.py \
     evidence/frc3/dso/machine-relational/callgrind \
     court/frc4/canddf59/candidate/libcrypto.so.3.unstripped \
     evidence/frc3/dso/machine-relational/logs/symbolize.txt'
```

Environment: 13th Gen Intel Core i9-13900K, 30 logical CPUs, Linux
7.3.5-2-cachyos x86-64, `cc` Debian 12.2.0, valgrind 3.19.0. Court cgroup
`memory.max = 2,147,483,648 B`, `memory.peak = 341,106,688 B`,
`memory.events oom=0 oom_kill=0`; host `available` was 10 GiB before the run;
cap `min(4g, 10−8g) = 2g`; one heavy command at a time.

---

## 12. Package

`evidence/frc/PACKAGE.json` was regenerated with `--write` and passes `--check`
(exit 0), binding this report and the retained data above.
