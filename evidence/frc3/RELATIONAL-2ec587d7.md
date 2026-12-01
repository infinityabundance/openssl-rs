# Machine-code relational timing on candidate `2ec587d7` — do two signs that differ only in a secret execute the same instructions?

**Verdict (subject `2ec587d7`, build-id `9ec9249d`).** On the deployment
candidate's fixed-nonce P-256 signing region, every tested pair of secret classes
is **instruction-identical in the per-address sense**: for each ELF object and
object-relative instruction address the self execution count is the same, and
every collected branch has the same executed/taken counts. That is stronger than
equal totals. The calibration pair (P-256 vs P-384) and a public-data control (a
one-limb vs four-limb digest) both **do** differ, so the method is shown to detect
real differences. The negative control and the determinism repeats are identical.

This report repeats the experiment of `MACHINE-RELATIONAL-TIMING.md` (subject
`642d3e74`) against the deployment candidate `2ec587d7`, using the same harness
binary, the same `K = 5` region and the same class population. The measured
region total is **40,750** instructions, not the previous subject's **40,775**;
that 25-instruction difference is a source-change delta and is attributed fully
in §6. It is **not** a change in the relational property: all 19 secret pairs
remain `ndiff = 0`, `jdiff = 0`.

The layers are kept separate: §5.1 reports totals only as context; §5.2 the
per-address instruction vector; §5.3 the branch arcs. Effective addresses and the
cache-line projection are a different instrument and live in
`EFFECTIVE-ADDRESS-2ec587d7.md`; they are not folded into this verdict.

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
counts differ. Total instruction counts are context, not the claim.

The calibration pair `calib_c0` (P-256) vs `calib_c1` (P-384) differs at
**3,541 instruction addresses** and **118 jump arcs**, with `Δtotal = −47,059` Ir
and max per-address `|Δ| = 720`.

---

## 2. Subject identity

Measured artifact — the actual deployment candidate DSO, loaded at run time:

```
stripped   court/frc4/eadrbuild/lib/libcrypto.so.3
sha256     2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb
build-id   9ec9249d7f40ba2a7e6491cc8489e16964759aa0
unstripped 4af90245311f17a3206d80cb8d8baaf017e592ed327117c6e68880502945c0c6
debug       b3e3a28ec0071b9d4423b165858d70b1cf245f56601e81732f12855ca6b5f77a
```

Source mapping: the DSO was built from `628cd343b268db973525960d7f3482522f0b3ec8`
(tree `6381bbd8a0ae846031918a4dbf44f0261e42cc81`) with one comment-only
`src/bn/bignum.rs` working-tree change; the candidate record's source commit is
`d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac` (tree `f6cf959b7db1307ed4af89086adff6ff6bcba14a`),
which is `628cd343` plus exactly that comment change. The run was made at
staging HEAD `4f80255c46238f95796bca49d79885a1407118e9`; `git diff 628cd343 HEAD
-- src/` is the same comment-only `src/bn/bignum.rs` change, so the measured
instruction stream corresponds to the recorded source family.

Harness: the **same** binary as `MACHINE-RELATIONAL-TIMING.md`, unchanged:

```
court/frc4/mrt/mrt_sign
sha256  a8ba4e3014679fbf69916cdcbe65c0115663297e6e9be4e7c165b005eedbfd40
NEEDED  libcrypto.so.3, libc.so.6
source  evidence/frc3/dso/machine-relational/harness/mrt_sign.c
```

The DSO digest and build-id were checked **before and after** the identity run
and **before and after** the 22-run matrix; they were unchanged
(`logs/build.identity`, `logs/run.identity`, `logs/run_index.txt`; every run
`rc=0`). The unstripped companion (same build-id) was used only for file/line
and inline-frame attribution. Function names in the comparison come from the
stripped DSO's retained `.symtab`.

Toolchain and venue: `cc (Debian 12.2.0) 12.2.0`, `valgrind-3.19.0`, Linux
`7.3.5-2-cachyos` x86-64, 13th Gen Intel Core i9-13900K. Court cgroup
`memory.max = 4,294,967,296 B`; batch `memory.peak = 433,754,112 B` (≈414 MiB of
the 4 GiB cap); `memory.events oom=0 oom_kill=0`. Host `available` was ~29 GiB
before the batch; cap `min(4g, available−8g) = 4g`; one heavy command at a time.

---

## 3. Method

### 3.1 Workload and region

Identical to `MACHINE-RELATIONAL-TIMING.md` §3.1. Each run performs exactly
`K = 5` signs of a fixed 32-byte message digest with a caller-supplied
`(kinv, r)` pair:

```
ECDSA_do_sign_ex(msg, 32, kinv, r, EC_KEY)
```

`ECDSA_do_sign_ex` consumes a caller nonce only when both `in_kinv` and `in_r`
are non-NULL, so the nonce is fixed and the only inputs that vary between
classes are the ones the class names. `(kinv, r)` is derived once per class
before instrumentation. Instrumentation covers only the five signing calls plus
`ECDSA_SIG_free`; key construction/import, nonce derivation and the sign+verify
validation all happen before `CALLGRIND_START_INSTRUMENTATION`.

### 3.2 Per-instruction collection

```
valgrind --tool=callgrind --instr-atstart=no \
    --dump-instr=yes --collect-jumps=yes \
    --callgrind-out-file=<run>.data  mrt_sign bench EXP CLASS 5
```

`--dump-instr=yes` records a self (exclusive) count for every instruction
address; `--collect-jumps=yes` records the branch associations. Instruction
addresses are object-relative, directly resolvable against the ELF.

### 3.3 Parser and its validation

The parser is the same `compare_instr.py` (copied unchanged into the new
evidence directory). It treats regular cost lines as self cost, skips exactly
the call-arc inclusive line after a `calls=` line, treats `jump=`/`jcnd=` as
associations, resolves `*`/`+N`/`−N` subpositions, and resolves compressed
object/function/file names through shared ID maps.

Validation: for all 22 runs the parser's summed self count equals
`callgrind_annotate`'s `PROGRAM TOTALS` exactly (`logs/compare.txt`,
"Parse/validation"). The comparison key is `(ELF object, instruction address) →
self count`; a pair is identical only if every key has the same count, including
keys present in one run and absent (count 0) in the other. Jumps are compared as
`(source, target) → (executed, taken)`.

Determinism: `limbs_c3` was run three times (`limbs_c3`, `repeatA`, `repeatB`);
all three pairs have `ndiff = 0`, `jdiff = 0`, `Δtotal = 0`.

### 3.4 What the region contains

For the P-256 runs the region executes **40,750** instructions (8,150 per sign)
over **3,263 distinct addresses** and **80 jump arcs**. The previous subject
`642d3e74` executed 40,775 over 3,268 addresses and 80 arcs. The difference is
analysed in §6.

---

## 4. Class populations

Identical to `MACHINE-RELATIONAL-TIMING.md` §4 and re-validated against this
subject before the matrix (`logs/classes.txt`; each class reports
`mrt.validate... ok=1`, and `selfcheck` succeeded for all 20).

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

Bit length 256 and four limbs in every class; only the weight changes.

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

### 4.4 Message digest — public control

`d` and the nonce are fixed. The digest is `PUBLIC_DATA` (the source classifies
it so at `src/ec/ecdsa_ossl.rs`). Three classes are four-limb values below `n`;
one is a one-limb value.

| class | digest | limbs |
|---|---|---:|
| `digest_c0` | `030a1118…c7ced5dc` | 4 |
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

### 5.1 Region totals (context only — not the claim)

| run | total Ir (self) | distinct addresses | jump arcs |
|---|---:|---:|---:|
| every P-256 class (`limbs`, `weight`, `nonce`, `digest_c0..c2`, `negctl`, `calib_c0`) | 40,750 | 3,263 | 80 |
| `digest_c3` (one-limb digest) | 40,710 | 3,264 | 80 (84 as a pair union) |
| `calib_c1` (P-384) | 87,809 | 2,438 | 157 |

Equal totals are not the claim; §5.2 is.

### 5.2 Secret private scalar — limbs

| pair | total A | total B | Δtotal | **ndiff** | **jdiff** |
|---|---:|---:|---:|---:|---:|
| `limbs_c0` vs `limbs_c1` | 40,750 | 40,750 | 0 | **0** | **0** |
| `limbs_c0` vs `limbs_c2` | 40,750 | 40,750 | 0 | **0** | **0** |
| `limbs_c0` vs `limbs_c3` | 40,750 | 40,750 | 0 | **0** | **0** |
| `limbs_c1` vs `limbs_c2` | 40,750 | 40,750 | 0 | **0** | **0** |
| `limbs_c1` vs `limbs_c3` | 40,750 | 40,750 | 0 | **0** | **0** |
| `limbs_c2` vs `limbs_c3` | 40,750 | 40,750 | 0 | **0** | **0** |

### 5.3 Secret private scalar — Hamming weight

| pair | Δtotal | **ndiff** | **jdiff** |
|---|---:|---:|---:|
| `weight_c0` vs `weight_c1` | 0 | **0** | **0** |
| `weight_c0` vs `weight_c2` | 0 | **0** | **0** |
| `weight_c1` vs `weight_c2` | 0 | **0** | **0** |

### 5.4 Secret nonce (all 10 pairs)

Every pair among `nonce_c0 … nonce_c4` has total 40,750, `Δtotal = 0`,
**`ndiff = 0`**, **`jdiff = 0`**. That includes the pairs whose secret `kinv`
has 1 limb vs 3 limbs vs 4 limbs.

| pairs | Δtotal | ndiff | jdiff |
|---|---:|---:|---:|
| `nonce_c0` vs `nonce_c1` | 0 | 0 | 0 |
| `nonce_c0` vs `nonce_c2` | 0 | 0 | 0 |
| `nonce_c0` vs `nonce_c3` | 0 | 0 | 0 |
| `nonce_c0` vs `nonce_c4` | 0 | 0 | 0 |
| `nonce_c1` vs `nonce_c2` | 0 | 0 | 0 |
| `nonce_c1` vs `nonce_c3` | 0 | 0 | 0 |
| `nonce_c1` vs `nonce_c4` | 0 | 0 | 0 |
| `nonce_c2` vs `nonce_c3` | 0 | 0 | 0 |
| `nonce_c2` vs `nonce_c4` | 0 | 0 | 0 |
| `nonce_c3` vs `nonce_c4` | 0 | 0 | 0 |

### 5.5 Public digest control

| pair | total A | total B | Δtotal | ndiff | jdiff |
|---|---:|---:|---:|---:|---:|
| `digest_c0` vs `digest_c1` | 40,750 | 40,750 | 0 | **0** | **0** |
| `digest_c0` vs `digest_c2` | 40,750 | 40,750 | 0 | **0** | **0** |
| `digest_c1` vs `digest_c2` | 40,750 | 40,750 | 0 | **0** | **0** |
| `digest_c0` vs `digest_c3` | 40,750 | 40,710 | +40 | **34** | **7** |
| `digest_c1` vs `digest_c3` | 40,750 | 40,710 | +40 | **34** | **7** |
| `digest_c2` vs `digest_c3` | 40,750 | 40,710 | +40 | **34** | **7** |

The three same-shape four-limb digests are identical. The one-limb digest
differs. This is a **public-data** difference (the source classifies the digest
`PUBLIC_DATA`); `d` and `(kinv, r)` are identical. It is also a sensitivity
control: the method is not reporting equality for all differing inputs.

The 34 differing addresses (`A` = four-limb digest, `B` = one-limb digest,
counts for `K = 5` signs):

| object | address | function (containing symbol) | A | B | Δ |
|---|---|---|---:|---:|---:|
| libcrypto.so.3 | `0x163e70` | `bn::bignum::from_bytes` | 5 | 20 | −15 |
| libcrypto.so.3 | `0x163e76` | `bn::bignum::from_bytes` | 5 | 20 | −15 |
| libcrypto.so.3 | `0x163e78` | `bn::bignum::from_bytes` | 0 | 15 | −15 |
| libcrypto.so.3 | `0x163e7b` | `bn::bignum::from_bytes` | 0 | 15 | −15 |
| libcrypto.so.3 | `0x41ea20` | `ec::ecdsa_ossl::sign_sig_err` | 20 | 5 | +15 |
| libcrypto.so.3 | `0x41ea28` | `ec::ecdsa_ossl::sign_sig_err` | 20 | 5 | +15 |
| libcrypto.so.3 | `0x41ea2b` | `ec::ecdsa_ossl::sign_sig_err` | 20 | 5 | +15 |
| libcrypto.so.3 | `0x41ea2e` | `ec::ecdsa_ossl::sign_sig_err` | 20 | 5 | +15 |
| libcrypto.so.3 | `0x312a75` | `bn::limbs::divide_fallible` | 5 | 0 | +5 |
| libcrypto.so.3 | `0x312a80` | `bn::limbs::divide_fallible` | 5 | 0 | +5 |
| libcrypto.so.3 | `0x312a84` | `bn::limbs::divide_fallible` | 5 | 0 | +5 |
| libcrypto.so.3 | `0x312a86` | `bn::limbs::divide_fallible` | 5 | 0 | +5 |
| libcrypto.so.3 | `0x312a8a` | `bn::limbs::divide_fallible` | 5 | 0 | +5 |
| libcrypto.so.3 | `0x312a8e` | `bn::limbs::divide_fallible` | 5 | 0 | +5 |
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

`logs/symbolize.txt` resolves each address against the unstripped companion with
inline frames. The difference is entirely public-data handling:
`from_bytes`→inlined `limbs::normalise` (the one-limb digest enters the trim body
three times per sign), `divide_fallible`→inlined `limbs::cmp`,
`sign_sig_err`→inlined `BN_clear_free`/`cleanse_storage` (the loop iterates the
digest BIGNUM's **stored** limbs: 4 vs 1), and the allocator/`memcpy` paths. The
source structure is the same as on `642d3e74`; only the addresses moved.

The 7 differing branch arcs are public-data arcs in the same functions, e.g.
`0x163e7b → 0x163e70` (one-limb only, executed/taken 15/15) and
`0x41ea2e → 0x41ea20` (four-limb only, 15/20). Full list in
`logs/differing-addresses.json`.

### 5.6 Negative control and determinism

| pair | **ndiff** | **jdiff** | Δtotal |
|---|---:|---:|---:|
| `negctl_c0` vs `negctl_c1` (same key object) | **0** | **0** | 0 |
| `limbs_c3` vs `limbs_c3_repeatA` | **0** | **0** | 0 |
| `limbs_c3` vs `limbs_c3_repeatB` | **0** | **0** | 0 |
| `limbs_c3_repeatA` vs `limbs_c3_repeatB` | **0** | **0** | 0 |

No pair was observed with equal totals but differing addresses; the comparison
is per-address, so a differing address is reported even if the total would
cancel.

### 5.7 Calibration (P-256 vs P-384)

`calib_c0` (P-256, 40,750 Ir, 3,263 addresses, 80 arcs) vs `calib_c1` (P-384,
87,809 Ir, 2,438 addresses, 157 arcs): `Δtotal = −47,059`, `ndiff = 3,541`,
`jdiff = 118`, max per-address `|Δ| = 720`.

Top functions by number of differing addresses (net Δ = P-384 − P-256):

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
| 149 | +1,219 | `_int_malloc` |
| 145 | +1,430 | `BN_to_montgomery` |
| 107 | −535 | `ec::p256::fixed_base::import_scalar` |

P-384 leaves the typed fixed-base path and runs the generic curve arithmetic.
Example arcs: P-384-only `0x16272c → 0x1626f3` (100/120) and
`0x162684 → 0x16264c` (40/60); the full 3,541-address and 118-arc list is in
`logs/differing-addresses.json`. The calibration demonstrates that this method
reports differences when they exist.

---

## 6. Comparison with the previous subject `642d3e74`

The previous report measured `642d3e74` (source `df5952ee`, build-id
`d4d2ffc5`). The two subjects differ by the source range
`df5952ee..628cd343`; the DSO `.text` grew from `0x5135fe` (5,322,238 B) to
`0x51558e` (5,330,318 B).

| quantity | `642d3e74` | `2ec587d7` | change |
|---|---:|---:|---:|
| P-256 region Ir | 40,775 | 40,750 | **−25** |
| P-256 distinct addresses | 3,268 | 3,263 | −5 |
| P-256 jump arcs (per run) | 80 | 80 | 0 |
| `digest_c3` ndiff / jdiff | 34 / 7 | 34 / 7 | 0 / 0 |
| calibration ndiff / jdiff | 3,542 / 119 | 3,541 / 118 | −1 / −1 |
| calibration Δtotal | −46,370 | −47,059 | −689 |
| P-384 arm Ir / addresses / arcs | 87,145 / 2,440 / 158 | 87,809 / 2,438 / 157 | +664 / −2 / −1 |

**Attribution.** A cross-subject comparison of the same class (`limbs_c3`,
`calib_c1`) aggregates self counts by containing symbol; because the code moved,
only 184 addresses are shared, so the raw address diff is not the attribution —
the function-level totals are. Every function-level delta is accounted for:

P-256 (`limbs_c3`), `Δtotal = −25`:

| function | `642d3e74` | `2ec587d7` | Δ |
|---|---:|---:|---:|
| `fixed_base::stage_limbs` | 335 | 0 | −335 |
| `fixed_base::stage_magnitude` | 0 | 325 | +325 |
| `fixed_base::adopts_scalar` | 200 | 190 | −10 |
| `bn::ctx::new_ctx` | 305 | 300 | −5 |

P-384 (`calib_c1`), `Δtotal = +664`:

| function | `642d3e74` | `2ec587d7` | Δ |
|---|---:|---:|---:|
| `_int_malloc` | 855 | 1,219 | +364 |
| `_int_free` | 11,715 | 12,030 | +315 |
| `fixed_base::adopts_scalar` | 40 | 30 | −10 |
| `bn::ctx::new_ctx` | 305 | 300 | −5 |

No other function changed in either class. The attribution to source commits is:

* **`628cd343`** (the only commit in the range touching
  `src/ec/p256/fixed_base.rs`): renames `stage_limbs` → `stage_magnitude`, and
  changes the sign path shared by P-256 and the generic (P-384) arm, producing
  the `adopts_scalar` delta and the generic path's extra allocations
  (`_int_malloc`/`_int_free`). `0570541e` also touches `ecdsa_ossl.rs`, but it
  changes the encoder (`i2d_ECDSA_SIG`), which is outside this signing region.
* **`cfcc7b35`, `0651ffa6`, `5ec57e74`** (BN_CTX poison/layout work, the only
  in-range commits touching `src/bn/ctx.rs`): the `new_ctx` −5.

There is **no unexplained function-level residual**. The address-level movement
(3,268 → 3,263 distinct addresses; only 184 raw addresses in common) is code
layout caused by those source changes, not a semantic change to the secret path:
the within-subject per-address property is still exact (`ndiff = 0` for every
secret pair). The calibration's −1 `ndiff`/`jdiff` and −689 Ir change come from
the same source range changing both arms (P-256 −25, P-384 +664); it remains a
large, unambiguous difference.

**One correction to the earlier address report.** `EFFECTIVE-ADDRESS.md` §2.4
attributed a 25-instruction Callgrind-vs-Lackey gap to a boundary difference
(5 × 5 harness instructions). On `2ec587d7` Callgrind reports **40,750**, exactly
equal to the Lackey total, so the 25 was the subject difference
`642d3e74 → 2ec587d7`, not an instrument-boundary difference. This report and
`EFFECTIVE-ADDRESS-2ec587d7.md` record the corrected reading.

---

## 7. Inlining and shared address ranges — effect on interpretation

1. **Inlining.** The stripped DSO retains `.symtab`, so callgrind names the
   symbol containing an address; that symbol is often the enclosing function
   while the instruction belongs to an inlined callee. `logs/symbolize.txt`
   shows the inline chains for the differing digest addresses (e.g.
   `limbs::normalise` inside `from_bytes`, `BN_clear_free`/`cleanse_storage`
   inside `sign_sig_err`, `limbs::cmp` inside `divide_fallible`). "Address in
   `from_bytes`" must not be read as "the `from_bytes` body executed".
2. **Out-of-line copies.** `stage_magnitude` has its own out-of-line symbol and
   is called by `try_sign_scalar`; small helpers are inlined into it. Both
   patterns coexist.
3. **Identical-code folding / symbol aliases.** Many addresses carry more than
   one symbol name (e.g. `BN_CTX_new`/`BN_CTX_secure_new`; several
   `RawVec::<T>::grow_one` instantiations). A single address can correspond to
   several source-level functions that compiled to the same instructions.

**Interpretation.** The property is about machine instructions: the same
instruction at the same address executed the same number of times. Two distinct
source paths that compile to the same address are indistinguishable by this
property, and that is correct — they execute the same machine instruction.
Function-level summaries are attribution aids, not part of the claim.

---

## 8. What each layer establishes — and what it does not

**Established, for the declared class population on this exact candidate.**

* **Per-address instruction counts (§5.2–5.4):** across `d` limb counts 1/2/3/4
  (weight matched), `d` weights 2/64/129 (length matched), and five nonce classes
  including a one-limb and a three-limb secret `kinv`, every `(object, address)`
  has the same self count (19 secret pairs, `ndiff = 0`).
* **Branch arcs (§5.2–5.4):** every collected `(source, target)` arc has the same
  executed/taken counts (`jdiff = 0` for the same 19 pairs).
* **Controls:** the same-key negative control and the three determinism repeats
  are identical; the calibration and the one-limb public digest differ, so the
  method is shown to detect real differences.
* **Subject identity:** the digest and build-id were unchanged before and after
  identity and the matrix; all 22 runs returned `rc=0`.

**Not established — and not claimed by this layer.**

* **Not cycle-level.** Equal instruction counts and equal branch decisions do
  not establish equal cycles. Memory latency, cache/TLB behaviour,
  store-to-load forwarding, speculation, branch-predictor state, port
  contention, frequency and voltage are not observed by callgrind.
* **Not address-level.** Callgrind counts instructions, not memory addresses.
  The selected-address residual of the staging copy is a separate instrument and
  is reported in `EFFECTIVE-ADDRESS-2ec587d7.md`. Equal instruction streams do
  not imply equal effective addresses.
* **Not a proof over all inputs.** This is a checked property over a declared
  class population: four limb counts, three weights, five nonce classes, four
  digests. It says nothing about a `d` or nonce outside those classes, about
  invalid/non-canonical representations, or a five-limb `d` that takes the
  generic path.
* **Not the nonce-generation phase.** The caller supplies `(kinv, r)`, so
  `BN_rand_range`, `k·G` and `k⁻¹` are outside the region. Production
  `ECDSA_do_sign` with a fresh nonce is a different, nonce-dominated workload.
* **Not key import.** Key construction and the one-time fixed-width staging
  happen before instrumentation; the import-time residual is outside the region.
* **Not other platforms.** One DSO build, one compiler, one CPU, one valgrind.
  No claim is made for another target, feature dispatch or optimisation level.

**One-sentence scope.** For the tested secret classes, the `2ec587d7` fixed-nonce
P-256 signing region is per-address instruction-identical and branch-identical;
identical instruction counts rule out control-flow and instruction-count
dependence, but they do not establish cycle-level or address-level independence,
and they are a checked property over a declared class population, not a proof
over all inputs.

---

## 9. What remains unmeasured

1. Production `ECDSA_do_sign` with a fresh nonce (nonce draw, `k·G`, `k⁻¹`).
2. Cycle-level and micro-architectural timing (the statistical dudect work is a
   separate instrument and is not this report).
3. `d` classes outside the population: non-canonical/four-limb `d ≥ n`, negative
   or five-limb `d` (generic path), zero, and other weights.
4. Nonce classes where `r` itself has fewer than four limbs (cannot be
   constructed without solving a discrete log).
5. P-521 and other curves; other DSO builds, compilers, CPUs, feature dispatch,
   optimisation levels.
6. Miri/sanitizer/leakage-model checks; this is compatibility of the machine
   code, not a soundness or constant-time proof.
7. Silicon-level cache/TLB observation; the address layer here is Valgrind's
   client address trace only.

---

## 10. Retained evidence

Under `evidence/frc3/dso/machine-relational-2ec587d7/`:

```
scripts/identity.sh              subject/harness validation, 20 classes, before/after digest
scripts/run_callgrind.sh         the 22-run matrix (sequential)
scripts/compare_instr.py         self-cost parser (copied unchanged), vector + jump comparison
scripts/symbolize.py             inline-frame and ICF/alias attribution (copied unchanged)
scripts/compare_subjects.py      cross-subject function-level attribution
logs/build.identity              source mapping, subject/harness digests, toolchain, court
logs/run.identity                subject + harness digest at run time
logs/classes.txt                 every class's d/k/k_used/r/kinv/msg, verbatim (20 classes)
logs/run_index.txt               22 runs: exp, class, K, rc (all 0)
logs/compare.txt                 parse validation + every pairwise table
logs/differing-addresses.json    every differing address and jump arc
logs/symbolize.txt               differing addresses with inline chains; ICF aliases
callgrind/<tag>.data, .data.1    raw callgrind dumps
callgrind/<tag>.log              valgrind log
callgrind/<tag>.annotate.txt     callgrind_annotate cross-check
```

The harness binary remains the gitignored `court/frc4/mrt/mrt_sign`
(sha256 `a8ba4e30…`). The subject DSO is at the gitignored
`court/frc4/eadrbuild/`.

---

## 11. Commands (inside the 4 GiB court)

```sh
export OPENSSL_RS_COURT_NAME=openssl-rs-rel2ec
export OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1
export OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g OPENSSL_RS_COURT_MEMRES=4g
sh docker/openssl-rs-court.sh up

sh docker/openssl-rs-court.sh exec \
  sh -c 'cd /work && sh evidence/frc3/dso/machine-relational-2ec587d7/scripts/identity.sh'

sh docker/openssl-rs-court.sh exec \
  sh -c 'cd /work && sh evidence/frc3/dso/machine-relational-2ec587d7/scripts/run_callgrind.sh 5'

sh docker/openssl-rs-court.sh exec sh -c 'cd /work && \
  python3 evidence/frc3/dso/machine-relational-2ec587d7/scripts/compare_instr.py \
    evidence/frc3/dso/machine-relational-2ec587d7/callgrind'

sh docker/openssl-rs-court.sh exec sh -c 'cd /work && \
  python3 evidence/frc3/dso/machine-relational-2ec587d7/scripts/symbolize.py \
    evidence/frc3/dso/machine-relational-2ec587d7/callgrind \
    court/frc4/eadrbuild/candidate/libcrypto.so.3.unstripped \
    evidence/frc3/dso/machine-relational-2ec587d7/logs/symbolize.txt'

# cross-subject attribution (previous subject 642d3e74)
sh docker/openssl-rs-court.sh exec sh -c 'cd /work && \
  python3 evidence/frc3/dso/machine-relational-2ec587d7/scripts/compare_subjects.py \
    evidence/frc3/dso/machine-relational/callgrind \
    evidence/frc3/dso/machine-relational-2ec587d7/callgrind limbs_c3'
```

Court cgroup `memory.max = 4,294,967,296 B`, batch `memory.peak = 433,754,112 B`,
`memory.events oom=0 oom_kill=0`; host `available` ~29 GiB before the batch; one
heavy command at a time.

---

## 12. Package

`evidence/frc/PACKAGE.json` was regenerated with `frc_package.py --write` and
passes `--check` (exit 0), binding this report, its retained data and the
regenerated effective-address logs.
