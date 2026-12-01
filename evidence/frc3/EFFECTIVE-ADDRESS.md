# Effective-address trace — do two signs that differ only in a secret touch the same cache lines?

**Verdict.** On the release DSO built from `628cd343`, the fixed-nonce P-256
signing region is **instruction-identical** across every tested secret class
(confirmed again here), but it is **not byte-address-identical**. The
`stage_magnitude` staging copy that consumes the caller's `kinv` executes the
same four loads in every class and reads them at offsets
`(0,8,16,24)` for a four-limb inverse, `(0,8,16,0)` for three limbs and
`(0,0,0,0)` for one. That is the source-documented absent-limb rule, now
measured in the release DSO rather than inferred.

At **64-byte cache-line** granularity the distinction collapses according to the
operand's alignment, as `NONCE-INVERSE-RISK.md` §5 predicted: with the magnitude
base `≡ 0 (mod 64)` the measured one-, three- and four-limb operands touch
**exactly the same single line** (zero bits); with `base ≡ 48 (mod 64)` a three-
or four-limb operand touches **two** lines while a one- or two-limb operand
touches one (one bit). Both placements were observed in the same matrix. Three
and four limbs are therefore not separable at 64 bytes in the observed
placements; the 8-byte projection preserves it (§5.1).

The raw cache-line *sets* differ across many class pairs, but the differences
are dominated by **heap layout**: the caller's pre-region allocations have
class-dependent sizes, which shifts whole allocations. That is the allocation
channel named G4 in `NONCE-INVERSE-RISK.md`, not the `stage_limbs` operand
channel. §6 separates the two. No exploitability claim is made.

---

## 1. Subject identity

Built with the canonical procedure (`court/frc4/canon2_build.sh`, the procedure
of `evidence/frc4/CANONICAL-BUILD.md`: release, `CARGO_PROFILE_RELEASE_DEBUG=2`,
remapped source/target prefixes, `cc -ffile-prefix-map`, deterministic
`ar "${op}D"`, `SOURCE_DATE_EPOCH=1609459200`, `--offline`), from the requested
commit:

```yaml
source HEAD:      628cd343b268db973525960d7f3482522f0b3ec8
source tree:      6381bbd8a0ae846031918a4dbf44f0261e42cc81
working tree:     one comment-only change in src/bn/bignum.rs (documentation of
                  try_new_owned_fixed_top's `neg` argument; no code, recorded in
                  logs/build.identity and in the regenerated build-input
                  manifest copied to logs/build-inputs-release.generated.json,
                  input root 24857a21b5e47d75a0ad315d6c40466a49a1f143a190dd2f9b1ac1c7a1bb8430)
toolchain:        rustc 1.98.1 (48a229cea 2026-09-01), cargo 1.98.1,
                  cc (Debian 12.2.0) 12.2.0, GNU ld 2.40
subject (stripped DSO actually loaded):
                  2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb
                  12,421,144 B
gnu build-id:     9ec9249d7f40ba2a7e6491cc8489e16964759aa0
unstripped:       4af90245311f17a3206d80cb8d8baaf017e592ed327117c6e68880502945c0c6
debug companion:  b3e3a28ec0071b9d4423b165858d70b1cf245f56601e81732f12855ca6b5f77a
harness:          court/frc4/mrt/mrt_sign
                  a8ba4e3014679fbf69916cdcbe65c0115663297e6e9be4e7c165b005eedbfd40
                  (unchanged; the same binary as MACHINE-RELATIONAL-TIMING.md,
                  linked by SONAME and pointed at this subject with LD_LIBRARY_PATH)
```

The previously measured DSO `642d3e74…` (source `df5952ee`, an ancestor of
`628cd343`) was **not** used. The stripped DSO retains `.symtab`; the unstripped
companion (same build-id) supplied file/line and inline chains.

Court: `OPENSSL_RS_COURT_MEM=4g` (cap `min(4g, available−8g)` with `available`
30 GiB), `CARGO_BUILD_JOBS=2`. Build `memory.peak = 2,751,524,864 B`
(2.56 GiB of the 4 GiB cap), `memory.events oom=0 oom_kill=0`; sampled maximum
2,698,059,776 B. One heavy command at a time.

---

## 2. Method

### 2.1 Workload and region

Unchanged from `MACHINE-RELATIONAL-TIMING.md` §3.1: `K = 5`
`ECDSA_do_sign_ex(msg, 32, kinv, r, EC_KEY)` calls with a caller-supplied, fixed
`(kinv, r)`, then `ECDSA_SIG_free`; key import, nonce derivation and the
sign+verify validation all happen before the region. The harness was not
rebuilt and not modified.

### 2.2 Instrument

```
valgrind -v --trace-redir=yes --tool=lackey --trace-mem=yes --log-fd=1
```

Valgrind 3.19.0. `--trace-mem=yes` prints one line per executed instruction
(`I  <addr>,<size>`) and one per memory access (`L`/`S  <addr>,<size>`) with the
**client** address. `--trace-redir=yes` makes valgrind print, for each loaded
object, `Reading syms from <path>` followed by `svma 0x…, avma 0x…`; the subject's
load base is `avma − svma` and every runtime address is converted to an
object-relative offset by subtracting it. For this subject the base was
`0x483c000` in every run.

### 2.3 Region detection (Lackey has no start/stop client requests)

Lackey does not implement Callgrind's `CALLGRIND_START_INSTRUMENTATION`, and the
harness cannot be modified (it must be the same binary). The region is therefore
located **positionally** in the instruction stream:

* count external entries into `ECDSA_do_sign_ex` (`st_value 0x16e3c0`) and
  `ECDSA_SIG_free` (`0x16e0b0`) — an entry is counted only when the previous
  instruction was outside the subject DSO, so internal calls are not counted;
* start at the **second** sign entry (the first is the harness's validation
  sign), end at the first instruction back in the harness after the **sixth**
  free entry (harness base from the same `svma/avma` mechanism);
* the executable segment is `[0x161000, 0x6766b9)` (last `R E` `PT_LOAD`).

Every one of the 20 runs reports `sign_entries=6 free_entries=6`, so the region
was found and closed correctly in each. The full trace is piped into the filter
and never written to disk: one `K=5` trace is 45,000,956 lines / 646,122,953 B;
the filtered region is ~0.8 MB uncompressed (`gzip -n` for retention), and the
run takes ~14 s.

### 2.4 Validation

* The parser's instruction total is 40,750 for every P-256 class. Callgrind
  reported 40,775 for the same region; the 25-instruction difference is
  `5 × 5`, the harness's own per-sign call setup that Callgrind's macro boundary
  includes and a DSO-entry boundary excludes. The **class-to-class** deltas
  agree exactly: `digest_3` is −40 in both (40,775→40,735 there,
  40,750→40,710 here). This is a boundary explanation, not an independent
  decomposition.
* The DSO executes 3,079 distinct instruction addresses / 33,910 instructions in
  the region; the counts are identical for every secret class.
* **Per-address counts** (from the same `M` lines, independent of Callgrind):
  for every pair of secret classes — 6 `limbs`, 3 `weight`, 10 `nonce` — **zero**
  addresses have a differing execution count and the totals are identical
  (33,910). `digest_3` differs at 14 DSO addresses (total 33,880); the
  calibration at 3,167. This is the DSO subset of Callgrind's region (which also
  counts libc and harness instructions); `logs/per-address-counts.txt`.
* **Determinism.** `limbs_3` was traced twice; the two filtered region files are
  byte-identical (`cmp`), including the subject base. Valgrind's client address
  space is deterministic across runs on this host — the only non-determinism
  seen in a probe was two loads in the `environ/auxv` region before `main`,
  which are outside the region. This is what makes cross-run address comparison
  sound under this instrument.
* The region's three presence-mask staging copies each execute exactly 5 times
  (once per sign) in every class — the same count in every class, which is the
  per-address instruction result restated at the site level.

---

## 3. Classes

Identical to `MACHINE-RELATIONAL-TIMING.md` §4 and re-validated against this
subject with `mrt_sign describe` / sign+verify (`logs/classes.txt`, 20 classes).

| population | classes |
|---|---|
| `d` significant limbs | `limbs_0..3` (`2^63+1`, `2^127+1`, `2^191+1`, `2^255+1`) |
| `d` Hamming weight | `weight_0..2` (2, 64, 129 at bit length 256) |
| caller nonce | `nonce_0..4`; `nonce_3`/`nonce_4` supply a **1-limb / 3-limb secret `kinv`** |
| public digest | `digest_0..3` (`digest_3` is one limb) |
| calibration | `calib_0` P-256 vs `calib_1` P-384 — must differ |
| negative control | `negctl_0`/`negctl_1` same key object — must not differ |

---

## 4. What the region executes

Disassembly of the release DSO locates exactly three presence-mask staging
copies in the region (four loads each, one per limb, index `i & present`):

| copy | symbol / inlining | operand (identified by its measured pattern) | sites |
|---|---|---|---|
| A | out-of-line `import_scalar` (`0x3faa70`), called from `try_sign_scalar` at `0x3fb20d` | message digest `m` (public; `(0,0,0,0)` for `digest_3`) | `0x3faaae 0x3faadb 0x3fab0a 0x3fab39` |
| B | out-of-line `stage_magnitude` (`0x3fac20`), called from `try_sign_scalar` at `0x3fb10d` | caller `kinv` (**secret**; follows the `nonce_3`/`nonce_4` limb count) | `0x3fac55 0x3fac86 0x3facb9 0x3facec` |
| C | `import_scalar` inlined into `try_sign_scalar` at source line 1554 | `r` (public residue; constant four limbs) | `0x3fae07 0x3fae34 0x3fae63` (+ its unbranched first load) |

`d` is **not** staged by a presence mask in the region: it is read at fixed
offsets by `import_private_scalar` (the fixed-width ingress), and the
`limbs_0..3` classes have identical in-region addresses apart from the layout
shift. The disassembly's
other masked-index staging bodies (at `0x3fc94f…`, `0x3fdbd1…`, `0x3fe65d…`,
`0x3feba9…`) do not execute in this region — they belong to the typed-inverse
and generic arms.

Disassembled semantics of one copy (`B`):

```
3fac55  and (%rax),%rdx        ; limb 0, always src+0
3fac86  and (%rax,%r9,8),%r8   ; limb 1, index 1 if n>=2 else 0
3facb9  and (%rax,%r10,8),%r9  ; limb 2, index 2 if n>=3 else 0
3facec  and (%rax,%r11,8),%r10 ; limb 3, index 3 if n==4 else 0
```

All four execute for any non-empty magnitude; only the **address** changes.

---

## 5. Measured effective addresses of the `kinv` staging

Offsets are from the magnitude base, i.e. `src.get(index)` addresses. Every
class has 5 calls of copy B; the base is the caller's one `kinv` magnitude,
allocated before the region, so it is the same for all five signs.

| class | `kinv` limbs | base | base mod 64 | offsets | 64-B lines (absolute) | rel. lines |
|---|---:|---|---:|---|---|---|
| `limbs_0..3`, `weight_0..2`, `digest_0..3`, `negctl_0/1`, `calib_0` | 4 | `0x4036dd0` | 16 | (0,8,16,24) | 1052087 | {0} |
| `nonce_0`, `nonce_1` | 4 | `0x4036cb0` | **48** | (0,8,16,24) | 1052082, 1052083 | **{0,1}** |
| `nonce_2` | 4 | `0x4036d40` | 0 | (0,8,16,24) | 1052085 | {0} |
| `nonce_3` | **1** | `0x4036fc0` | 0 | **(0,0,0,0)** | 1052095 | {0} |
| `nonce_4` | **3** | `0x4036fc0` | 0 | **(0,8,16,0)** | 1052095 | {0} |
| `calib_1` (P-384) | — | copy B not executed | — | — | — | — |

(Line numbers are `client address >> 6`, i.e. valgrind-space line indices; the
subject's heap is at `0x04000000+`.)

Two facts, kept separate:

1. **The offset pattern is a function of the secret's limb count** — exactly the
   channel documented at `src/ec/p256/fixed_base.rs:989-1000`. It is present in
   the release DSO with the same instruction count in every class.
2. **The line footprint is a function of the base's alignment.** At
   `base ≡ 0 (mod 64)` the offsets 0…24 lie in one line, so a 1-, 3- and
   4-limb inverse are indistinguishable at line granularity. At
   `base ≡ 48 (mod 64)` three- and four-limb operands straddle two lines while
   one- and two-limb operands touch one (§7). The straddle case is **observed**
   (`nonce_0`/`nonce_1`), not merely predicted.

For completeness, the other two copies:

* **`m` (public digest control).** Bases are per-sign (the digest `BIGNUM` is
  allocated inside the region), with all four residues mod 64 observed
  `{0:23, 16:32, 32:34, 48:6}` over 100 calls. `digest_3` (one limb) shows
  offsets `(0,0,0,0)`; its five bases all had `base mod 64 = 16`, so its
  64-byte footprint is `{0}` — **identical** to the four-limb digests. The
  public control differs at byte/8-byte granularity but not at 64 bytes.
* **`r`** (public residue) is four limbs in every class: offsets are
  `(0,8,16,24)` everywhere, except one observed straddle (`nonce_3`/`nonce_4`,
  `base mod 64 = 56`, rel. lines `{0,1}`) — layout, not class content.

Over all `kinv` calls the observed `base mod 64` values were `{0:15, 16:70, 48:10}`
(the value 32 did not occur for that allocation); the `m` allocations, being
fresh per sign, show all four residues. The **existence** of a straddling
placement is measured; its **frequency in a native deployment is not** — it is a
property of the allocator, and valgrind uses its own.

### 5.1 8-byte granularity

Lackey gives byte addresses, so the 8-byte projection is available. The
`kinv` operand's own distinct 8-byte units are:

| `kinv` limbs | 8-byte units | distinct count |
|---|---:|---:|
| 1 | {0} | 1 |
| 3 | {0, 8, 16} | 3 |
| 4 | {0, 8, 16, 24} | 4 |

and this is visible in the region-wide 8-byte sets: 298 distinct units in the
4-limb classes, **295** in `nonce_3` and `digest_3`, **297** in `nonce_4` — the
three (respectively one) collapsed loads disappear as separate units. The
in-model alphabet is therefore the limb count `c ∈ {1,2,3,4}` (2 bits); the
8-byte projection preserves it; the 64-byte projection does not in general.

---

## 6. Pairwise cache-line sets, and what the differences are

Full table in `logs/pairs.txt` (regenerate with `scripts/analyze_region.py`).
`instrΔ` = instruction addresses whose presence differs; `dso64`/`all64` =
symmetric difference of distinct 64-byte lines touched by accesses whose
instruction is in the subject / by any instruction in the region; `kinv64` =
the same restricted to the five `kinv` staging calls; `dso8`/`all8` the same at
8-byte granularity.

```
pair                       instrΔ  dso64  all64  kinv64   dso8   all8
limbs_0 vs limbs_1             0      0      0       0      0      0
limbs_0 vs limbs_2             0      2      3       0      8     10
limbs_0 vs limbs_3             0      2      2       0      8     10
limbs_1 vs limbs_2             0      2      3       0      8     10
limbs_1 vs limbs_3             0      2      2       0      8     10
limbs_2 vs limbs_3             0      2      1       0      8     10
weight_0 vs weight_1           0      2      2       0      8     10
weight_0 vs weight_2           0      0      0       0      0      0
weight_1 vs weight_2           0      2      2       0      8     10
nonce_0 vs nonce_1             0      7      7       0     28     32
nonce_0 vs nonce_2             0      8      9       3     42     46
nonce_0 vs nonce_3             0     11     14       3     47     55
nonce_0 vs nonce_4             0     17     19       3     53     67
nonce_1 vs nonce_2             0     13     10       3     48     56
nonce_1 vs nonce_3             0     12     11       3     41     47
nonce_1 vs nonce_4             0     14     16       3     53     67
nonce_2 vs nonce_3             0      7      7       2     25     29
nonce_2 vs nonce_4             0     13     12       2     49     55
nonce_3 vs nonce_4             0      8      7       0     36     40
digest_0 vs digest_1           0      0      0       0      0      0
digest_0 vs digest_2           0      0      0       0      0      0
digest_0 vs digest_3           8      6      4       0     21     28
digest_1 vs digest_2           0      0      0       0      0      0
digest_1 vs digest_3           8      6      4       0     21     28
digest_2 vs digest_3           8      6      4       0     21     28
calib_0 vs calib_1          3106     86     95       1    333    382
negctl_0 vs negctl_1           0      0      0       0      0      0
nonce_2 vs digest_0            0     12     12       2     52     60
```

**Are the sets equal?** No, for most pairs — and the equality that does hold is
informative:

* `limbs_0` vs `limbs_1`: equal at every granularity. The caller's
  `BN_bin2bn(d)` for a one- and a two-limb `d` lands in the same allocator size
  class under this instrument, so every in-region address is identical.
* `weight_0` vs `weight_2`: equal at every granularity (same eight-byte length,
  so no allocation changes).
* `negctl_0` vs `negctl_1`: equal at every granularity — the negative control.
* `digest_0/1/2` vs each other: equal; `digest_3` differs only because its
  one-limb digest changes an instruction's *behaviour* (8 addresses, −40
  instructions) and the per-sign digest allocation.
* `nonce_0` vs `nonce_1`: the `kinv` staging lines are identical (both
  four-limb, same base) yet 7 region lines differ — layout from the caller's
  `k` (`2^63+1`, one limb, vs `2^191+1`, three limbs).
* `calib_0` vs `calib_1`: differs everywhere — the calibration fires.

Worked example — `nonce_0` (four-limb `kinv`) vs `nonce_3` (one-limb `kinv`).
Every differing 64-byte line is `heap`; the functions listed are those whose
instructions touched it (`Sig::drop` abbreviates
`<EcdsaSig as CtxDestroy>::destroy_body`):

| side | line | function(s) |
|---|---|---|
| A only | `0x4036cc0` | `stage_magnitude` (the operand: `+0`,`+8`), `try_sign_scalar` |
| A only | `0x4036d40` | `from_bytes`, `try_new_owned`, `reserve_cleansed`, `BN_copy`, `BN_nnmod`, `sign_sig_impl`, `sign_sig_err`, `Sig::drop`, `import_scalar`, `sign_adopted`, `try_sign_scalar` |
| A only | `0x4038180` | `sign_sig_impl`, `Sig::drop` |
| B only | `0x4036fc0` | `stage_magnitude` (the operand: all four loads at `+0`) |
| B only | `0x4037080`, `0x40370c0`, `0x4038300` | the three per-sign digest/signature allocation sets (`from_bytes`, `try_new_owned`, `reserve_cleansed`, `BN_copy`, `BN_nnmod`, `sign_sig_impl`, `sign_sig_err`, `Sig::drop`, `import_scalar`, `sign_adopted`, `try_sign_scalar`) |
| B only | `0x4037200`, `0x4037240` | `BN_copy` |
| B only | `0x4037700` | `sign_sig_impl`, `Sig::drop` |
| B only | `0x4037ec0` | `from_bytes`, `divide_fallible`, `try_sign_scalar`, `Sig::drop` |

The line count reflects that a sign allocates several 32-byte `BIGNUM`s
(digest, `r`, `s`, temporaries), so a layout shift moves many lines at once.
The full per-access list, with instruction offsets and data addresses, is in
`logs/symbolize.txt` (10,145 lines, no truncation).

**Attribution.** Every differing line is attributed to the function containing
the instruction that touched it (`logs/symbolize.txt`). Two distinct causes:

1. **Whole-allocation shifts (layout).** The great majority of differing lines
   are complete objects at a different address. For `limbs_0 vs limbs_2` all
   differing lines are of this kind, touched by `bignum::from_bytes`,
   `EcdsaSig::destroy_body`, `ecdsa_ossl::sign_sig_impl`,
   `limbs::reserve_cleansed`, `try_new_owned`, `BN_copy`, `BN_nnmod`,
   `sign_sig_err`, `import_scalar`, `sign_adopted`, `try_sign_scalar` — the
   per-sign digest and signature allocations, moved because the *caller's*
   `BN_bin2bn(d)` size differs between a one- and a three-limb `d`. That is the
   G4 allocation channel, not the staging channel.
2. **The operand's own offsets.** Only the `kinv`-staging pair differences put
   `stage_magnitude` lines in the diff, and only because the base line and/or
   the offsets changed. E.g. `nonce_0 vs nonce_3` lists two
   `stage_magnitude` lines: in `nonce_0` the operand's magnitude sits at
   `0x4036cc0` (two loads at `+0`,`+8` in the first line, two at `+16`,`+24` in
   the next), while in `nonce_3` all four loads read `0x4036fc0`.

The **clean** statement of the channel is therefore §5's offset table, not the
line-difference count: the line-difference count mixes the operand channel with
layout.

For the calibration the differing lines are spread over the whole generic and
typed paths (`mod_add_reduced_ct`, `mont_mul_fallible`, `admits`,
`sign_sig_impl`, `BN_mod_mul_montgomery`, `BN_nnmod`, `mont_reduce_into`, …), as
expected for a different curve and a different final arithmetic path.

---

## 7. Alignment analysis

Let the magnitude base be `b`, `a = b mod 64`, and the load offsets be the
measured set `O(c)` for limb count `c`:

| `a` | `c=1` `O={0}` | `c=2` `O={0,8}` | `c=3` `O={0,8,16}` | `c=4` `O={0,8,16,24}` |
|---|---|---|---|---|
| 0, 8, 16, 24, 32 | 1 line | 1 | 1 | 1 |
| 40 | 1 | 1 | 1 | **2** |
| 48 | 1 | 1 | **2** | 2 |
| 56 | 1 | **2** | 2 | 2 |

So the cache-line alphabet is **at most one bit**, and *which* partition appears
depends on `a`: `a = 40` separates `c = 4`; `a = 48` separates `c ≥ 3`; `a = 56`
separates `c ≥ 2`; and `a ∈ {0,8,16,24,32}` gives **zero bits**. The `O(2)` column
is arithmetic from the disassembly (`index = i & present` gives
`(0,8,0,0)` for two limbs); `c = 2` is not in the measured population.

Both the compiler's alignment requirement (8 for `Vec<u64>`) and the allocator's
granularity matter. The residues actually observed across the three staging
copies were `0, 8, 16, 24, 32, 48, 56`; `40` did not occur. These blocks are
`Vec<u64>` (alignment 8) served by the process allocator, so the reachable
residues are an allocator property, not a language guarantee: glibc returns
16-byte-aligned blocks for these sizes, valgrind's allocator returned 8-aligned
ones here (`r` at `a = 24`, `8`, `56`), and another allocator could return any
8-byte residue. Consequences:

* per placement the alphabet is **at most one bit** — no alignment separates
  more than two classes of `{1,2,3,4}`;
* `a = 48` (the only split observed among the 16-byte-aligned `kinv` bases,
  `{c ≤ 2}` vs `{c ≥ 3}`) does **not** separate three from four limbs;
* `a = 40` — reachable only with an 8-but-not-16-byte-aligned block — is the one
  placement that separates `c = 4` from `c = 3`; it was not observed for `kinv`
  in this matrix, so "three vs four limbs" is unmeasured at cache-line
  granularity, not impossible.

This is the §5 prediction of `NONCE-INVERSE-RISK.md`, now with measured offsets
and measured placements rather than an assumed 16-byte-aligned `Vec<Limb>`.

**One caution about the observed contrast.** The two classes whose `kinv`
staging straddled (`nonce_0`, `nonce_1`, `a = 48`) and the one-limb class
(`nonce_3`, `a = 0`) differ in *both* the offset pattern and the base alignment.
The measured line-set contrast between them is therefore the union of the two
effects; it is not by itself a measurement of "one limb vs four limbs at the
same alignment". The shape effect alone is the offset table of §5.

**Inside the operand's own allocation?** Yes. The four loads are `src.get(index)`
on `Vec<u64>` whose length is the limb count: 8, 24 and 32 bytes for 1, 3 and 4
limbs. Offsets 0…24 are within that allocation in every class; no load leaves
it, and the absent-limb case re-reads limb 0 of the same allocation. The
differing lines are the operand's line(s) plus, for the layout cause, unrelated
allocations' lines.

**Reachable by a co-resident observer under the declared model?**

* The model's memory-address channel (`LEAKAGE-MODEL.md` §2.2) is the **emitted
  effective address at byte granularity**, and it includes exactly what §5
  measures. Under that channel the four classes are distinguishable in every
  class population — which is why the model prohibits the observation; nothing
  here changes the verdict.
* The **cache-line** projection is **out of model** (§2.3) and this batch does
  not measure it on silicon: Lackey reports the client's addresses, not cache
  state. What is established is the *projection*: an observer able to resolve
  the 64-byte line of each load would see one line for `c ∈ {1,3,4}` at
  `a = 0` and two lines for `c = 4` at `a = 48`. Whether a real co-resident
  attacker can reach that (Prime+Probe/Flush+Reload on a shared physical cache,
  with the operand's line resolved among the ~87 subject lines and ~103 lines
  total touched per region) is **not measured** and is gap **G5**
  (load attribution) and the hardware half of G1.
* The operand's allocation is ordinary heap storage, not a shared library page:
  it is *not* reachable by Flush+Reload (no shared physical page), only by
  set-conflict channels. The measured addresses are valgrind's heap
  (`0x040…`); in a native process the same object is in the process's own heap.

---

## 8. Calibration and controls

| control | result |
|---|---|
| **Calibration** `calib_0` (P-256) vs `calib_1` (P-384) | **differs**: 3,106 instruction addresses, 86 subject lines, 95 all lines, 8-byte Δ 333; region 40,750 vs 87,396 instructions; copy B/A/C not executed on the P-384 arm |
| **Negative control** `negctl_0` vs `negctl_1` (same key object, same nonce) | **identical** at every granularity (0/0/0/0) |
| **Determinism** `limbs_3` traced twice | byte-identical filtered traces (`cmp`), including the subject base |
| **Public-data sensitivity** `digest_0` vs `digest_3` (one-limb digest) | differs at 8 instruction addresses, −40 region instructions, and offsets `(0,0,0,0)` vs `(0,8,16,24)`; **not** at 64-byte granularity (all bases `≡16`) |
| **Per-site counts** | copies A, B and C each execute exactly 5 times (once per sign) in every class |

The calibration establishes that the instrument detects a genuinely different
code path; the negative control and the repeat establish that the equality
results are not process-level noise; the public digest control shows the
difference between a byte-level change and a line-level one.

---

## 9. What this establishes — and what it does not

**Established, for this subject and this class population.**

* `stage_limbs`' absent-limb effective addresses are real in the release DSO,
  with the same instruction count in every class: `(0,8,16,24)` for four limbs,
  `(0,8,16,0)` for three, `(0,0,0,0)` for one. The in-model byte-granular
  address channel is therefore **realisable and measured**, not inferred.
* At 8-byte granularity the classes remain distinguishable (1/3/4 units); at
  64-byte granularity the distinction is zero or one bit, decided by
  `base mod 64`, with both branches observed in this matrix.
* The raw cache-line sets of the signing region are **not** equal across
  classes, but the inequality is dominated by heap-layout shifts caused by the
  caller's own pre-region allocation sizes (G4); the only subject-internal
  offsets that differ are `stage_magnitude`'s four loads.
* The instruction-level equality is unchanged and confirmed independently on
  this DSO: zero addresses with a differing execution count across every secret
  pair (33,910 instructions each), and identical per-site counts (5 per sign);
  `digest_3` remains −40 region instructions / 14 DSO addresses.

**Not established.**

* **Not silicon.** This is Valgrind's client address trace, not a hardware
  cache or Intel-PT measurement. No cache state, prefetch, speculation or
  physical-page sharing was observed. The `svma/avma`-derived base and all
  addresses are valgrind-space.
* **Not the native placement distribution.** The heap layout is valgrind's
  allocator. In a native build the base mod 64 of the operand is set by the
  process allocator and address-space layout; the *existence* of the straddle is
  measured here, the *frequency* is not.
* **Not attribution.** Whether a co-resident observer can tell the `kinv` line
  from the ~100 other lines in the region is G5; not measured.
* **No exploitability claim.** A difference in lines is an observation at
  effective-address granularity, nothing more. Nothing here changes
  `NONCE-INVERSE-RISK.md`'s cryptographic bound, premise U, or the prohibition.
* **Not the `d` in-region path.** `d` is read at fixed offsets in the region
  (`import_private_scalar`; the `limbs_0..3` classes have identical in-region
  addresses apart from the layout shift, so no `d`-shape address difference is
  present), and the `limbs`/`weight` differences observed here are
  caller-allocation layout (G4), not `d` staging.
* **Not all limb counts.** `c = 2` is not in the matrix (the MRT population has
  1, 3 and 4); its offset pattern `(0,8,0,0)` follows from the disassembly, not
  from a trace.

---

## 10. Retained evidence

Under `evidence/frc3/dso/effective-address/`:

```
scripts/lackey_region.pl       streaming region filter (positional, no markers)
scripts/run_trace.sh           one class, K=5
scripts/run_matrix.sh          the 20-class matrix, one process at a time
scripts/analyze_region.py      pairwise 64-B / 8-B / kinv-restricted sets
scripts/operand_table.py       the per-class staging table
scripts/analyze_normalized.py  per-instruction delta profile (translation vs change)
scripts/check_counts.py        per-address execution counts (Callgrind ndiff, re-derived)
scripts/symbolize.py           differing lines -> functions (.symtab + inline chains)
scripts/identity.sh            subject/harness/toolchain/court identity + validation
logs/build.identity            commit, tree, digests, toolchain, court
logs/classes.txt               20 classes, validated against this subject
logs/run_index.txt             20 runs: seconds, sign/free entries, instruction totals
logs/summary.json              per class: instructions, accesses, 64-B/8-B set sizes
logs/pairs.txt                 the pair table above
logs/operand.json              per class/call: base, mod 64, offsets, lines
logs/operand-table.txt         the staging table above
logs/normalized.json           per-pair per-instruction delta profile
logs/per-address-counts.txt    per-pair count of addresses whose execution count differs
logs/differing-lines.json      every differing line with the instructions and addresses
logs/symbolize.txt             function attribution for every differing line
trace/<class>.region.gz        filtered region trace (P/M/A/Z lines), 20 files,
                               gzip -n (no name/timestamp: reproducible bytes)
logs/build-inputs-release.generated.json, logs/impl-surface.generated.json
                               artefacts the canonical build regenerates (the tracked
                               copies were restored to their committed state)
```

The subject DSO is at `court/frc4/eadrbuild/` (gitignored); the harness binary at
`court/frc4/mrt/mrt_sign`.

---

## 11. Commands (inside the 4 GiB court)

```sh
export OPENSSL_RS_COURT_NAME=openssl-rs-eadr
export OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1
export OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g OPENSSL_RS_COURT_MEMRES=4g
sh docker/openssl-rs-court.sh up

# the tools image lacks the cargo index cache the canonical build needs
# (base image openssl-rs-court:1 has it); copied in, recorded here
docker exec openssl-rs-court tar -C /usr/local/cargo/registry -cf - index \
  | docker exec -i openssl-rs-eadr tar -C /usr/local/cargo/registry -xf -

sh docker/openssl-rs-court.sh exec sh -c 'cd /work && CARGO_BUILD_JOBS=2 \
  bash court/frc4/canon2_build.sh eadr /work/court/frc4/eadrbuild /work/court/frc4/eadr-target'

sh docker/openssl-rs-court.sh exec sh -c 'cd /work && \
  sh evidence/frc3/dso/effective-address/scripts/identity.sh'
sh docker/openssl-rs-court.sh exec sh -c 'cd /work && \
  sh evidence/frc3/dso/effective-address/scripts/run_matrix.sh'
sh docker/openssl-rs-court.sh exec sh -c 'cd /work && \
  python3 evidence/frc3/dso/effective-address/scripts/analyze_region.py \
    evidence/frc3/dso/effective-address/trace evidence/frc3/dso/effective-address/logs'
sh docker/openssl-rs-court.sh exec sh -c 'cd /work && \
  python3 evidence/frc3/dso/effective-address/scripts/operand_table.py \
    evidence/frc3/dso/effective-address/logs/operand.json \
    evidence/frc3/dso/effective-address/logs/operand-table.txt'
sh docker/openssl-rs-court.sh exec sh -c 'cd /work && \
  python3 evidence/frc3/dso/effective-address/scripts/symbolize.py \
    evidence/frc3/dso/effective-address/logs/differing-lines.json \
    court/frc4/eadrbuild/candidate/libcrypto.so.3.unstripped \
    evidence/frc3/dso/effective-address/logs/symbolize.txt'
```

Court: `memory.max = 4,294,967,296 B`, build `memory.peak = 2,751,524,864 B`,
`memory.events oom=0 oom_kill=0`; host `available` 30 GiB before the batch;
`CARGO_BUILD_JOBS=2`; one heavy command at a time; traces streamed, not stored.

---

## 12. Status

* `RESIDUALS-FINAL.md` **7.9** moves from `BLOCKED — instrument` to
  **`MEASURED — address trace`**: the channel's byte-granular effective
  addresses are measured on the release DSO; the 8-byte projection preserves
  the 4-symbol limb-count alphabet; the 64-byte projection gives **0 or 1 bit**
  depending on `base mod 64`, with both cases observed. The instrument is
  Valgrind Lackey, so this is not a silicon cache result, and the native
  placement distribution and load attribution (G5) remain open.
* `NONCE-INVERSE-RISK.md` **G1** is answered for the address-trace channel and
  narrowed for the cache-line channel: §5's structural prediction is confirmed,
  and the "cache-line alphabet is at most one bit, often zero" statement is now
  a measurement rather than an inference.
