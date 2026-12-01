# Effective-address trace on candidate `2ec587d7` — do two signs that differ only in a secret touch the same cache lines?

**Verdict (subject `2ec587d7`, build-id `9ec9249d`).** The fixed-nonce P-256
signing region is **instruction-identical** across every tested secret class
(re-derived independently from the Lackey trace), but it is **not
byte-address-identical**. The `stage_magnitude` staging copy that consumes the
caller's `kinv` executes the same four loads in every class and reads them at
offsets `(0,8,16,24)` for a four-limb inverse, `(0,8,16,0)` for three limbs and
`(0,0,0,0)` for one. That is the source-documented absent-limb rule, measured in
this release DSO.

At **64-byte cache-line** granularity the distinction collapses according to the
operand's alignment: with the magnitude base `≡ 0 (mod 64)` the measured one-,
three- and four-limb operands touch **exactly the same single line** (zero bits);
with `base ≡ 48 (mod 64)` a four-limb operand touches **two** lines while a
one-limb operand touches one (one bit). Both placements were observed in this
matrix. Three and four limbs are not separable at 64 bytes in the observed
placements; the 8-byte projection preserves them (§6.1).

The raw cache-line *sets* differ across many class pairs, but the differences
are dominated by **heap layout**: the caller's pre-region allocations have
class-dependent sizes, which shifts whole allocations. That is the allocation
channel named G4 in `NONCE-INVERSE-RISK.md`, not the `stage_magnitude` operand
channel. §7 separates the two. No exploitability claim is made.

This report repeats the measurement of `EFFECTIVE-ADDRESS.md` against the same
candidate `2ec587d7`, using the same harness, the same class population and the
same scripts. **19 of the 20 filtered region traces reproduce byte-for-byte**;
only the P-384 arm differs, and only in its non-subject (libc/harness)
instructions and allocator-dependent data addresses — its DSO instruction count
is fixed at 60,770 in all three observations. One correction follows from the
re-run: the earlier 25-instruction Callgrind-vs-Lackey gap was a **subject**
difference (`642d3e74` → `2ec587d7`), not a boundary difference (§3.3).

---

## 1. Subject identity

The stripped DSO actually loaded is the deployment candidate:

```yaml
stripped DSO:     2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb
                  12,421,144 B
build-id:         9ec9249d7f40ba2a7e6491cc8489e16964759aa0
unstripped:       4af90245311f17a3206d80cb8d8baaf017e592ed327117c6e68880502945c0c6
debug companion:  b3e3a28ec0071b9d4423b165858d70b1cf245f56601e81732f12855ca6b5f77a
harness:          court/frc4/mrt/mrt_sign
                  a8ba4e3014679fbf69916cdcbe65c0115663297e6e9be4e7c165b005eedbfd40
source mapping:   628cd343b268db973525960d7f3482522f0b3ec8 (tree 6381bbd8…)
                  + comment-only src/bn/bignum.rs working-tree change;
                  candidate source commit d6b0c395 (tree f6cf959b…)
```

The harness is unchanged from `MACHINE-RELATIONAL-TIMING.md`; it is linked by
SONAME and pointed at this subject with `LD_LIBRARY_PATH`. The digest and
build-id were checked **before and after** the 20-class matrix; they were
unchanged. The stripped DSO retains `.symtab`; the unstripped companion (same
build-id) supplied file/line and inline chains.

Toolchain and venue: `valgrind-3.19.0`, Linux `7.3.5-2-cachyos` x86-64, 13th Gen
Intel Core i9-13900K. Court cgroup `memory.max = 4,294,967,296 B`; batch
`memory.peak = 433,754,112 B`; `memory.events oom=0 oom_kill=0`. Host
`available` ~29 GiB before the batch; cap `min(4g, available−8g) = 4g`; one
heavy command at a time.

---

## 2. Method

### 2.1 Workload and region

Unchanged from `MACHINE-RELATIONAL-TIMING.md` §3.1: `K = 5`
`ECDSA_do_sign_ex(msg, 32, kinv, r, EC_KEY)` calls with a caller-supplied, fixed
`(kinv, r)`, then `ECDSA_SIG_free`; key import, nonce derivation and the
sign+verify validation all happen before the region. The harness was not rebuilt
and not modified.

### 2.2 Instrument

```
valgrind -v --trace-redir=yes --tool=lackey --trace-mem=yes --log-fd=1
```

`--trace-mem=yes` prints one line per executed instruction (`I <addr>,<size>`)
and one per memory access (`L`/`S <addr>,<size>`) with the **client** address.
`--trace-redir=yes` prints `Reading syms from <path>` and `svma 0x…, avma 0x…`
for each loaded object; the subject's load base is `avma − svma`, and every
runtime address is converted to an object-relative offset by subtracting it. For
this subject the base was `0x483c000` in every run.

### 2.3 Region detection (Lackey has no start/stop client requests)

Lackey does not implement Callgrind's `CALLGRIND_START_INSTRUMENTATION`, and the
harness cannot be modified. The region is located positionally in the
instruction stream:

* count external entries into `ECDSA_do_sign_ex` (`st_value 0x16e3c0`) and
  `ECDSA_SIG_free` (`0x16e0b0`) — an entry is counted only when the previous
  instruction was outside the subject DSO, so internal calls are not counted;
* start at the second sign entry (the first is the harness's validation sign),
  end at the first instruction back in the harness after the sixth free entry;
* the executable segment is `[0x161000, 0x6766b9)`.

Every one of the 20 runs reports `sign_entries=6 free_entries=6`, so the region
was found and closed correctly in each. The full trace is piped into the filter
and never written to disk (one `K=5` P-256 trace is ~646 MB; the filtered region
is ~0.8 MB uncompressed, retained `gzip -n`).

### 2.4 Validation

* **Region instruction total.** 40,750 for every P-256 class; 40,710 for
  `digest_3`; 87,844 for `calib_1` in this matrix. The DSO subset executes
  **3,079 distinct instruction addresses / 33,910 instructions** in every P-256
  class (3,075 / 33,880 for `digest_3`; 2,055 / 60,770 for `calib_1`).
* **Per-address counts** (from the `M` lines, independent of Callgrind): for
  every pair of secret classes — 6 `limbs`, 3 `weight`, 10 `nonce` — **zero**
  addresses have a differing execution count and the totals are identical
  (33,910). `digest_3` differs at 14 DSO addresses (33,880); the calibration at
  3,167 (`logs/per-address-counts.txt`). This is the DSO subset of the region.
* **Per-site counts.** The three presence-mask staging copies each execute
  exactly 5 times (once per sign) in every class.
* **Reproduction.** Re-running the 20-class matrix produced **byte-identical**
  filtered traces for 19 of 20 classes (`sha256sum` before/after);
  `logs/operand.json`, `logs/operand-table.txt`, `logs/normalized.json` and
  `logs/per-address-counts.txt` are unchanged, including the `kinv` and `m`
  base-residue histograms. The exception is `calib_1` (§8).

### 2.5 Correction: the 25-instruction difference was a subject difference

`EFFECTIVE-ADDRESS.md` §2.4 said: "Callgrind reported 40,775 for the same
region; the 25-instruction difference is 5 × 5, the harness's own per-sign call
setup that Callgrind's macro boundary includes and a DSO-entry boundary
excludes." On `2ec587d7`, Callgrind (the relational experiment) reports
**40,750**, exactly equal to the Lackey total here. The 40,775 was the previous
subject `642d3e74`. The gap was therefore the source-change delta
`642d3e74 → 2ec587d7` (−25 Ir), not an instrument-boundary difference. Both
instruments agree on `2ec587d7`.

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

The out-of-line staging function is named **`stage_magnitude`** in this
candidate. It was `stage_limbs` in `642d3e74`; `628cd343` renamed it (see §9).
The four-masked-load structure is unchanged.

`d` is **not** staged by a presence mask in the region: it is read at fixed
offsets by `import_private_scalar` (the fixed-width ingress), and the
`limbs_0..3` classes have identical in-region addresses apart from the layout
shift. The disassembly's other masked-index staging bodies (at `0x3fc94f…`,
`0x3fdbd1…`, `0x3fe65d…`, `0x3feba9…`) do not execute in this region.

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
   `base ≡ 0 (mod 64)` the offsets 0…24 lie in one line, so a 1-, 3- and 4-limb
   inverse are indistinguishable at line granularity. At `base ≡ 48 (mod 64)`
   three- and four-limb operands straddle two lines while one- and two-limb
   operands touch one (§8). The straddle case is **observed**
   (`nonce_0`/`nonce_1`), not merely predicted.

For completeness, the other two copies:

* **`m` (public digest control).** Bases are per-sign (the digest `BIGNUM` is
  allocated inside the region), with all four residues mod 64 observed
  `{0:23, 16:32, 32:34, 48:6}` over 100 calls. `digest_3` (one limb) shows
  offsets `(0,0,0,0)`; its five bases all had `base mod 64 = 16`, so its
  64-byte footprint is `{0}` — **identical** to the four-limb digests. The
  public control differs at byte/8-byte granularity but not at 64 bytes.
* **`r`** (public residue) is four limbs in every class: the three instrumented
  `R_SITES` read offsets `(0,8,16)` (plus the unbranched fourth load), except one
  observed straddle (`nonce_3`/`nonce_4`, `base mod 64 = 56`, rel. lines `{0,1}`)
  — layout, not class content.

Over all `kinv` calls the observed `base mod 64` values were
`{0:15, 16:70, 48:10}` (the value 32 did not occur for that allocation); the `m`
allocations, being fresh per sign, show all four residues. The **existence** of
a straddling placement is measured; its **frequency in a native deployment is
not** — it is a property of the allocator, and valgrind uses its own.

### 5.1 8-byte granularity

Lackey gives byte addresses, so the 8-byte projection is available. The `kinv`
operand's own distinct 8-byte units are:

| `kinv` limbs | 8-byte units | distinct count |
|---|---:|---:|
| 1 | {0} | 1 |
| 3 | {0, 8, 16} | 3 |
| 4 | {0, 8, 16, 24} | 4 |

This is visible in the region-wide 8-byte sets: 298 distinct units in the
four-limb classes, **295** in `nonce_3` and `digest_3`, **297** in `nonce_4` —
the three (respectively one) collapsed loads disappear as separate units. The
in-model alphabet is therefore the limb count `c ∈ {1,2,3,4}` (2 bits); the
8-byte projection preserves it; the 64-byte projection does not in general.

---

## 6. Pairwise cache-line sets, and what the differences are

Full table in `logs/pairs.txt`. `instrΔ` = instruction addresses whose presence
differs; `dso64`/`all64` = symmetric difference of distinct 64-byte lines
touched by accesses whose instruction is in the subject / by any instruction in
the region; `kinv64` = the same restricted to the five `kinv` staging calls;
`dso8`/`all8` the same at 8-byte granularity.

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
calib_0 vs calib_1          3106     86     98       1    346    397
negctl_0 vs negctl_1           0      0      0       0      0      0
nonce_2 vs digest_0            0     12     12       2     52     60
```

All rows except `calib_0 vs calib_1` are identical to the previously committed
table; the calibration row moves because the P-384 arm is allocator-dependent
(§8). **Are the sets equal?** No, for most pairs — and the equality that holds is
informative:

* `limbs_0` vs `limbs_1`: equal at every granularity. The caller's
  `BN_bin2bn(d)` for a one- and a two-limb `d` lands in the same allocator size
  class under this instrument.
* `weight_0` vs `weight_2`: equal at every granularity (same eight-byte length,
  so no allocation changes).
* `negctl_0` vs `negctl_1`: equal at every granularity — the negative control.
* `digest_0/1/2` vs each other: equal; `digest_3` differs only because its
  one-limb digest changes an instruction's *behaviour* (8 addresses, −40
  instructions) and the per-sign digest allocation.
* `nonce_0` vs `nonce_1`: the `kinv` staging lines are identical (both
  four-limb, same base) yet 7 region lines differ — layout from the caller's `k`
  (`2^63+1` vs `2^191+1`).
* `calib_0` vs `calib_1`: differs everywhere — the calibration fires.

Worked example — `nonce_0` (four-limb `kinv`) vs `nonce_3` (one-limb `kinv`).
Every differing 64-byte line is heap. The function histogram (from
`logs/symbolize.txt`) is layout-dominated; `stage_magnitude` appears only for
the operand's own lines:

| lines | function(s) whose instructions touched them |
|---:|---|
| 7 | `<EcdsaSig as CtxDestroy>::destroy_body` |
| 6 | `BN_copy` |
| 6 | `ecdsa_ossl::sign_sig_impl` |
| 6 | `fixed_base::try_sign_scalar` |
| 5 | `bignum::from_bytes` |
| 4 | `BN_nnmod` |
| 4 | `bignum::try_new_owned` |
| 4 | `limbs::reserve_cleansed` |
| 4 | `ecdsa_ossl::sign_sig_err` |
| 4 | `fixed_base::import_scalar` |
| 4 | `fixed_base::sign_adopted` |
| **2** | **`fixed_base::stage_magnitude`** |
| 1 | `limbs::divide_fallible` |

The line count reflects that a sign allocates several 32-byte `BIGNUM`s (digest,
`r`, `s`, temporaries), so a layout shift moves many lines at once. The full
per-access list, with instruction offsets and data addresses, is in
`logs/symbolize.txt`.

**Attribution.** Every differing line is attributed to the function containing
the instruction that touched it. Two distinct causes:

1. **Whole-allocation shifts (layout).** The great majority of differing lines
   are complete objects at a different address, moved because the caller's
   pre-region allocation sizes differ between classes. That is the G4 allocation
   channel, not the staging channel.
2. **The operand's own offsets.** Only the `kinv`-staging pairs put
   `stage_magnitude` lines in the diff, and only because the base line and/or the
   offsets changed. In `nonce_0` the operand's magnitude sits at `0x4036cc0`
   (two loads at `+0`,`+8` in the first line, two at `+16`,`+24` in the next);
   in `nonce_3` all four loads read `0x4036fc0`.

The **clean** statement of the channel is therefore §5's offset table, not the
line-difference count: the line-difference count mixes the operand channel with
layout.

For the calibration the differing lines are spread over the whole generic and
typed paths (`mod_add_reduced_ct` 25, `mont_mul_fallible` 24,
`EcdsaSig::destroy_body` 20, `sign_sig_impl` 20, `admits` 20,
`BN_mod_mul_montgomery` 19, `BN_to_montgomery` 13, `BN_nnmod` 11, …), as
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
is arithmetic from the disassembly (`index = i & present` gives `(0,8,0,0)` for
two limbs); `c = 2` is not in the measured population.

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

**Is "one bit at 64 bytes" one bit on every microarchitecture?** No, and this
report does not claim so. The statement is about **one projection**: the set of
64-byte lines containing the four measured effective addresses, under an
observer that resolves 64-byte line membership. It is not a universal hardware
bound, because microarchitectural and mapping choices change the observable
alphabet in both directions:

* **Smaller granularity (sectors).** A 64-byte line filled in 32-byte sectors, or
  a 32-byte-observable structure, can separate offsets that the 64-byte
  projection merges. At `a = 16`, `c = 1` reads offset 16 and `c = 4` reads
  16,24; both lie in the first 32-byte sector, so they remain merged; at
  `a = 24`, `c = 4` reads 24…48 and crosses into the second sector while `c = 1`
  reads 24 only. The alphabet can therefore be *larger* than one bit.
* **Larger granularity.** A 128-byte line (some non-x86 cores) contains offsets
  0…24 for every alignment in the observed set, so the alphabet is **zero** bits
  in the observed placements.
* **Prefetch and replacement.** An adjacent-line prefetcher can fetch the next
  64-byte line when the base line is touched, erasing the observed
  one- versus two-line contrast; a non-inclusive or set-conflicting cache can
  make the same line observable or not depending on unrelated activity.
* **Same-line effects.** Two loads in the *same* line can still differ in bank
  conflict, 4K aliasing, store-to-load forwarding, TLB lookup and speculation.
  Equal line sets are not equal timing.
* **Mapping.** The measured addresses are Valgrind's client virtual addresses.
  Page-offset bits are preserved under virtual→physical translation, so the
  64-byte offset is meaningful, but huge pages, physical colouring and an
  observer's own mapping determine what it can actually resolve.

So the correct reading is: *under the declared 64-byte, no-sectoring,
no-prefetch projection, the measured line set carries at most one bit and often
zero; a different microarchitectural model may carry more or fewer bits, and
this experiment does not measure silicon.*

---

## 8. Calibration, controls, and determinism

| control | result |
|---|---|
| **Calibration** `calib_0` (P-256) vs `calib_1` (P-384) | **differs**: 3,106 instruction addresses, 86 subject lines, 98 all lines, 8-byte Δ 346; region 40,750 vs 87,844; copy B/A/C not executed on the P-384 arm |
| **Negative control** `negctl_0` vs `negctl_1` (same key object, same nonce) | **identical** at every granularity (0/0/0/0) |
| **Reproduction** 20-class re-run | **19/20 traces byte-identical**; `operand`/`normalized`/`per-address` logs unchanged |
| **Determinism (P-256)** `limbs_3` and every other P-256 class | filtered traces byte-identical across the re-run; DSO instruction count 33,910 everywhere |
| **Public-data sensitivity** `digest_0` vs `digest_3` (one-limb digest) | differs at 8 instruction addresses, −40 region instructions, and offsets `(0,0,0,0)` vs `(0,8,16,24)`; **not** at 64-byte granularity (all bases `≡16`) |
| **Per-site counts** | copies A, B and C each execute exactly 5 times (once per sign) in every class |

**The P-384 exception, stated precisely.** Re-running the matrix changed only
`calib_1.region.gz`. Three independent observations of the same class, same
harness and same DSO give region totals **87,396** (previously committed),
**87,844** (this matrix) and **87,627** (an extra repeat), while the **DSO
instruction count is 60,770 in all three**. The variability is in non-subject
(`libc`, harness) instructions and in allocator-dependent DSO data addresses
(the calibration pair's 8-byte symmetric difference moved 333 → 346). The P-256
secret classes are byte-stable. The calibration therefore still fires
unambiguously, but its address-layer *counts* are not reproducible run to run,
and this report does not present them as such.

The calibration establishes that the instrument detects a genuinely different
code path; the negative control and the P-256 reproductions establish that the
equality results are not process-level noise; the public digest control shows
the difference between a byte-level change and a line-level one.

---

## 9. Comparison with the previous subject `642d3e74`

The relational report's previous subject was `642d3e74` (source `df5952ee`).
**No address trace was ever taken on `642d3e74`**, so there is no address-level
delta to report. How the two subjects relate at this layer:

* The earlier report documented the channel at source level for `642d3e74`:
  `stage_limbs` (`src/ec/p256/fixed_base.rs:935`) selected the source index with
  a presence mask, so an absent limb read `d[0]` rather than a fixed offset.
  The mechanism is the same one measured here; only the symbol name changed.
* `628cd343` (the only commit in `df5952ee..628cd343` touching
  `src/ec/p256/fixed_base.rs`) renamed `stage_limbs` → `stage_magnitude` and
  changed the sign path. The four-masked-load structure and the
  `index = i & present` offsets are unchanged; the disassembly in §4 is the same
  structure as before.
* The address trace that exists for the previous *address* measurement is
  already on this subject (`EFFECTIVE-ADDRESS.md`, commit `0217b1b7`), not on
  `642d3e74`. This report re-ran that measurement on the same bytes and
  reproduced it for the P-256 classes.
* The instruction-layer change from `642d3e74` to `2ec587d7` is **−25 Ir**,
  fully attributed in `RELATIONAL-2ec587d7.md` §6 to `628cd343`
  (`stage_limbs`→`stage_magnitude`, `adopts_scalar`) and the BN_CTX commits
  (`new_ctx`); no function-level residual is unexplained. The address-layer
  statement is therefore unchanged in *shape* across the rename, and no
  address-level change is claimed for `642d3e74` because none was measured.

No other address-level difference between the two subjects is asserted.

---

## 10. What this establishes — and what it does not

**Established, for this subject and this class population.**

* `stage_magnitude`'s absent-limb effective addresses are real in the release
  DSO, with the same instruction count in every class: `(0,8,16,24)` for four
  limbs, `(0,8,16,0)` for three, `(0,0,0,0)` for one. The in-model
  byte-granular address channel is realisable and measured, not inferred.
* At 8-byte granularity the classes remain distinguishable (1/3/4 units); at
  64-byte granularity the distinction is zero or one bit, decided by
  `base mod 64`, with both branches observed in this matrix.
* The raw cache-line sets of the signing region are **not** equal across
  classes, but the inequality is dominated by heap-layout shifts caused by the
  caller's own pre-region allocation sizes (G4); the only subject-internal
  offsets that differ are `stage_magnitude`'s four loads.
* The instruction-level equality is confirmed independently on this DSO: zero
  addresses with a differing execution count across every secret pair (33,910
  instructions each), identical per-site counts (5 per sign); `digest_3`
  remains −40 region instructions / 14 DSO addresses.

**Not established.**

* **Not silicon.** This is Valgrind's client address trace, not a hardware cache
  or Intel-PT measurement. No cache state, prefetch, speculation or physical-page
  sharing was observed. The `svma/avma`-derived base and all addresses are
  valgrind-space.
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
* **Not all limb counts.** `c = 2` is not in the matrix (the population has 1, 3
  and 4); its offset pattern `(0,8,0,0)` follows from the disassembly, not from
  a trace.
* **Not a universal "one bit".** See §7: one bit at 64 bytes is the information
  in one projection under one model, not a bound for every microarchitecture.

---

## 11. Retained evidence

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
```

The subject DSO is at the gitignored `court/frc4/eadrbuild/`; the harness at
`court/frc4/mrt/mrt_sign`.

The only repair to a retained script is `run_matrix.sh`: it read the trace at
the uncompressed name while `run_trace.sh` writes `.region.gz`, which aborted the
matrix after the first class. It now reads `zcat … | grep '^Z'`; the trace and
log formats are unchanged.

---

## 12. Commands (inside the 4 GiB court)

```sh
export OPENSSL_RS_COURT_NAME=openssl-rs-rel2ec
export OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1
export OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g OPENSSL_RS_COURT_MEMRES=4g
sh docker/openssl-rs-court.sh up

sh docker/openssl-rs-court.sh exec sh -c 'cd /work && \
  sh evidence/frc3/dso/effective-address/scripts/run_matrix.sh'

sh docker/openssl-rs-court.sh exec sh -c 'cd /work && E=evidence/frc3/dso/effective-address && \
  python3 $E/scripts/analyze_region.py $E/trace $E/logs && \
  python3 $E/scripts/operand_table.py $E/logs/operand.json $E/logs/operand-table.txt && \
  python3 $E/scripts/analyze_normalized.py $E/trace $E/logs/normalized.json && \
  python3 $E/scripts/check_counts.py $E/trace $E/logs/per-address-counts.txt && \
  python3 $E/scripts/symbolize.py $E/logs/differing-lines.json \
    court/frc4/eadrbuild/candidate/libcrypto.so.3.unstripped $E/logs/symbolize.txt'
```

Court cgroup `memory.max = 4,294,967,296 B`, batch `memory.peak = 433,754,112 B`,
`memory.events oom=0 oom_kill=0`; host `available` ~29 GiB before the batch; one
heavy command at a time.

---

## 13. Status

* The address channel is **re-measured on `2ec587d7`** and reproduces for all
  P-256 classes: the offset differs by limb count, the 64-byte line mostly does
  not, and both the zero-bit (`a = 0`) and one-bit (`a = 48`) placements are
  observed. The instrument is Valgrind Lackey, so this is not a silicon cache
  result; the native placement distribution and load attribution (G5) remain
  open.
* The earlier §2.4 boundary explanation of the 25-instruction gap is **corrected**:
  it was the subject delta `642d3e74 → 2ec587d7`, and Callgrind and Lackey agree
  at 40,750 on this subject.
* The P-384 calibration's address-layer counts are **not** reproducible run to
  run (allocator-dependent), while its DSO instruction count is fixed; this is
  recorded rather than presented as a stable number.
* `evidence/frc/PACKAGE.json` was regenerated with `frc_package.py --write` and
  passes `--check` (exit 0).
