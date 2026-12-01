# Deployment ctgrind on candidate `2ec587d7`

Subject: the stripped DSO
`2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb`
(12,421,144 B, GNU build-id `9ec9249d7f40ba2a7e6491cc8489e16964759aa0`),
built from source commit `d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac`; DWARF
companion `b3e3a28e…` (same build-id) used **only** for its line table.

This is a re-run of the FRC-3/FRC-4 deployment populations that
`MEASUREMENTS-2ec587d7.json` recorded as `NOT_RUN` for this artifact. Nothing was
rebuilt, modified or substituted. Machine record: `CTGRIND-2ec587d7.json`;
raw XML, stderr, reductions and scripts under
`evidence/frc3/dso/ctgrind-2ec587d7/`.

---

## 1. Subject check (before and after) and venue

| check | before | after |
|---|---|---|
| `sha256sum` of the stripped subject | `2ec587d7…a933bb` | `2ec587d7…a933bb` |
| GNU build-id | `9ec9249d…59aa0` | `9ec9249d…59aa0` |
| size | 12,421,144 B | — |
| resolved run-time object (`readlink -f` + hash) | `court/frc4/u1d6b0/candidate/libcrypto.so.3.stripped` = `2ec587d7…` | same |
| DWARF companion | `b3e3a28e…`, build-id `9ec9249d…` | — |

The harness (`evidence/frc3/dso/harness/ctgrind_dso.c`, unchanged source)
was relinked against this candidate inside the court; binary
`4c63c283e9c1f28487b3862fab53be75ebc1e02f48c2688401e076d8bb34c547`.
Its `DT_NEEDED` is the soname `libcrypto.so.3`; it ran with
`LD_LIBRARY_PATH=court/frc4/ctgrind-2ec587d7/lib`, where the link-time name is a
symlink to the hashed subject. `dladdr` reports that path and `readlink -f`
resolves to the subject file.

Venue: court `openssl-rs-frc3dso-2ec587d7`, image `openssl-rs-court-tools:1`,
cgroup `memory.max = 4,294,967,296 B`; §24.4 cap `min(4g, available − 8g) = 4g`
with host `available = 28 GiB`; one valgrind process at a time. Observed cgroup
`memory.peak = 239,632,384 B`, `memory.events oom = 0 oom_kill = 0`.
Valgrind `3.19.0`, `cc` Debian 12.2.0. Every run used
`--error-limit=no --track-origins=yes --num-callers=40 --xml=yes --leak-check=no`.
28 runs, all `rc=0`, in 23 s.

---

## 2. Populations and counts

Counts are per signing operation (one operation per process). They are
**identical across all three key indices and both digest lengths** in every
population; the table therefore gives the per-case figure and the total.

| population | cases | contexts/case | errors/case | distinct resolved sites |
|---|---:|---:|---:|---:|
| **P1** `sign`, tainted `d`, construction suppressed | 6 | **5** | 5 | 5 |
| **P1b** `sign_full`, same, construction counted | 1 | **6** | 6 | 6 |
| **P2** `ex`, tainted caller `kinv`, `d` defined | 6 | **1** | 1 | 1 |
| **P2b** `exd`, tainted `kinv` **and** `d` | 6 | **1** | 1 | 1 |
| **P3** `digest`, public digest tainted | 6 | **10** | 10 | 9 |
| qualification probe | 1 | **7** | 7 | 4 |
| `cmpcmp` (must **not** fire) | 1 | **0** | 0 | — |
| `cmpnaive` (must fire) | 1 | **1** | **4096** | 1 |

Probe output: `probe.bn_bin2bn_bytes_undefined=1`,
`probe.stored_private_key_undefined=1` — taint on the input bytes reaches the
stored private scalar through `BN_bin2bn` + `EC_KEY_set_private_key`, with no
struct poked.

### 2.1 Resolved site list (candidate `2ec587d7`)

A site is the innermost crate frame in the `addr2line -i` inline chain of the
observed conditional jump/move (paths shown relative to
`/build/src/src/`; Rust core/std frames are not counted as sites). Each site
below was resolved from this candidate's DWARF at the recorded offset.

**P1 — 5 contexts / 5 sites**

| site | function | what the branch observes |
|---|---|---|
| `bn/rand.rs:1346` | `ossl_bn_gen_dsa_nonce_fixed_top_be32` | nonce-KDF candidate accept/redraw |
| `ec/ecdsa_ossl.rs:617` | `ecdsa_sign_setup` | `k_scalar.is_zero_mask()` — `k == 0` redraw |
| `ec/p256/fixed_base.rs:1297` | `typed_base_mul_x` | `affine.infinity` after `k·G` |
| `ec/ecdsa_ossl.rs:633` | `ecdsa_sign_setup` | `r_typed.is_zero_mask()` — `r == 0` redraw |
| `bn/limbs.rs:324` | `limbs::is_zero` | `BN_is_zero(s)` at `ec/ecdsa_ossl.rs:1316` |

**P1b** adds the construction site `bn/limbs.rs:42` (`normalise` inside
`BN_bin2bn`), giving 6 contexts / 6 sites. **P2 and P2b** produce only the
`BN_is_zero(s)` site (`bn/limbs.rs:324`), 1 context per signing operation.

**P3 — 10 contexts / 9 sites**. Signing interior: the same five P1 sites.
Public-digest path (5 contexts):

| site | function | what it is |
|---|---|---|
| `bn/limbs.rs:42` | `normalise` | `BN_bin2bn` of the digest (and again in `BN_nnmod`) |
| `bn/limbs.rs:372` | `limbs::cmp` | digest reduction, `divide_fallible` |
| `bn/limbs.rs:382` | `limbs::cmp` | digest reduction, `divide_fallible` |
| `bn/limbs.rs:884` | `divide_fallible` | digest reduction |
| `bn/limbs.rs:42` | `normalise` | `BN_nnmod` output store |

`normalise:42` therefore accounts for two of the ten contexts.

**Probe — 7 contexts / 4 sites**: `bn/bignum.rs:1641` (`padded_bytes`),
`bn/limbs.rs:407` and `:409` (`bit_len`), `bn/limbs.rs:42` (`normalise`).

**No context was left unresolved.** Every counted context has a DSO frame on
the subject; the only frame-less context is the `cmpnaive` control, whose
early-exit compare lives in the harness by design.

---

## 3. Comparison with the last measured subject

The **last measured subject** for these populations is the stripped
`e44afcdb80909da2a649272da5ea4e782b0cb2792d72ca0e7de61c8555681619` (build-id
`7678ec50…`, source `eea6f810`), measured at `court/frc4/mech01fix/ctgrind` and
recorded in `CANDIDATE-44ed26db.md §6` / `CANDIDATE-e44afcdb.md §5`. The older
`1d3aac93`/`8e48150a`/`606b63c3` runs have a function-identical list but an older
source, so they are not the baseline.

The baseline raw XML was re-reduced with the **same** `sites.py` reduction used
on this candidate, so the two lists are comparable (`logs/sites-baseline-e44afcdb.json`).

| population | contexts/run | errors/run | distinct sites |
|---|---|---|---|
| P1 | 7 → **5** | 42 → **30** | 6 → **5** |
| P1b | 8 → **6** | 8 → **6** | 7 → **6** |
| P2 | 2 → **1** | 12 → **6** | 1 → 1 |
| P2b | 3 → **1** | 18 → **6** | 2 → **1** |
| P3 | 15 → **10** | 90 → **60** | 11 → **9** |
| probe | 7 → 7 | 7 → 7 | 4 → 4 |
| controls | unchanged | unchanged | unchanged |

**The site list changed.** Plainly, and with attribution:

### 3.1 Removed: the typed-vs-generic selection on `d`

Baseline sites `ec/ecdsa_ossl.rs:439` (`want_typed && typed_nonce_admits`, P1 and
P1b) and `ec/ecdsa_ossl.rs:1027` (`None if adopts_scalar(priv_key)`, P2b) are
**absent**. This is a source change, commit **`f09ee499`** (“FRC-3: the d < n
selection branch is eliminated, and the nonce KDF was wrong for it”):

- at the baseline source (`eea6f810`), `adopts_scalar` = `stage_private_scalar`
  **plus** `ct_ge(limbs, ORDER_MODULUS)`, so the selection compared the
  scalar's limbs with `n` and that result chose the typed-vs-generic path;
- at `d6b0c395`, `adopts_scalar` = `stage_private_scalar(…).is_some()` alone,
  i.e. `d.len() == LIMBS` — a length/metadata test — with branchless
  fixed-offset limb reads. The canonical-range comparison no longer selects the
  path.

This is an **elimination**, not a relocation: the decision no longer branches on
secret bytes in this candidate, for the three key populations used here.

### 3.2 Replaced: the digest-division interior

P3's public-digest reduction shed four sites. Baseline division/reduction
locations `bn/limbs.rs:331, 337, 340, 341, 812` are replaced by
`bn/limbs.rs:372, 382, 884`. This is commit **`15c4551e`** (“BN: division is
value-based, and the typed signature is published at fixed width”), which
rewrote `rem_fallible`/`divide_fallible`; the old loop-internal observation
locations no longer exist. The retained digest-path sites (`normalise:42` and the
`BN_bin2bn` comparison) are unchanged. This remains a **public-data** channel.

### 3.3 Context multiplicity 2 → 1 at `s == 0` — unexplained at source level

For the same predicate (`BN_is_zero(s)`), the baseline reports **two** contexts
per signing operation and this candidate **one** (P1, P1b, P2, P2b, P3). Both
baseline contexts resolve through `addr2line -i` to the same call
(`ec/ecdsa_ossl.rs:1118`; candidate `:1316`) and differ only by two adjacent
instructions in the inlined `Iterator::all` loop. The predicate source is
textually unchanged: `BN_is_zero`'s body is identical and `limbs::is_zero` is
`v.iter().all(|&l| l == 0)` in both.

**This is reported as unexplained at the source-site level, not assigned to an
unrelated commit.** It is a code-generation/inlining difference in the inlined
iterator, not a removed predicate. The site itself is retained and still
observed once.

### 3.4 Line-coordinate shifts only

`k == 0` moved `512 → 617`, `r == 0` moved `528 → 633`, the `BN_is_zero(s)` call
moved `1118 → 1316`, and the probe's `padded_bytes`/`bit_len` moved
`1612→1641` and `351/353→407/409`. These are source growth in
`src/ec/ecdsa_ossl.rs` and `src/bn/{bignum,limbs}.rs` between `eea6f810` and
`d6b0c395`; the predicates and functions are the same.

### 3.5 Nothing appeared

No observation class present at the baseline disappeared without the explicit
source attribution above, and **no new predicate class appeared**. The probe
counts are unchanged (4 sites / 7 errors) apart from line coordinates.

---

## 4. Controls

| control | meaning | result |
|---|---|---|
| `cmpcmp` | `CRYPTO_memcmp` on a tainted 4096-byte buffer; **must not fire** | **0 contexts, 0 errors** — does not fire |
| `cmpnaive` | early-exit comparison on the same buffer; **must fire** | **1 context, 4096 errors**, exit 0 — fires |

The instrument is present on this subject, and the negative control is not a
false positive.

---

## 5. Retained evidence

```
evidence/frc3/dso/CTGRIND-2ec587d7.md          this report
evidence/frc3/dso/CTGRIND-2ec587d7.json        machine record
evidence/frc3/dso/ctgrind-2ec587d7/raw/        28 XML + .err/.out, cases.txt
evidence/frc3/dso/ctgrind-2ec587d7/logs/       summary.json, attribution.json,
                                                sites.json, sites-baseline-e44afcdb.json,
                                                identity.before.txt, build.txt,
                                                run.before.txt, run.after.txt
evidence/frc3/dso/ctgrind-2ec587d7/run.sh      reproduction
evidence/frc3/dso/ctgrind-2ec587d7/{attribute,sites,report}.py
evidence/frc3/dso/harness/ctgrind_dso.c        unchanged harness source
```

The subject itself is retained by digest, not committed as bytes, under the
one-candidate rule in `evidence/frc3/dso/RETENTION.md`:
`court/frc4/u1d6b0/candidate/libcrypto.so.3.stripped`. The baseline raw XML is
at `court/frc4/mech01fix/ctgrind/raw` and was read only.

---

## 6. Instrument limits and unresolved items

1. The `s == 0` multiplicity change (§3.3) is **unexplained at source level**.
2. ctgrind observes conditional jumps/moves and memory-address dependence only.
   It does **not** observe variable-latency data flow (e.g. a data-dependent
   divide), cache behaviour, branch prediction or speculation. A context count
   is not a constant-time proof.
3. The internally drawn nonce's fresh RNG bytes are not marked through the
   public ABI. P1 taints the nonce only through `d` (and P3 through the digest);
   P2 supplies the inverse directly.
4. This is not a before/after cryptographic result: it re-establishes the
   deployment **observation set** for these exact bytes. The `SAFE_COMPATIBLE`
   dependency-closure rule of AGENTS.md §7 is unchanged.

---

## 7. Package

`evidence/frc/PACKAGE.json` was regenerated with `--write` and checked with
`--check` after this report, the machine record, and the candidate's
`MEASUREMENTS-2ec587d7.json` update were written. Observed: `--write` exit 0
(1,485 files), `--check` exit 0 (`ok: the FRC evidence matches its
content-addressed package`). The final `--write`/`--check` pair was run after
this line was added, so the recorded package matches these bytes.
