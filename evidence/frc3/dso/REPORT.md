# FRC-4 / FRC-3 — first measurement on the canonical deployment DSO

Subject: the retained **stripped deployment DSO**
`606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348`
(12,435,696 B, GNU build-id `a01fb20392f806b7bfbf99931d03db9b919bb428`),
with its retained unstripped companion `6a38e84f…` and detached DWARF
`2c505973…`. Nothing was rebuilt, modified or substituted. All raw outputs,
harness sources and driver scripts are under `evidence/frc3/dso/`; the file
hashes and subject digests are in `MANIFEST.json` and `SUBJECTS.sha256`.

This is a measurement on a **deployment artifact**, not a debug test binary.
It is **not** a before/after comparison with the FRC-3 test-binary populations;
see §7.

---

## 1. Verdict (what was and was not established)

| question | result | evidence |
|---|---|---|
| Is the typed P-256 signing path selected at run time in the release DSO? | **Yes** for a standard P-256 key, and the negative control (P-384) selects none of it. | §3, `logs/callgrind.select.p256.annotate.txt`, `raw/callgrind.select.p256.data`; P-384 control empty |
| Can taint be put on the private scalar through the public ABI? | **Yes.** Taint on the input bytes survives `BN_bin2bn` and `EC_KEY_set_private_key` into the stored scalar. | §4.1, `raw/probe.xml`, `raw/probe.out` |
| Does complete signing on the deployment DSO branch on a tainted private scalar? | **Yes, in 7 contexts / 6 source sites per sign** (rejection, special-case and the documented `d`-admission path-selection branches; no generic BIGNUM length/loop context). | §4.2, `logs/attribution.json` |
| Does `ECDSA_do_sign_ex` with a tainted caller-supplied nonce inverse branch? | **Yes, in 2 contexts** (`s == 0` rejection only); +1 more if `d` is also tainted. | §4.2 |
| Does the public message digest produce a signal? | **Yes:** 15 contexts (generic digest reduction dominates) and dudect detects a message-class timing difference. This is a **public-data** channel, not shown to be a key leak. | §4.2, §5 |
| Do the ctgrind controls fire on this subject? | `cmpcmp` 0 contexts (must not fire); `cmpnaive` 1 context / 4096 errors (must fire). **Instrument present.** | §4.4 |
| Does dudect discriminate on this subject? | `cmpcmp` max \|t\| 2.42 (no); `cmpnaive` max \|t\| 806,164.82 (yes). | §5 |
| Does dudect detect a signal in P-256 signing? | **Yes:** max \|t\| 19.65 (run 1) and 17.57 (run 2), 199,999 raw samples per run. The population varies the **public message**, so this is not attributed to `d` or `k`. | §5 |
| Is the FRC-3 classifier's mechanism assignment meaningful here? | **Only partly.** 3 of 5 secret-population contexts fall to `MECH-10` (unattributed) and one `MECH-05` bucket merges three distinct source sites because inlining removed their names. The DWARF-assisted per-site table is the meaningful attribution. | §6 |

One correction to the earlier record: the FRC-3 receipt stated that tainting a
buffer before `BN_bin2bn` "does not survive the conversion". On this subject it
**does** survive (§4.1). The earlier claim is superseded by the probe; the
earlier reasoning is preserved and not deleted.

---

## 2. Harness qualification and subject identity

Everything ran in the court container `openssl-rs-frc3len-tools`
(`openssl-rs-court-tools:1`, cgroup `memory.max = 4 GiB`, `RLIMIT_DATA = 4 GiB`,
`oom = 0`, `oom_kill = 0`), one heavy command at a time. Host `available` was
20–21 GiB before each command; `cap = min(4g, available − 8g) = 4g`, reuse of the
running 4 GiB court, declared peak well below half of `available`. Observed
cgroup `memory.peak = 3,365,353,520 B` (3.13 GiB; court history, not reset);
`memory.events` `oom=0 oom_kill=0`. CPU: 13th Gen Intel Core i9-13900K, x86-64.
Toolchain: `cc` Debian 12.2.0, `valgrind-3.19.0`, `callgrind_annotate-3.19.0`.
The FRC-3 **T12 debug-binary** runs also used valgrind 3.19.0, so version is not
the explanation for the T12-versus-this difference. The earlier FRC-3
**shipped-DSO** message-taint runs (`6188dbdc…`) used 3.25.1; that is a
different artifact again.

**Link path.** The harnesses were linked with

```
-Levidence/frc3/dso/lib -l:libcrypto.so.3
```

where `evidence/frc3/dso/lib/libcrypto.so.3` is a symlink to
`../../../../court/frc4/canonical-candidate/libcrypto.so.3-606b63c3…`.
`DT_NEEDED` is the soname `libcrypto.so.3`; at run time the harnesses use
`LD_LIBRARY_PATH=evidence/frc3/dso/lib`.

**Resolved at run time.** `select` reports `dladdr` `dli_fname =
/work/evidence/frc3/dso/lib/libcrypto.so.3` and `/proc/self/maps` resolves every
segment to
`/work/court/frc4/canonical-candidate/libcrypto.so.3-606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348`.
Hashing the mapped path gives `606b63c3…` and build-id `a01fb203…` — the
retained stripped file, not a system libcrypto. Full output:
`raw/select.txt`, `logs/subjects.txt`, `logs/build.identity`.

**Test seam absent.** The stripped DSO contains no
`deterministic_test_source`, `arm_forced_nonce_zero`, `CTGRIND`, `forced_nonce`,
`forced_redraw`, `typed_draw_count`, `typed_nonce_count` or
`openssl_rs_test_seam` symbol or string (`logs/seam_scan.txt`: `NONE`). The
measurements therefore exercise production signing; the only random bits the
harness itself requests are dudect's public class choices (`/dev/urandom`).

---

## 3. Typed-path selection in the release DSO

The runtime admission predicates are **not** `cfg(test)`:
`adopts_scalar`, `typed_nonce_admits`, `adopt_typed_nonce`, `draw_typed_nonce`,
`typed_base_mul_x`, `import_scalar`, `TypedNonce::into_setup`, `table_mul`,
`rcb_add` and `P256Scalar::invert` are all present in the stripped DSO's
retained `.symtab` (`logs/typed_symbols.txt`). The only test-only switch,
`typed_disabled`, is `#[cfg(test)]` with a non-test binding of `false`
(`src/ec/ecdsa_ossl.rs:428–431`), so release cannot disable the typed path.

`select` performs one production `ECDSA_do_sign` for a fresh standard P-256 key
inside a Callgrind instrumentation region (`--instr-atstart=no` plus
`CALLGRIND_START/STOP/DUMP`) and the P-384 sign is the negative control. The
P-256 callgrind data shows the typed pipeline executed:

| function | inclusive Ir | % of region |
|---|---:|---:|
| `openssl_rs::ec::p256::fixed_base::draw_typed_nonce` | 10,334,402 | 78.98% |
| `openssl_rs::ec::p256::fixed_base::typed_base_mul_x` | 2,510,785 | 19.19% |
| `openssl_rs::ec::p256::fixed_base::table_mul::<Mont<FieldDomain>>` | 2,292,232 | 17.52% |
| `openssl_rs::ec::p256::fixed_base::rcb_add::<Mont<FieldDomain>>` | 1,480,832 | 11.32% |
| `<openssl_rs::ec::p256::fixed_base::TypedNonce>::into_setup` | 231,102 | 1.77% |
| `<openssl_rs::ec::p256::P256Scalar>::invert` | 231,044 | 1.77% |

The P-384 run produces **no** `draw_typed_nonce`, `typed_base_mul_x`,
`import_scalar`, `into_setup`, `table_mul`, `rcb_add`, `P256Scalar::invert` or
`p256_ladder_run` entry, while still naming `ecdsa_sign_setup` and
`ossl_ecdsa_simple_sign_sig`. The observation therefore discriminates: the typed
P-256 symbols are not merely present in the symbol table, they are executed for
P-256 and not for P-384.

This establishes **selection**, not constant-time execution. Callgrind counts
instructions; it is not a timing instrument.

---

## 4. ctgrind on the deployment DSO

Technique: stock Valgrind memcheck plus `VALGRIND_MAKE_MEM_UNDEFINED`, never the
deterministic test RNG and never a crate declassification seam. Runs used
`--error-limit=no --track-origins=yes --num-callers=40 --xml=yes --leak-check=no`
one sign per process. XML contexts were reduced from their XML `<stack>`
signatures and, for source lines, from the retained detached DWARF (the
measurement subject remains the stripped DSO; the DWARF is used only for its
line table).

### 4.1 Qualification probe: taint through the public ABI

The probe marks 32 input bytes undefined, calls `BN_bin2bn`, then
`EC_KEY_set_private_key`, then serialises the stored scalar with
`BN_bn2binpad` and asks `VALGRIND_CHECK_MEM_IS_DEFINED`. No struct is poked.

```
probe.bn_bin2bn_bytes_undefined=1
probe.stored_private_key_undefined=1
```

The taint reaches the stored scalar. The two `VALGRIND_CHECK_MEM_IS_DEFINED`
requests each produce a `ClientCheck` record (the check found undefined bytes),
and the probe adds 8 `UninitCondition` contexts (`bignum.rs:1352` from
`BN_bin2bn`; `limbs.rs:353`/`bignum.rs:1509` / `Iter::rposition` from
`BN_bn2binpad`, twice; `limbs.rs:42` normalise from `BN_dup` inside
`EC_KEY_set_private_key`). Those are the probe's own serialisation of the
tainted scalar, not the signing call.

This contradicts the earlier FRC-3 statement that taint does not survive
`BN_bin2bn`. That earlier attempt failed because its `RAND_bytes`/
`RAND_priv_bytes` interposer was never entered (the shipped DSO did not call
them through the PLT in that measurement); it was not a limitation of
`BN_bin2bn`.

### 4.2 Populations and counts

Fixed inputs: private scalars `1`, `0x5a…5a` (< n), `n−1`; digests of 32 and 48
bytes. `ex`/`exd` use caller-supplied inverse `0x6b…6b`, `0x7c…7c`, `0x8d…8d`
for the three key indices. One signing operation per process per case. In P1/P1b
the public point is derived from a **defined** copy of the scalar, so the
verification key stays defined; the signer's private scalar is the tainted one,
installed with `EC_KEY_set_private_key` after `BN_bin2bn`, and no struct field is
touched directly.

| population | cases | contexts / case | errors / case | distinct DSO source sites |
|---|---:|---:|---:|---|
| **P1** `sign`: `ECDSA_do_sign`, tainted `d`, construction reporting suppressed | 6 | **7** | 7 | 6 |
| **P1b** `sign_full`: same, construction counted | 1 | **9** | 9 | 8 |
| **P2** `ex`: `ECDSA_do_sign_ex`, tainted `kinv`, `d` defined | 6 | **2** | 2 | 1 |
| **P2b** `exd`: tainted `kinv` **and** `d` | 6 | **3** | 3 | 2 |
| **P3** `digest`: public digest tainted, key defined | 6 | **15** | 15 | 7 |
| probe | 1 | 8 | 8 | 5 |
| `cmpcmp` (must not fire) | 1 | **0** | 0 | — |
| `cmpnaive` (must fire) | 1 | **1** | **4096** | 1 |

The counts are identical across all three keys and both digest lengths in every
population; `logs/summary.json` has the per-case rows.

### 4.3 Per-site attribution (the meaningful classification)

P1, complete signing with tainted `d` — 7 contexts / 6 sites:

| # | source site | what the branch observes | note |
|---|---|---|---|
| 1 | `src/ec/ecdsa_ossl.rs:439` | `want_typed && typed_nonce_admits(group)`, i.e. the result of `adopts_scalar(d)` | typed-vs-generic **path selection on `d`**; documented in `adopts_scalar`; constant outcome for canonical `d`, but still an observation site |
| 2 | `src/bn/rand.rs:1346` | nonce-KDF candidate `if accepted` | authority's accept/redraw; `be32_lt` is branchless, so the branch reveals only the accept/redraw boolean (`MECH-06`) |
| 3 | `src/ec/ecdsa_ossl.rs:512` | `k_scalar.is_zero_mask() != 0` | `k == 0` rejection; final mask only |
| 4 | `src/ec/p256/fixed_base.rs:1138` | `affine.infinity != 0` after `k·G` | `k·G` infinity; impossible for `1 ≤ k < n` |
| 5 | `src/ec/ecdsa_ossl.rs:528` | `r_typed.is_zero_mask() != 0` | `r == 0` rejection on the published component |
| 6–7 | `src/ec/ecdsa_ossl.rs:1118` | `BN_is_zero(s)`; two Valgrind contexts from the inlined `limbs::is_zero` iterator (`Iter::next`, `Iter::all`) | `s == 0` rejection on the published component; the iterator short-circuits, so the predicate is value-shaped, but `s` is public output |

P2, tainted caller-supplied inverse — only sites 6–7 (`BN_is_zero(s)`), two
contexts. P2b adds `src/ec/ecdsa_ossl.rs:1027`
(`None if adopts_scalar(priv_key)`), the same typed-vs-generic selection on `d`.

P3, tainted public digest — 15 contexts: six signing contexts (sites 2–6; site 1
is absent because `d` is defined) plus nine contexts on the **public** digest
path: `BN_bin2bn` of the digest (`ecdsa_ossl.rs:898`, `bignum.rs:1352`) and
`BN_nnmod` of the digest (`ecdsa_ossl.rs:926` → `rem_fallible`,
`divide_fallible`, `limbs::normalise`). These are generic, variable-time BN
division/reduction operations; they are public-data operations in the standard
model.

The arithmetic kernels (`table_mul`, `rcb_add`, `P256Scalar::invert`,
`try_sign_scalar`) contribute **no** context in any population; the one
`typed_base_mul_x` context is the post-comb `affine.infinity` check (site 4),
not the comb arithmetic.

### 4.4 Controls and declassification

- `cmpcmp` (`CRYPTO_memcmp` on a tainted 4096-byte buffer): **0** contexts.
- `cmpnaive` (early-exit comparison on the same buffer): **1 context / 4096
  errors**, exit 0 from the harness. The instrument fires on this subject.
- Declassification boundary: `verify_returned()` only. It is called **only if
  `ECDSA_do_sign[_ex]` returned non-NULL**; it serialises the public `(r,s)`,
  marks those bytes defined, re-parses them into fresh BIGNUMs and calls
  `ECDSA_do_verify`. Error reporting is disabled for exactly that boundary and
  for `ECDSA_SIG_free`, then re-enabled. No rejected intermediate, `k`, `kinv`,
  `d` or `s` intermediate is declassified; the signing call is never inside a
  disabled region. The probe marks only its own observation buffers defined
  after checking them.
- Construction reporting: P1 suppresses reports for `BN_bin2bn` +
  `EC_KEY_set_private_key` so the 7-context count is the signing interior.
  P1b counts construction too (9) and the probe quantifies it (8); the two
  construction contexts are `bignum.rs:1352` and `limbs.rs:42`.

### 4.5 Instrument limitations stated precisely

- The internally drawn nonce's **fresh randomness** cannot be marked through
  the public ABI. The earlier FRC-3 `RAND_bytes`/`RAND_priv_bytes` interposer
  was not entered on the shipped DSO (it is not called through the PLT); this
  measurement did not re-attempt that interposer and does not rely on it. In P1
  the nonce is tainted only through `d` (and, in P3, the digest); the RNG
  component is defined. In P2 the nonce inverse is tainted directly because the
  caller supplies it.
- ctgrind observes conditional jumps/moves and memory-address dependence. It
  does **not** observe variable-latency data flow (e.g. a data-dependent
  hardware divide or multiply with no branch), cache behaviour, branch
  prediction or speculation. A zero context count is not a constant-time proof.
  This is exactly why the P2/P1 counts cannot be read as "the secret arithmetic
  is constant-time".

---

## 5. dudect on the deployment DSO

Fixed population: two 32-byte message digests, class 0 = `0x00…00`, class 1 =
`0xff…ff`; the key is fixed at `{1..32}`. The only varying input is the public
message. Each measurement signs and frees **inside** the timing region; the
signature is **validated outside** it (one sign+verify per class before the
run), and the timed-region rejection count must be zero. It was zero in every
run.

Batches: one warm-up batch and one reported batch of 200,000 measurements each;
199,999 raw `(i, class, cycles)` rows are retained per run, and dudect's update
pass uses 199,989 after discarding the first 10 and negative deltas. Raw CSV:
`raw/dudect_*.csv`. The independent reduction `logs/dudect_analysis.json`
reproduces the raw test and the max-|t| cropped test from the CSV.

| mode / run | raw t | n0 / n1 | dudect max \|t\| | max-test n | state |
|---|---:|---:|---:|---:|---|
| `ecdsa` run 1 | −3.4324 | 100266 / 99723 | **19.65** | 58,561 (indep.) | leak found |
| `ecdsa` run 2 (pinned core 1) | −9.3124 | 100119 / 99870 | **17.57** (indep. 18.12) | 58,541 (indep.) | leak found |
| `cmpcmp` (fixed-time) | +0.7653 | 100345 / 99644 | 2.42 (indep. 2.77) | 180,051 (indep.) | no leak |
| `cmpnaive` (variable-time) | −24917.9264 | 100132 / 99857 | **806,164.82** (indep. 806,223.77) | 123,951 (indep.) | leak found |

Interpretation, stated with its confound: class 0 is consistently ~180–230
cycles faster (run 1 means 410,579 vs 410,808; medians 409,480 vs 409,664;
run 2 means 416,577 vs 416,764). This is what a **public** digest reduction
predicts: class 0 reduces to zero, class 1 is above `n` and needs the
variable-time `BN_nnmod`/`divide_fallible` path that ctgrind reports in P3.
The two classes also change the nonce, so this population **cannot** separate
public-digest timing from secret-dependent timing. It is a message-dependent
channel, not evidence of a private-key leak. dudect's max over 100 cropped
tests is also a multiple-testing maximum; the raw t is −3.43 / −9.31.

---

## 6. FRC-3 classifier on this subject

`evidence/frc3/tools/frc3_classify.py` was run with the merged per-population
XMLs (`raw/merged_*.xml`), the stripped DSO as `--binary`, `--subject-sha
606b63c3…`. Because the tool expects three runs and this measurement has no
in-crate control branch, `--control` was set to the same merged `sign` file;
the `control` error column therefore duplicates `sign` and must be ignored.
`symbol_resolution_mismatches` is non-zero only because the classifier's
`PIE_BIAS` is an executable bias and this subject is a shared object; the XML
`<fn>` names are already resolved, so the mechanism buckets do not depend on
that step.

Per-mechanism counts as the tool produces them (merged, 6 cases per
population):

| population | MECH-02 | MECH-05 | MECH-06 | MECH-08 | MECH-10 |
|---|---:|---:|---:|---:|---:|
| `sign` + `ex` | 0 | 1 ctx / 18 errs (sign) | 1 ctx / 6 errs (sign) | 0 observed | 3 ctx / 18 (sign) + 12 (`ex`) |
| `sign` + `exd` | 0 | 1 ctx / 18 (sign) | 1 ctx / 6 (sign) | 0 observed | 3 ctx / 18 (sign) + 18 (`exd`) |
| `digest` | 2 ctx / 48 | 1 ctx / 12 | 1 ctx / 6 | 0 observed | 3 ctx / 24 |

**Is that assignment meaningful for a release build? Not fully.** The
classifier's identity is the tuple of `<fn>` names. Release inlining removes the
names of the inlined operations, so:

- the three distinct `ecdsa_sign_setup` sites at lines 439, 512 and 528 share
  one `<fn>` stack and collapse into one `MECH-05` context (18 errors, not 3
  contexts);
- the two inlined halves of `bn::limbs::is_zero` and the
  `fixed_base::typed_base_mul_x` infinity check are invisible as mechanisms and
  land in `MECH-10` ("unattributed");
- `MECH-02` and `MECH-06` **are** assigned correctly for this subject because
  `BN_nnmod`/`divide_fallible` and the nonce-KDF function are non-inlined and
  named in the XML.

The DWARF-assisted per-site table in §4.3 is the attribution that should be
used for the secret populations. The classifier's `MECH-10` bucket is a
limitation of the tool on inlined release code, not a finding that the code is
unclassifiable.

---

## 7. Honest comparison: these are different subjects

**Do not read the two numbers as before/after.** The FRC-3 T12 populations were
measured on `target/debug/deps/openssl_rs-15836397857dcb1e`
(sha256 `96ed8327…`), a **debug test binary** with test seams, under valgrind
3.19.0, with taint applied inside Rust test code. This measurement is on
`606b63c3…`, a **release `debug=2` deployment DSO** with no test seam, under
valgrind 3.19.0, with taint applied only through the public C ABI.

| | FRC-3 T12 (debug test binary) | this (canonical deployment DSO) |
|---|---|---|
| subject | `96ed8327…` | `606b63c3…` (build-id `a01fb203…`) |
| profile | debug test | release, `debug=2`, remapped |
| test seams | present | absent (`NONE`) |
| valgrind | 3.19.0 | 3.19.0 |
| taint entry | in-crate test code | `BN_bin2bn` + `EC_KEY_set_private_key` / `ECDSA_do_sign_ex` |
| complete sign, tainted `d` | 131 uninit contexts (123 condition + 8 value), of which 21 are `verify` (over-tainted public key); 110 signing-interior | **7 contexts / 6 sites** per sign, signing-only (verification key defined, boundary suppressed) |
| supplied `kinv` (+ `d`) | 42 uninit contexts, all `sign-final` | **2** (`kinv` only) / **3** (`kinv`+`d`) |

Two further population differences: the T12 complete-sign harness also verifies the
signature against the over-tainted public key `Q` (21 `verify` contexts), and its
`_ex` population tainted both `kinv` and `d`. This measurement verifies with a
defined key and reports the `kinv`-only and `kinv`+`d` populations separately.
Those are harness/population differences, not a repair.

What each shows:

- The debug test binary shows that the **source** contains the generic-BN
  control-flow dependencies the classifier describes (131 / 42 uninit contexts;
  the sign population has 110 signing-interior contexts after excluding the 21
  `verify` contexts). It is evidence about the debug build, not about the
  shipped artifact.
- The deployment DSO shows which of those dependencies remain in the **shipped
  control flow** under this instrument: only rejection/special-case sites and
  the documented `d`-admission path selection on the secret populations; the
  generic BN division/reduction signal moves to the **public digest** population
  (15 contexts), and dudect sees the corresponding message-class timing
  difference.

The reduction from 131/42 (110/42 signing-interior) to 7/2 is not evidence of a
repair. It is explained by
all of: different build profile (debug assertions and release overflow checks
are different detectors), different taint populations, release inlining
collapsing contexts, and the typed path replacing the generic arithmetic the
debug binary exercised. (Valgrind version is *not* an explanation here: both
T12 and this measurement used 3.19.0.) The FRC-3 receipt's
message-taint run on the **shipped** DSO `6188dbdc…` (114 conditional jumps,
dudect max \|t\| 23.03 at 60,000 measurements) is yet another artifact; it is
consistent with the public digest channel seen here, but it is not the same
subject as `606b63c3…` either.

**Superseded subject (evidence only):** commit `88d4a765`'s subject calls that
message-taint result a "leak on the shipped ECDSA sign path"; it is the public
digest channel only. See `evidence/frc3/SUPERSEDE-88d4a765.md`.

---

## 8. Undetermined / not established

- **Secret-dependent timing from variable-latency arithmetic.** ctgrind cannot
  see it; the dudect population varies the public message. A key-class dudect
  (same digest, two private keys) was not run. Whether the typed comb/scalar
  arithmetic has data-dependent *latency* with no branch is **not determined**.
- **Attribution of the dudect signal.** It is consistent with the public digest
  reduction (P3), but a population that holds the digest fixed and varies only
  `d` would be needed to separate public from secret timing.
- **Statistical rigour of dudect.** Max \|t\| over 100 cropped tests is a
  multiple-testing maximum; no formal correction is applied. The raw t is
  reported alongside. The reproduced signal across two runs (19.65, 17.57) is
  evidence of a real message-class difference, not a calibrated p-value.
- **`adopts_scalar(d)` path selection.** For canonical `d` the branch outcome is
  constant (`d < n`), and the comparison is branchless; a non-canonical `d`
  takes the generic path. This is a documented observation site, not a claim
  that it is constant-time for every input.
- **`BN_is_zero(s)` / `k == 0` / `r == 0` / infinity predicates.** These are
  negligible-probability or invalid-input rejections on secret-derived values;
  `s` and `r` are published outputs, but the predicates are value-shaped before
  publication. The classifier marks `MECH-05` sign-final `prohibited=no`; this
  report does not promote that to a general constant-time claim.
- **Full dependency closure / `SAFE_COMPATIBLE`.** Not attempted. This is one
  artifact, one CPU, one compiler, one build; no Miri/ASan/Loom on the DSO, no
  cache/branch-predictor/speculation/EM measurement.
- **Leak checking.** `--leak-check=no`; memory-leak behaviour was not measured.
- **RNG internals.** The fresh random bytes feeding the nonce KDF could not be
  tainted through the public ABI; only their `d`/digest-dependent derivation is
  in the taint.
- **Classifier.** The mechanism buckets for inlined release code are coarse;
  §4.3 is the authoritative per-site attribution.

---

## 9. Retained evidence

```
evidence/frc3/dso/
  REPORT.md                     this report
  MANIFEST.json                 every file's sha256/size/role, subject + court identity
  SUBJECTS.sha256               the four retained candidate digests
  harness/{ctgrind_dso.c,dudect_dso.c,select.c}
  build/{ctgrind_dso,dudect_dso,select}
  scripts/{build.sh,run_ctgrind.sh,run_dudect.sh,run_callgrind.sh,
           merge_xml.py,summarize.py,attribute.py,analyze_dudect.py,make_manifest.py}
  raw/*.xml, *.out, *.err        every memcheck run and its stderr (base + return code)
  raw/dudect_*.csv               raw per-measurement (class, cycles), 199,999 rows/run
  raw/dudect_*.log               dudect's own max-t report
  raw/callgrind.select.{p256,p384}.data + logs/*.annotate.txt
  raw/callgrind.select.p256.firstrun.{data,termination}  first select run (pre-P384-control build), retained and superseded by p256.data
  raw/select.txt                 dladdr + /proc/self/maps
  raw/merged_*.xml               per-population merges used by the classifier
  logs/classification_*.json     classifier output
  logs/attribution.json          DWARF-assisted per-site attribution
  logs/dudect_analysis.json      independent reduction of the raw samples
  logs/summary.json              per-case context/error counts
  logs/subjects.txt, seam_scan.txt, typed_symbols.txt, environment.txt
```
