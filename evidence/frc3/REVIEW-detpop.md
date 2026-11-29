# Adversarial review — deterministic input population (`bd056736`)

Subject: `staging` = `bd056736e4473185cae65c0e81ce57c2c3037186`
(`FRC-3: fixed input population — variance is zero, MECH-05 shift is real`).
Parent: `41c9e13c`. Candidates compared: `3f9e4da7` (Design B2) and
`fe41bc1f` (declass), each plus the test-only harness diff.

Role: adversarial reviewer (AGENTS.md §15), read-only. **No source file was
modified**; `git status --porcelain` is empty. This document is the only file
created. No commit, no push.

AGENTS.md applied: §0, §5, §7, §11, §15, §22, §23. Evidence axes kept
separate (§8): the counts below are a *taint-diagnostic* result, not a
compatibility, soundness or cryptographic result.

## 0. Venue, cap, and what governs

`free -g` before the first build and after the last: `available` = 22 GiB both
times. No other heavy command was observed (`/proc/pressure/io` `some avg10=0.17`).

**§24.4 governs, not §6.1.** `available − 8 GiB = 14 GiB ≥ 2 GiB`, floor met, so
`cap = min(4g, 14g) = 4g`. Every command ran through
`docker/openssl-rs-court.sh exec` under `OPENSSL_RS_COURT_MEM/MEMSWAP/MEMRES=4g`
and both courts used are 4 GiB by creation (`docker inspect`:
`Memory=4294967296`).

**Conflict recorded, not hidden:** §6.1 rule 2 says a build must not start when
`available < 24 GiB`; §24 says that where the two differ §24 governs, and
§24.4 replaces the availability test with `available − 8g ≥ 2g`. I applied
§24.4. Under the stricter literal reading of §6.1 no build should have run at
22 GiB. The orchestrator should adjudicate this; it does not change any result.

OOM counters observed at the end (`/sys/fs/cgroup/memory.events`):

| court | oom | oom_kill | peak |
|---|---:|---:|---:|
| `openssl-rs-court` (shared, up 8 d) | 2 | 2 | 4 GiB |
| `openssl-rs-court-pfp58-tools` | 0 | 0 | 4 GiB |

The minimal court is shared with other sessions; its two lifetime OOM kills
predate or are not attributable to this review, and none of my commands was
killed (all returned complete output and exit 0). Recorded per §24.6 discipline.

---

## 1. Release reachability — **CONFIRMED** (seam is unreachable and unarmable)

Commands (all in-court):

```
CARGO_TARGET_DIR=/tmp/rel-target cargo build --release --lib          # 22.49 s
ar t  libopenssl_rs.rlib   | 25 members (23 *.o + lib.rmeta + lib.rmeta-link)
ar x  libopenssl_rs.rlib ; strings/grep/nm on every *.o
grep -a 'deterministic_test_source' libopenssl_rs.a ; nm -C [--defined-only] *.o
rustc --extern openssl_rs=…/libopenssl_rs.rlib   # external arm attempt
RUSTFLAGS="--cfg test" CARGO_TARGET_DIR=/tmp/relcfgtest cargo build --release --lib
RUSTC_WRAPPER  # not used here
CARGO_TARGET_DIR=/tmp/inttest-t cargo test --release --test review_arm
```

Observed:

* **No executable code object contains the seam.** In `libopenssl_rs.rlib` the
  two strings `deterministic_test_source` and `deterministic_test_source_tests`
  occur **only** in `lib.rmeta` (2 strings: the name table). Every one of the 23
  `.rcgu.o` members has 0 occurrences of `deterministic_test_source`,
  `ArmedStream`, `CTGRIND`; `nm -C --defined-only` and the undefined-symbol list
  show no seam symbol. The staticlib `libopenssl_rs.a` (351 members) likewise
  contains 0 occurrences in any member.
* **The call site is compiled out.** The whole release artefact is
  instruction-identical to the parent's (item 2), which is stronger than a
  call-site check: if the `#[cfg(test)]` block were present the object content
  would differ.
* **It cannot be armed from outside the crate.** Three independent attempts:
  * a program compiled against the normal release rlib:
    `error[E0433]: cannot find deterministic_test_source in rand_lib` —
    `note: found an item that was configured out … gated here`;
  * an **integration test** in a release profile
    (`tests/review_arm.rs`, `cargo test --release --test review_arm`):
    `error[E0432]: unresolved import … could not find deterministic_test_source`;
  * a *forced* release library (`RUSTFLAGS="--cfg test" cargo build --release
    --lib`, which does compile): the seam **is** then in code
    (`cgu.07`, `fill`/`disarm` symbols defined), but the module is
    `pub(crate)` — `error[E0603]: module deterministic_test_source is private`.
* No build/CI script sets `--cfg test` (`grep` over `docker/`,
  `forensics/tools/*.sh`, `.github`): the only `RUSTFLAGS` uses are ASan and the
  reproducibility remap.

**Scope of the guarantee (stated because it matters):** reachability is gated by
`#[cfg(test)]` — a build-configuration switch, not a runtime check. An
*unsupported* build that passes `--cfg test` to rustc does compile the seam into
a library; even then no external consumer can arm it (private module, and no
constructor/init path arms it — the only `arm` call sites are the two
`#[cfg(test)]` harness calls in `src/ec/ecdsa_ossl.rs`). This is the same class
of guarantee as every `#[cfg(test)]` item in Rust, and it is adequate here: the
seam is not reachable from any supported release build, and it is not armable
from outside the crate under any configuration.

## 2. Production path unchanged — **CONFIRMED**

(a) Textual/token-level diff, parent `41c9e13c` → `bd056736`:

```
git diff --numstat 41c9e13c bd056736 -- src/rand/rand_lib.rs   →  114  0
git diff 41c9e13c bd056736 -- src/rand/rand_lib.rs | grep -c '^-[^-]'  →  0
hunks: @@ -910,6 +910,72 @@  @@ -927,6 +993,17 @@  @@ -2358,3 +2435,40 @@
```

Three pure additions: the `#[cfg(test)]` module, the 11-line `#[cfg(test)]`
block at the head of `rand_bytes_ex_get0`, and the `#[cfg(test)]` test module.
**Zero tokens removed or changed.** `src/ec/ecdsa_ossl.rs` changes (246/125) are
all inside `mod tests` (its hunks start at `@@ … +1329 @@ mod tests {`; the
module begins at line 1327). `src/bn/bignum.rs` is untouched by this commit.

(b) Object-level diff, *release* artefacts from the two commits, built the same
way (`cargo build --release --lib`, targets `/tmp/rel-target` and
`/tmp/parent-target`, parent from `git archive 41c9e13c`):

* rlib: 25 members, 8 byte-identical, 17 differ. Staticlib: 351 members, 335
  identical, 16 differ (the same 16 crate CGUs).
* Normalising the LLVM-internal suffix in section names (`.llvm.<N>`), **14 of
  the 16 differing CGU objects have zero differing sections**. `cgu.14`'s four
  diffs are name-only `.llvm.<N>.1625` renames (identical content hashes).
  `cgu.15` has three content diffs and three name-only renames; the content
  diffs are `.data.rel.ro..Lanon…` constants that decode as panic `Location`
  records `{ptr=0, len=20, line, col}`: `line 0x969 / 0x961 / 0x8e6` (child) vs
  `0x91c / 0x914 / 0x899` (parent), i.e. **+77 lines and identical columns** —
  exactly the 77 lines the test-only additions occupy before the function body.

So the DRBG path is **instruction-for-instruction identical** when the guard is
not armed; the only deltas in the release artefact are (i) the `.rmeta` name
table, (ii) LLVM private-symbol suffixes, and (iii) panic-message **line
numbers** shifted by the cfg'd-out source text. None of these is executable
behaviour. (Caveat for §22: a test-only edit still perturbs the release
artefact's panic locations, so the release build is not byte-reproducible
across such a commit pair.)

(c) A thread cannot inherit, or keep, an armed state across a panic/`catch_unwind`.
Measured (not just read) with a throwaway copy of `bd056736` under `/tmp`
(source untouched) and four added `#[test]`s; result `4 passed; 0 failed`:

```
p1_unwind_through_catch_unwind_disarms      PASS   (panic inside catch_unwind → disarmed)
p2_no_inheritance_across_threads            PASS   (spawned thread sees unarmed; owner stays armed)
p3_nesting_outer_disarmed_by_inner_drop     PASS   (prints NESTED_AFTER_INNER_DROP_ARMED=false)
p4_ffi_callback_on_armed_thread_sees_stream PASS   (extern "C" cb on the armed thread gets the stream)
```

## 3. Thread-locality and reentrancy — **CONFIRMED**, with a contract defect

* `thread_local! { static STREAM: Cell<Option<u64>> }`, `arm()` returns an RAII
  guard whose `Drop` disarms. Drop-on-unwind is real and measured (p1). A
  spawned thread starts at `None` (p2); `Cell` is per-thread, nothing is shared.
  `mem::forget` is never used in the crate. A `catch_unwind` that catches a panic
  *outside* the guard leaves the guard alive, which is the correct semantics.
* An `extern "C"` callback invoked **on the armed thread** does observe the
  stream (p4). It cannot *trigger* the armed state: `arm` is `pub(crate)` and its
  only call sites are the two harness tests. In a release build none of this
  exists (item 1).
* **Defect (test-only, must be documented): nesting is not supported.**
  `arm(a); arm(b)` overwrites the seed; dropping the inner guard clears the
  thread-local while the outer guard is still alive, so the outer scope silently
  reverts to the DRBG. Measured: `NESTED_AFTER_INNER_DROP_ARMED=false`. The doc
  comment says only "the returned guard disarms it on drop", which is false for
  the outer guard in a nested use. `arm` is also not `#[must_use]`, so
  `let _ = arm(seed);` silently does not arm. Neither is a production risk
  (`#[cfg(test)]` only), but both are unreported obligations in the seam's
  contract and should be stated (or enforced with a nesting counter and
  `#[must_use]`).

## 4. Determinism claim — **CONFIRMED** (for the classified observables)

I re-ran the full matrix myself: 2 candidates × 3 cases × 3 repeats = 18
valgrind runs (valgrind 3.19.0, `--track-origins=yes --num-callers=40`,
`--error-exitcode=99`, `CTGRIND_CONTROL=1` for the control case; wall time
3 m 40 s). Binaries were hashed first and match the manifest:

```
a736bfc4d0e02173…  court/frc3/b2-target/debug/deps/openssl_rs-5db681622f212b68
a0592f48941d0578…  court/frc3/declass-target/debug/deps/openssl_rs-5db681622f212b68
```

My run totals (identical in all three repeats, both candidates):

| run | B2 (ctx / uninit / uninit_err) | declass |
|---|---|---|
| sign | 111 / 75 / 522 | 65 / 29 / 220 |
| control | 112 / 76 / 523 | 66 / 30 / 221 |
| ex | 66 / 32 / 178 | 43 / 9 / 84 |

Classified with the committed `evidence/frc3/tools/frc3_classify.py` against the
exact binaries and the committed canonicalisation (`court/frc3/compare_detpop.py`):

```
b2       r1=4038dede557f2283 r2=4038dede557f2283 r3=4038dede557f2283  identical=True
declass  r1=bcf1c36de4c7097b r2=bcf1c36de4c7097b r3=bcf1c36de4c7097b  identical=True
```

**Both canonical digests match the commit exactly** (`4038dede557f2283`,
`bcf1c36de4c7097b`), and the matched mechanism table reproduces it line for line:
MECH-01 5/136,136,68 = 5/136,136,68; MECH-02 1/8,8,0 vs absent; MECH-04
16/116,116,0 vs absent; MECH-05 16/152,152,52 vs 6/24,24,8; MECH-06 8/40,40,0 =
8/40,40,0; MECH-08 0; MECH-09 3/8,9,4 = 3/8,9,4; MECH-10 18/62,62,54 vs
4/12,12,4. Context-set delta: **removed 41, added 0, all 41 under
`ossl_ecdsa_simple_verify_sig`** (mechanisms MECH-02/04/05/10).

**Scope correction — "variance is zero" is too broad as written.** The fixed
population covers the *sign* path only: key, digest and nonce. The harness's
`ECDSA_do_verify` calls after each sign still draw from the real DRBG. I
demonstrated this: running the *same* diagnostic binary twice produces different
`BN_IS_ZERO` value sequences (5370 diff lines), because verify takes fresh
randomness each process. What is invariant — and what the three repeats actually
establish — is the *classified* content (totals, per-context weights, stacks).
So: variance is zero for the measured taint observables, not for every value in
the execution. The claim should be scoped that way.

## 5. MECH-05 conclusion — **CONFIRMED for byte-identity; the explanatory residue is REFUTED**

*Byte-identity.* I built diagnostic copies of both candidates myself
(`git archive 3f9e4da7` and `git archive fe41bc1f`, plus each tree's harness
files), ran `CTGRIND_DUMP=1`, and diffed: the four `CTGRIND_SIG` lines are
**identical limb-for-limb between builds and identical to the committed
`runs/b2/SIGDUMP.txt`**. Independently, `git diff --stat 3f9e4da7 fe41bc1f --
src/ Cargo.toml Cargo.lock build.rs` is **one file, `src/ec/ecdsa_ossl.rs`,
58 insertions / 5 deletions, all inside `mod tests`** — production code is
unchanged between the two candidates, so identical inputs must give identical
`r`, `s`. `BN_is_zero` (11 instructions) and `bn::limbs::is_zero` (11) have
**identical instruction streams** in the two recorded binaries (mnemonic+operand
normalised). In the one-entry diagnostic region, `BN_is_zero` is called once per
sign on a 4-limb non-zero value (my rebuild and the committed log agree).

*The conclusion that follows.* With the inputs fixed and the signature values
identical, the 5→1 / 2→1 shift (retained contexts `47affa3e4f952935` sign
20→4, `51e2b8d4ffeb8232` ex 8→4; 5 and 2 per sign) is **not** key or nonce
variance and does **not** indicate a signing change. That part is established.

*The explanatory residue does not follow, and is wrong.* The commit calls the
shift a "build artefact" and says "the compiler transformation that causes it is
NOT isolated". The cause **is** isolated: the only source difference between the
two candidates is `declare_signature_public`, and the declass form adds

```rust
let header = core::ptr::from_ref(d).cast_mut().cast::<u8>();
valgrind_make_mem_defined(header, core::mem::size_of_val(d));   // Vec header, incl. length word
```

while B2 marks only the limb storage (`d.as_ptr()`, `d.len()*8`). The counted
context is the iterator bound check inside `bn::limbs::is_zero`
(`next<u64>`, `slice/iter/macros.rs`), whose end pointer is derived from the
length word. B2 leaves the length word undefined; fe41bc1f explicitly defines
it. **The weight shift is the intended, isolated effect of the declassification
change under test** — not an unexplained compiler transformation, and not
something a "build" caused. The commit's own evidence (count attached to the
iterator bound check; identical instruction streams; identical values) is
consistent with this reading and with nothing else I can construct.

So: MECH-05's *attribution* is correct as "not signing, not input variance", but
the commit must stop calling it a build/compiler artefact and must state the
cause as the header declassification. (The remaining micro-question — why the
same call reports 5 conditions vs 1 for one length word rather than 4 vs 0 — is
Valgrind's instrumentation of `Iterator::all`'s terminal check, i.e. instrument
behaviour, not crate behaviour.)

## 6. Control — **CONFIRMED**

Exactly one control-only context, `27fc8d10a8e8c6f0`, in **both** candidates:
`runs={'control': {'contexts': 1, 'errors': 1}}`, `dedup.control_only =
['27fc8d10a8e8c6f0']`; sign→control delta is **+1 context / +1 error in both**
(B2 75/522→76/523; declass 29/220→30/221).

The claim "the fixed key, not the fixed nonce, stabilises its weight" is
confirmed by construction and is in fact stronger than claimed: the control
block runs only at `index == 0`, where the scalar is `d = 1` (one limb), and it
**precedes** the `arm(...)` guard, so no nonce has been drawn when it executes.
It reads only `(*priv_key).d`; the nonce cannot influence it. Its weight is one
condition, the width of the one-limb key.

## 7. §22 rebuild — **CONFIRMED**, including the path dependence

*Recorded artefact.* `court/frc3/identity-work-target/debug/deps/openssl_rs-5db681622f212b68`
hashes to `6d7be78c5375aec6b15138ee1c6a863946536889f3921629310cf8d8e05a23a8`,
120,020,728 bytes (as recorded), and embeds `/work/...` (19 occurrences).
`court/frc3/identity-target/...` hashes to
`6854728f52cf4c2a36c4b5ffe6b50519c92a4d856ecccc8b4bcbdf1f2880bc3b` and embeds
`/work/court/frc3/identity/...` (the differently-named tree the commit reports).

*Independent rebuild.* I could not check out `fe41bc1f` at `/work` (that would
rewrite the reviewed source tree), so I rebuilt from `git archive fe41bc1f` in
fresh directories and reproduced the recorded bytes by emulating the recorded
build environment via a `RUSTC_WRAPPER` (source content unchanged):

```
RUSTC_WRAPPER=wrap  # wrap = "CARGO_MANIFEST_DIR=/work exec rustc \
                    #   --remap-path-scope=all --remap-path-prefix=/tmp/fe41-wrap=/work \"$@\""
cd /tmp/fe41-wrap && CARGO_TARGET_DIR=/tmp/fe41-wrap-t4 cargo test --lib --no-run
→ 6d7be78c5375aec6b15138ee1c6a863946536889f3921629310cf8d8e05a23a8   120,020,728 bytes
```

and, in a second fresh target dir (`fe41-wrap-t5`), again
`6d7be78c…` / 120,020,728 bytes. **The recorded digest reproduces.**

*Why the path matters (bounded, quantified).* The identity depends on the source
root through two channels: `env!("CARGO_MANIFEST_DIR")` baked into 18 test
strings (`concat!(env!("CARGO_MANIFEST_DIR"), "/src/…")` in the "source
inspection" tests) and the compile directory. Building the same tree at
`/tmp/fe41-one` with no emulation gives
`6c2c0e1802a90eda12ae28a725459493b1d1d68824d9a258a0edcf9767051410`,
**120,020,880 bytes** — exactly `+8 × 19` bytes for the longer path; a rebuild in
a second fresh target dir reproduces the same `6c2c0e18…` / 120,020,880. So the
commit's statement that a differently named build directory changes the hash is
**confirmed**, and its effect is exactly the path strings. (The project already
has `forensics/tools/build_reproducibility.sh` remapping `$root=/build/src`; the
recorded identity is the *unremapped* debug artefact, which is why it is
path-bound. That is a scope limit, not an error.)

*Additional §22 finding.* The build also requires the **untracked**
`forensics/authorities/src/openssl-3.6.4` (143 MB; the ML-KEM/SLH-DSA/Argon2
`include!` test data). The MANIFEST's `source_identity` names only the commit,
tree and two patch files; this build input is unnamed. Everything needed to
rebuild is present in the working tree, but a pristine `git archive` alone does
not build — record the authority tree (and its hash) as a build input.

## 8. Gate — **CONFIRMED**

```
cargo fmt --all -- --check                                  exit 0
cargo clippy --all-targets -- -D warnings                   exit 0  (Finished dev profile, 20.59 s)
cargo test --lib ec:: -- --test-threads=4                   126 passed / 0 failed / 1 ignored
cargo test --lib -- --test-threads=4                        2624 passed / 0 failed / 56 ignored
                                                            (139.60 s)
```

The commit's claim (2624 / 0 / 56, ec:: 126/0/1) is exact.

## 9. Package check — **CONFIRMED**

```
python3 forensics/tools/frc_package.py --check
frc-package: ok: the FRC evidence matches its content-addressed package
exit 0
```

---

## 10. Defects and residuals found (none of them STOP)

1. **Seam contract (test-only).** Nesting is unsupported and `arm` is not
   `#[must_use]`; the inner guard dropping silently disarms the outer. Measured.
   No production exposure; the doc comment must say so or the type must carry a
   nesting count.
2. **MECH-05 explanation.** "Build artefact"/"compiler transformation not
   isolated" is refuted; the cause is the header (length-word) declassification
   in `declare_signature_public`, which is in the diff. The counts stay valid;
   the prose must change. This is a §23 article-1/6 issue (a claim exceeding its
   evidence, and a specification that restates the measurement instead of the
   mechanism).
3. **§22 identity of the measured binaries.** The measured binaries
   (`a736bfc4…`, `a0592f48…`) demonstrably lack the `CTGRIND_DUMP` /
   `CTGRIND_ZERO_LOG` instrumentation (env probes print nothing), while the
   working trees now carry it, plus `CTGRIND_POPULATION_N` and BEGIN/END
   markers. The MANIFEST's recorded `src/ec/ecdsa_ossl.rs` hash `f9d9216b…` is
   therefore not reproducible from the tree, and the `src/bn/bignum.rs`
   instrumentation is not named. The *binary* identity and its behaviour
   reproduce, but the exact measured source text is not preserved.
4. **"Variance is zero" needs scope.** True for classified observables; the
   verify path still consumes real randomness, so raw intermediate values vary
   between runs (measured).
5. **Release artefact line numbers.** Test-only text perturbs the release
   build's panic `Location` constants (+77 lines here) even though the
   instruction stream is identical — worth knowing when release artefacts are
   compared byte-wise.

## 11. Bottom line

**The deterministic population may be cited as evidence, with this scope:** a
fixed, test-only sign-path population (three scalars `d=1`/canonical/`n−1`, two
digest lengths, nonce fixed by an armed `#[cfg(test)]` byte source) on the two
recorded debug test binaries `a736bfc4…`/`a0592f48…` (hashes verified; binaries
re-run by me, not just their logs): totals and per-context weights reproduce
3/3, digests `4038dede557f2283` / `bcf1c36de4c7097b` match, the matched table
and the 41-removed/0-added context delta match, and the control fires exactly
once. It is **not** a production artefact: the seam is absent from every code
object of `cargo build --release --lib`, is unnameable/unarmable from an
integration test or any external consumer (E0432/E0433/E0603), and the release
DRBG path is instruction-identical to the parent. **The MECH-05 conclusion may be
cited only as:** "the 5→1 / 2→1 `BN_is_zero(s)` shift is not key or nonce
variance and does not indicate a signing change — the signature values are
byte-identical and the production code is unchanged between the candidates"; it
**may not** be cited as an unexplained build/compiler artefact, because the
shift is the isolated, deliberate effect of the `Vec`-header (length-word)
declassification added to `declare_signature_public` in `fe41bc1f`. The gate
numbers (2624/0/56, ec:: 126/0/1, fmt 0, clippy 0, `frc_package --check` 0) may
be cited as they stand. **No item 1/2/3 refutation, so no revert is required**;
the minimal correction is documentation: fix the MECH-05 explanation, scope
"variance is zero", state the seam's nesting/`must_use` contract, and record the
measured-source and authority-tree inputs in the MANIFEST.

## 12. What I could not determine / did not run

* I did not perform an exact `/work` checkout of `fe41bc1f` (it would rewrite
  the reviewed source). I reproduced its bytes by emulating `CARGO_MANIFEST_DIR`
  and the compile directory, and separately verified the stored artefact's hash.
  If the orchestrator wants a literal `/work` rebuild, it needs a dedicated
  disposable checkout, which is outside a read-only review.
* I did not rebuild the shipped DSO (`6188dbc…`) from `bd056736`; release
  reachability is established on the rlib and staticlib produced by
  `cargo build --release --lib`, which are what the DSO link consumes. A DSO-level
  symbol check on the exact candidate remains `NOT_RUN`.
* I could not verify the recorded patch-file hash `f9d9216b…` for
  `src/ec/ecdsa_ossl.rs`: the trees have since gained further test-only
  instrumentation (defect 3). The measured binaries themselves are preserved and
  reproduce their behaviour.
* The micro-attribution of "5 conditions vs 1" within `Iterator::all`
  (terminal check vs per-iteration bound) was not isolated; it is Valgrind
  instrumentation behaviour, not crate behaviour, and does not affect the
  conclusion.
* `panic = "abort"` builds were not exercised (an aborted process cannot make a
  later draw either way). Miri/ASan were not run — they add nothing to a
  `#[cfg(test)]` seam whose release absence is established by construction.
* The 18 valgrind runs and the several builds above are a BATCH-level evidence
  set for this review, not a §7 `SAFETY_DISCHARGED` adjudication of the seam or
  of the ECDSA sign path; independent reviewer/author separation and the wider
  closure remain `PENDING`.
