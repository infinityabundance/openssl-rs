# CT-CURRENT-DIGEST — window-digit select: secret branch found, then removed

**Status: FIXED.** A secret-dependent conditional transfer measured in the
release `libcrypto.so.3` at DSO `708eea8c…` (recorded here on 2026-12-03 as a
FINDING) is gone at DSO `d848e173…` after `select_window_digit` was changed to
derive its mask through `value_barrier`. The earlier finding is preserved below:
the gate is not "the fix was written" but "the DSO-bound instrument no longer
reports a context, the canary still fires, correctness is unchanged, and the
cost is stated".

This receipt covers the population named in `docs/CT-AUDIT-SCOPE.md` and
`docs/KERNEL-VERIFICATION.md` §3: DH width policy, BN exponentiation (window
ladder), and RSA CRT.

## 1. The change

`src/bn/arith.rs` `select_window_digit`:

```rust
// before (lowered to `cmp %rcx,%rbx; jne` on the secret digit)
let mask = constant_time_eq_s(digit as usize, j) as Limb;
// after
let mask = value_barrier(constant_time_eq_s(digit as usize, j)) as Limb;
```

`value_barrier` is `core::hint::black_box`, the same barrier `constant_time_select`
is written through (`src/runtime/constant_time.rs:117/129`). With the value hidden
from the optimiser it can no longer prove `v & mask == 0` for `j != digit`, so it
cannot sink the load and OR into an equality arm. No allocation is added; the
ledger rows `SRC-BN-SELECT-CT` were moved to `DONE`.

## 2. Identity

Two identities, never conflated: **before** is the DSO that carried the finding;
**after** is the exact candidate this receipt measures.

| item | before (`708eea8c…`) | after (`d848e173…`) |
|---|---|---|
| source commit (`git rev-parse HEAD`) | `1decab43…` | `876a72179…` + the working-tree change (1 tracked dirty line) |
| `src` tree fingerprint (901 `.rs`) | `650116e4…` | `5b5ec74721ffea04e74dfc0ee2bf9c55785b9a328a954cd93cbd197d051ea43a` |
| `src` diff sha256 | empty | `80710f71…` |
| `src/bn/arith.rs` | `d4a575cb…` | `3ab8fee520ca2a13a98b06abafca57adbd9b084930edc77bd5ef0bd273128128` |
| `src/runtime/constant_time.rs` | — | `8f075bbf44490b0c24d9a72ef988e2a65d9ba003db244fa003a943f9a42101a5` |
| `libopenssl_rs.a` | `e86161f9…` | `2992622f68beb845b5e918d0766dda238f06e8ff0e5ab2b0c8697f06ac311b2d` |
| **distribution DSO** | `708eea8c300d826b5797617f88dbd3004e03ab928b4b4b053527d13aa807aa3c` (17,269,952 B) | **`d848e17338b3e9d3684d87f8ac25d525091e00b644a0db95b80c10896497e69a` (17,275,744 B)** |
| build-id | `e4f90563…` | `3a4ce6e90ddaa87f239f11efbc769ea66aa07497` |
| test binary (source-bound) | `da9a385e…` | `5b140926c3192055dc8f5fd728b0f8af99094801629cfd2ff44cfaa2684d4564` |

rustc `1.98.1 (48a229cea 2026-09-01)` / cargo `1.98.1 (797e8a9bc 2026-08-05)`;
cc `Debian 12.2.0-14+deb12u1`; `x86_64-unknown-linux-gnu`;
`cargo build --release --lib --offline`, `[profile.release]` =
`overflow-checks=true`, panic `unwind`.

**Venue / OOM.** Build in `openssl-rs-court:1` (cgroup `memory.max=8589934592`,
8 GiB; `RLIMIT_DATA` 6 GiB; `CARGO_BUILD_JOBS=4`, one heavy command at a time);
run in `openssl-rs-court-tools:1` (4 GiB, valgrind 3.19.0). Host `available`
29 GiB before the build. Build-court `memory.peak` `4668850176` B; run-court
`memory.peak` `433754112` B; `memory.events` `oom=0 oom_kill=0`.

## 3. Instruments reused (nothing new)

| purpose | harness | binding |
|---|---|---|
| DSO-level BN exponentiation | `courts/phase18/timing/ct_bn.c` (hash `9a3f5a04…`) | ARTEFACT (`d848e173…` via `LD_LIBRARY_PATH`; `ldd` checked) |
| wall-clock cost | `courts/phase18/timing/bench_bn.c` (binary `a60b423f…`), same binary for both DSOs | ARTEFACT |
| authority transcript | `courts/performance-frontier/pfp5/pfp5_diff.c` (binary `9c3c8f24…`) vs authority `611e511d…` | ARTEFACT |
| window ladder / width policy | `bn::arith::tests::ctgrind_secret_exponent_{window,policy_width}` | SOURCE (debug test binary) |
| RSA CRT | `rsa::ossl::tests::ctgrind_rsa_crt_secret_exponents` | SOURCE |
| memory-borne canary | PFP-31 harness on canary-B `1d919706…` | canary artefact (instrument control) |

## 4. History — the finding at `708eea8c…` (preserved)

With the exponent tainted, DSO `708eea8c` reported:

```
at 0x4DAD216: openssl_rs::bn::arith::run_mont_ladder
ERROR SUMMARY: 1024 errors from 1 contexts
55b213: cmp %rcx,%rbx          ; rbx = window digit from exponent bits
55b216: jne 55b1c5             ; j != digit -> skip the row
55b242: orps ...               ; out |= row   (only on the equality path)
```

The compiler had proved `v & mask == 0` for `j != digit` and executed the OR body
only on the secret-equality path (`16 × 64 = 1024` executions at `w=4`). That
falsified the 0-context reading for `bn-window-ladder`, `bn-cias-mont`,
`bn-cias-fixed`, `bn-mont-sos` and `dh-width-policy` at that digest; `rsa-crt`
was `NOT_RUN` (no DSO-level RSA harness).

## 5. After — DSO-bound ctgrind at `d848e173…`

Exponent contents tainted, origin confirmed (`--track-origins=yes`):

| case | errors | contexts | carrier contexts | reading |
|---|---:|---:|---:|---|
| `modexp` | **0** | **0** | 0 | **clean** |
| `modexp_len` (length also tainted) | 5 | 5 | 0 | all 5 at `mod_exp_core_consttime_from_parts_prepared` (the stored-length copy); none at the ladder/select |
| `cmpcmp` (negative control) | 0 | 0 | 0 | silent, as required |
| `cmpnaive` (positive control) | 4096 | 1 | 0 | fires |

Disassembly of the select loop (`run_mont_ladder+0xf81`, in
`raw/select-window-after.txt`):

```
456513: cmp    %rcx,0x70(%rsp)   ; j == digit ?
456518: sete   %al
45651b: neg    %rax              ; all-ones / all-zeros mask
...
456580: movdqu ...; pand %xmm0 ; por ; movdqu   ; executed for every row
456503: cmp    0xd8(%rsp),%rcx   ; loop bound only (public geometry)
45650b: je     ...
```

No conditional transfer is predicated on the digit; the only conditional jumps
in the scan are the public loop bound and the vectorisation tail.

Source-bound gates (do not transfer to the DSO; recorded for completeness):
`window_taint` 0/0 and `policy_taint` 0/0, controls 4/1 each. RSA
`96338/117` taint versus `95935/111` control — the baseline remains noisy and the
control's marginal delta is not positive in this run, the same PFP-7 limitation
recorded before; the clean sensitivity evidence is the window/policy controls and
the canary, not the RSA total.

## 6. Mandatory canary — the instrument is live

Canary-B (memory-borne mask, `cmpl`/`je`), DSO `1d919706…`, ML-KEM-512:

| case | errors | contexts | `key::decap` contexts |
|---|---:|---:|---:|
| control | 0 | 0 | 0 |
| taint (64-byte FIPS-203 seed) | 1273 | 5 | **2** |

The two `key::decap` contexts match `forensics/mlkem-ct/RECEIPT.md`, so the
instrument detects the memory-borne class in the same campaign. Without this the
`modexp` zero would establish nothing.

## 7. Correctness — not a source-only check

* **C ABI transcript**, `pfp5_diff`, authority `611e511d…` vs candidate
  `d848e173…`: **161/161 lines identical** (MX 150, RSA 8, DH 2). The pre-fix DSO
  is also 161/161, so the fix changes no observable result.
* **Window vs bit-at-a-time reference**, `cargo test --lib pfp5_window`:
  `pfp5_window_matches_the_bit_at_a_time_ladder` and
  `pfp5_window_matches_on_large_moduli` — 2 passed, 0 failed.
* **Library gate** at the final source: `cargo fmt --all -- --check`,
  `cargo clippy --all-targets -- -D warnings` (rc 0), and
  `cargo test --lib -- --test-threads=4` — **2743 passed / 0 failed / 56 ignored**
  (floor 2743).

## 8. Timing — same instrument, before vs after

`bench_bn` (one binary, `a60b423f…`), five alternating rounds, medians of
`us_per_call` (raw: `raw/timing-before-after.txt`):

| operation | before `708eea8c` | after `d848e173` | delta |
|---|---:|---:|---:|
| modexp 2048 | 2546.0 | 2610.2 | +64.2 µs (+2.52 %) |
| modexp 3072 | 8530.4 | 8749.9 | +219.5 µs (+2.57 %) |
| modexp 8192 | 176489.5 | 180109.0 | +3619.5 µs (+2.05 %) |
| RSA-2048 CRT (`_x2`) | 540.4 | 564.9 | +24.5 µs (+4.53 %) |

The cost is the expected one: the pre-fix code skipped the OR for 15 of 16 rows,
and the branch-free scan must now combine every row. It is a cost of removing a
secret branch, not a regression in the schedule (same squarings, same multiplies).

## 9. What is established / NOT established

**Established at `d848e173…`**

* DSO-bound ctgrind with the secret exponent tainted reports 0 errors / 0
  contexts for `modexp`, with the positive and negative controls and the
  memory-borne canary firing in the same run.
* The select loop is branch-free in the disassembly; the mask is
  `cmp; sete; neg` with no conditional on the digit.
* Correctness is byte-identical to the authority (161/161) and the window ladder
  equals the bit-at-a-time reference.
* These readings transfer to `d848e173…` only.

**NOT established / NOT_RUN**

* BINSEC `-checkct` relational verdict at this digest — `NOT_RUN` (the ML-KEM
  receipt's static-executable/solver blocker applies).
* dudect / statistical timing — `NOT_RUN`; the branch's exploitability was not
  measured, and the timing table above is wall-clock cost, not leakage testing.
* Physical/microarchitectural channels — not modelled by memcheck.
* Artefact-level RSA CRT ctgrind — `NOT_RUN`; no DSO-level RSA harness exists.
  The shared selector is clean here, but the release RSA path is not itself
  measured. **Superseded (2026-12-03):** `forensics/ct-rsa-crt/RECEIPT.md` adds
  the DSO harness; at `d848e173…` the carrier is clean and the selector is
  confirmed on the RSA path.
* The non-carrier RSA contexts (117) remain the pre-existing
  `limbs`/`mont_set`/result-check residue PFP-7 records.
* `value_barrier` is `black_box`: a best-effort optimisation barrier, not a
  semantic guarantee. The evidence is the DSO reading above, for this source,
  toolchain and target; a change to any of them invalidates it.

## 10. Files

* `src/bn/arith.rs` — `select_window_digit` mask through `value_barrier`;
  `value_barrier` import; comment records the digest-bound evidence.
* `forensics/ct-current-digest/raw/dso-summary.tsv`, `raw/test-summary.tsv`,
  `raw/canary-summary.tsv`, `raw/dso-*.{log,stdout}`,
  `raw/test-*.{log,stdout}`, `raw/canary-*.{log,stdout}`.
* `forensics/ct-current-digest/raw/branch-audit-rml.txt` (existing
  `binary_branch_audit.py`; inventory only, not a taint result).
* `forensics/ct-current-digest/raw/select-window-after.txt` (disassembly),
  `raw/timing-before-after.txt`.
* `forensics/ct-current-digest/raw/diff-authority.txt`, `diff-before.txt`,
  `diff-candidate.txt`, `diff-candidate.patch` (empty).
* `forensics/ct-current-digest/raw/build-inputs.txt`, `test-identity.txt`,
  `dso-harness-identity.txt`, `canary-identity.txt`, `run-meta.txt`,
  `origins.txt`.
* `docs/TODO-LEDGER.md` / `.json` (`SRC-BN-SELECT-CT` → DONE),
  `docs/KERNEL-VERIFICATION.md` §3/§5.1.

## 11. Call-site compiled-form check (2026-12-03)

The finding above was a call-site lowering: `select_window_digit` compiled
branch-free on its own but became a branch when inlined. The fast unit test
`the_select_family_is_branchless_in_optimised_machine_code` compiles the
helpers in isolation and could not see it. A second test now checks the
inlined sites:

```
CARGO_PROFILE_TEST_DEBUG=0 cargo test --lib --features ct-call-site-probe -- \
  --exact runtime::constant_time::tests::\
  the_select_call_sites_are_branchless_in_the_optimised_crate
```

`CARGO_PROFILE_TEST_DEBUG=0` affects only the harness build (an opt-level-3
harness exhausts rustc's allocator at a 4 GiB court); the audited staticlib is
still `[profile.release]`.

**What it does.** It builds the crate's release staticlib from the current
source into `target/ct-call-site-probe-build` (a separate target directory, so
it is valid under `cargo test`), disassembles it with `objdump -d --demangle`,
and requires the branch-free equality-mask idiom (`sete` immediately followed
by `neg`) in the symbols that carry the inlined sites. That staticlib is the
input the shipped DSO is linked from (`build_phase2.sh` uses `cc -shared` with
no LTO), so its codegen is the shipped codegen.

**Covered.**

* `openssl_rs::bn::arith::run_mont_ladder` — `select_window_digit` and
  `run_mont_ladder_window` are inlined into it; the mask is `cmp; sete; neg`
  and the row combine is unconditional.
* `openssl_rs::ec::p256::fixed_base::table_mul::<Mont<..>>` — `select_point`
  and `fselect` are inlined into it; the comb's `ct_eq_u64` mask is
  `cmp; sete; neg` and the fold is unconditional.

**Falsifiability.** Removing `value_barrier` from `select_window_digit` removes
the `sete; neg` from `run_mont_ladder` and the test fails with
`run_mont_ladder has no \`sete; neg\` branch-free equality mask`; restoring the
barrier makes it pass. Both runs are at the exact source described here.

**NOT covered.** The linked DSO itself (the staticlib is audited before the
link, and the link adds no optimisation); the bit-at-a-time ladder fallback and
the CIOS conditional-subtraction select; a P-256 mutation (only its current
compiled form is asserted); and any taint claim — this is a toolchain-bound
(`rustc 1.98.1`, x86-64) signature check, not secret-dependence analysis. The
dynamic ctgrind reading above remains the authority.

**Runtime.** About 30 s warm; the first run builds the release staticlib
(~2-4 min). The full-archive disassembly is ~1.3 M lines, which is why the test
is feature-gated out of the debug suite (which stays at 2743 passed / 56
ignored). A release *test harness* build at opt-level 3 exhausted the 4 GiB
court; the gate runs the harness in the default test profile with
`CARGO_PROFILE_TEST_DEBUG=0` and only the audited staticlib in release.

## 12. Files added for §11

* `src/runtime/constant_time.rs` — the call-site test and its helpers (feature
  `ct-call-site-probe`).
* `Cargo.toml` — the `ct-call-site-probe` feature (empty; gate switch only).
