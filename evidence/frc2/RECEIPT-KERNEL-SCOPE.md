# FRC-2 kernel-path receipt — memory contract closed, crate-wide FRC-2 unchanged

```yaml
item:            FRC-2 (kernel-path scope only)
claim:           the five FRC-5 kernel symbols and their inlined helpers can
                 cause no undefined memory operation for any admitted input
source_identity: staging 03a7bc3dc; src/ unmodified (git status shows only
                 untracked artifacts/ and evidence/ files)
primary tool:    the Rust type system (rustc; safe-Rust interiors)
corroboration:   Miri 0.1.0 (75a3786afb 2026-11-30), court container, strict provenance
verdict:         ESTABLISHED_SCOPED for the kernel path; FRC-2 overall stays PARTIAL
date:            2026-12-01
```

## 1. Instrument and venue

| field | value |
|---|---|
| court | `openssl-rs-court` (image `openssl-rs-court:1`), cgroup cap 4 GiB, `oom=0 oom_kill=0` before and after |
| `available` before the runs | 14–15 GiB; `cap = min(4g, available−8g) = 4g`; floor 2g met |
| parallelism | `CARGO_BUILD_JOBS=4`, `--test-threads=4`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0` |
| Miri | `miri 0.1.0 (75a3786afb 2026-11-30)`; `rust-src` and `miri` components installed in the court's nightly |
| flags | `MIRIFLAGS=-Zmiri-strict-provenance` |
| command shape | `cargo +nightly miri test --lib <name-filter> -- --test-threads=4` |

The FRC-2 receipt of 2026-11-28 used `miri 0.1.0 (c82ce15637 2026-11-27)`. The
binary here is `75a3786afb`; the version and capability are recorded so the
evidence is not silently attributed to the older build.

## 2. Results (literal)

| # | command | verdict | Miri-reported time |
|---|---|---|---|
| 1 | `… miri test --lib ec::p256::tests::select_and_cswap_are_masked` | `test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2739 filtered out` | 0.14 s |
| 2 | `… miri test --lib bn::arith::tests::pfp6_geometry_fails_closed` | `test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2739 filtered out` | 0.17 s |
| 3 | `… miri test --lib ec::p256::tests::squaring_is_exact_for_runs_of_equal_limbs` | `test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2739 filtered out` | 497.27 s |

Test 3 drives `wide_mul_into` and `mont_reduce_into` for both the Solinas and
Mont kernels and the reference oracle. No Miri refusal occurred on any of the
three paths.

## 3. Negative controls (Miri refused each)

Built in a scratch crate in the court's `/tmp` from
`evidence/frc2/miri-canary.rs`; no project directory was created.

| test | Miri verdict (literal, trimmed) |
|---|---|
| `canary_out_of_bounds` | `error: Undefined Behavior: in-bounds pointer arithmetic failed: attempting to offset pointer by 8 bytes, but got alloc… which is only 4 bytes from the end of the allocation` |
| `canary_uninitialised` | `error: Undefined Behavior: constructing invalid value of type u8: encountered uninitialized memory, but expected an integer` |
| `canary_aliasing` | `error: Undefined Behavior: attempting a write access using <…> … but that tag does not exist in the borrow stack for this location` |

Each invocation exited non-zero with `error: test failed`. A canary that had
passed would mean Miri did not detect that contract class and the control failed;
none passed.

## 4. Mechanical scan (the primary evidence)

`python3 evidence/frc2/kernel_scope_scan.py` (and `--check`, `--self-test`) reads
`src/ec/p256.rs` and `src/bn/arith.rs`, extracts each function span by
brace-matching, strips comments and string literals, and counts the remaining
`unsafe` tokens and raw-memory constructs.

Result (`evidence/frc2/KERNEL-SCOPE.json`):

* 15 kernel/helper bodies: **0** `unsafe` tokens, **0** `MaybeUninit`,
  `transmute`, `from_raw_parts`, `get_unchecked`, `set_len`, `*mut`/`*const`;
  the geometry checks named in §2 of the contract are present in every body that
  has one.
* `wide_mul_x86`: **1** `unsafe` token (its own `unsafe fn` declaration), the
  documented target-feature boundary.
* positive control: `wide_mul_x86` and `cleanse_allocation` are reported non-zero
  (the scan detects unsafe where it exists);
* negative control: a comment-only occurrence of "unsafe" is not counted.

`--self-test` → `ok`; `--check` → `ok` (the recorded JSON matches a fresh scan).

## 5. Input identity

| field | value |
|---|---|
| source commit | `03a7bc3dc` |
| `src/ec/p256.rs` sha256 | recorded in `KERNEL-SCOPE.json` under `source_sha256` |
| `src/bn/arith.rs` sha256 | recorded in `KERNEL-SCOPE.json` under `source_sha256` |
| per-span sha256 | recorded per kernel in `KERNEL-SCOPE.json` |
| artefact | **none** — source-level only |

The scan is deterministic (two runs byte-identical via `--check`).

## 6. What this does not cover

* It is **not** an FRC-4 result: Miri's nightly is not the pinned `1.98.1`, and
  no shipped DSO is involved (`AGENTS.md` §23 article 7; `AGENTS.md` §5.1).
* It does **not** close crate-wide FRC-2. The libc allocator branch,
  DSO/dlopen, `ucontext` fibres, `getrandom`/`rdtsc`, `FILE*` BIO and
  `thread_arch` remain outside Miri, and the per-boundary contract here covers
  the five-kernel path only.
* It does **not** establish FRC-1, and therefore makes **no** FRC-5 site
  `DISCHARGED`. It removes FRC-2 as a blocking reason from the 26 object sites
  and 37 production source sites; FRC-1 (and, for inlined-helper source sites,
  FRC-4) still block each one.
* The `SecretBuf` / `SecretWords` / `SecretLanes` cleansers are enumerated with
  explicit contracts in `KERNEL-PATH-CONTRACT.md` §2, not re-proved as separate
  FRC-2 items; their allocator seam is the `miri_tcb` TCB slice.

## 7. Obligations

* **Discharged:** FRC-2 memory obligations for the five kernel symbols and the
  inlined helpers on their path (kernel-path scope).
* **Retained:** FRC-1 (per kernel), FRC-4 (correspondence), FRC-6 (EXECUTED
  reachability), crate-wide FRC-2 (unsupported FFI/intrinsic paths), BN_CTX
  poison transition.
* **Newly introduced:** 0.
* **Hidden:** 0.

## 8. Files

* `evidence/frc2/kernel_scope_scan.py` — the scan, with controls.
* `evidence/frc2/KERNEL-SCOPE.json` — its machine record.
* `evidence/frc2/miri-canary.rs` — the three refused canaries (evidence-only).
* `evidence/frc2/KERNEL-PATH-CONTRACT.md` — the per-boundary contract.
* this receipt.
