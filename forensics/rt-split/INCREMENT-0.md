# RT-SPLIT-0 — split increment 0 (`ssl_ciph_table.rs` behind the cfg partition)

Status: **implemented, working tree only** (not committed; the orchestrator commits
it on a staging branch). This is a *structural* partition increment, not a
two-DSO runtime.

## 1. Source identity

- Base: `staging` HEAD `77967b7e3` (`tls: pin hybrid component order to RFC 10024…`).
- Uncommitted changes (the whole increment):
  - `Cargo.toml` — two `check-cfg` entries (no new dependency, no new feature).
  - `src/lib.rs` — the artifact-partition note + mutual-exclusion `compile_error!`.
  - `src/ssl/mod.rs` — the cfg gate on one module + three integrity tests.
- No change to any `#[repr(C)]` layout, exported signature, allocator seam, or
  unsafe lint attribute. `docs/CHECKPOINT.json` `long_run_obligation` is unchanged.

## 2. Baseline of the leaf (before the change)

Measured with
`python3 evidence/safe-compatible/tools/split_surface.py` and direct inspection:

| quantity | value |
|---|---|
| file | `src/ssl/ssl_ciph_table.rs` |
| lines | 4,862 |
| `external_items` | 0 |
| `internal_deps` (crate imports) | 0 |
| `non_already_exported` | 0 |
| closure (minimum increment) | 1 file |
| `#[no_mangle]` / exported symbol | 0 |
| declared as | `pub mod ssl_ciph_table;` at `src/ssl/mod.rs:618` |

The checkpoint's premise (`external_items: 0`, `new_abi: 0`) is confirmed, not
falsified.

## 3. What the cfg partition actually does

Two explicit cfgs select the artifact a crate build belongs to:

```
ossl_rs_artifact_crypto   # the crypto artifact's crate build
ossl_rs_artifact_ssl      # the SSL artifact's crate build
```

- **Neither set** → the existing monolithic build. The module declaration and the
  whole item graph are byte-for-byte equivalent to `HEAD` (see §4).
- **`ossl_rs_artifact_ssl`** → the SSL artifact build. `ssl_ciph_table` is
  compiled (it is SSL-side data: no crate imports, no exports).
- **`ossl_rs_artifact_crypto`** → the crypto artifact build excludes
  `ssl_ciph_table` (`#[cfg(not(ossl_rs_artifact_crypto))]`).
- Both flags set → `compile_error!` in `src/lib.rs`.

The leaf has exactly one logical owner (the SSL artifact). **This is a
structural partition:** no second DSO is built here and no cross-artifact
runtime is claimed. The crypto-artifact *crate* build is not yet constructible —
the rest of `src/ssl` still references the leaf — so `--cfg
ossl_rs_artifact_crypto cargo check --lib` fails with 19 `E0432 unresolved
import crate::ssl::ssl_ciph_table`. That is the expected state of increment 0,
not a success: the remaining increments are the long-run obligation
`SPLIT-SINGLE-OWNER-ARCHIVE`.

## 4. Export non-regression (monolithic build)

Before/after `nm -D --defined-only artifacts/phase2/libssl.so.3`, normalized to
the `(type, name)` defined-symbol set and sorted:

```
before: 608 symbols
after:  608 symbols
diff -u before.syms after.syms  ->  empty
```

`new_abi: 0` is therefore demonstrated, not asserted. Phase-2 courts were
`all_pass=True` (11/11) in both builds.

## 5. Gate results

| gate | result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --all-targets -- -D warnings` | pass (exit 0) |
| `cargo check --all-targets` (default) | pass |
| `RUSTFLAGS="--cfg ossl_rs_artifact_ssl" cargo check --all-targets` | pass |
| `cargo test --lib -- --test-threads=4` | **2709 passed / 0 failed / 56 ignored** (floor 2706; +3 new table tests) |

New tests (in `src/ssl/mod.rs`, gated exactly like the table):
`ssl::cipher_table_partition_tests::{tls13_table_head_is_pinned,
ssl3_table_head_is_pinned, alias_table_head_is_pinned}` pin the heads of
`TLS13_CIPHERS`, `SSL3_CIPHERS` and `CIPHER_ALIASES` (names + ids) so a future
reordering of the generated file is caught. They live outside the generated file
because `ssl_ciph_table.rs` is marked "Generated. Do not edit." and is rewritten
by `forensics/tools/gen_phase14_cipher_tables.py`.

## 6. Post-change split-surface metrics

Re-ran `python3 evidence/safe-compatible/tools/split_surface.py` (exit 0). The
target's metrics are unchanged:

```
src/ssl/ssl_ciph_table.rs: external_items 0, non_already_exported 0, internal_deps 0
minimum_increment_candidates[ssl_ciph_table.rs]: closure_files 1, external_items 0,
                                                  hard_generic_or_trait 0
unresolved 0, name_collisions 0
```

The regenerated `evidence/safe-compatible/SPLIT-SURFACE.json` was **not kept**:
its totals differ only because the tree advanced past the tool's hard-coded
`source_commit` label `9df025985`, which would be an identity mismatch
(AGENTS.md §22). The re-run and its target metrics are recorded here instead.

## 7. Resource accounting (AGENTS.md §6.1 / §24)

- First test-build attempt used the default 4 GiB court and aborted with
  `rustc-LLVM ERROR: out of memory / Allocation failed` (SIGABRT). This was the
  per-process `RLIMIT_DATA` mechanism, not a cgroup OOM: `memory.events`
  `oom=0 oom_kill=0` on the dedicated court, and the failed run added no
  `oom_kill`. It was not retried at the same size.
- The gate was then run in a dedicated court at the brief's cap:
  - `memory.max` (cap) = 8,589,934,592 B (8 GiB)
  - `RLIMIT_DATA` = 8,589,934,592 B (8 GiB)
  - cgroup `memory.peak` = 4,454,395,904 B (4.15 GiB) over the combined test +
    phase-2 builds
  - `memory.events`: `oom 0`, `oom_kill 0`
  - host `available` before the run ≈ 30–31 GiB (reserve ≥ 22 GiB above the cap)
- Observed per-process peak RSS was not sampled separately; the cgroup peak is
  reported above and is the bound that matters here.

## 8. Residuals / not covered

- The crypto-artifact crate build (and therefore a real two-DSO runtime) does
  not exist yet; this increment proves the mechanism and the leaf's ownership
  only.
- Cross-DSO behaviour, initialisation ordering, error-path differences,
  opaque-handle contracts, and the other items in the checkpoint's
  `not_covered` list remain untouched.
- `RT-SPLIT-1` (`ssl_err_legacy.rs`, one new libssl export) was deliberately not
  attempted.
- hidden obligations introduced by this change: **0**; new unsafe assumptions:
  **0**; new exported symbols: **0**.
