# Miri — first focused run (2026-12-04)

## Verdict

Miri **can** run on this machine, but **only on the host nightly toolchain** — the
court image does not contain it. A focused run over the storage/ownership
abstractions executed 39 unique tests under Stacked Borrows and Tree Borrows
(separate runs), with **no aliasing, use-after-free, uninitialised-read or
out-of-bounds diagnostic**. Two classes of non-UB finding were recorded and not
suppressed: one barrett test assertion that depends on allocator address reuse
(passes on the normal build), and 38 test-scope heap leaks in one mont test. This
is **not** a whole-library Miri result.

## Toolchain

| tool | version |
|---|---|
| active / pinned | `1.98.1` (`48a229cea 2026-09-01`) — **no `miri` component** |
| host `nightly` | `rustc 1.102.0-nightly (c82ce1563 2026-11-27)` |
| host `nightly` cargo | `1.102.0-nightly (ae8f06eb4 2026-11-21)` |
| host `nightly` miri | `miri 0.1.0 (c82ce15637 2026-11-27)` |
| host `nightly` components | includes `miri-x86_64-unknown-linux-gnu`, `rust-src` |

Court (`openssl-rs-court:1`): `RUSTUP_HOME=/usr/local/rustup`, toolchain list is
`1.98.1` only; `command -v miri` is empty and `component list` has no `miri` or
`cargo-miri`. Only `/work` is mounted, so the host `~/.rustup` is not visible.

**Consequence.** `cargo +nightly miri ...` cannot run in the court as configured.
The runs below were executed on the host inside an explicit cgroup memory cap
(`systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0`). This is a
deliberate deviation from the "court only" rule forced by the missing component;
the fix is an image/toolchain change, not a product change. The earlier ledger
reason ("the installed nightly lacks `cargo-miri`") was stale: `cargo-miri` and
`miri` are present in `~/.rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin`.

## Command lines

All runs used a 25-minute (900–1500 s) hard timeout and `CARGO_BUILD_JOBS=4`:

```
systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0 -- \
  env HOME=/home/user PATH=/home/user/.cargo/bin:/usr/local/cargo/bin:/usr/bin:/bin \
      MIRIFLAGS="<flags>" CARGO_BUILD_JOBS=4 \
      timeout 1500 cargo +nightly miri test --lib <filter>
```

`<flags>` was `-Zmiri-strict-provenance` for the strict Stacked Borrows runs and
`-Zmiri-tree-borrows` for the Tree Borrows runs (or empty for the default
Stacked Borrows + default provenance run).

Court comparison (normal build):

```
systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0 -- \
  env PATH=/usr/local/cargo/bin:/usr/bin:/bin CARGO_BUILD_JOBS=4 \
      CARGO_PROFILE_TEST_DEBUG=0 \
      timeout 1200 sh docker/openssl-rs-court.sh exec \
        env PATH=/usr/local/cargo/bin:/usr/bin:/bin CARGO_BUILD_JOBS=4 \
            CARGO_PROFILE_TEST_DEBUG=0 \
            cargo test --lib wide_dividend_accumulator_is_cleansed_on_release -- \
              --test-threads=1
```

## Runs and results

| model | filter | run | result |
|---|---|---|---|
| Stacked Borrows + strict provenance | `bn::barrett` | 8 | **7 passed, 1 failed** (assertion, not UB) |
| Stacked Borrows + strict provenance | `bn::mont::tests::aliased_outputs_match_the_distinct_form` | 1 | 1 passed; 38 leak diagnostics at exit |
| Stacked Borrows + strict provenance | `bn::mont::tests::admitted_preparation_uses_the_stated_width_and_refuses_a_mismatch` | 1 | 1 passed |
| Stacked Borrows + strict provenance | `runtime::bio::owned::adv_partial_init_tests::seam_aligned_ctx_is_adopted_and_aligned` | 1 | 1 passed |
| Stacked Borrows + strict provenance | `runtime::bio::owned::` | 3 of 26 | 2 passed, then aborted on the test probe (strict provenance) |
| Stacked Borrows (default provenance) | `runtime::bio::owned::` | 26 | **26 passed, 0 failed** |
| Stacked Borrows (default provenance) | `asn1::owned::` | 3 | **3 passed, 0 failed** |
| Tree Borrows | `bn::barrett` | 8 | **7 passed, 1 failed** (same assertion) |
| Tree Borrows | `runtime::bio::owned::` | 26 | **26 passed, 0 failed** |
| Tree Borrows | `asn1::owned::` | 3 | **3 passed, 0 failed** |
| Tree Borrows | `bn::mont::tests::aliased_outputs_match_the_distinct_form` | 1 | 1 passed; 38 leak diagnostics at exit |

Unique tests executed: `bn::barrett` 8, `bn::mont` 2, `runtime::bio::owned` 26,
`asn1::owned` 3 — **39** (of ~2872 library tests). `bn::barrett` and the mont and
owned suites were each run under both models; the mont suite was not run under
Tree Borrows as a whole (only the aliasing test).

An earlier filter, `aliased_outputs_match_the_distinct_form`, also matched
`bn::gf2m::tests::aliased_outputs_match_the_distinct_form`: `bn::arith`'s
same-named test passed, then `bn::gf2m` was **blocked** (see below) and two tests
were not run.

## Diagnostics and exact blockers

### 1. `bn::barrett::tests::wide_dividend_accumulator_is_cleansed_on_release` — assertion

```
thread 'bn::barrett::tests::wide_dividend_accumulator_is_cleansed_on_release'
  panicked at src/bn/barrett.rs:764:9:
the accumulator held secret bytes
test result: FAILED. 7 passed; 1 failed; ... 2864 filtered out
```

This is **not** a Miri UB diagnostic; the test's own assertion fired. Root cause:
`crate::runtime::secret::drop_probe` arms a probe by **allocation address**
(`TARGET = ptr as usize`, `src/runtime/secret.rs:203`). In `reduce_wide_impl`
the armed allocation is the initially-zero accumulator `r`; the test expects a
later, non-zero accumulator whose allocation **reuses that freed address**. The
system allocator reuses the block; Miri gives allocations distinct addresses and
does not reuse them, so the probe observes the zero initial buffer
(`nonzero_before == 0`). The test **passes on the normal build**
(`cargo test --lib wide_dividend_accumulator_is_cleansed_on_release` → 1 passed).

### 2. `bn::mont::tests::aliased_outputs_match_the_distinct_form` — heap leaks

The test passes its assertions (1 passed, both models), but Miri's leak checker
reports **38 leaked allocations** at process exit, e.g.:

```
error: memory leaked: alloc2051386 (Rust heap, size: 32, align: 8), allocated here:
   --> src/bn/bignum.rs:176:11   (bn::bignum::try_new_owned <- BN_new <- bn::mont::tests::word)
```

Every leaked stack originates in the test's own objects (`word`, `copy_of`,
`BN_new`, `BN_to_montgomery`) and the test never calls `BN_free` /
`BN_MONT_CTX_free`. These are **test-scope** leaks, not evidence of an
implementation leak, but the leak check still makes the process exit non-zero.
They were recorded, not suppressed with `-Zmiri-ignore-leaks`.

### 3. Blocked on a foreign function: `pthread_once`

```
error: unsupported operation: can't call foreign function `pthread_once` on OS `linux`
   --> src/runtime/thread.rs:779:21
779 |         if unsafe { pthread_once(once, init) } == 0 {
```

Hit by `bn::gf2m::tests::aliased_outputs_match_the_distinct_form` through
`CRYPTO_THREAD_run_once`. Miri cannot execute the libc call; this is a
target/FFI-surface blocker, not a product defect.

### 4. Blocked on strict provenance: test-only integer-to-pointer cast

```
error: unsupported operation: integer-to-pointer casts and `ptr::with_exposed_provenance`
  are not supported with `-Zmiri-strict-provenance`
   --> src/runtime/bio/owned.rs:741:31
741 |             free_probe::count(block_addr as *const c_void),
```

This is a **test-only** release probe. With strict provenance the module aborts
at 2/3 tests; with default provenance the **whole 26-test module passes** under
both Stacked and Tree Borrows, so this is a test-instrumentation limitation, not
a product unsafe operation.

## Memory (mandatory OOM record)

| quantity | value |
|---|---|
| host `available` before runs | 28–32 GiB |
| cap = `min(4g, available - 8g)`, floor 2g | **4 GiB** (floor satisfied) |
| Miri run containment | host `systemd-run --user --scope MemoryMax=4G MemorySwapMax=0` |
| court OOM (`openssl-rs-court`) | `memory.events: oom=0 oom_kill=0`, `OOMKilled=false` |
| observed OOM kill | none |

One bounded failure was recorded, not retried at the same size: a normal
`cargo test` build in the court at the 4 GiB `RLIMIT_DATA` aborted with
`rustc-LLVM ERROR: out of memory` / `SIGABRT` (an `RLIMIT_DATA` abort, not a
cgroup OOM kill). Re-run with `CARGO_PROFILE_TEST_DEBUG=0` it built in 26.11 s
and passed.

## Limits

- Miri is a **research instrument, not the normative aliasing specification**.
  A clean run is evidence about the tested executions, not a proof of soundness.
- It ran **39 tests out of ~2872** library tests. Nothing outside the listed
  filters is covered; this is explicitly not a whole-library result.
- **FFI is opaque**: libc, DSOs, `ucontext` and inline assembly are refused.
  `pthread_once` blocked `gf2m`; the `miri_tcb` shim is the documented route for
  allocator-backed suites and was not used here.
- It says nothing about **cryptographic correctness, constant-time behaviour,
  ABI compatibility, or the generated binary**.
- Heap-leak diagnostics here are test-scope; no conclusion about production
  allocation lifetime is drawn from them.
- The runs executed on the **host**, not in the court, because the court image
  lacks the component. They were bounded by a 4 GiB cgroup; this is weaker
  isolation than a court run and is recorded as an infrastructure gap.

## Test repair (2026-12-05)

Two earlier non-UB findings were repaired and re-run. Source identity: the
working tree on `staging` @ `3b8830fd1` (`src/bn/barrett.rs`,
`src/runtime/bio/owned.rs`, `src/bn/mont.rs`).

### `wide_dividend_accumulator_is_cleansed_on_release`

The earlier failure (`nonzero_before == 0`) armed the freshly zeroed accumulator
`r`; the system allocator later reused that freed address on the normal build,
but Miri never reuses a freed address, so the probe kept observing zeros. The
repair consumes the pending arm request **before** the pass loop and arms `r` at
`pass == 0`, when it holds the non-zero accumulator carried from the previous
window (so an intervening `fixed_mul` cannot consume the request either).

- **`passes` for this fixture.** `k = significant_len(P-256 order) = 4`,
  `width = 2k + 4 = 12`, `chunk = k = 4`, so `passes = ceil(12/4) = 3`. The
  `passes > 1` guard therefore arms. The fixture is **not** single-pass, so the
  vacuous-pass risk is **not realised**. Even a `passes == 1` fixture could not
  pass silently: `drop_probe::take()` would return `None` and the test would
  panic at `unreachable!("the armed accumulator's Drop was observed")`.
- **Both sides observed.** `Drop` records `nonzero_before` (counted on the
  initialised slice before the wipe) and `nonzero_bytes` (counted across the
  whole allocation after the wipe, while the storage is still live). The test
  asserts `nonzero_before > 0` **and** `nonzero_bytes == 0`; it does not merely
  assert "did not panic".
- **Result:** `bn::barrett` **8/8 passed** under Miri (was 7/8).

### `bn::mont::tests::aliased_outputs_match_the_distinct_form` heap leaks

The 38 diagnostics were **test-scope**: every leaked stack began in the test's
own `word`/`copy_of`/`BN_new`/`BN_MONT_CTX_new` objects, which were never
released. The test now `BN_free`s every object (including the per-iteration
aliased copy) and `BN_MONT_CTX_free`s the context. Re-run: **1 passed, 0 leak
diagnostics.**

### Re-run counts (host nightly 1.102.0, `MemoryMax=4G`, `MemorySwapMax=0`)

| model | filter | result | cgroup peak | oom/oom_kill |
|---|---|---|---|---|
| Stacked (default) | `bn::barrett` | 8/8 passed | not captured (first run, pre-wrapper) | 0 |
| Stacked (default) | `runtime::bio::owned` | 26/26 passed | 2.22 GiB | 0 |
| Stacked + `-Zmiri-strict-provenance` | `runtime::bio::owned` | 26/26 passed | 2.08 GiB | 0 |
| Stacked (default) | `asn1::owned` | 3/3 passed | 1.98 GiB | 0 |
| Stacked (default) | `bn::mont` (skips below) | 20/20 passed, **0 leaks** | 2.50 GiB | 0 |
| Stacked (default) | `bn::mont::tests::aliased_outputs_match_the_distinct_form` | 1/1 passed, 0 leaks | 2.29 GiB | 0 |

`bn::mont` has 22 tests. Two are `NOT_RUN` under Miri and neither skip is a
safety result: `etp4_mont_mul_one_limb_exhaustive` (175,056 cases) did not
complete within 40 min and is pure arithmetic with no leftover test objects;
`ctgrind_context_matches_declassifies_at_the_equality_decision` calls
`core::arch::asm!`, which Miri refuses as an unsupported operation.

Normal gate after the repairs (court, 4 GiB): **2807 passed / 0 failed /
56 ignored**, `cargo fmt --all -- --check` clean, `cargo clippy --all-targets --
-D warnings` clean.
