# FRC-2 receipt — first slice: Miri runs on the venue over the allocator-ownership TCB

## 1. Identity and venue

| field | value |
|---|---|
| item | FRC-2 of `docs/FRC-TODO.md` (Rust memory correctness) |
| programme | `docs/FORMAL-REFINEMENT-CERTIFICATION.md` |
| branch | `staging` (working tree; nothing committed or pushed) |
| base commit (HEAD) | `125beefb` |
| venue | development host, `rustc` nightly + Miri; one heavy command at a time |
| `free -g` before the run | `Mem: 45 22 18 0 4 23` → available **23 GiB**; `Swap: 45 28 17` → Swap free **17 GiB** |
| memory gate | required `available >= 16 GiB` and `Swap free >= 8 GiB` → **met** (23 / 17) |
| parallelism | `CARGO_BUILD_JOBS=2` |
| heavy commands | one: `cargo +nightly miri test --lib miri_tcb` (exit 0) |

## 2. Tool versions

| command | result |
|---|---|
| `cargo +nightly miri --version` | `miri 0.1.0 (c82ce15637 2026-11-27)` |
| `rustup component list --installed --toolchain nightly \| grep -E 'miri\|rust-src'` | `miri-x86_64-unknown-linux-gnu`, `rust-src` |
| `command -v cargo-miri` | `/home/user/.cargo/bin/cargo-miri` |

The default toolchain is pinned to `1.98.1` by `rust-toolchain.toml`; the Miri
component is installed on the `nightly` toolchain (`miri-x86_64-unknown-linux-gnu`),
so `cargo +nightly miri` is the supported invocation.

## 3. Command and result

Exact command (full log at `/tmp/miri_frc2.log`):

    CARGO_BUILD_JOBS=2 cargo +nightly miri test --lib miri_tcb

Result line, verbatim:

    test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 2666 filtered out; finished in 1.26s

All nine admitted tests, all `... ok`:

- `runtime::miri_tcb::miri_tcb_alloc_zalloc_calloc_own_zero_and_release`
- `runtime::miri_tcb::miri_tcb_allocator_slot_reports_the_installed_shim`
- `runtime::miri_tcb::miri_tcb_buffer_gateway_grows_and_releases`
- `runtime::miri_tcb::miri_tcb_lhash_registry_insert_retrieve_delete`
- `runtime::miri_tcb::miri_tcb_object_registry_lookup_round_trips`
- `runtime::miri_tcb::miri_tcb_realloc_preserves_and_clear_realloc_shrinks_in_place`
- `runtime::miri_tcb::miri_tcb_stack_lifetimes_and_pop_free`
- `runtime::miri_tcb::miri_tcb_strdup_strndup_and_memdup_own_copies`
- `runtime::miri_tcb::miri_tcb_x509_lifetime_and_refcount`

Exit code 0. The phase-18 manifest's `MIRIFLAGS=-Zmiri-strict-provenance` was **not**
passed: current Miri defaults to strict provenance, and the plain invocation above is
the one that ran.

## 4. Subject identity

| field | value |
|---|---|
| crate | `openssl-rs` v0.0.53, lib target `openssl_rs` (`src/lib.rs`) |
| subject source | `src/runtime/miri_tcb.rs` (compiled only under `cfg(miri)` + `cfg(test)`) |
| manifest | `forensics/miri-tcb-suite.json` (`admitted` = the 9 tests above; `unsupported` = 9 FFI/intrinsic tests) |
| DSO/executable digest | **none** — Miri interprets MIR of the lib target; no shipped DSO is involved in this slice, and no binary-correspondence claim is made (that is FRC-4's gap) |

## 5. Domain covered

The `miri_tcb` suite installs a Rust-backed allocator shim through
`CRYPTO_set_mem_functions` before its first allocation, so every `CRYPTO_*` call
routes through `std::alloc` (which Miri implements) rather than libc. Under that
shim the nine tests exercise: the `CRYPTO_*` allocator callback storage and
ownership surface (zalloc/calloc/own/release, realloc, clear-realloc), `strdup`/
`strndup`/`memdup` copies, the `BUF_MEM` buffer gateway, `OPENSSL_STACK` and
`OPENSSL_LHASH` containers, the object registry, and the X.509 refcount/lifetime
state machine.

## 6. What Miri did **not** cover

- **2666 tests filtered out.** Only the 9 admitted tests executed.
- The **default libc allocator branch** (`src/runtime/mem.rs`), which the shim
  replaces: a test that reaches it stops at Miri's foreign-function refusal.
- `dso::dlfcn`, `crypto_async::arch::async_posix` (ucontext fibres), `rand::sys`
  (getrandom/getentropy), `runtime::rdtsc` (inline asm), `runtime::bio::sys`
  (`FILE*`), `runtime::thread_arch` (pthread/futex) — each named in the manifest's
  `unsupported` list with its reason.
- No negative control was injected in this slice (the FRC-2 acceptance asks for a
  refused negative control per contract class).
- No per-boundary contract was written or checked, no sanitizer run over the shipped
  DSO, and no source-to-binary correspondence (FRC-4).

A green Miri slice is one interpreter model's observation over one admitted subset.
It is **not** a claim that any remaining unsafe block outside that subset is sound.

## 7. Verdict

`PARTIAL` first slice. Miri **runs on the venue** and reports `ok` for all 9 admitted
allocator-ownership TCB tests. The full FRC-2 acceptance (per-boundary contract,
checked interior across the crate, a refused negative control per contract class)
is unchanged and **not** met by this slice. Only Miri's own `test result: ok. 9 passed`
line is cited; no `proved`/`verified` language is claimed.

## 8. Gates actually run / `NOT_RUN`

| gate | status |
|---|---|
| `cargo +nightly miri test --lib miri_tcb` | ran; `9 passed` (this slice) |
| `cargo fmt` / `cargo clippy` / full `cargo test --lib` | `NOT_RUN` (not part of this instrument-admission slice) |
| sanitizers (ASan/TSan/UBSan/MSan) over the DSO | `NOT_RUN` |
| negative controls for each contract class | `NOT_RUN` |

## Coverage widened (2026-11-28, later)

| boundary group | command filter | result |
|---|---|---|
| allocator/ownership TCB | `miri_tcb` | 9 passed, 0 failed |
| ASN.1 owned blocks | `asn1::owned` | 3 passed, 0 failed |
| BIO owned blocks | `runtime::bio::owned` | 26 passed, 0 failed |

Total under Miri: **38 tests**, all passing, no Miri refusal on these paths.
Miri interprets the MIR built by its own nightly; it does not check the compiled
artefact, and it still cannot see the libc allocator branch, DSO/dlopen,
`ucontext` fibres, `getrandom`/`rdtsc`, `FILE*` BIO or `thread_arch`.

FRC-2 is not closed: 38 tests are a sample of the boundary surface, not a
per-boundary contract with a negative control for each contract class. The
per-boundary table above remains the acceptance shape.
