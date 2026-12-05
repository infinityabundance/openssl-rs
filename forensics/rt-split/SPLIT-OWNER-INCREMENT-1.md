# SPLIT-SINGLE-OWNER-ARCHIVE — increment 1 (SSL-side memory edges name the exported ABI)

Status: **INCREMENT 1 LANDED (the largest SSL-side group routed to a declared
C-ABI boundary). The runtime modules themselves did not move; `RT-ALLOC` remains
`BLOCKED`.** No commit or push was made.

Base: `staging` HEAD `ab1f24fa9`. This increment is `src/ssl/crypto_abi.rs`
(new, declarations only), the module declaration in `src/ssl/mod.rs`, call-site
imports in 13 other `src/ssl/` files, the regenerated
`SPLIT-OWNER-DEPS.tsv`, and this receipt. `src/runtime/` is unchanged.

## 1. What the SSL tree referenced, grouped by use

Derived from the pre-change table (`/tmp/before.tsv`, reproduced by
`forensics/tools/split_owner_deps.py`) and source:

| tree | module | refs | what the sites use |
|---|---|---:|---|
| ssl | `mem` | 40 | allocation/release/dup 33, `OPENSSL_cleanse` 5, test-only 2 (`adv_alloc` hook install, `free_probe`) |
| ssl | `err` | 47 | `raise_with` 16, exported `ERR_*` 16, `err_reasons` constants 12, internal peek/set 3 |
| ssl | `dso_shared` | 5 | `openssl_init_crypto`, `conf_ssl_*` |
| ssl | `init` | 2 | `OPENSSL_init_crypto`, `OpenSslInitSettings` |
| ssl | `thread` | 2 | `CRYPTO_THREAD_*` locks, `CryptoRwlock` |

`mem` is the largest **tractable** group: every shipped use is already an
exported `libcrypto` C function, unlike `err`'s `raise_with`/`err_reasons` (Rust
internals) or `dso_shared`'s `dlsym` bridge.

## 2. What was routed

`src/ssl/crypto_abi.rs` declares the exported memory ABI the consumer needs
(`CRYPTO_malloc/zalloc/calloc/realloc/realloc_array/free/memdup/strdup`,
`OPENSSL_cleanse`) as `extern "C"`. The 14 shipped SSL files now name
`crate::ssl::crypto_abi::…` instead of `crate::runtime::mem::…`. In the
monolithic build the declarations resolve to the in-crate `#[no_mangle]`
definitions (same symbols, same signatures); in a split they resolve to
`libcrypto`. The definitions, allocator state and `mem.rs` are untouched.

The two test-only references stay on the module: `ssl::adv_alloc` (process-global
allocator-injection harness) and `free_probe`. Neither is part of the shipped
artifact's ABI.

## 3. Measured reduction (same derivation, before and after)

| tree/module | before | after |
|---|---:|---:|
| ssl `mem` | 40 | **2** |
| ssl `err` | 47 | 47 |
| ssl `dso_shared` | 5 | 5 |
| ssl `init` | 2 | 2 |
| ssl `thread` | 2 | 2 |
| **all rows** | **2,026** | **1,988** |

The committed table was 2,024: it predates two `src/runtime/mod.rs` test lines
added in the same commit, so the pre-change regeneration is 2,026. Net change
−38 (the 38 routed `mem` rows); −36 against the committed table (+2 the
regeneration legitimately adds). The tool
`forensics/tools/split_owner_deps.py` reproduces the committed 2,024 rows
byte-for-byte except those two, so before and after come from one derivation.

## 4. Gate (court `openssl-rs-court`, one heavy command at a time)

| gate | result |
|---|---|
| `cargo check --lib` (default) | exit 0, no warnings |
| `RUSTFLAGS=--cfg ossl_rs_artifact_crypto cargo check --lib` | exit 0 (21 known dead-code warnings) |
| `RUSTFLAGS=--cfg ossl_rs_artifact_ssl cargo check --lib` | exit 0 (9 known warnings, `err_state` excluded) |
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --all-targets -- -D warnings` | exit 0 |
| `cargo test --lib -- --test-threads=4` | **2800 passed / 0 failed / 56 ignored** (floor 2800, no new ignores) |
| release rebuild; relink default `libssl.so.3`; `nm -D --defined-only` | **608** (old 608), defined-symbol diff **0 lines**; the seven still local (`7`) |

## 5. Obligations

- **Eliminated:** none safety-relevant.
- **Relocated:** the SSL tree's dependency on the *implementing Rust module*
  `runtime::mem` became a dependency on its *exported C ABI*. That is the
  boundary a separate crypto artifact can satisfy.
- **Newly introduced:** the declarations' signatures must match the
  definitions'; the compiler does not check an `extern` declaration against a
  `#[no_mangle]` definition in the same crate. The signatures are copied
  verbatim from `runtime/mem.rs`; the link and the full suite exercise the
  same symbols. This is an explicit boundary obligation, not a hidden one.
- **Hidden introduced:** **0**. New unsafe assumptions: **0** (calling the
  functions was already `unsafe`; the contracts moved with them). New exported
  symbols: **0**.

## 6. What still blocks the split

- `mem` is still compiled into the SSL artifact because the **crypto tree** it
  still contains names it: 319 crypto rows (allocation plus the private
  `mem::cleanse` callers `rsa/ossl.rs:166`, `mac/hmac.rs:43`, `bn/mont.rs:175`,
  `ec/p256.rs:123`, `hpke/mod.rs:929`, `rc2.rs:21`, …). Routing those is the
  next, much larger group.
- `err` 47, `init` 2, `thread` 2, `dso_shared` 5 remain; `err`'s 31
  Rust-internal sites and the `dso_shared` `dlsym`/`OPENSSL_init_crypto` bridge
  are not exported ABI and need their own boundary.
- Allocator and init **state** is still crate-private (`MALLOC_FN`/`STOPPED`),
  so importing the symbols alone would split the state; `mem`/`init`/`err` must
  move together (`RT-ALLOC` §3). `libssl.so.3` still defines the seven.

## 7. Resource accounting (AGENTS.md §6.1 / §24)

- Host `free -g` before work: `available` 9 GiB (swap full). A new court's
  cap would be `min(4 GiB, 9 − 8) = 1 GiB`, below the 2 GiB floor, so the
  running `openssl-rs-court` (cap 4 GiB, `memory.max = memory.swap.max =
  4,294,967,296 B`) was reused under the §24.4 reuse clause; every declared peak
  was below half of `available` (4.5 GiB).
- `CARGO_BUILD_JOBS=4`, `--test-threads=4`, `CARGO_PROFILE_TEST_DEBUG=0`.
- cgroup `memory.peak` = 4,294,967,296 B (the cap-saturating high-water mark
  carried from earlier runs; `memory.events` `oom 0`, `oom_kill 0`). Host
  `available` stayed at 9 GiB.
