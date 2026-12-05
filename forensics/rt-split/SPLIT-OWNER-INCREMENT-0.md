# SPLIT-SINGLE-OWNER-ARCHIVE — increment 0 (`runtime::err_state` moves to the crypto artifact)

Status: **INCREMENT 0 LANDED (smallest coherent module move). The other seven
modules remain blocked; their exact dependency chain is recorded here.**

Base: `staging` HEAD `c36d94658`. This increment is one source file
(`src/runtime/mod.rs`) plus this receipt and `SPLIT-OWNER-DEPS.tsv`. No commit or
push was made (the orchestrator commits).

The standing `RT-ALLOC` result is unchanged: `libssl.so.3` still defines the seven
allocator/init symbols locally. Nothing here is a `SAFETY_DISCHARGED` or
`SAFE_COMPATIBLE` claim.

---

## 1. Current fact (measured in the court at `c36d94658`)

`cargo check --lib` under each of the three configurations, and the
`ossl_rs_artifact_ssl` / `_crypto` metadata probe:

| configuration | result |
|---|---|
| `RUSTFLAGS="--cfg ossl_rs_artifact_crypto"` | exit 0 (21 `dead_code` warnings, unchanged) |
| default (no cfg) | exit 0 |
| `RUSTFLAGS="--cfg ossl_rs_artifact_ssl"` | exit 0 |

Every one of the eight requested modules is **compiled into every configuration**
before this change, because `pub mod err_state;` (and the other seven) are
declared unconditionally. The SSL-artifact configuration is currently the
monolithic crate: it compiles `ssl` *and* the whole crypto tree. That is why the
eight are "pulled into the SSL artifact" — not by one edge, but by the crypto
tree that the SSL artifact still contains.

## 2. Ownership map — who reaches each of the eight

Reference counts over `src/`, split by tree (`ssl` = `src/ssl/`, `crypto` = every
non-SSL, non-runtime module, `runtime` = the rest of `src/runtime/`). Exact
`file:line` rows are in `SPLIT-OWNER-DEPS.tsv` (2,024 rows, measured at the base
commit).

| module | SSL tree | crypto tree | rest of runtime | movable alone? |
|---|---:|---:|---:|---|
| `mem` | 40 / 14 files | 319 / 276 | 82 / 42 | no |
| `init` | 2 / 1 | 25 / 21 | 6 / 5 | no |
| `err` | 47 / 22 | 1,245 / 388 | 123 / 32 | no |
| `err_state` | **0** | **0** | **0** | **yes** |
| `thread` | 2 / 2 | 57 / 49 | 18 / 9 | no |
| `thread_events` | 0 | 6 / 5 | 11 / 3 | no |
| `threads_common` | 0 | 2 / 2 | 7 / 3 | no |
| `dso_shared` | 5 / 4 | 9 / 1 | 6 / 2 | no |

`err_state` is the only member with **no in-crate referent at all**. The other
seven form one reference SCC, and every member of that SCC is compiled in the
SSL artifact:

```
mem.rs:91            -> err
init.rs:158          -> thread
err.rs:87,88,89      -> dso_shared, init, mem
thread.rs:146        -> mem
thread_events.rs:81,86 -> mem, thread
threads_common.rs:96,100 -> mem, thread
dso_shared.rs:80     -> err
err_state.rs:48      -> err            (err_state is a consumer, not a provider)
```

Consequently no proper subset of the seven can be gated without breaking the SSL
configuration: gating any one removes a module that another compiled module
names. `err_state` is outside the SCC (nothing names it), so it can leave the SSL
artifact with no other module changing.

The SSL tree also depends directly on the rest of `runtime`, so "runtime" as a
whole cannot leave the SSL artifact in this increment
(`ssl -> runtime` refs: `bio` 59, `err` 47, `mem` 40, `stack` 25, `mem_coords`
17, `owned_buf` 15, `obj` 14, `ex_data` 12, `secret` 10, `owned_str` 5,
`dso_shared` 5, `refcount` 4, `conf`/`init`/`thread`/`member_slot`/`foreign` 2,
`dir` 1). This is the long-run boundary work, not a gate.

## 3. What moved (the landed change)

`src/runtime/mod.rs`:

```rust
#[cfg(not(ossl_rs_artifact_ssl))]
pub mod err_state;
```

`err_state` is `crypto/err/err_save.c`: it implements only the
`OSSL_ERR_STATE_*` entry points on top of `err`'s `ErrState`, and nothing in the
crate calls it. It is therefore owned by the crypto artifact:

* default (monolithic) — compiled (gate is true);
* `ossl_rs_artifact_crypto` — compiled;
* `ossl_rs_artifact_ssl` — **not compiled**.

A regression test in the same file pins the gate and the exported entry point
(`err_state_partition_tests`), following the `ssl::legacy_error_partition_tests`
pattern.

Mechanical proof of exclusion from the SSL artifact (metadata, not source
reading): compiling the crate under each cfg into a fresh target dir and running
`strings` on the `*.rmeta`:

```
ossl_rs_artifact_ssl    : OSSL_ERR_STATE_new occurrences = 0
ossl_rs_artifact_crypto : OSSL_ERR_STATE_new occurrences = 6
```

The SSL-artifact metadata contains no `err_state` module symbols (the only
`err_state` strings there are `dso_shared::err_state_ptr`, which is a different
module).

## 4. Exact dependency list that must change for the remaining seven

Ordered by the number of reference sites (descending). Each row is expanded to
`file:line` in `SPLIT-OWNER-DEPS.tsv` (`tree`, `module`, `file`, `line`,
`source`).

| rank | target | refs | files | why it pins the module in the SSL artifact |
|---:|---|---:|---:|---|
| 1 | `err` (crypto tree) | 1,245 | 388 | crypto tree is compiled in the SSL artifact |
| 2 | `err` (SSL tree) | 47 | 22 | `src/ssl` calls `raise_site`/`err_sites` directly |
| 3 | `mem` (crypto tree) | 319 | 276 | `cleanse` plus exported `CRYPTO_*` |
| 4 | `mem` (SSL tree) | 40 | 14 | `CRYPTO_*` call sites |
| 5 | `thread` (crypto tree) | 57 | 49 | `CRYPTO_THREAD_*` call sites |
| 6 | `init` (crypto tree) | 25 | 21 | `OPENSSL_init_crypto` call sites |
| 7 | `dso_shared` (crypto tree) | 9 | 1 | `context` resolve boundary |
| 8 | `thread_events` (crypto tree) | 6 | 5 | provider/async/context/rand |
| 9 | `dso_shared` (SSL tree) | 5 | 4 | `openssl_init_crypto` boundary |
| 10 | `threads_common` (crypto tree) | 2 | 2 | async/rand |
| 11 | `init` / `thread` (SSL tree) | 2 / 2 | 1 / 2 | `ssl_init`, `ssl_sess` |
| 12 | internal runtime edges | 266 | — | the SCC in §2 |

The top of the SSL-tree list (the sites that must become boundary calls) is
`statem_srvr.rs` 17, `statem_clnt.rs` 15, `ssl_lib.rs` 11, `tls13_enc.rs` 6,
`ssl_init.rs`/`ssl_rsa.rs`/`t1_lib.rs` 4 each.

Two hard items, unchanged from `RT-ALLOC` §3: `mem::cleanse` is `pub(crate)` and
unexported (`src/runtime/mem.rs:1298`), and `dso_shared` is an internal Rust
bridge. Moving either requires an exported boundary (and therefore an ABI-court
amendment), not a gate.

## 5. Gate (all in the court; one heavy command at a time)

| gate | result |
|---|---|
| `cargo check --lib` (crypto / default / ssl) | exit 0 / 0 / 0 |
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --all-targets -- -D warnings` | exit 0 |
| `cargo test --lib -- --test-threads=4` | **2800 passed / 0 failed / 56 ignored** (floor 2798; +2 new tests, no new ignores) |
| default release archive rebuilt; `libssl.so.3` relinked and `nm -D --defined-only` | **608** (old 608; defined-symbol set diff empty, 0 lines) |

The rebuilt default `libssl.so.3` still defines the seven allocator/init symbols
locally (`7`) and still carries `OSSL_ERR_STATE_*` (`16` `nm` lines): the
monolithic build is unchanged, as designed. The move changes only which modules
the *SSL-artifact* configuration compiles.

## 6. Obligations

- **Eliminated:** nothing safety-relevant.
- **Relocated:** `OSSL_ERR_STATE_*` ownership from "compiled in every
  configuration" to "compiled in the default and crypto-artifact builds, excluded
  from the SSL-artifact build".
- **Hidden introduced:** **0** (the module has no in-crate referent; no call site
  changed).
- **Retained:** the seven allocator/init/thread/err modules are still compiled in
  the SSL-artifact configuration. `RT-ALLOC` remains `BLOCKED`.
- New unsafe assumptions: **0**. New exported symbols: **0**.

## 7. Resource accounting (AGENTS.md §6.1 / §24)

- Host `free -g` before work: `available` = 9 GiB (swap full, 0 free).
- **§24.4 deviation:** a *new* court's cap would be
  `min(4 GiB, 9 GiB - 8 GiB) = 1 GiB`, below the 2 GiB floor, so no new court was
  started. The already-running `openssl-rs-court` (cap 4 GiB,
  `memory.max = memory.swap.max = 4,294,967,296 B`) was **reused** under the
  §24.4 reuse clause because every command's declared peak was below half of
  `available` (4.5 GiB); the test build used `CARGO_PROFILE_TEST_DEBUG=0`.
- cgroup `memory.peak` stayed at `4,294,967,296 B` (already saturated by earlier
  runs; this run did not raise it). `memory.events`: `oom 0`, `oom_kill 0`
  throughout. `RLIMIT_DATA` was unlimited on `docker exec`; the cgroup cap is the
  binding limit.
- Per-command RSS was not sampled separately (no GNU `time` in the image); the
  cgroup cap plus the zero `oom_kill` count are the recorded bound.
