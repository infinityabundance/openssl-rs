# Incident 2026-11-30-3 — lib-test compile aborted at the court memory ceiling

## What happened

While running the focused `ec::` gate, the lib-test compile aborted:

```
Compiling openssl-rs v0.0.53 (/work)
rustc-LLVM ERROR: out of memory
Allocation failed
error: could not compile `openssl-rs` (lib test)
... (signal: 6, SIGABRT: process abort signal)
```

This is a **compile-time** abort, not a `cargo test` run failure. No test
executed; the test binary was never produced.

## Measured state

| quantity | value |
|---|---|
| command | `CARGO_BUILD_JOBS=4 cargo test --lib -- --test-threads=4 ec::` |
| `available` immediately before | 29 GiB |
| court cap (`OPENSSL_RS_COURT_MEM`/`MEMSWAP`) | 4 GiB / 4 GiB |
| per-process `RLIMIT_DATA` (`OPENSSL_RS_COURT_DATA`) | 4 GiB (4,194,304 KiB) |
| cgroup `memory.peak` after the abort | 4,294,967,296 B (= the 4 GiB cap; `memory.peak` is monotonic, so an earlier build in the same court may also have touched it) |
| cgroup `memory.events` | `max 20293`, `oom 0`, `oom_kill 0`, `high 0` |
| host `available` during | 28–30 GiB |

The cgroup was pinned at its `memory.max` (4 GiB) and `memory.events max`
incremented; there was **no cgroup OOM kill** (`oom_kill 0`). The process aborted
against the per-process allocation limit while the cgroup was at its ceiling. Per
`AGENTS.md` §6.1, this is recorded as a compile ceiling bound at ~4 GiB, not as a
cgroup OOM kill.

## What was lost

The focused `ec::` compile and run. Nothing was concluded from it.

## Reduced unit that replaced it

Same full library suite with the compile unit reduced:

```
CARGO_BUILD_JOBS=2 CARGO_PROFILE_TEST_DEBUG=0 cargo test --lib -- --test-threads=4
```

`debug = 0` removes debug info (the test semantics and the `#[track_caller]`
source locations the new assertions use are unchanged) and `jobs = 2` halves
concurrent rustc pressure on the shared 4 GiB cgroup. Result:

```
test result: ok. 2672 passed; 0 failed; 56 ignored; 0 measured; 0 filtered out
```

## Modules subsequently run

- `cargo test --lib` — complete library test target (all modules), 2672 passed,
  0 failed, 56 ignored.
- `cargo test --lib -- --test-threads=4 ec::` — focused `ec::` gate on the same
  reduced-profile binary: 149 passed, 0 failed, 1 ignored (2578 filtered out).
- `cargo check --all-targets` and `cargo clippy --all-targets -- -D warnings` —
  default profile, both completed (`Finished dev profile`), no abort.

## Claim discipline

The aborted default-profile `ec::` invocation is `NOT_RUN`; its results are not
reported as a pass. The reduced-profile focused `ec::` run and the reduced-profile
full-library run are the gate evidence, and their profile and counts are stated
above rather than hidden.
