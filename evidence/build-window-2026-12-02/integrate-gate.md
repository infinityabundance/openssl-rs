# Build gate — `integrate/pq-repairs` (2026-12-02)

## Source identity

- Branch: `integrate/pq-repairs`
- HEAD: `cfbbe200031186fc597f520b44ad968c7165fe54`
- Tracked worktree clean at gate time (untracked `artifacts/` and
  `forensics/reference/` were pre-existing and untouched by this gate).
- Four merged repairs under test: ML-DSA cleansing, ssl unsafe-budget
  reduction, ML-KEM implicit-rejection + cross-language vector,
  assumption-graph semantics.

## Cap derivation (§24.4)

Host `free -g`: total 45, available **34 GiB**, swap 45/11/34.

```
cap = min(4 GiB, available - 8 GiB) = min(4, 26) = 4 GiB
floor 2 GiB: met
```

Operative court: `openssl-rs-court`, cgroup `memory.max` = `memory-swap` =
4294967296 (4 GiB), per-exec `RLIMIT_DATA` = 4194304 KiB (4 GiB), the court
default. Every command ran via:

```
sh docker/openssl-rs-court.sh exec ...
```

with `CARGO_BUILD_JOBS=4` and `--test-threads=4`. One heavy command at a time.
Nothing was built or tested on the host.

## Deviation

**None.** All four steps passed in the existing 4 GiB court / 4 GiB
`RLIMIT_DATA`. The bounded 6 GiB / 8 GiB DATA fallback was **not** invoked, so
no deviation from §24.4 was taken.

The prior `RLIMIT_DATA` failure cited in the brief belongs to the
release/`debug = 2` profile (measured peak 4.91 GiB / 3.56 GiB across builds),
which is a different profile from this debug test gate. The debug test build
fits the 4 GiB court (AGENTS.md §6.1 records a 4.0 GiB peak at this cap), and
it did so here.

## Results

| Step | Command | Exit | Result |
|---|---|---|---|
| 1 | `cargo fmt --all -- --check` | 0 | pass (no diff output) |
| 2 | `cargo clippy --all-targets -- -D warnings` | 0 | pass, `Finished dev profile … in 19.38s`, no warnings |
| 3 | `cargo test --lib -- --test-threads=4` | 0 | **2689 passed; 0 failed; 56 ignored; 2745 run**, 141.47 s |

No `RLIMIT_DATA`, `LLVM ERROR`, allocation-failure, `SIGABRT`, or `FAILED`
markers in any log. The only long-running notice is
`slh_dsa::tests::the_signature_digest_agrees_with_every_vector has been running
for over 60 seconds`, which completed `ok`; it is information, not a failure.

## cgroup memory (before → after)

| Quantity | Before | After |
|---|---|---|
| `memory.current` | 524210176 B (0.49 GiB) | 1124487168 B (1.05 GiB) |
| `memory.peak` | 4294967296 (4.00 GiB) | 4294967296 (4.00 GiB) |
| `oom` | 0 | 0 |
| `oom_kill` | 0 | 0 |
| `memory.events max` | 98877 | 103252 |

`memory.peak` was already saturated at the 4 GiB ceiling before the gate
(earlier sessions), so it is an upper bound rather than a per-run peak.
`oom = 0` and `oom_kill = 0` establish that no cgroup OOM occurred; `max` risen
by 4375 reflects reclaim at the ceiling, not an OOM kill.

## Evidence paths

- `evidence/build-window-2026-12-02/integrate-gate-fmt.txt` (empty; pass)
- `evidence/build-window-2026-12-02/integrate-gate-clippy.txt`
- `evidence/build-window-2026-12-02/integrate-gate-tests.txt`
- `evidence/build-window-2026-12-02/integrate-gate-verify.txt`
- `evidence/build-window-2026-12-02/integrate-gate.md` (this file)

## Discipline

No commit, no push, no host build, no host test. All compilation and test
execution occurred inside `openssl-rs-court`.
