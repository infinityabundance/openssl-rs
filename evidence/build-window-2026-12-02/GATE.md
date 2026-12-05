# Local gate — build window 2026-12-02

Step 0 of the queued work: run the local gate on the current staging source.
No source was modified; nothing was committed or pushed.

## Source identity

- `git rev-parse HEAD`: `c5c8572e22335307e6cd4c72ec0908408d722d89`
- Last commit touching `src/` (`git log -1 --format=%H -- src`): `b587a5704222755ecf44a7e106a2d56636fab939`
- HEAD subject: `campaign-b: leakage/fault/randomness register across 29 mechanisms; physical channels NOT_RUN; ML-DSA RNG-failure cleansing finding tracked` (2026-12-02 06:37:03 -0500)
- `git status --porcelain -- src`: empty (no source modification)

## Preconditions and cap derivation (§6.1, §24.4)

- `free -g` before the window: `Mem: total 45, used 13, free 30, available 32`; `Swap: total 45, used 9, free 36`.
- Cap formula (§24.4 operative): `cap = min(4, available_gib - 8)` with floor `2`.
  - `available_gib = 32`; `32 - 8 = 24 >= 2` (floor met).
  - `cap = min(4, 24) = 4 GiB`.
- Running court `openssl-rs-court` (image `openssl-rs-court:1`) already up with `memory=4294967296` (4 GiB) and `memory_swap=4294967296`; `RLIMIT_DATA=4194304` KiB (4 GiB) set by `do_exec`.
- `docker stats --no-stream`: court at 4.855 MiB / 4 GiB, 0.00% CPU; all sibling courts idle (0.00%), so no competing heavy command.
- One heavy command at a time; `CARGO_BUILD_JOBS=4`; `--test-threads=4`.

### Environment note (not a source defect)

The first `cargo fmt` invocation exited 126/nonzero with `bash: line 1: cargo: command not found`.
The toolchain is installed at `/usr/local/cargo/bin` but `docker exec ... sh -lc` does not inherit it on `PATH`
(container `PATH` is the default `/usr/local/sbin:...:/bin`). All three gate commands were therefore run with an
explicit `export PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`.
`cargo --version` = `1.98.1 (797e8a9bc 2026-08-05)`, `rustc --version` = `1.98.1 (48a229cea 2026-09-01)`,
matching `/court/toolchain.txt`. This is a harness/environment difference, not a code failure.

## Commands and results

| # | Command (inside court) | Exit | Result |
|---|---|---|---|
| 3 | `cargo fmt --all -- --check` | 0 | clean, no diff |
| 4 | `CARGO_BUILD_JOBS=4 cargo clippy --all-targets -- -D warnings` | 0 | `Finished dev profile ... in 20.30s`, no warnings/errors |
| 5 | `CARGO_BUILD_JOBS=4 cargo test --lib -- --test-threads=4` | 0 | `test result: ok. 2682 passed; 0 failed; 56 ignored; 0 measured; 0 filtered out; finished in 132.95s` |

Main suite counts (step 5): **2682 passed / 0 failed / 56 ignored**, 132.95 s.
The log also contains four auxiliary single-test result lines (`1 passed; ... 2737 filtered out`), consistent with
tests that spawn nested test binaries; none failed.

Observed floor reference (§6): 1962 passed / 42 ignored at `a8676158f`. Current count has grown to
2682 passed / 56 ignored. Passed count increased and there was no test failure; the higher ignored count is
recorded here as an observation, not adjudicated by this batch.

## Memory evidence

- `memory.max` = 4294967296 (4 GiB); `RLIMIT_DATA` = 4194304 KiB (4 GiB); `memory.swap.max` = 4294967296.
- `memory.peak` = 4294967296 throughout (cgroup high-water mark). **It was already at the cap before this
  window and was unchanged by these runs**, so a per-run peak cannot be separated from it; no reset was performed.
- `memory.events`: `oom 0`, `oom_kill 0`, `oom_group_kill 0` before and after every step.
- `memory.max` event counter moved 82773 -> 83439 (clippy) -> 84699 (tests): the cgroup touched its ceiling and
  reclaimed, but produced no OOM. This is consistent with the recorded debug-test peak of ~4.0 GiB at a 4 GiB
  `RLIMIT_DATA`, rather than a true OOM.
- `memory.current`: ~11.3 MB baseline, 578 MB after clippy, 1.13 GB after tests.
- No `exit 137`, no `oom`/`oom_kill` increment at any step.

## Verdict (observed only)

- fmt: **PASS** (exit 0).
- clippy `-D warnings`: **PASS** (exit 0).
- library tests: **PASS** (2682 passed, 0 failed, 56 ignored, exit 0).
- No OOM / no memory incident in this window.
- No `src/` modification; no commit; no push. HEAD remains `c5c8572e2`.

## Saved logs

- `01-verify-baseline.txt` — court status + cgroup before the window
- `02-fmt.txt` — `cargo fmt --check` (passing run)
- `03-clippy.txt` — `cargo clippy --all-targets -- -D warnings`
- `04-tests.txt` — `cargo test --lib -- --test-threads=4`
- `05-verify-final.txt` — court status + cgroup after the window
