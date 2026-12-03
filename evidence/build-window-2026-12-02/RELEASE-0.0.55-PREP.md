# RELEASE-0.0.55 preparation receipt

Date: 2026-12-03. Branch `release/0.0.55`, working tree atop
`1f72e518397e1575ef23f44c8681a3157a22a2b5`. No commit, no publish.

## Source changes (uncommitted)

| path | change |
|---|---|
| `Cargo.toml`, `Cargo.lock` | version `0.0.54` → `0.0.55` |
| `evidence/build-window-2026-12-02/mlkem-reference-vector.json` | moved out of the excluded evidence tree |
| `src/ml_kem/testdata/mlkem-reference-vector.json` | new packaged location; sha256 `e3f0fbc97e4ff47e5a3565e0c94089433daff4fd377c1dc582143f1208789c13` |
| `src/ml_kem/tests.rs` | `include_str!("testdata/mlkem-reference-vector.json")` and doc path |
| `docs/RELEASE-0.0.55.md` | development-snapshot notes (new) |

Identity and diffstat: `release-0.0.55-identity.txt`.

## Cap derivation and memory

- Host `free -g` before the window: total 45, used 17, free 17, available **27**.
- §24.4 operative formula: `cap = min(4, available - 8) = min(4, 19) = 4 GiB`,
  floor 2 GiB met.
- Reused court `openssl-rs-court` (image `openssl-rs-court:1`), `memory=4294967296`,
  `memory_swap=4294967296`, `RLIMIT_DATA=4194304` KiB, cgroup `memory.max=4294967296`.
- No competing heavy command; commands run sequentially.
- `memory.events` before the first gate command: `oom 3 oom_kill 2`, `max 3143828`.
  After all gates: `oom 3 oom_kill 2`, `max 3149889` — the `max` event counter
  advanced because the container touched its ceiling, but no OOM/OOM-kill was
  produced. The historical `oom=3`/`oom_kill=2` and `docker OOMKilled: true`
  predate this window and were not incremented by it.
- The 4 GiB court did not fail. No 8 GiB court was needed and none was used.

## Gate commands and results

All in `docker/openssl-rs-court.sh exec`, with
`PATH=/usr/local/cargo/bin:…` (the court's `sh -c` does not inherit it).

| command | exit | result | evidence |
|---|---|---|---|
| `cargo fmt --all -- --check` | 0 | clean | `release-0.0.55-fmt.txt` |
| `CARGO_BUILD_JOBS=4 cargo clippy --all-targets -- -D warnings` | 0 | finished, no warnings | `release-0.0.55-clippy.txt` |
| `CARGO_BUILD_JOBS=4 cargo test --lib -- --test-threads=4` | 0 | **2689 passed, 0 failed, 56 ignored**, 138.97 s | `release-0.0.55-tests.txt` |

Toolchain: `cargo 1.98.1 (797e8a9bc 2026-08-05)`, `rustc 1.98.1
(48a229cea 2026-09-01)`; court verification: `release-0.0.55-verify.txt`.

## Packaging verification

`cargo package --list --allow-dirty` issued **directly in `/work` failed before
reading the package**, with Cargo's git-status backend error:

```
error: failed to begin git status for repo /work/.git
Caused by: An error occurred when trying to resolve an object a reference points to
Caused by: The slotmap turned out to be too small with 32 entries, would need 2086 more
```

Retained verbatim: `release-0.0.55-package-list-direct-failure.txt`. This is a
tooling/backend failure on this repository, not a packaging-content result, and
it is not reported as a pass.

To verify packaging content, the tracked tree was exported **without `.git`**
using `Cargo.toml`'s own `exclude` set (1301 tracked files exported; the export
script is court scratch at `court/release-pkg-export.py`), then the four
working-tree changes above were overlaid. In that VCS-free export, Cargo applies
plain include/exclude semantics to the same file set.

| command | exit | result | evidence |
|---|---|---|---|
| `cargo package --list --allow-dirty` (VCS-free export) | 0 | list contains `src/ml_kem/testdata/mlkem-reference-vector.json` (line 793) | `release-0.0.55-package-list.txt` |
| `cargo package --allow-dirty` (VCS-free export) | 0 | **Packaged 1260 files, 44.5 MiB (9.3 MiB compressed)**; `Compiling openssl-rs v0.0.55`; verify finished | `release-0.0.55-package.txt` |
| `.crate` listing + unpack | 0 | vector present once; unpacked sha256 matches source | `release-0.0.55-crate-list.txt` |

The packaged vector path is exactly
`openssl-rs-0.0.55/src/ml_kem/testdata/mlkem-reference-vector.json`, and the
packaged `src/ml_kem/tests.rs` contains
`include_str!("testdata/mlkem-reference-vector.json")`, so that include resolves.

**Caveat recorded, not hidden:** a packaged-source **test** build
(`cargo test --lib --no-run` in the unpacked crate) still fails with 14
`couldn't read` errors for other pre-existing test-only includes: `courts/phase8/…`
(excluded from the crate) and the gitignored authority source tree under
`forensics/authorities/src/openssl-3.6.4`. Evidence:
`release-0.0.55-packaged-tests-no-run.txt`; `build.rs` lines 137–152 already
document that a published crate has no authority tree and that the release
library does not read those files. This snapshot fixes the ML-KEM vector's
absence only; it does not make the full test profile runnable from the `.crate`.

## Claim boundary

Per `AGENTS.md` §22 and `docs/RELEASE_GATES.md` §8, the 0.0.54 candidate-bound
evidence (identity, closures, courts, seal) is **not** claimed for 0.0.55 until a
new freeze. No `SAFE_COMPATIBLE`, no memory-safety parity, no FIPS claim. The
ETP-7 release gate, FRF regeneration/`--check`, `render_docs.py --check` and a
re-freeze are **NOT_RUN** for this snapshot.

**No commit and no publish were performed.**
