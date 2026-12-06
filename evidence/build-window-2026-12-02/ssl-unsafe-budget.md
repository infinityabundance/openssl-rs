# ssl unsafe-budget repair — 2026-12-02

Branch `campaign/b-ssl-unsafe-budget`, base HEAD `4b0b768698`. Changes left
uncommitted in the tree; no push, no bound edit.

## Result

| quantity | before | after |
|---|---|---|
| `ssl` shipped `unsafe_sites` (`forensics/tools/unsafe_footprint.py`) | **3739** (measured on this tree pre-edit) | **3668** |
| recorded bound (`artifacts/phase18/unsafe-bounds.json` `bounds.ssl.unsafe_sites`) | 3735 | 3735 (unchanged) |
| crate-wide shipped `unsafe_sites` | 58158 | 58087 |

`3668 <= 3735`: the four sites introduced by `9df025985` are gone, plus 67
further sites that were only `unsafe` because of one helper's signature. The
bound was **not** raised.

## Exact edits (3 files, 72 insertions / 78 deletions, behaviour-neutral)

1. `src/ssl/record/rec_layer_s3.rs:1287` — `tls13_buffered_handshake_type`
   changed from
   `pub(crate) unsafe fn tls13_buffered_handshake_type(s: *const Ssl) -> c_int`
   to `pub(crate) fn tls13_buffered_handshake_type(s: &Ssl) -> c_int`, and the
   inner `let s = unsafe { &*s };` removed (the body only reads three `Copy`
   fields). The `# Safety` section was removed because the function is now safe.
   **Signature changed**, crate-private (`pub(crate)`), one caller.
2. `src/ssl/statem/statem_clnt.rs:4187` — the sole caller, inside
   `tls13_client_drive`'s existing `unsafe { ... }` block, now passes `&*s`
   instead of `s`. One added `&*` inside an already-unsafe block: no new
   `unsafe` token, and the pre-existing `SAFETY:` comment above it still holds.
3. `src/ssl/ssl_lib.rs:3043` — `raise_ssl` changed from `unsafe fn` to `fn`
   (its only unsafe operation, `raise_with` on the thread-local error queue, is
   still an `unsafe { }` inside the body with its `SAFETY:` comment). All 68
   `unsafe { raise_ssl(...) };` wrappers in the file were unwrapped to
   `raise_ssl(...);` (required: otherwise clippy fails with `unused_unsafe`),
   and the 68 now-meaningless `// SAFETY: a constant site.` /
   `// SAFETY: thread-local error state.` comments attached to them removed.
   No signature change; the other per-file `raise_ssl` copies in `d1_lib.rs`,
   `d1_srtp.rs`, `quic_tls_api.rs`, `ssl_mcnf.rs`, `tls_depr.rs` are untouched.

No public ABI, no `#[repr(C)]`, no allocator-seam, no error-reason or
`file:line` value changed. `raise_ssl` call text and arguments are identical;
the only observable delta is that 68 `unsafe` blocks and 1 `unsafe fn`
declaration no longer exist.

## Gate results (inside the court, `docker/openssl-rs-court.sh exec`)

- `cargo fmt --all -- --check` — exit **0**
- `cargo clippy --all-targets -- -D warnings` — exit **0**
- `cargo test --lib ssl:: -- --test-threads=4` — **418 passed, 0 failed,
  16 ignored**, exit 0
- `cargo test --lib -- --test-threads=4` (full library suite) — **2682 passed,
  0 failed, 56 ignored**, exit 0

### Observed unrelated flake

The task's suggested filter `cargo test --lib ssl` is a *substring* filter: it
also selects `ec::ecdsa_ossl::tests::*` and `rsa::ossl::tests::*`. In 2 of 4
invocations that filter failed at
`ec::ecdsa_ossl::tests::the_typed_nonce_signature_matches_the_pre_change_path`
(`r must be identical`, `left: 1 right: 0`). It passes:

- alone (`--test-threads=1`): 1/1;
- in its own module `ec::ecdsa_ossl` (4 threads): 34/34;
- in the full 2738-test suite (4 threads): green;
- on the **unmodified base tree** under the same wide filter: 2/2 green;
- on the edited tree in wide runs 2 and 4.

This test uses only thread-local test seams (`deterministic_test_source::arm`,
`set_typed_disabled`, probe counters in `ec/p256/fixed_base.rs`), and the diff
touches no `ec`, `rsa` or `rand` code, so the failure is timing/scheduling
sensitive and pre-existing, not a behavioural change from this batch. It is
recorded here rather than hidden; it is not a memory-safety STOP (unchanged
surface). Wide-run logs are `ssl-unsafe-budget-tests-wide*.txt`.

## Memory / court discipline

- Host `available` 34–37 GiB before each run.
- First test attempt used the shared court's 4 GiB per-process `RLIMIT_DATA`
  and aborted in `rustc-LLVM ... out of memory` (SIGABRT) while building the
  test harness. That is the fifth, independent `RLIMIT_DATA` mechanism, not an
  OOM: cgroup `memory.events` stayed `oom=0 oom_kill=0`.
- All gate runs then used a dedicated court
  `openssl-rs-court-budget`: cgroup cap and memswap **6 GiB**, per-process
  `OPENSSL_RS_COURT_DATA=8388608` (8 GiB, the recorded profile), the only
  heavy command at a time. Observed `memory.peak` = **5,273,907,200 B
  (4.91 GiB)**; `memory.events oom=0 oom_kill=0`; host reserve >= 31 GiB.
  The court was `down` after the runs; the shared `openssl-rs-court` was not
  disturbed.
- `CARGO_BUILD_JOBS=4`, `--test-threads=4` throughout.

## Evidence files

- `ssl-unsafe-budget-census.txt` — generator output, `ssl` shipped 3668 vs bound 3735
- `ssl-unsafe-budget-tests.txt` — `ssl::` filter (green)
- `ssl-unsafe-budget-tests-full.txt` — full library suite (green)
- `ssl-unsafe-budget-fmt.txt`, `ssl-unsafe-budget-clippy.txt` — exit 0
- `ssl-unsafe-budget-tests-wide*.txt`, `ssl-unsafe-budget-ecdsa-flake.txt`,
  `ssl-unsafe-budget-ossl-only-run1.txt` — flake evidence described above
