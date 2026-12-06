# ML-DSA signing entropy-buffer cleanse — structural fix

- Branch: `campaign/b-mldsa-rng-cleanup` (left uncommitted in the tree)
- Source changed: `src/provider/ml_dsa_sig.rs` only
- Test filter used: `rng_failure_in` (the crate’s names use `ml_dsa`, so the literal
  `mldsa` filter does not match this module)

## Structural fix (Task A)

The two 32-byte stack temporaries now live in the crate’s existing owner
`crate::bn::rand::CleanseOnDrop<const N: usize>` instead of `[u8; 32]`.
Its `Drop` calls `OPENSSL_cleanse`, which is `runtime::mem::cleanse`:
a `ptr::write_volatile` per byte plus `compiler_fence(SeqCst)`. Volatile stores
cannot be removed as dead stores, so the cleanse cannot be elided.

Call sites (fixed):
- `src/provider/ml_dsa_sig.rs:505` — `ml_dsa_sign_msg_final`; RNG-failure return at `:539`
- `src/provider/ml_dsa_sig.rs:584` — `ml_dsa_sign`; RNG-failure return at `:606`

The per-return `OPENSSL_cleanse(rand_tmp, …)` on the success paths was removed:
the owner cleanses unconditionally, so every exit is covered (success, RNG
failure after a partial write, the `ossl_ml_dsa_mu_finalize` failure at `:546`
which previously returned while a freshly drawn entropy remained, and panic
unwinding). `mu` is still cleansed explicitly where the authority does so.

No public ABI, symbol, layout or signature changed.

## Regression test (Task B)

Tests (in `#[cfg(test)] mod tests` in the same file):
- `rng_failure_in_sign_cleanses_entropy_buffer`
- `rng_failure_in_message_sign_final_cleanses_entropy_buffer`

Mechanism: install a scripted `RAND_METHOD` whose `bytes` callback writes
`0xA5` over the caller’s buffer and returns `0`, on the test’s thread only
(thread-local one-shot arming; other threads delegate to the real generator).
The callback records the buffer address/length in atomics. After the signing
call returns, the test copies that region with inline `read_volatile` through
a macro (not a function, so no new frame can reuse the popped frame) and
asserts the bytes are zero.

## Before / after

- Before (`mldsa-rng-cleanup-before.txt`): both tests FAILED.
  `sign: the entropy buffer still holds the canary … [165, 165, …]` (and the
  same for `sign_msg_final`) — 2 failed, 0 passed, exit 101.
- After (`mldsa-rng-cleanup-after.txt`): both tests ok.
  2 passed, 0 failed, exit 0.
- Broader `ml_dsa` suite (`mldsa-rng-cleanup-ml_dsa-suite.txt`):
  35 passed, 0 failed, 3 ignored (pre-existing allocator probes), exit 0.

## Gates

- `cargo fmt --all -- --check`: exit 0 (`mldsa-rng-cleanup-fmt.txt`)
- `cargo clippy --all-targets -- -D warnings`: exit 0 (`mldsa-rng-cleanup-clippy.txt`)

## Caveat

The observation reads the just-popped callee stack frame through the recorded
pointer. It is test-only and same-thread, with no intervening call that could
reuse the region; it answers only “did the cleanse run?” and is deliberately
outside Miri’s model. The mutation control demonstrates it discriminates the
defect (canary survives before, gone after), so it is not a weakened check.

No commit or push was performed; no build ran on the host; no unrelated code
was changed.
