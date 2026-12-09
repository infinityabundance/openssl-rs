# Pre-publish verification — openssl-rs 0.0.65 (2026-12-09)

Source identity: branch `staging`, HEAD `9f6b58f32740fd8d681a5288a655df094f59fe6c`.
Working tree was **clean** before this receipt was written (no tracked/untracked changes).

## A. Manifest (`Cargo.toml`)
- `name = "openssl-rs"`, **`version = "0.0.65"` (confirmed)**, `edition = "2021"`, `rust-version = "1.98.1"`, `license = "Apache-2.0 OR MIT"`.
- `publish`: **no key present** ⇒ publishable to crates.io (default).
- `include`: **none**. `exclude`: extensive explicit list — `forensics/atlas/**`, authority blobs, `forensics/tools/**`, `forensics/receipts/**`, `forensics/downstream|memory-safety|vectors|rt-split|ct-*|repro/**`, `evidence/**`, `docker/**`, `courts/**`, `court/**`, `artifacts/**`, `.github/**`, `.asan-*/.miri-*/.tsan-*`.

## B. Credentials & registry
- `~/.cargo/credentials.toml`: **present**, perms `600 user:user`, one `[registry]` table with `token = <redacted>`.
- `CARGO_REGISTRY_TOKEN`: **unset**. No other `CARGO_*`/`CRATES*` token env vars present.
- crates.io API (read-only): newest published = **0.0.64** (64 versions; last update 2026-12-06). **0.0.65 does NOT exist.**
  - Note: 0.0.64 `.crate` = 10,338,608 B — only ~140 kB under crates.io's 10 MiB (10,485,760 B) limit.

## C. Package contents — BLOCKED (NOT_RUN, not PASS)
- `cargo package --list` → **rc 101**, aborts before listing anything:
  `error: cannot package a filename with a special character '"': src/asn1_flags.rs"`
- Cause: six git-tracked files at `src/` whose names end in a literal `"`, each 2 bytes (`30 0a` = `0\n`):
  `src/asn1_flags.rs"  src/asn1_leaf.rs"  src/crypto_abi.rs"  src/err_reasons.rs"  src/err_shim.rs"  src/evp_leaf.rs"`
- These are accidental artifacts (mirrored under `court/tmp/etp6-repair-2026-12-08/pkg/src/`). None is a module
  (module names cannot contain `"`); the real modules are `src/asn1_flags.rs`, `src/asn1_leaf.rs`,
  `src/crypto_abi.rs`, `src/err_shim.rs`, `src/evp_leaf.rs`, and `src/runtime/err/err_reasons.rs`. Safe to remove.
- Because enumeration aborts, **file count and oversized/suspicious-inclusion checks are NOT_RUN**; exclude rules
  could not be validated against the actual list.
- Remediation (NOT performed — task forbids source changes):
  `git rm 'src/asn1_flags.rs"' 'src/asn1_leaf.rs"' 'src/crypto_abi.rs"' 'src/err_reasons.rs"' 'src/err_shim.rs"' 'src/evp_leaf.rs"'`
  then re-run C and D. Also re-check why `court/tmp/etp6-repair-2026-12-08/pkg/` produced these copies.

## D. Dry run (single attempt, capped)
- Invocation: `systemd-run --user --scope -p MemoryMax=8G -p MemorySwapMax=0 -- env CARGO_BUILD_JOBS=4 cargo publish --dry-run`
- **rc 101**, elapsed **0 s** (START_EPOCH=END_EPOCH=1796843940). Failure verbatim:
  ```
      Updating crates.io index
  error: cannot package a filename with a special character `"`: src/asn1_flags.rs"
  ```
- Aborted at packaging **before any compilation**; **no upload**. `memory.peak` was not captured (probe variable-expansion
  bug), but an equivalent scope probe confirmed the cap is enforced: `memory.max = 8589934592` B (8 GiB).

## E. Generated `.crate`
- **None produced** — packaging aborted before archive creation; no size and no sha256 to report.

## Deviations / notes
- Court container unavailable ⇒ the dry run ran on the **host** under an explicit `systemd-run` cgroup cap (stated deviation).
- Cap 8G chosen per brief; §6.1 formula `min(8g, available−16g)` = 8g at `available = 24 GiB`; §24.4 would compute 4g.
  8G used, host reserve 16 GiB; run failed pre-compile so no memory pressure. `memory` controller present in the scope.
- No memguard shims on this host (`cargo`/`rustc` are `rustup` symlinks; no `rustup.real`); cap provided by `systemd-run` only.
- `cargo package --list` (no build) ran uncapped; it aborted at file enumeration without compiling.

## Exact future publish command (after removing the six stray files and committing that fix)
```
systemd-run --user --scope -p MemoryMax=8G -p MemorySwapMax=0 -- env CARGO_BUILD_JOBS=4 cargo publish
```
No publish was performed; no secrets were printed; no source or version was modified.
