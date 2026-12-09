# Stray `src/` filename removal — 2026-12-09
Source identity: branch `staging`, HEAD `9f6b58f32740fd8d681a5288a655df094f59fe6c`.
Context: `forensics/PRE-PUBLISH-0.0.65-2026-12-09.md` §C. No commit, no push, no Rust build.

## A. Confirmation
Six git-tracked files at `src/` top level, names ending in a literal `"`, each 2 B mode 644,
hex `30 0a` (`0\n`), sha256 `9a271f2a…ab86aa`: `src/{asn1_flags,asn1_leaf,crypto_abi,
err_reasons,err_shim,evp_leaf}.rs"`. Not ignored (`git check-ignore`), tracked (`git ls-files`),
no untracked-only twins. Real modules present: `src/asn1_flags.rs` 2,719 B; `asn1_leaf.rs` 7,383 B;
`crypto_abi.rs` 245,173 B; `err_shim.rs` 3,207 B; `evp_leaf.rs` 84,532 B; `runtime/err_reasons.rs`
(declared `src/lib.rs:174` via `#[path = "runtime/err_reasons.rs"]`; no `runtime/err/err_reasons.rs`).

## B. Reference checks
- Six quoted literals grepped in `src/**`, `Cargo.toml`, `Cargo.lock`, `build.rs`, `tests/**`,
  `examples/**`, `benches/**`, `.cargo/**`: one hit, `src/lib.rs:174` — the legitimate
  `#[path = "runtime/err_reasons.rs"]` (substring `err_reasons.rs"`). No quoted name resolves.
- `mod` decls (`src/lib.rs:111,114,159,168,175,226`) name modules; no `include!` in `src/`/`build.rs`;
  `Cargo.toml` references only `src/lib.rs`; `build.rs` only `src/compat/layout_generated.rs`.
- Other tree hits are forensic/evidence JSON+tool text, not build inputs.

## C. Removal and working-tree state
`git rm -- 'src/<name>.rs"'` for exactly the six (quotes literal) → rc 0, six staged `D`, nothing
else touched; no quoted file remains under `src/`. Status: six deletions, zero unstaged; untracked =
this receipt + pre-publish report only. `git diff --check` rc 0; diff 6 files, 6 deletions, 0 insertions.

## D. Package listing (`cargo package --list --allow-dirty`, no build)
Under `systemd-run` scope `MemoryMax=4G`/`MemorySwapMax=0` (available 23 GiB; §24.4 cap 4 GiB).
**rc 0**, 1485 entries: 1483 existing (49,745,623 B ≈ 47.44 MiB) + 2 synthesized
(`.cargo_vcs_info.json`, `Cargo.toml.orig`). No entry contains `"`. Largest: `src/runtime/err_sites.rs`
1,596,151 B; `src/provider/cipher.rs` 892,667 B; `src/ssl/ssl_lib.rs` 607,143 B; top-10 = 12.3%.
Buckets: `src` 957, `docs` 270, `forensics` 240, `tests` 2, `examples` 2. Pre-existing warning:
`src/{dh,dsa,ec,rsa}/prn.rs` reserved Windows names.

## Remaining risk (NOT_RUN, not PASS)
- CI build/compile, clippy, tests **not** run (forbidden here); deletion is metadata-only and no
  build input referenced the names, but compilation is unverified.
- Compressed `.crate` size not measured (`--list` only): 0.0.64 was 10,338,608 B (~140 kB under the
  10 MiB limit); the six removed files were 2-byte non-code artifacts.
- This receipt is at `forensics/` root (not manifest-excluded), so once committed it is packaged
  (small) unless the exclude list is extended.
