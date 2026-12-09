# Package dry-run receipt — 2026-12-09

Status: **PASS (no publish)**. Branch `staging`, source HEAD `4242681ad`,
tree clean at start; one intended working-tree change at end (§C/D).
## A. Packaging (4 GiB scope)
- `systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0 cargo package --no-verify`
- first run (clean tree, no flag): rc=0, 1486 files, 47.4 MiB raw;
  `.crate` 10,866,999 B, sha256 `45f7c2c6…75189c` — **OVER** crates.io's
  10 MiB (10,485,760 B) ceiling by **381,239 B**.
- cgroup: `memory.max`=4,294,967,296, `memory.peak`=29,065,216 B, `oom_kill` 0.

### Excludes (minimal, required; none is a build/test input)
Over by 381,239 B, so added to `exclude` in `Cargo.toml`. `build.rs` reads only
`REQUIRED_CONSTITUTION` docs + `AUTHORITIES.json`/`multitrack`; `src/**` reads at
test time only the whitelisted `forensics/etp5_crypto/vectors/rsa_key.json`;
`tests/**` reads no files. Added:
- `forensics/reference/**`
- `forensics/mlkem-ct/**`
- `forensics/GEMEL_TRAJECTORY.md`
- `docs/CAMPAIGN-B/**`
- `docs/TODO-LEDGER.json`

Blanket `docs/**` was **not** used: `build.rs` requires its 13 constitution docs.

- re-run (dirty, `--allow-dirty`): rc=0, **1370 files**, 45.4 MiB raw.
- **FINAL `.crate`**: `target/package/openssl-rs-0.0.65.crate`
  - size **10,327,905 B** (157,855 B under 10,485,760 B)
  - sha256 `28ec5cf96f3e6889e8b6b8c8cb2ea9af9cea0963d28237591543887e6d4a5d69`
## B. Publish dry-run (8 GiB scope, run once)
- preflight: `free -g` available=23 GiB; `/proc/pressure/io` ~0.
- command: `CARGO_BUILD_JOBS=4 cargo publish --dry-run --allow-dirty`
- rc=0, elapsed 15 s; observed: `Packaged 1370 files, 45.4MiB (9.8MiB compressed)`;
  `Verifying openssl-rs v0.0.65`; `Finished dev profile … in 15.25s`;
  `aborting upload due to dry run`.
- cgroup: `memory.max`=8,589,934,592, `memory.peak`=3,354,984,448 B (~3.12 GiB),
  `oom 0 oom_kill 0`.
- build failures: **none**. No token/credentials used (upload aborted).

## C/D. Repo state after
- `git status --porcelain`: ` M Cargo.toml` only (the exclude edit; **not committed** —
  subagent must not commit). The dry run modified no tracked file.
- `target/package` is gitignored (`.gitignore:96 /target*/`); removed after measurement.
## Deviations
1. Court container unavailable (`docker.sock` permission denied); host build used under
   explicit `systemd-run` scopes, as the task authorised.
2. §26 memguard wrappers absent here (`cargo -> rustup`, no `rustup.real`); the
   `systemd-run` scopes were the sole memory enforcement.
3. `--allow-dirty` used only because the required exclude edit is uncommitted; the
   clean-tree package run used no flag.
4. A wrapper attempt exited 127 (`/usr/bin/time` absent) and never invoked cargo; it is
   **not** a dry-run attempt. Elapsed taken via bash `SECONDS`.

## Publish command (after commit; drop `--allow-dirty`)
    CARGO_BUILD_JOBS=4 cargo publish

## Remaining steps
1. Orchestrator commits the `Cargo.toml` exclude on a staging branch.
2. Refresh release-candidate evidence bound to sha256 `28ec5cf9…4a5d69`.
3. Tag and run `cargo publish` (network upload) from a committed clean tree.
