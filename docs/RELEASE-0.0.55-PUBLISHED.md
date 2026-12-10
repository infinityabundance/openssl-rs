# Release record — openssl-rs 0.0.55 (development snapshot)

- **Published to crates.io:** `openssl-rs v0.0.55` (2026-12-03).
- **Tag:** `v0.0.55` → commit `512dc1644` (release/0.0.55).
- **Package:** 1295 files, 46.2 MiB (9.5 MiB compressed); `cargo publish --dry-run` verified the
  packaged build, then the real upload succeeded.
- **Version bump:** `Cargo.toml`/`Cargo.lock` 0.0.54 → 0.0.55.
- **Packaging fix:** the ML-KEM cross-language vector moved from `evidence/` to
  `src/ml_kem/testdata/mlkem-reference-vector.json` so packaged-source tests can find it.

## Claim status (explicit)

This is a **development snapshot**, not a verified release.

- Candidate-bound evidence (candidate identity, closures, court records, Phase-25 seal)
  was established at **0.0.54** and is **not claimed** for 0.0.55 until a re-freeze.
- No `SAFE_COMPATIBLE`, no memory-safety parity, no FIPS/ACVP certification, and no
  constant-time claim is made for 0.0.55.
- `main` has not yet been advanced to these sources: the required integration checks
  remain blocked (the external FRF venue is absent, and the phase-24 downstream seal
  retains genuine findings). See `docs/TODO-LEDGER.md` and the FRF-REFREEZE evidence.

## Included repairs (source)

- ML-DSA signing entropy is cleansed by ownership on every exit path (with a live
  failing-RNG canary test and mutation control).
- `ssl` shipped unsafe sites reduced by mechanism (3739 → 3668; recorded bound 3735
  unchanged) by making `raise_ssl` safe and borrowing `&Ssl` in the handshake-type reader.
- ML-KEM implicit rejection pinned to `SHAKE256(z‖c)` with a cross-language vector.
- Assumption-graph semantics corrected (`ASSUMED_HARD`, six relation types,
  relation-aware impact).
