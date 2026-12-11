# openssl-rs 0.0.66 — RELEASE NOTES

**Status: published 2026-12-10 (crates.io checksum `82bffd93…`, 1,391 files).**
`0.0.66` is the first split-pair release, from source
`8433fd45de287485bfcd5967ad6401601e19822b`; the payload identity is recorded in
`atlas-refresh/publish-0.0.66.json`. The release-evidence workflow run
**48474979752** built the split pair and measured the library tests recorded
below. **`0.0.65` was the previous published version.** These notes are part of
the published source `S`.

## Build identity (measured at `8433fd45d`)

Release-evidence run **48474979752** at source
`8433fd45de287485bfcd5967ad6401601e19822b` built the split pair:

| artefact | sha256 | size |
|---|---|---|
| `libcrypto.so.3` | `c98ebb0ac0947a35…` | 17,369,704 B |
| `libssl.so.3` | `ac675ab3565e4235…` | 6,999,752 B |

The `libcrypto` digest is **not** `0.0.65`'s `147b7b72…`: the crate version
string is compiled into the library, so the version bump changes the bytes.

## The first split-pair release

`0.0.66` is the first release built with the split architecture as the default.
`libssl.so.3` no longer carries a copy of the crypto implementation; it imports
the crypto surface from `libcrypto.so.3`, as OpenSSL's own split does. The
canonical build scripts (`forensics/tools/build_phase2.sh`,
`forensics/tools/frc_canonical_build.sh`) emit the split pair by default: the
full crate archive for `libcrypto`, and a second, ssl-gated archive
(`--cfg ossl_rs_artifact_ssl`, separate `CARGO_TARGET_DIR`) for `libssl`, linked
with `DT_NEEDED libcrypto.so.3` and a `$ORIGIN` RUNPATH so the pair resolves its
sibling. `OPENSSL_RS_MONOLITHIC=1` restores the previous one-archive recipe as a
byte-identical rollback and is retained as a control.

## ABI parity and link properties

The split build was checked by split-build run **48460778102** (2026-12-10) at
the flip commit `fa0e694dd` — the split-default validation, **not** the `0.0.66`
source `8433fd45d`: both configurations built, the split pair linked,
`split_artifact_check` reported **0 duplicate definitions**, and the pair
contract, ABI surface/signature and all **11/11 phase-2 ABI courts passed
(including `ABI-LOAD`)**. The post-link check proves that the
`--allow-multiple-definition` linker flag masks no `libcrypto` duplication; it
does not remove that flag, which remains tracked as
`SPLIT-LINK-NO-MULTIPLE-DEFINITION`. What the flag does mask is the libssl
`no_std` shell's `rust_begin_unwind`: the shell is built with
`-C panic=abort`, whose `#[panic_handler]` emits that symbol, and the `std`
runtime in the crate archive defines it too. The post-link check does not cover
this shell-vs-archive collision (the symbol is localised), so the flag must not
be removed naively: removal requires building the libssl shell in std mode
first, as libcrypto's already is.

**Superseded after 0.0.66:** the canonical build now emits a `std` libssl shell and links without this flag; split-build run 48559257829 passed 11/11 phase-2 ABI courts (0 duplicates, `DT_NEEDED libcrypto.so.3` present). See `SPLIT-LINK-NO-MULTIPLE-DEFINITION`.

ABI parity, build, link and the phase-2 courts at the `0.0.66` pair
(`c98ebb0a…` / `ac675ab3…`) are **green** via split-build push run
**48474973702** at the published source `8433fd45d`, which executed those
courts against those exact digests.

### Known, scoped ABI divergence: `DT_RUNPATH=$ORIGIN`

`libssl.so.3` carries `DT_RUNPATH=$ORIGIN`, which the OpenSSL authority's
`libssl` does not. It is there so an installed pair resolves its sibling
`libcrypto.so.3` rather than the system library; without it, a pair installed
side by side resolved the system `libcrypto` and failed to load. Two
consequences are recorded so they cannot surprise a dynamic-section comparison:

- **Drop-in install is unaffected.** When both libraries replace the system ones
  in the same directory, `$ORIGIN` and the default search path point to the same
  place, so the RUNPATH changes nothing.
- **Secure execution falls back cleanly.** For setuid and other secure-execution
  processes, glibc restricts `$ORIGIN` expansion, so the loader can fall back to
  the system `libcrypto.so.3`. The `OPENSSL_RS_INTERNAL_1.0` version node then
  makes that load **fail cleanly** instead of silently pairing mismatched
  libraries — the correct outcome, and the version-node check is what guarantees
  it.

This is an ABI-visible difference, recorded here for transparency. It is not a
compatibility, safety or cryptographic result.

## Downstream

Split-build run **48481557231** (`split-build.yml`, `workflow_dispatch`, ref
`v0.0.66`, conclusion **success**) ran the seven-class runtime witnesses, plus
the L4 build/link and L7 functional checks, for **curl and OpenSSH** against the
`0.0.66` split pair (`c98ebb0a…` / `ac675ab3…`) at tag `v0.0.66`, all green.
The earlier flip-validation dispatch run **48461605160** (`l4_l7=true`, at
`fa0e694dd`) had shown the same pair behaviour before the tag; the `0.0.66`
result is the one measured at `v0.0.66`. Only those two families were
re-measured. The other families were **not** re-measured and their atlas rows
are carried forward. This is not a whole-corpus result and it is **not**
`SAFE_COMPATIBLE`.

## Constant-time

**`PASS` at `0.0.66`.** Workflow `ct-gate` run **48481868765** (ref `staging`,
commit `8e39f8e13`, conclusion **success**) reported `ct release gate: PASS
(exit 0)` — **13/13** witnesses, **canary-B FIRED** — against subject libcrypto
**`c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b`**, the
published `0.0.66` asset. Witnesses were recorded from the retained `0.0.66` run
(artifact 16367869865): subject=39, canary=3. The build-relevant tree at
`8e39f8e13` is identical to the published source `8433fd45d` (only the witness
table and docs changed), so the subject is the published `0.0.66` digest, not a
rebuilt substitute.

The `0.0.65` CT gate run **48443652472** (13/13 PASS, canary-B FIRED) is bound to
libcrypto **`147b7b72…`**, the `0.0.65` build, and does **not** transfer to
`0.0.66`: the crate version string is embedded in the library, so the bytes
differ. The `0.0.65` witness entries (`147b7b72` / canary `4314c3ae`) are
unchanged in the table; they are not claimed for `0.0.66`. This is a scoped
`libcrypto` result, not a whole-library constant-time proof.

## Library tests

Measured at `0.0.66`: **2,833 passed / 0 failed / 56 ignored**, from
`cargo test --lib -- --test-threads=4` in release-evidence run **48474979752** at
source `8433fd45d`. The `0.0.65` counts are **not** restated here as if they
were `0.0.66`'s.

## Non-claims

- Not a whole-library constant-time proof.
- Not `SAFE_COMPATIBLE`; no consumer family has graduated.
- The CT result is a scoped `libcrypto` result and the L4/L7 result covers curl
  and OpenSSH only; neither is a whole-library or whole-corpus result. The ABI,
  build, link and phase-2 courts are green at the `0.0.66` pair (`c98ebb0a…` /
  `ac675ab3…`) via split-build push run **48474973702** at `8433fd45d`; that
  does not establish broader compatibility or `SAFE_COMPATIBLE`.
- Performance was not measured. `CONS-03` remains blocked on a build venue, and
  `PERF-SPLIT` records that no benchmark has run since the split default.
- The split bridge machinery (`dso_shared`) is not retired; that is deliberately
  deferred as `SPLIT-BRIDGE-RETIRE` until 1–2 split releases exist and the
  monolithic rollback has been kept as a control.

## Next steps

1. ABI parity, build, link and the phase-2 courts at the `0.0.66` pair
   (`c98ebb0a…` / `ac675ab3…`) are green via split-build push run **48474973702**
   at the published source `8433fd45d`; no further ABI court is required at
   these digests.
2. Re-measure the remaining downstream families (nginx, HAProxy, Redis, …) at
   the `0.0.66` pair; only curl and OpenSSH are measured (L4/L7, run
   48481557231).
3. **Census (published post-release).** The memory-safety census delta has since
   been re-derived deterministically, and the published README memory-safety
   block now renders **941 files** — 118 `ZERO_UNSAFE`, 15 `BOUNDARY_COVERED`,
   786 `PARTIAL`, 22 `TEST_ONLY`, 0 unaccounted. The partition is recorded in
   `forensics/memory-safety/campaign/safe-c33/atlas-refresh/post-census-delta.json`
   (derived mechanically by `unsafe_census.py --write-delta`), which also records
   three receipt-backed reclassifications in its `reclassified` array
   (`src/foreign_leaf.rs`, `src/mem_coords.rs` and `src/member_slot.rs`, each
   `BOUNDARY_COVERED` → `PARTIAL`). The earlier 868/877 figures are superseded.

`atlas-refresh/build-0.0.66.json` (from release-evidence run 48474979752), the
publish (`atlas-refresh/publish-0.0.66.json`) and the regenerated README block
have been recorded, so `REL-SPLIT-0.0.66` is `DONE` in `docs/TODO-LEDGER.json`;
the `0.0.66` CT PASS (run 48481868765) and the L4/L7 PASS (run 48481557231) are
cited in that ledger row.
