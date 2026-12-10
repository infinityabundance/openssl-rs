# openssl-rs 0.0.66 — RELEASE NOTES

**Status: release in preparation, not yet published.** Prepared 2026-12-10 on
branch `staging`. `Cargo.toml` / `Cargo.lock` declare crate version `0.0.66`. No
tag, GitHub release, crates.io upload or release-evidence run has been performed
for this version at the time of writing; **`0.0.65` remains the newest published
version**. These notes are part of the candidate source `S`; the build and
payload records (`atlas-refresh/build-0.0.66.json`,
`atlas-refresh/publish-0.0.66.json`) are produced by the release-evidence CI run
and the publish step that follow.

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

The split build was checked by split-build run **48460778102** (2026-12-10):
both configurations built, the split pair linked, `split_artifact_check`
reported **0 duplicate definitions**, and the pair contract, ABI
surface/signature and all **11/11 phase-2 ABI courts passed (including
`ABI-LOAD`)**. The post-link check proves that the
`--allow-multiple-definition` linker flag masks no `libcrypto` duplication; it
does not remove that flag, which remains tracked as
`SPLIT-LINK-NO-MULTIPLE-DEFINITION`.

## Downstream

Split-build dispatch run **48461605160** (`l4_l7=true`) ran the seven-class
runtime witnesses, plus the L4 build/link and L7 functional checks, for **curl
and OpenSSH** against the canonical split pair, all green. Only those two
families were re-measured at the split pair. The other families were **not**
re-measured and their atlas rows are carried forward. This is not a
whole-corpus result and it is **not** `SAFE_COMPATIBLE`.

## Constant-time

The published `libcrypto` digest remains **`147b7b72…`**. The CT gate run
**48443652472** passed **13/13** (canary-B FIRED). The split changes only
`libssl`; `libssl`'s digest is identity metadata for the CT gate, whose witness
key is the `libcrypto` digest, so no `libcrypto` bytes covered by that run
changed. This is a scoped `libcrypto` result, not a whole-library constant-time
proof.

## Library tests

A candidate-bound full library test run **has not been measured** for `0.0.66`
at the time of writing. It is produced by the release-evidence CI run for this
version. The `0.0.65` counts are **not** restated here as if they were
`0.0.66`'s.

## Non-claims

- Not a whole-library constant-time proof.
- Not `SAFE_COMPATIBLE`; no consumer family has graduated.
- Performance was not measured. `CONS-03` remains blocked on a build venue, and
  `PERF-SPLIT` records that no benchmark has run since the split default.
- The split bridge machinery (`dso_shared`) is not retired; that is deliberately
  deferred as `SPLIT-BRIDGE-RETIRE` until 1–2 split releases exist and the
  monolithic rollback has been kept as a control.

## Next steps

1. Run the release-evidence workflow for `0.0.66` at the published source; it
   records the candidate-bound library test baseline and emits
   `atlas-refresh/build-0.0.66.json`.
2. Publish (`v0.0.66`) and record the payload identity in
   `atlas-refresh/publish-0.0.66.json`.
3. Regenerate the README generated block with
   `forensics/tools/render_docs.py` against `publish-0.0.66.json` and confirm
   `--check` exits 0.

Until those steps run, `REL-SPLIT-0.0.66` stays `OPEN` in `docs/TODO-LEDGER.json`.
