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
`SPLIT-LINK-NO-MULTIPLE-DEFINITION`.

ABI parity at the `0.0.66` pair (`c98ebb0a…` / `ac675ab3…`) is **`NOT_RUN`**:
no ABI court has been executed against those digests.

## Downstream

Split-build dispatch run **48461605160** (`l4_l7=true`), at the flip commit
`fa0e694dd` and **not** at `8433fd45d`, ran the seven-class runtime witnesses,
plus the L4 build/link and L7 functional checks, for **curl and OpenSSH**
against the canonical split pair, all green. Only those two families were
re-measured at that flip-validation pair. The other families were **not**
re-measured and their atlas rows are carried forward. This is not a
whole-corpus result and it is **not** `SAFE_COMPATIBLE`.

L4/L7 at the `0.0.66` pair (`c98ebb0a…` / `ac675ab3…`) is **`NOT_RUN`**: the
cited result belongs to the `fa0e694dd` pair, not to these digests.

## Constant-time

**`NOT_RUN` at `0.0.66` — the CT gate failed closed, and that is not a pass.** The
`0.0.65` CT gate run **48443652472** (previously reported here as 13/13 PASS,
canary-B FIRED) is bound to libcrypto **`147b7b72…`**, the `0.0.65` build. It does
**not** transfer to `0.0.66`: the `0.0.66` build's libcrypto is **`c98ebb0a…`**,
because the crate version string is embedded in the library, so the measured bytes
differ. The `0.0.66` CT gate run **48478126955** at source `8433fd45d` **failed
closed at the witness table**: the version bump changed both the subject libcrypto
(`c98ebb0a…` vs `147b7b72…`) and the canary digest (`d86a70b8…`), so the recorded
witnesses no longer match. Recording witnesses for the new digests is a separate
follow-up; until then there is **no `0.0.66` CT result, and this is not a CT
pass**. Any such run is a scoped `libcrypto` result, not a whole-library
constant-time proof.

## Library tests

Measured at `0.0.66`: **2,833 passed / 0 failed / 56 ignored**, from
`cargo test --lib -- --test-threads=4` in release-evidence run **48474979752** at
source `8433fd45d`. The `0.0.65` counts are **not** restated here as if they
were `0.0.66`'s.

## Non-claims

- Not a whole-library constant-time proof.
- Not `SAFE_COMPATIBLE`; no consumer family has graduated.
- No CT result, ABI court or L4/L7 measurement at the `0.0.66` digests is
  claimed here; the cited split-architecture results were measured at
  `fa0e694dd`.
- Performance was not measured. `CONS-03` remains blocked on a build venue, and
  `PERF-SPLIT` records that no benchmark has run since the split default.
- The split bridge machinery (`dso_shared`) is not retired; that is deliberately
  deferred as `SPLIT-BRIDGE-RETIRE` until 1–2 split releases exist and the
  monolithic rollback has been kept as a control.

## Next steps

1. Record CT witnesses for the new `0.0.66` digests (libcrypto `c98ebb0a…` /
   canary `d86a70b8…`) so the failed-closed CT gate (run 48478126955) can be
   re-executed; do not carry the `0.0.65` `147b7b72…` result forward, and do not
   record the failed-closed run as a pass.
2. Execute ABI courts and L4/L7 at the `0.0.66` pair (`c98ebb0a…` / `ac675ab3…`);
   both remain `NOT_RUN` at those digests (the cited split results were measured
   at the flip commit `fa0e694dd`).

`atlas-refresh/build-0.0.66.json` (from release-evidence run 48474979752), the
publish (`atlas-refresh/publish-0.0.66.json`) and the regenerated README block
have been recorded, so `REL-SPLIT-0.0.66` is `DONE` in `docs/TODO-LEDGER.json`;
the CT witness recording above is tracked separately and is not a CT pass.
