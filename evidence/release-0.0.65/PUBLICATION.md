# 0.0.65 — publication status

**Status: PUBLISHED (crates.io, 2026-12-09T19:51:05.036523Z).**

`openssl-rs` `0.0.65` was uploaded to crates.io with `cargo publish`, and the
registry serves the crate. Publication is a packaging fact, not a verification,
gate, CT or `SAFE_COMPATIBLE` result.

## Published identity

| quantity | observed value |
|---|---|
| version | `0.0.65` |
| registry | crates.io (`crates-io`) |
| crate sha256 / checksum | `a5f71935b664c7ea377e43ddaa249260a71cb9a2baf07927ef84fa3835902f31` |
| published | `2026-12-09T19:51:05.036523Z` |
| source commit | `235afc6296203b7508b90e1b49622754dd2abc67` (published `.cargo_vcs_info.json`) |
| tag | annotated `v0.0.65` (object `6548bc89…`) dereferences to `235afc629`; supersedes the development tag at `3ac87e83e` |
| published `.crate` | 10,332,878 B / 1,375 files |
| command | `cargo publish` (invoked as `systemd-run --user --scope -p MemoryMax=8G -p MemorySwapMax=0 -- env CARGO_BUILD_JOBS=4 cargo publish`) |
| yanked / prerelease | no / no |

The machine-readable receipt is
`forensics/memory-safety/campaign/safe-c33/atlas-refresh/publish-0.0.65.json`.
The post-release record is
`forensics/POST-RELEASE-0.0.65-2026-12-09.md`.

## Registry verification

The `.crate` was downloaded from
`https://static.crates.io/crates/openssl-rs/openssl-rs-0.0.65.crate` and its
sha256 recomputed as `a5f71935…` over 10,332,878 bytes, matching the registry
API checksum and size; the downloaded archive contains 1,375 files.

## What this does not claim

- It is not a verification event, a gate pass, a constant-time result, or a
  `SAFE_COMPATIBLE` graduation.
- No `cargo test --lib` run is claimed at the published source commit
  `235afc629`. The last recorded full-library floor is 2,823 passed / 0 failed /
  56 ignored (`docs/TODO-LEDGER.json`); the 2,831 preparation-tree run is
  recorded at `3ac87e83e`.
- The install-tree build receipt `atlas-refresh/build-0.0.65.json` measures an
  earlier tree, `b36977a69`; it does not describe the published source
  `235afc629` (93 build-input files differ). This receipt therefore binds
  packaging identity only.
- The upload ran on the host under an explicit `systemd-run` 8 GiB scope because
  the court container was unavailable; the actual upload's peak was not
  separately captured. Publication is not a court result.

## Correction record

**Superseded (2026-12-08): the text below was true when written and is preserved
verbatim as the record of what was believed.** It is not the current status.

````
# 0.0.65 — publication status

**Status: NOT PUBLISHED. Blocked on a registry credential.**

`cargo publish` was attempted from the court at tag `v0.0.65`
(source `b36977a69`, commit `3ac87e83e`) with the default package
verification build, and refused:

```
Updating crates.io index
error: no token found, please run `cargo login`
or use environment variable CARGO_REGISTRY_TOKEN
```

No credential is available in this environment, so nothing was uploaded and
crates.io still serves the previous version. This is recorded as `BLOCKED`, not
as `NOT_RUN`, because the cause is a missing prerequisite rather than an
unexecuted check.

## What is ready

- Tag `v0.0.65` and branch `release/0.0.65` at `3ac87e83e`, pushed.
- Source unchanged between the verified build commit (`b36977a69`) and the
  release commit for everything that affects the artifact: `git diff --stat
  b36977a69..HEAD -- src/ Cargo.toml Cargo.lock build.rs` is empty.
- Local gate green at `3ac87e83e`: fmt clean, clippy 0 errors, suite
  2831 passed / 0 failed / 56 ignored, `docs_consistency` 0,
  `abi_signature_manifest` agree 312 / disagree 0 / unresolved 10,
  `internal_export_check` 0, `split_owner_deps --check` 0,
  `generated_obj_table_check` ok.
- Artifacts reproducible 8/8 (`BUILD.md`), CT matrix PASS 13/13 (`CT-MATRIX.md`),
  curl and OpenSSH rebound and passing (`DOWNSTREAM.md`).

## What must happen to finish

1. Provide `CARGO_REGISTRY_TOKEN` (or run `cargo login`) in the court, then run
   `cargo publish` from `release/0.0.65`. The package verification build will
   compile the packaged crate, so admit it under the usual memory floor.
2. Confirm the published `.crate` digest matches the local package produced
   from `3ac87e83e`, and record it here.

Until both are done, no claim is made that 0.0.65 is released, and the
`0.0.64` artifacts remain the newest published bytes.
````

---

## Correction (2026-12-09): the build and full library test now exist at `235afc629`

**Superseded 2026-12-09 — the two "What this does not claim" bullets saying no
`cargo test --lib` run is claimed at `235afc629` and that the build receipt
measures an earlier tree (`b36977a69`) were true when written and are preserved
above as the record of what was believed.**

The release-evidence GitHub Actions run `48419701472` built the canonical split
pair at the published source commit `235afc629` and ran the full library suite
there:

- `libcrypto.so.3` `147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4` (17,358,200 B) — the published release asset
- `libssl.so.3` `3dbc6e457d6ec10fde8e097f871583522a89543e91d864ef27191d1b2b74211a` (6,999,760 B) — the published release asset
- `cargo test --lib -- --test-threads=4` = 2,833 passed / 0 failed / 56 ignored / 2,889 total

`atlas-refresh/build-0.0.65.json` now binds to `235afc629` and records this split
pair, and `atlas-refresh/test-baseline.json` binds to `235afc629` with the
2,833-test result. This is still not a verification, gate, CT or
`SAFE_COMPATIBLE` result; it corrects only the build and test identity.
