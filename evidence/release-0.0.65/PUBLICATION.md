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
