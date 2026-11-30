# Vendored crates.io sparse-index metadata

This directory holds the **registry index metadata** cargo needs to resolve this
crate's lock graph offline. It is not crate source: nothing here is compiled.

## Why it is vendored

`Cargo.toml` declares `[target.'cfg(loom)'.dev-dependencies] loom = "0.7"` and
`Cargo.lock` pins `loom 0.7.2`. Cargo resolves the **whole** lock graph —
including dev-dependencies and target-specific packages — even for
`cargo build --lib`, and `Cargo.lock` records versions and checksums but not
features or dependency lists. With an empty `CARGO_HOME` and the network
disabled the build therefore aborts before compiling:

```
error: no matching package named `loom` found
location searched: crates.io index
```

This was FRC-4 finding **F1**: the metadata was a real, build-blocking input
that the build-input manifest did not name. It is 1,625,540 B across 31 files,
which is small enough to commit, so a fresh clone plus the manifest is genuinely
sufficient and no fetch step is required. `forensics/tools/build_identity.py`
declares it as the **cargo-index** family, one entry per file, content-addressed
at the position it occupies inside `CARGO_HOME`.

## Install

```sh
cp -a forensics/repro/crates-index/registry "$CARGO_HOME/"
```

The result is `$CARGO_HOME/registry/index/...`, which is all the release build
reads. Do not copy `registry/cache` or `registry/src`: no dependency source is
downloaded or compiled, and the metadata alone is sufficient.

## Identity

| | |
|---|---|
| files | 31 |
| bytes | 1,625,540 |
| family root (paths `registry/index/…`) | `9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977` |
| tree root (paths relative to `registry/index/`) | `ce44d55b313b5fd7ddde862837654d16f1616f4df13eb201f99d11b30f51d4fe` |
| per-file sha256 | `…/atlas-refresh/build-inputs-0.0.53-release.json`, `families[name=cargo-index]` |
| produced by | `cargo fetch --locked` with cargo 1.98.1, 2026-11-30 |

The root convention is the one `build_identity._root` uses: sorted,
`<path>\0<sha256>\n`, sha256 over the concatenation. The sparse-index `.cache`
files carry an HTTP `etag` and the index entries; they carry no timestamp, so
these bytes are stable once written.

## Re-obtaining identical bytes

Third parties do not need to fetch, but if the vendored tree is lost it can be
recreated on a networked machine with the pinned toolchain (rustc 1.98.1,
`rust-toolchain.toml`):

```sh
export CARGO_HOME=/tmp/cargo-seed
cargo fetch --locked            # at the same source commit
```

Then copy **only** `$CARGO_HOME/registry/index` into this directory and compare
the family root against the manifest. A later re-fetch may differ in the cached
`etag` lines if crates.io has revalidated them; that is why the vendored bytes,
not the fetch step, are authoritative. If the tree is regenerated, the manifest
must be regenerated with `build_identity.py --write` and the new root recorded.
