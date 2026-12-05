# Reproduction of `0.0.59` — two clean builds

Status: **reproduced on this host.** Both clean builds produced identical
artefacts, and all five recorded release digests match. This is **not** an
independent-operator reproduction (see non-claims).

## Candidate identity

| field | value |
|---|---|
| frozen source candidate `S` | `d97aca7d19807c93323d47e4a87d0addffa7c52d` (`release: 0.0.59`) |
| version | `0.0.59` (`Cargo.toml`) |
| tag `v0.0.59` | annotated tag object `8269fd53…`, pointing at evidence commit `39cc384b` (`release: the 0.0.59 evidence, bound to S = d97aca7d1`) — the tag is on `E`, not `S` |
| worktree | `.repro-0059`, detached at `S`, clean before the first build |
| authority | `forensics/authorities/prefix/openssl-3.6.4-production` (26 MiB, gitignored) copied from the main checkout; worktrees do not check out ignored files |

## Build method

Each build was a clean start: `/work/target`, `/work/court` and
`/work/artifacts/phase2` were removed immediately before it, then
`bash forensics/tools/build_phase2.sh` ran inside a dedicated court
(`openssl-rs-court-0059`, image `openssl-rs-court:1`) whose `/work` is the
worktree and whose cgroup cap is 4 GiB. The Phase-2 ABI courts ran in both
builds: `all_pass=True`.

## Digests

| artefact | build 1 | build 2 | recorded in `RELEASE-0.0.59-CANDIDATE.md` | result |
|---|---|---|---|---|
| `artifacts/phase2/libcrypto.so.3` | `a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d` | same | `a83bc089…4f0d` | IDENTICAL, MATCH |
| `artifacts/phase2/libssl.so.3` | `5aa91bf6609ab9acb54d7fcbe5be4c83697ab340a14f6257904ac22276defc72` | same | `5aa91bf6…fc72` | IDENTICAL, MATCH |
| `install/lib/libcrypto.a` | `350381932da0a93a7475cb95280a8277fa4d42aa7a1206eca0c1f082bcc9cfc8` | same | `35038193…cfc8` | IDENTICAL, MATCH |
| `install/lib/libssl.a` | `e5a07c254eee3a70d2d40cd822709ca24ba8bc64005d707efb1c46508003ba54` | same | `e5a07c25…ba54` | IDENTICAL, MATCH |
| `target/release/libopenssl_rs.a` | `bf84c792c9d4116e407e863f8e352c3d7d7336c2e7791c2c8102c165488698b4` | same | not recorded | IDENTICAL |
| `artifacts/phase2/legacy.so` | `892fee149f24d03a1cdd8b895fc0e01d02ddc892730b18d7ed921db13c68c35d` | same | `892fee14…c35d` | IDENTICAL, MATCH |

**Headline:** the published `libcrypto.so.3` digest
`a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d` **is**
reproducible from the tagged tree on this host. No release-artefact mismatch
was found.

## Toolchain and settings

| tool | version |
|---|---|
| rustc | `1.98.1 (48a229cea 2026-09-01)` |
| cargo | `1.98.1 (797e8a9bc 2026-08-05)` |
| cc | `cc (Debian 12.2.0-14+deb12u1) 12.2.0` |
| ld / ar | GNU binutils `2.40` |

Codegen-affecting settings come from the tree, not the caller:
`[profile.release] overflow-checks = true`, panic strategy default (`unwind`),
`cargo build --release`, and `rustc -O` for the shell objects. `RUSTFLAGS`,
`CARGO_PROFILE_*` and `SOURCE_DATE_EPOCH` were unset; the build neither sets nor
requires `SOURCE_DATE_EPOCH`. `CARGO_BUILD_JOBS=4` only bounds parallelism.

## Memory and timing

| quantity | value |
|---|---|
| host `available` before builds | ~29 GiB |
| court cap / swap | 4 GiB / 4 GiB (`RLIMIT_DATA` 4 GiB) |
| cgroup `memory.peak` (container lifetime) | `2,546,946,048` B (2.37 GiB) |
| cgroup `oom` / `oom_kill` | `0` / `0` |
| build 1 wall time | 31 s (incl. Phase-2 courts) |
| build 2 wall time | 39 s (incl. Phase-2 courts) |

## Non-claims

Same host, same court image, same toolchain, same pinned authority and the same
operator. This demonstrates within-host reproducibility of the tagged tree; it
is **not** an independent-operator or independent-venue reproduction, and it is
not a release verification, a `SAFE_COMPATIBLE` promotion, or evidence under
`AGENTS.md` §22 beyond the identity stated above.
