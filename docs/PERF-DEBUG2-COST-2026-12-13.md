# Cost of the canonical `debug = 2` release profile — 2026-12-13

Same-run A/B of the canonical `debug = 2` release profile against the previous
`debug = 0` profile. Both are built from the **identical tree** at source commit
`6fbf7c72ba58c9c0262f4a95a0cc541ed87ba352`, with only
`CARGO_PROFILE_RELEASE_DEBUG` varied.

This record answers one question: does building at `debug = 2` change the
performance of the shipped binary? It states the measured cost and nothing
beyond it. It is **not** a performance claim against OpenSSL/BoringSSL/AWS-LC,
and it does **not** assert `SAFE_COMPATIBLE`, whole-library memory safety, or
constant-time behaviour.

## 1. Method

Five **interleaved rounds**, alternating the order of the two builds so that
drift in the host affects both profiles equally. For every round:

- `CARGO_BUILD_JOBS=4`;
- each build under an **8 GiB cgroup cap with swap disabled**;
- `TMPDIR=/var/tmp`;
- host load ~1 and `/proc/pressure/io` at 0 for the duration.

One build runs at a time. The two profiles differ only in
`CARGO_PROFILE_RELEASE_DEBUG` (`0` vs `2`).

## 2. Deviation from the pinned court (recorded, not court evidence)

The pinned court container could **not** be used: the agent had no access to the
Docker socket. The canonical link/split/strip commands were therefore run **on
the host** under capped transient scopes, reusing the committed
`court/phase2/libcrypto.shell.o` and `artifacts/phase2/libcrypto.ld` from the
same tree.

This is a **recorded deviation**, not court evidence. The court build remains the
identity of record for a release; these measurements are a local build identity
at `6fbf7c72b`.

## 3. Builds

| profile | archive | stripped DSO | clean cargo build |
|---|---:|---:|---:|
| `debug = 0` (previous) | 45.6 MB | 17.4 MB | 22 s |
| `debug = 2` (canonical) | 166.8 MB | 71.5 MB | 27 s |

The shipped artefact is the **stripped** DSO in both cases; the growth is the
retained DWARF.

## 4. Equivalence of the two profiles

- `split_strip.py` → **`SPLIT_VERIFIED`**.
- The **build-id is identical** across the unstripped, `.debug` and stripped
  files.
- `build_equivalence.py` → **`EQUIVALENT`**, `differing_bytes 0`.
- Shipped digest `8d8ca221…`; `.debug` sidecar digest `ccf94e95…`.

Each profile is internally one correct split of one link. Across the two
profiles the executable code is a different program:

| section |
|---|--:
| `debug = 0` `.text` | 5,359,731 B |
| `debug = 2` `.text` | 5,335,123 B |
| bytes differing | 5,166,954 B (96.4%) |

So the two binaries are **not** the same code layout, and performance measured on
one is not automatically the performance of the other. That is what §5 measures.

## 5. Results

Throughput medians over the five interleaved rounds; ratio is
**canonical / previous** (values `< 1` are a cost).

| operation | previous (`debug = 0`) | canonical (`debug = 2`) | ratio |
|---|---:|---:|---:|
| `sha256_8k` | 285,939 | 285,611 | 0.999 |
| `aes256gcm_8k` | 401,174 | 402,130 | 1.002 |
| `ecdsa_p256_sign` | 7,436.2 | 7,532.5 | 1.013 |
| `ecdsa_p256_verify` | 3,676.6 | 3,508.1 | **0.954** |
| `rsa2048_sign` | 1,554.6 | 1,563.4 | 1.006 |
| `rsa2048_verify` | 45,963 | 45,971 | 1.000 |

**Peak process RSS is unchanged**: `debug = 0` 9,884 KiB, `debug = 2`
9,820 KiB.

## 6. Finding

Five of the six operations are within **±1.5%** — noise for this harness.
`ecdsa_p256_verify` is the exception: a **consistent, disjoint −4.6%** cost. The
two profiles' min–max ranges for that operation **do not overlap**, so this is a
real code-layout/codegen effect, not sampling noise. Per §4 the code is a
different program (96.4% of `.text` bytes differ), and a layout-sensitive verify
path is exactly where such an effect can land.

The cost is small, bounded, and **recorded rather than hidden**.

## 7. Line-tables-only assessment (`debug = 1`)

`line-tables-only` is supported by Cargo and accepted by the section check, but
it is **not viable** here. The DWARF attribution instrument walks
`DW_TAG_inlined_subroutine` and resolves `DW_AT_decl_file`; measured coverage
collapses from **306,898 to 19,724** under line-tables-only. Attribution would
then be dominated by `unresolvable_decl_file`, defeating the instrument's
purpose.

Therefore `line-tables-only` is **not viable** while the attribution instrument
is a graduation input.

## 8. Decision

`debug = 2` **remains the canonical identity**.

- The −4.6% `ecdsa_p256_verify` cost is recorded, not hidden.
- Ratios previously reported against **0.0.66** were measured on the
  **`debug = 0`** profile and **must not be transferred** to the canonical
  binary.
- A release claim that needs those ratios requires a **fresh same-run A/B against
  0.0.66 at the canonical identity** — not a carry-over from this record.

## 9. Scope

Bound to source commit `6fbf7c72ba58c9c0262f4a95a0cc541ed87ba352`, the two
profiles described in §3, and the host conditions in §1. It proves the measured
ratios for these two builds; it does not prove reproducibility, court identity,
or behavioural equivalence of the profiles. The court build in §2 remains
required before any release claim cites these bytes.
