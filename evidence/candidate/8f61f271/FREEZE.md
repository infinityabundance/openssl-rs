# Candidate freeze `8f61f271` / `2829b9f4` — a NEW candidate, not a promotion

```yaml
task:            freeze an installation pair that contains the five post-2ec587d7 source changes
candidate:       libcrypto 8f61f271f14845b717dbff83a938e1d06c092022c7f139546e7e4425c881a89f
                 libssl   2829b9f4a3104cf0dd8821a97bb58c4953863878ccaeb8b697c9d17fc5da3ad1
source_commit:   f9c722d39aa20f97005835249cc83b04e051765e
source_tree:     7e5cc48f9cf8fe65c5a4b83fd648341a5eed61cf
predecessor:     libcrypto 2ec587d7 / libssl adc238f3 (source d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac)
reproduction:    IDENTICAL — both DSOs byte-identical from two separate build roots
verdict:         FROZEN. Evidence for 2ec587d7 is retained for its own identity; nothing here
                 authorises a release or a SAFE_COMPATIBLE claim.
date:            2026-12-01
```

This receipt was produced by the repository's canonical candidate build
(`forensics/tools/frc_canonical_build.sh`), which emits its machine receipt
(`CANDIDATE-8f61f271.json`) from the bytes it just wrote. The applicability
analysis and the bounded re-measurements below are this unit's additions.

---

## 1. Source identity and the five changes it carries

The frozen pair was built from `d6b0c395`. `HEAD` is 51 commits later; every
`src/` change since the pair is exactly the five reported changes, and nothing
else:

```
$ git diff --stat d6b0c395..HEAD -- src/
 src/context/mod.rs        | 272 +++++++++++++++++--
 src/ec/backend.rs         |   2 +-
 src/ec/ecdsa_ossl.rs      | 111 ++++----
 src/ec/key.rs             |  16 +-
 src/ec/lib.rs             |  14 +-
 src/ec/mult.rs            |   2 +-
 src/ec/p256/fixed_base.rs | 663 +++++++++++++++++++---------------------------
 src/ec/smpl.rs            |  27 ++
 src/runtime/dso_shared.rs | 220 ++++++++++++++-
 src/runtime/mem.rs        |  46 ++++
 src/ssl/ssl_err_legacy.rs |   6 +-
 src/ssl/ssl_init.rs       |  31 ++-
 src/ssl/ssl_lib.rs        |   8 +-
 src/x509/v3_asid.rs       |  63 ++++-
 14 files changed, 982 insertions(+), 499 deletions(-)
```

| change | commit(s) | files |
|---|---|---|
| shared allocator table | `df7c6387e` | `src/runtime/dso_shared.rs`, `src/runtime/mem.rs`, `src/ssl/ssl_err_legacy.rs` |
| shared init / `stopped` state | `df7c6387e` | `src/ssl/ssl_init.rs`, `src/ssl/ssl_lib.rs` |
| shared default lib ctx (DRBG + provider registry) | `bf41336d6`, `a9010ac71` | `src/context/mod.rs`, `src/runtime/dso_shared.rs` |
| `x509::v3_asid` `unwrap_unchecked` removal | `aa9498acb` | `src/x509/v3_asid.rs` |
| EC comb unsafe reduction | `621495b5a` | `src/ec/p256/fixed_base.rs`, `src/ec/ecdsa_ossl.rs`, … |

**Working tree.** No tracked file was modified (`git status --porcelain` shows
only two untracked `artifacts/install-*` directories that predate this unit and
are not build inputs). The machine receipt records `source.clean = false` solely
because of those untracked directories; the *tracked* tree built is exactly
`7e5cc48f` at `f9c722d39`.

## 2. Build and reproduction

Entry point: `forensics/tools/frc_canonical_build.sh` (release profile,
`debug = 2`, `debug = 2`/remapped `--remap-path-prefix`, `cc -ffile-prefix-map`,
deterministic `ar "${op}D"`, `SOURCE_DATE_EPOCH=1609459200`, `--offline`), run
inside `docker/openssl-rs-court.sh` with `CARGO_BUILD_JOBS=4`.

```
build A: frc_canonical_build.sh freeze-a /work/court/freeze-f9c7/build-a  /work/court/freeze-f9c7/target-a
build B: frc_canonical_build.sh freeze-b /work/court/freeze-f9c7/build-b  /work/court/freeze-f9c7/target-b \
           --reproduce-of CANDIDATE-8f61f271.json --reproduce-out evidence/candidate
```

`cargo build --release --lib` wall time: **29.18 s (A)**, **28.67 s (B)**.

Second-build verdict (computed by the build, not transcribed):
**libcrypto `IDENTICAL` (10 checks, 0 mismatches); libssl `IDENTICAL`
(5 checks, 0 mismatches); pair `IDENTICAL`.** Both stripped DSOs are
byte-identical across the two roots:

| artefact | sha256 | size | build-id | SONAME |
|---|---|---|---|---|
| libcrypto stripped | `8f61f271…a89f` | 12,642,768 | `bf7e87b45867af30ce151515e88cd6b005005892` | `libcrypto.so.3` |
| libssl stripped | `2829b9f4…a3d1` | 12,351,744 | `96492a805fad986f417c548655706d3d485b2504` | `libssl.so.3` |

**Exported symbols vs the authority.** `readelf --dyn-syms`, GLOBAL & defined:

| | new | authority `openssl-3.6.4-production` |
|---|---|---|
| libcrypto (total / `STT_FUNC`) | 5906 / 5896 | 5906 / 5896 |
| libssl (total / `STT_FUNC`) | **608** / 603 | **608** / 603 |

The mission's reference `608` is the authority libssl GLOBAL-defined count; the
new libssl matches it exactly, and libcrypto matches at 5906.

**Input manifest.** 923 inputs in three families (source 923, cargo-index 31,
packaging 17); `manifest_root`
`7a1475234834c16ac3c6d4147006d2843a6af6b9962bc02022c82dfdb1acde2e`.

**Toolchain.** rustc 1.98.1 (`48a229cea`, 2026-09-01); cargo 1.98.1
(`797e8a9bc`, 2026-08-05); cc `Debian 12.2.0-14+deb12u1` 12.2.0; GNU ld 2.40.

## 3. Resource evidence (four quantities, not one)

A fresh court `openssl-rs-freeze-f9c7` was created for this unit so
`memory.peak` is attributable.

| quantity | value |
|---|---|
| **cap** | 4,294,967,296 B (4 GiB cgroup `memory.max`, swap pinned equal, `RLIMIT_DATA` 4 GiB) |
| **observed peak** (sampled `memory.current`, 0.5 s) | build A **3,437,854,720 B (3.20 GiB)**; build B **4,250,390,528 B (3.96 GiB)** |
| **cgroup `memory.peak`** | **4,294,967,296 B (the cap)** — a monotonic lifetime high-water set by the FAST `cargo test --lib` build, *not* attributable to the release build alone (the cgroup counter is read-only in the court; `peak_attributable=no`) |
| **`memory.events` `oom` / `oom_kill`** | **0 / 0** at every snapshot |
| **host reserve** | `available` 13 GiB before → 12 GiB after; ≈8–9 GiB above the cap |

The FAST test build reached the cap (`max` reclaimed 84 times) with no OOM; the
release builds sampled 3.20 and 3.96 GiB. No OOM kill occurred in any command.
The build's own logs (`*.peak`, `*.toolchain`, `*.dso`, `*.stripped`, `*.git`,
`*.build-config.json`) are preserved under
`evidence/candidate/8f61f271/build-logs/`.

## 4. Install prefix

`artifacts/install-8f61f271-2829b9f4/` — a consumer-shaped prefix mirroring
`install-2ec587d7-adc238f3`: `include/` (142 tracked OpenSSL 3.6.4 headers +
`PROVENANCE-NOTICE.h`), the two stripped DSOs with `libcrypto.so` / `libssl.so`
symlinks, `lib/pkgconfig/{libcrypto,libssl,openssl}.pc` (prefix
`/work/artifacts/install-8f61f271-2829b9f4`), `README.md`, and
`INSTALL-IDENTITY.json`. **Size 27 MB, 150 regular files + 2 symlinks; the
prefix manifest covers 151 entries (all but `INSTALL-IDENTITY.json`), the same
manifest count as the predecessor.** It is untracked; it should
be tracked exactly as the predecessor prefix is (it is the consumer bind point
for the new identity), but this unit does not commit.

`INSTALL-IDENTITY.json` carries the source commit/tree, both DSO sha256 +
build-id + SONAME, header count, pkg-config, exports, toolchain, input-family /
manifest identity, reproduction verdict and the resource evidence. Its
`manifest.root` is computed with a stated method
(`sha256` over sorted `path\0sha256\n` lines, regular files by content and
symlinks by target, excluding `INSTALL-IDENTITY.json`; identical to
`forensics/tools/build_identity.py:_root`). No `tree_root` comparable to the
predecessor is asserted, because the predecessor's `tree_root` has no recorded
derivation.

## 5. Applicability — which measurements must be repeated

The frozen pair keeps its evidence for its **own** identity (§22); the question
here is which measurements must be repeated to support the **new** identity.
Because the entire `src/` delta is the five change families, the mapping is
exact.

Change × population (does this change touch a mechanism the population
measures?):

| change | ctgrind | KEYCLASS | alloc-failure | relational traces |
|---|---|---|---|---|
| `df7c6387e` allocator table + init | — | — | **decides** | touches (call targets) |
| `a9010ac71`/`bf41336d6` lib ctx (DRBG/provider) | — | — | touches (DRBG allocs) | — |
| `621495b5a` EC comb | **decides** | **decides** | — | **decides** |
| `aa9498acb` v3_asid | — | — | — | — |

Population verdicts:

| population | verdict | deciding source change, with argument |
|---|---|---|
| ctgrind secret-taint (`d`, `kinv`, `kinv+d`, `sign_full`) | **MUST_RE-RUN** | `621495b5a` rewrote the P-256 fixed-base comb (`src/ec/p256/fixed_base.rs`, 663 lines) and `ecdsa_ossl.rs`, i.e. the `k·G` computation the tainted nonce/key populations execute; generated code and control flow changed. The allocator/libctx/v3_asid changes do not move secret taint through the arithmetic. |
| ctgrind digest sub-population | **STILL_APPLICABLE at mechanism level** | no `src/hash*` file is in the delta, so the digest-taint mechanism is unchanged; its conclusion is retained for the old identity and only needs rebinding. (The case as a whole is still re-executed because it is one binary and contains the changed sign populations.) |
| KEYCLASS timing (limb2 / len / same-key) | **MUST_RE-RUN** | `621495b5a` changes the comb's machine-code lowering; KEYCLASS's premise of identical instruction counts is exactly what the rewrite can change. |
| allocation-failure differential (`allocation_serialization`) | **MUST_RE-RUN** | `df7c6387e` changed the allocator seam itself (`src/runtime/dso_shared.rs`, `src/runtime/mem.rs`); the seam count/serialisation the campaign instruments is the thing that changed. |
| instruction / branch-arc / effective-address traces (`relational_address`) | **MUST_RE-RUN** | `621495b5a` changes instruction addresses and branch arcs in the sign path, and `df7c6387e` changes call targets on the allocation path. |
| libssl embedded-copy probe (allocator / init / DRBG / provider sharing) | **MUST_RE-RUN (expected outcome changes)** | `df7c6387e` (allocator table + init state) and `a9010ac71`/`bf41336d6` (shared lib ctx / DRBG / provider store) target exactly the duplicated state the probe measures; the probe should move from "duplicated/defect" to "shared". |
| X.509 verify-callback / `v3_asid` path | **MUST_RE-RUN (separate gate)** | `aa9498acb` removed the `unwrap_unchecked` on `verify_cb` in `validation_err`; its gate is `evidence/frc5/tools/run_verify_cb_asid_probe.sh`, **NOT_RUN** here (outside the four mandatory populations). |
| authority-side reference values (`611e511d`) | **STILL_APPLICABLE** | the authority source and binary did not change, so authority-side baselines remain valid for every comparison. |

No population is `NOT_APPLICABLE`: the delta touches at least one mechanism of
each mandatory population, and §22 additionally requires identity rebinding even
where a mechanism is unchanged.

## 6. Re-measurements run in this unit (cheapest feasible)

Both use the committed scripts; outputs are under
`evidence/candidate/8f61f271/remeasure/`.

**6.1 libssl copy probe** —
`evidence/safe-compatible/tools/run_libssl_copy_probe.sh both` with
`CAND=artifacts/install-8f61f271-2829b9f4` (minimal court). Captured:
`remeasure/libssl-copy-probe-both.txt`. Result (candidate / authority):

| observable | candidate `8f61f271` | authority `611e511d` | predecessor `2ec587d7` (recorded) |
|---|---|---|---|
| `CRYPTO_set_mem_functions` reaches libssl (`ss`l_new / ctx_new) | installed=1, ssl_new=4, ctx_new=56 | installed=1, ssl_new=16, ctx_new=332 | installed=1, ssl_new=0, ctx_new=48 |
| X509 frees crossing allocators (`foreign_total`) | **0** | 0 | **36/36 cross** |
| `init_ssl` after `OPENSSL_cleanup` | **0** | 0 | **1** |
| `SSL_CTX_new` after cleanup | **(nil)** | (nil) | **succeeds** |
| handshake advances libcrypto's DRBG primary (`RANDSHARE[ssl] delta`) | **4** (`rc=-1`) | 6 (`rc=-1`) | 0 |

The duplicated-state defect the predecessor exhibited (cross-allocator frees,
`init_ssl` returning 1 after cleanup, DRBG not shared) is **no longer
reproduced**; the candidate now matches the authority on the shared allocator,
init and DRBG axes. Allocations routed through the OpenSSL seam remain far
below the authority (4/56 vs 16/332) because most interiors are Rust-owned —
this is the known implementation divergence, not a state-sharing defect.
`providershare` / `providerfallback` are **NOT_RUN**: the consumer prefix has no
`lib/ossl-modules/` (it cannot load a provider module), gate: a full install
tree with `ossl-modules/legacy.so`.

**6.2 allocation-failure differential** (bounded) —
`remeasure/alloc_diff_driver.py` reuses the committed harness/driver functions
in `evidence/frc3/alloc-failure/scripts/sweep.py`. Scope: `install` mode, ops
`sign` and `sign_buf`, one process per injected index `1..N+1`. Captured:
`remeasure/alloc-failure/summary.json` + `raw/{A,D}/*.jsonl`. Result:

| op | authority N | candidate N | candidate abnormal terminations | A-vs-D divergence on common indices |
|---|---|---|---|---|
| `sign` | 29 | 5 | **none** (all `ok`) | 5 of 6 — all `err_count` 2→3 |
| `sign_buf` | 36 | 5 | **none** (all `ok`) | 5 of 6 — all `err_count` 2→3 |

The candidate fails cleanly at every injected seam index and never aborts. The
only candidate-vs-authority divergence on the six common indices is the number
of errors pushed (candidate 3, authority 2); the return value, `siglen`,
`buf_changed` and the null-flags agree. The positive in-process live-block delta
on failing indices matches the predecessor run's pattern and is **not** a leak
verdict.

**NOT_RUN / retained gates:**
- valgrind `--leak-check=full` deltas: **NOT_RUN** — the minimal court image has
  no valgrind. Gate: the timing-tools image (`openssl-rs-court-tools:1`), as the
  predecessor run used.
- The full four-op / preload / stress sweep: **NOT_RUN** — only `sign` and
  `sign_buf`, install mode, were run here. Gate: same script, remaining ops.
- ctgrind, KEYCLASS, relational traces: **NOT_RUN** (see §5; `MUST_RE-RUN`).
- `v3_asid` verify-callback probe: **NOT_RUN**.

## 7. Obligations

- **Discharged (this unit):** the new candidate is frozen and reproduced
  (both DSOs byte-identical, 10/10 + 5/5 checks); the install prefix is bound to
  it with a machine-verified identity; the libssl copy probe and a bounded
  allocation-failure differential were re-executed against the new bytes.
- **Retained:** every population verdict marked `MUST_RE-RUN` in §5 (ctgrind,
  KEYCLASS, relational traces, full allocation sweep, v3_asid probe); valgrind
  leak-check; provider-sharing cases; all FRC-1/2/4/5/6 safety statuses are
  unchanged (0 of 99 discharged) and are **not** affected by this freeze.
- **Newly introduced:** none. This unit adds no `unsafe` code, no source change,
  and no new detector.
- **Hidden obligations: 0.** The only caveat is the `memory.peak` attribution
  (§3), stated rather than hidden.

## 8. Status (explicit)

This is a **new candidate**, not a promotion. The predecessor pair
`2ec587d7`/`adc238f3` keeps its evidence for its own identity; `0.0.54` remains
a development snapshot; and **nothing here authorises a release or a
`SAFE_COMPATIBLE` claim.** FRC-5 remains 0/99 discharged and FRC-6 is unchanged.

## 9. Uncommitted paths (for the orchestrator)

New (untracked): `artifacts/install-8f61f271-2829b9f4/`,
`evidence/candidate/8f61f271/`. Pre-existing (untracked, not this unit's):
`artifacts/install-3ddeb977cdf80d62-64f3447a0a303a41/`,
`artifacts/install-64e8a439-99d2b637/`. Modified (tracked):
`docs/CHECKPOINT.json`. Scratch under gitignored `court/freeze-f9c7/` and the
root-owned `/court` inside the disposable court.

## 10. Next measurement

Re-run the **ctgrind secret-taint population** against this candidate (it is the
highest-value `MUST_RE-RUN`: the EC comb rewrote the sign path the taint
populations execute), followed by the KEYCLASS and relational-trace re-runs; and
run the valgrind leak-check arm of the allocation differential in the
timing-tools court. None of these is a promotion gate by itself.
