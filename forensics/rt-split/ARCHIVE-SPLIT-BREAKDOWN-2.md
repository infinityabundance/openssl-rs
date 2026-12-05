# Archive-split breakdown, second measurement (RT-SPLIT number)

**Status: measurement only. RT-ALLOC ledger status is unchanged (`BLOCKED`).**
This is a re-run of `ARCHIVE-SPLIT-BREAKDOWN.md`'s scratch experiment against a
later candidate, to see what the `ssl`-artifact gate reports after `ssl->asn1`
and `ssl->evp` were driven to zero and the 131 `crypto_abi` binding coercions
were gated. It promotes nothing and claims no §7 state.

> **CORRECTION (2026-12-05): the run below is a recorded measurement error.**
> It gated modules that must compile into *both* artifacts, so it counted their
> legitimate references as residual work. The valid run is
> [§ Corrected run](#corrected-run-2026-12-05-gate-only-crypto-only-modules);
> the 1,168 figure below must not be cited as a residual.

- Candidate: `HEAD 1eb9add172af1dbc0c18b286a9fc2dffff07e27b`
  ("rt-split: gate the binding coercions so declarations stop pulling definitions").
- Scratch copy: `court/rt-split-scratch-2/` (gitignored, container-visible),
  produced by `git archive HEAD | tar -x`, with `forensics/` symlinked
  read-only so `build.rs`'s `include_str!` authority inputs resolve. Deleted
  after the run. No tracked source file was modified.
- Gate: `#[cfg(not(ossl_rs_artifact_ssl))]` added to the **77 crypto modules**
  in `src/lib.rs` (every `mod` declaration except `apps`, `ssl`, `status`,
  `test_support`; `apps`/`ssl` keep their existing
  `#[cfg(not(ossl_rs_artifact_crypto))]`), and to `runtime::err` in
  `runtime/mod.rs` (`err_state` already carried the gate). Same shape as the
  1,197 baseline.
- Command, inside `sh docker/openssl-rs-court.sh exec`:
  `env PATH=/usr/local/cargo/bin:... CARGO_BUILD_JOBS=4
  RUSTFLAGS="--cfg ossl_rs_artifact_ssl" cargo check --lib --manifest-path
  court/rt-split-scratch-2/Cargo.toml 2> court/split2-check.err`.

## Result

| quantity | baseline (1,197 run) | this run | delta |
|---|---|---|---|
| total errors | 1,197 | **1,168** | **−29** |
| `E0433` cannot-find-in-crate | 1,080 | **987** | −93 |
| `E0432` unresolved import | 60 | **181** | +121 |
| `E0425` cannot-find-value/const | 57 | **0** | −57 |
| `src/ssl` sites | 582 (35 files) | **553** (35 files) | −29 |
| `src/apps` sites | 615 (42 files) | **615** (42 files) | 0 |

No other error code occurs; the rustc cap (`aborting`/`too many errors`) is
absent. The first error is `E0433: cannot find \`asn1\` in \`crate\`` (an `apps`
site). Distinct module-level unresolved items: **37** (30 `E0433` + 17
`E0432`, with overlap).

## Top 20 distinct unresolved items (all codes, reference sites)

| # | sites | item | code split |
|---|---|---|---|
| 1 | 406 | `crate::runtime` | E0433 402 / E0432 4 |
| 2 | 146 | `crate::crypto_abi` | E0433 63 / E0432 83 |
| 3 | 143 | `crate::x509` | E0433 |
| 4 | 139 | `crate::evp` | E0433 |
| 5 | 56 | `crate::evp_leaf` | E0433 38 / E0432 18 |
| 6 | 38 | `crate::pem` | E0433 |
| 7 | 33 | `crate::asn1` | E0433 |
| 8 | 20 | `crate::engine` | E0433 |
| 9 | 19 | `crate::bn` | E0433 |
| 10 | 19 | `crate::ffi` | E0432 |
| 11 | 18 | `crate::err_shim` | E0433 2 / E0432 16 |
| 12 | 15 | `crate::packet` | E0433 10 / E0432 5 |
| 13 | 13 | `crate::params` | E0433 8 / E0432 5 |
| 14 | 12 | `crate::err_reasons` | E0433 5 / E0432 7 |
| 15 | 10 | `crate::rand` | E0433 |
| 16 | 8 | `crate::rsa` | E0433 7 / E0432 1 |
| 17 | 7 | `crate::ec` | E0433 |
| 18 | 7 | `crate::mac` | E0433 |
| 19 | 6 | `crate::pkcs7` | E0433 |
| 20 | 5 | `crate::cms` | E0433 |

The top 10 items carry **1,019 / 1,168** sites (~87%). `E0432` is dominated by
whole-module imports of the shared boundary: `crypto_abi` 83, `ffi` 19,
`evp_leaf` 18, `err_shim` 16, `err_reasons` 7, `encoder_*` 5 each, `params`/
`packet` 5 each.

## What changed in shape

- **`ssl -> evp` is 0 and `ssl -> asn1` is 0.** All 139 `crate::evp` and all
  33 `crate::asn1` sites are in `src/apps`; neither appears in `src/ssl`.
- **The 57 `E0425` constant misses are gone** (`ASN1_TFLG_*`, `V_ASN1_*`,
  `ASN1_ITYPE_SEQUENCE`, `ASN1_STRING_FLAG_EMBED`): those symbol errors are now
  carried as import/visibility failures, not bare value misses.
- **The residual moved to the shared ABI/leaf boundary.** `crypto_abi` grew from
  ~12 sites to 146, and `evp_leaf` (56), `ffi` (19), `err_shim` (18),
  `err_reasons` (12), `context` (3), `asn1_leaf` (2), `asn1_flags` (1) are now
  visible. Together these **8 both-artifact leaf modules carry 257 sites, all
  ssl-side** — the binding changes relocated `ssl`'s crypto names from the
  implementation modules (`evp`/`asn1`) onto the declaration modules.
- **`apps` is unchanged at 615** and still names the implementation modules
  (`evp` 139, `asn1` 33, `pem` 27, `x509` 69, `runtime` 276). It is a separate
  CLI consumer, not the `libssl` DSO.
- Count barely moved (−29) while shape moved a lot: ~150 `ssl -> evp` and ~10
  `ssl -> asn1` sites were replaced by ~257 references to the shared leaf
  modules, netting −29 on `src/ssl`.

## Concentration

The remaining errors are **concentrated, not spread**: 37 distinct module-level
unresolved items, with 10 families covering ~87%. On the ssl side the residual
is dominated by the eight shared/both-artifact leaf modules (257) plus
`runtime` 130, `x509` 74, `pem` 11, `bn` 11, `rand` 9, `params` 8, `engine` 5,
`packet` 15. If those eight leaf/boundary modules are treated as declarations
the SSL artifact imports rather than crypto it compiles (as their header
comments say: `crypto_abi`, `context`, `err_shim`, `err_reasons`, `evp_leaf`,
`asn1_leaf`, `asn1_flags`, `ffi`), the ssl-side residual is **296**, and the
whole-gate residual is **911** — but that is an interpretation of the split
boundary, not this experiment's raw count.

## Honest caveats

- 1,168 is a resolution-stage lower bound. `E0433` names only the first missing
  path segment (`crate::<module>`), so leaf-symbol counts are not observable at
  this stage; grouped imports hide leaves. Stubbing modules to continue
  type-checking would add `E0412/E0609/E0616/E0308`.
- `src/apps` (615) is a consumer CLI; its sites should not be read as `libssl`
  difficulty.
- Whether `runtime`/`crypto_abi`/`context` become a shared crate or opaque
  `extern` remains the first design decision, unchanged by this measurement.

## Memory / OOM record (§6.1, §24)

- Host `free -g` before: total 45, **available 22 GiB**; top RSS `zed-editor`
  5.94 G, `node-MainThread` 3.08 G.
- `cap = min(4g, 22 − 8) = 4g`; §24.4 floor 2g met; one heavy command at a time.
- Court `openssl-rs-court`: `memory.max 4294967296`, `memory.current
  378400768` before the check; after the check `memory.events: oom=0
  oom_kill=0`, `docker OOMKilled: false`. `RLIMIT_DATA` 4 GiB.
- The check is a resolution failure, far below the cap; no OOM occurred.

## Cleanup

Scratch `court/rt-split-scratch-2/` (and the gate/parse helpers under
`court/`) removed after the run. No crate source, `Cargo.toml`, `Cargo.lock`,
build script or exported symbol was changed; `git status` shows no new changes
to tracked source.

---

## Corrected run (2026-12-05): gate only crypto-only modules

Run 1 (above) added `#[cfg(not(ossl_rs_artifact_ssl))]` to **every** crypto
module except `apps`, `ssl`, `status` and `test_support`. That set wrongly
included modules that must compile into **both** artifacts — `crypto_abi`,
`evp_leaf`, `asn1_leaf`, `asn1_flags`, `err_shim`, `err_reasons` — whose own
legitimate references were then reported as unresolved. That is the campaign's
"rename, in reverse": instead of making a crypto module pose as shared, it made
a shared module pose as crypto-only, and the gate's count rose by the references
it suppressed. The 146 `crypto_abi`, 56 `evp_leaf`, 18 `err_shim`, 12
`err_reasons`, 2 `asn1_leaf` and 1 `asn1_flags` sites (235 total) were an
artefact of that defect, not residual work.

### Corrected gate

Candidate unchanged: `1eb9add17`. Scratch `court/rt-split-scratch-3/`
(`git archive HEAD | tar -x`, `forensics/` symlinked so `build.rs` resolves).
`#[cfg(not(ossl_rs_artifact_ssl))]` added to the **71 crypto-only modules**:
`aes aria asn1 asn1_dsa blowfish bn camellia cast chacha cipher_tables cms cmp
compat context crypto_async crmf ess ct der_writer des dh digest dsa dso ec
engine evp ffc ffi hpke http idea mac ml_kem ml_dsa modes params ocsp
param_build_set packet decoder_lib decoder_meth decoder_pkey encoder_lib
encoder_meth encoder_pkey passphrase pem pkcs12 pkcs7 property provider
punycode quic_vlint rand rc2 rc4 rsa runtime seed selftest slh_dsa sm4 sm2 srp
store ts txt_db legacy_sm3 x509 ui`.

Left compiling into both artifacts: `crypto_abi`, `evp_leaf`, `asn1_leaf`,
`asn1_flags`, `err_shim`, `err_reasons`. `ffi` **was gated**: it is stateful
(`static PANICS_CAUGHT: AtomicUsize` in `src/ffi/mod.rs`), so it is not a
stateless shared declaration. `context` **was gated**: despite the `lib.rs`
comment calling it declaration-only, `src/context/` is the stateful
`OSSL_LIB_CTX` implementation (`static CORE_BIO_METHOD`, per-thread default),
i.e. crypto-only.

Command, inside `sh docker/openssl-rs-court.sh exec`:
`env PATH=/usr/local/cargo/bin:... CARGO_BUILD_JOBS=4
RUSTFLAGS="--cfg ossl_rs_artifact_ssl" cargo check --lib --manifest-path
court/rt-split-scratch-3/Cargo.toml 2> court/split3-check.err`.

### Corrected result

| quantity | Run 1 (invalid) | corrected | 
|---|---|---|
| total errors | 1,168 | **963** |
| `E0433` cannot-find-in-crate | 987 | **909** |
| `E0432` unresolved import | 181 | **54** |
| `src/ssl` sites | 553 (35 files) | **318 (33 files)** |
| `src/apps` sites | 615 (42 files) | **615 (42 files)** |
| shared-module-internal sites | 0 (they were gated) | **30 (2 files)** |
| distinct items | 37 | **31** |

No `aborting due to` / `too many errors` cap. The first error is `E0433`
`crate::runtime`, in `src/apps`.

### Top 15 distinct unresolved items (all codes)

| # | sites | item | code split |
|---|---|---|---|
| 1 | 428 | `crate::runtime` | E0433 424 / E0432 4 |
| 2 | 145 | `crate::x509` | E0433 |
| 3 | 144 | `crate::evp` | E0433 |
| 4 | 38 | `crate::pem` | E0433 |
| 5 | 33 | `crate::asn1` | E0433 |
| 6 | 20 | `crate::bn` | E0433 |
| 7 | 20 | `crate::engine` | E0433 |
| 8 | 19 | `crate::ffi` | E0432 (stateful, gated) |
| 9 | 15 | `crate::packet` | E0433 10 / E0432 5 |
| 10 | 13 | `crate::params` | E0433 8 / E0432 5 |
| 11 | 10 | `crate::rand` | E0433 |
| 12 | 8 | `crate::rsa` | E0433 7 / E0432 1 |
| 13 | 7 | `crate::ec` | E0433 |
| 14 | 7 | `crate::mac` | E0433 |
| 15 | 6 | `crate::pkcs7` | E0433 |

The top 15 carry 913 / 963 (~95%).

### Shared-module errors are gone

References to the six shared modules are **zero**: `crate::crypto_abi` 0,
`crate::evp_leaf` 0, `crate::err_shim` 0, `crate::err_reasons` 0,
`crate::asn1_leaf` 0, `crate::asn1_flags` 0. The 19 `crate::ffi` sites remain
by design (it was gated as stateful). The 30 `other` sites are **new and
genuine**: they are *inside* the now-compiled shared modules, which name
crypto-only types in their signatures — `crypto_abi` references `crate::runtime`
21, `crate::evp` 5, `crate::x509` 2; `evp_leaf` references `crate::bn` 1,
`crate::runtime` 1. That is exactly the shared-boundary work the split still
needs, and Run 1 hid it by gating the modules instead of measuring them.

### Corrected residual

- Raw whole-check count: **963**.
- **libssl-artifact residual (what the split still needs): 348** = `src/ssl`
  318 + shared-internal 30.
- `src/apps` 615 is the separate CLI consumer, not the `libssl` DSO.

Reconciliation: 1,168 − 235 (shared references no longer gated) + 30
(shared-internal, now visible) = 963; `src/ssl` 553 − 235 = 318; `src/apps`
615 unchanged.

### Memory / OOM record (§6.1, §24)

- Host `free -g` before: total 45, **available 21 GiB**; top RSS `zed-editor`
  6.11 G, `node-MainThread` 3.45 G. IO pressure `some avg10=0.06`.
- `cap = min(4g, 21 − 8) = 4g`; §24.4 floor 2g met. Court pinned
  `OPENSSL_RS_COURT_MEM=4g MEMSWAP=4g`; container `memory.max 4294967296`.
- After the check: `memory.events: oom=0 oom_kill=0` (container lifetime
  `memory.peak=4294967296`, `current=662 MB`; the peak is the container's
  high-water mark, not this resolution-stage run, and no OOM occurred).

### Cleanup

Scratch `court/rt-split-scratch-3/`, its target dir, the gate/parse helpers and
the stderr log under `court/` were removed. No tracked file was modified; `git
status` shows only the pre-existing tracked modifications and this untracked
document.

---

## Runtime-type repair (2026-12-05): declaration types moved to leaves

The 21 `crypto_abi` errors that the corrected run attributed to
`crate::runtime::*` in declaration positions are resolved. The repaired
candidate is the working tree at `f4c82d7be` plus this batch (uncommitted):
`src/crypto_abi.rs`, `src/lib.rs`, new `src/init_leaf.rs`, and
`src/runtime/conf/init_settings.rs`.

What changed:

- `crate::runtime::bio::Bio`, `crate::runtime::bio::BioMethod` and
  `crate::runtime::ex_data::CryptoExData` were *already* `pub use` re-exports of
  `crate::evp_leaf` types. The declarations and their unconditional `const _`
  mirrors now name `crate::evp_leaf::{Bio,BioMethod,CryptoExData}` directly, so
  the SSL artifact no longer needs the `runtime` tree to name them. No statics
  moved.
- `OpenSslInitSettings` was a plain `#[repr(C)]` struct (three pointer/scalar
  fields, no statics/thread-locals) in `runtime::conf::init_settings`. It moved
  to a new stateless leaf, `src/init_leaf.rs`, re-exported from
  `runtime::conf::init_settings`, so the `runtime::conf::init_settings` and
  `runtime::init` paths still resolve. Moving the definition changes no field
  order, size (24) or offset.
- The gated (`#[cfg(not(ossl_rs_artifact_ssl))]`) definition coercions are
  unchanged in substance; their signatures now spell the same leaf type.
- `d2i_PrivateKey_ex` used `crate::evp::pkey::EvpPkey` in its declaration and
  crate-internal mirror; it now names `crate::evp_leaf::EvpPkey` (the same type).

Gate unchanged: the 71 crypto-only modules gated; `crypto_abi`, `evp_leaf`,
`asn1_leaf`, `asn1_flags`, `err_shim`, `err_reasons` kept, and the new
`init_leaf` kept. Scratch `court/rt-split-scratch-4/`.

| quantity | corrected run | runtime-type repair |
|---|---|---|
| total errors | 963 | **938** |
| `E0433` | 909 | **884** |
| `E0432` | 54 | **54** |
| `src/ssl` sites | 318 | **318** |
| `src/apps` sites | 615 | **615** |
| shared-module-internal | 30 (2 files) | **5 (2 files)** |

`src/ssl` and `src/apps` are unchanged because the batch touches only the
shared boundary. The 25 removed sites are the 21 `crate::runtime` type
references in `crypto_abi` plus 4 `crate::evp::pkey::EvpPkey` references in the
`d2i_PrivateKey_ex` declaration/mirror.

The five remaining shared-internal errors are **not** runtime types:

- `src/crypto_abi.rs` 3: `crate::x509` 2 (the `X509_NAME_print_ex` declaration
  and its mirror, whose `X509Name` has no leaf — it transitively names
  `BufMem`/`Asn1Object`, which are not leaf types) and `crate::evp` 1 (the
  ungated `pub(crate) use crate::evp::pkey::evp_pkey_keygen`, a function
  re-export, not a type).
- `src/evp_leaf.rs` 2: `crate::bn` 1 and `crate::runtime` 1 (pre-existing, not
  reached by this batch).

**`crypto_abi`'s runtime-type errors are gone (21/21).** Its three remaining
errors are outside the runtime-type conversion: two are the X.509 name type
(no leaf exists) and one is a function re-export. `evp_leaf`'s two are likewise
outside this batch.

### Memory / OOM record (§6.1, §24)

- Host `free -g` before: total 45, **available 22 GiB**; top RSS `zed-editor`
  4.82 G, `node-MainThread` 3.30 G.
- `cap = min(4g, 22 − 8) = 4g`; floor met; one heavy command at a time.
- The check is a resolution failure; no OOM.

### Cleanup

Scratch `court/rt-split-scratch-4/`, its `target/`, `court/gate_split.py`,
`court/parse_split.py` and `court/split4-check.err` removed after the run.
