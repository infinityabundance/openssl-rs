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

---

## Fresh residual and RAND-ABI batch (2026-12-06, HEAD `20112b9db`)

A fresh datapoint on the current `staging` HEAD, and one coherent batch that
removes the `ssl -> rand` implementation-module edge. **A gated-compile error
count is a source-coupling metric, not evidence of a working split artifact.**
It measures how much of the SSL tree still names an implementation module that
the SSL-artifact build gates out; it says nothing about link, load or runtime
behaviour of a two-DSO product, which this document does not claim.

### Gate used

Scratch `court/rt-split-scratch-a/` (`git archive HEAD | tar -x`, `forensics/`
symlinked so `build.rs` resolves). `#[cfg(not(ossl_rs_artifact_ssl))]` was added
to the **71 crypto-only modules** of the corrected list above; the six
shared-boundary modules (`crypto_abi`, `evp_leaf`, `asn1_leaf`, `asn1_flags`,
`err_shim`, `err_reasons`) were **not** gated, and the helper refuses if any of
them appears in the list. Command, inside the court:

```
env PATH=/usr/local/cargo/bin:... CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 \
  RUSTFLAGS="--cfg ossl_rs_artifact_ssl" \
  cargo check --lib --manifest-path court/rt-split-scratch-a/Cargo.toml --message-format=short
```

### Before (HEAD `20112b9db`)

- Raw whole-check count: **819** (no `aborting due to` / `too many errors` cap).
- By code: `E0433` 765, `E0432` 54. No other codes.
- By area: `src/apps` 615, `src/ssl` 180, shared-internal 24
  (`crypto_abi` 17 = 16 `crate::rsa` + 1 `crate::evp`; `x509_leaf` 5
  `crate::runtime`; `evp_leaf` 2 = `crate::bn` 1 + `crate::runtime` 1).
- **libssl-artifact residual = 180 + 24 = 204**, down from the 348 recorded on
  `1eb9add17` (318 + 30).
- Top files: `src/apps/ecparam.rs` 36, `src/apps/rsa.rs` 33,
  `src/ssl/statem/statem_srvr.rs` 32, `src/apps/pkcs8.rs` 31,
  `src/apps/crl.rs` 31, `src/apps/pkey.rs` 29, `src/apps/smime.rs` 27,
  `src/apps/asn1parse.rs` 25, `src/ssl/ssl_lib.rs` 24, `src/apps/storeutl.rs` 24.

### Cluster fixed: exported RAND ABI

Within the libssl residual the largest single-kind missing-symbol cluster was
the exported RAND entry points: the SSL tree named `crate::rand::rand_lib::RAND_bytes`
(8 sites) and `crate::rand::rand_lib::RAND_priv_bytes_ex` (1 site). Following the
established SRP/EVP pattern, both are now **declared at the crypto ABI boundary**
in `src/crypto_abi.rs` (`unsafe extern "C"` declarations with `# Safety`, plus
`const _: unsafe extern "C" fn(...) = <definition>` coercions gated out of the
SSL-artifact build), and the nine SSL call sites name the declaration
(`crate::crypto_abi::RAND_bytes` / `RAND_priv_bytes_ex`) instead of the
implementing module.

### After

- Raw whole-check count: **810** (−9).
- By code: `E0433` 756, `E0432` 54 — **no new codes**.
- By area: `src/apps` 615 (unchanged), `src/ssl` **171** (−9), shared-internal
  24 (unchanged).
- **libssl-artifact residual = 171 + 24 = 195** (−9).
- The nine removed sites are exactly `statem_srvr.rs` 4, `statem_clnt.rs` 3,
  `ssl_sess.rs` 1 (`RAND_bytes`) and `tls_srp.rs` 1 (`RAND_priv_bytes_ex`). No
  new error appeared, and `src/apps`'s own 7 `rand` references are untouched
  (the CLI is a separate consumer, not the libssl DSO).

### Next candidate clusters (not attempted here)

- `src/ssl` `crate::runtime` — 101 sites, dominated by Rust helper **types**
  (`mem_coords::SeamFile` 17, `owned_buf::OwnedBuf` 15, `stack::OpenSslStack` 9,
  `bio::Bio` 9, `owned_str::OwnedCStr` 5, …). These are not exported C ABI
  symbols, so they need a shared leaf module, not `crypto_abi` declarations.
- `crate::ffi::guard_ffi` — 19 sites; a stateless Rust helper living in a
  stateful module, so it likewise needs a leaf split, not an ABI declaration.
- `crypto_abi`'s own 17 remaining errors are **definition-side coercions** for
  the legacy RSA/PEM ABI that reference `crate::rsa` without the SSL-artifact
  gate. That is a gating gap in the boundary, not a missing declaration; it
  should be repaired by gating those coercion items, and is recorded here
  because it is a genuine residual, not an artefact of the gating list.

### Gates for this batch (`HEAD 20112b9db` + this change, default build)

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0, 0 errors, 0 warnings.
- `cargo test --lib -- --test-threads=4`: **2829 passed; 0 failed; 56 ignored**
  (floor 2829/0/56 met; no ignored test added).
- `python3 forensics/tools/docs_consistency.py`: see batch receipt.
- `python3 forensics/tools/split_owner_deps.py --check`: see batch receipt.

### Memory / OOM record (§6.1, §24)

- Host `free -g` before the gate: total 45, **available 29 GiB**; cap =
  `min(4g, 29 − 8) = 4g`; floor 2g met; one heavy command at a time.
- `RUSTFLAGS`-only `cargo check` peaked near the container's prior high-water
  marks; no OOM (`exit 101` is the resolution failure, not an abort). Debug-info
  was disabled (`CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_PROFILE_DEV_DEBUG=0`) so the
  4 GiB `RLIMIT_DATA` could not abort a `debug = 2` build.

### Files changed

`src/crypto_abi.rs` (new exported RAND section + coercions),
`src/ssl/statem/statem_srvr.rs`, `src/ssl/statem/statem_clnt.rs`,
`src/ssl/ssl_sess.rs`, `src/ssl/tls_srp.rs` (call sites), and this document.

### Cleanup

Scratch `court/rt-split-scratch-a/`, `court/rt-split-gate.py` and the
`court/rt-split-*.log` / `court/fmt-*.log` / `court/clippy-gate.log` /
`court/test-gate.log` receipts are working artefacts and may be removed; no
tracked source is affected by removing them.

---

## Correction: the 17 `crypto_abi` residual is not an ungated-coercion gap (2026-12-06, HEAD `a07c341ad`)

The "Next candidate clusters" paragraph above (`HEAD 20112b9db`) recorded
`crypto_abi`'s 17 residual errors as **definition-side coercions that reference
`crate::rsa` without the SSL-artifact gate**, and proposed repairing them by
gating those coercion items. A direct audit of the coercion items and a re-run
of the gated measurement do not support that description. The earlier text is
retained above unchanged; this section corrects it.

### Audit of the coercion items (`src/crypto_abi.rs`)

Classification used, stated so it is checkable:

- A coercion is a `const _: <fn-type> = <RHS>;` item (the RHS may wrap onto the
  following lines; the item ends at its `;`).
- **Declaration-side**: `RHS` is a bare item name (the `extern "C"`
  declaration), with no `::` path. These must stay ungated: they prove the
  declaration itself is well formed.
- **Definition-side**: `RHS` is a module path `crate::<module>::<item>`.
- An item is gated iff the line immediately before its `const _:` is
  `#[cfg(not(ossl_rs_artifact_ssl))]`.

At `a07c341ad` there are **606** coercion items: 300 declaration-side and 306
definition-side. **All 306 definition-side coercions are gated** (the only
attribute variant present is `#[cfg(not(ossl_rs_artifact_ssl))]`); **0 are
ungated**. The same classifier on `20112b9db:src/crypto_abi.rs` finds 602
items, 304 definition-side, **0 ungated** — so the 17 were not ungated
definition-side coercions at the commit that recorded the claim either.

### What the 17 residual sites actually are

The gated run (71 crypto-only modules gated, the six shared-boundary modules
ungated, `RUSTFLAGS="--cfg ossl_rs_artifact_ssl"`) reproduces the earlier
figures exactly: **810** errors (`E0433` 756, `E0432` 54), `src/ssl` 171,
`src/apps` 615, shared-internal 24 (`crypto_abi` 17, `x509_leaf` 5,
`evp_leaf` 2) — **libssl-artifact residual = 195**. The 17 `crypto_abi` sites
split as:

- **8 `extern "C"` declaration-signature sites** naming the crypto-only type
  `crate::rsa::Rsa`: `609`, `610` (`d2i_RSAPrivateKey_bio`), `2014`, `2020`
  (`RSA_free`, `RSA_up_ref`), `2065`, `2068` (`d2i_RSAPrivateKey`), `2175`,
  `2178` (`PEM_read_bio_RSAPrivateKey`).
- **8 declaration-side mirror sites** whose checked type names
  `crate::rsa::Rsa`: `1506`/`1507`, `2071`, `2074`, `2097`/`2100`,
  `2300`/`2303`.
- **1 ungated re-export**: `3603`
  `pub(crate) use crate::evp::pkey::evp_pkey_keygen;` — a Rust-ABI helper
  (not a type, and not an exported C symbol) used by `src/ssl`.

None of the 17 is a definition-side coercion. They are a **type dependency**
(`Rsa` is a stateful crypto struct named only as an opaque `RSA *` by the C
ABI) and a **Rust-ABI re-export**. The code comment at `src/crypto_abi.rs`
2004–2008 already records the type case and defers the only sound removal:
relocating `Rsa` to a leaf module. Gating the declaration-side mirrors is not
permitted (they are the declaration-side check), and it would not remove the
reference anyway: the eight `extern "C"` declarations themselves still name
`crate::rsa::Rsa`.

### Disposition

No coercion was gated, because none is wrongly ungated; gating the 17 would
either delete a declaration-side check or move the error into `src/ssl`, not
remove it. Residual is **195 before and 195 after** this audit, with error
codes unchanged. Removing these 17 needs its own batch: a leaf relocation of
`Rsa` (mirroring `evp_leaf`/`x509_leaf`), and either a C-ABI declaration for
`evp_pkey_keygen` or a leaf for its Rust signature. Both are recorded as open,
not discharged.

### Declaration ↔ definition parity coverage in a split build

Gating (where it is correctly applied to definition-side coercions) removes
that compile-time check from the SSL artifact only. The remaining coverage is
not free and is stated here:

- The **crypto artifact** (and the default monolithic build) compiles every
  definition-side coercion, because `#[cfg(not(ossl_rs_artifact_ssl))]` holds
  there. Since `crypto_abi`'s declaration text is identical in both artifacts,
  a definition that disagreed with the declaration would fail in the crypto
  build.
- `forensics/tools/abi_signature_manifest.py` compares the declaration and the
  definition at **source level**, independent of `cfg`. That is the check that
  covers the split configuration where the compiler no longer sees both sides
  together.
- Residual, honestly: neither check catches a divergence introduced only into
  the SSL artifact's *copy* of a declaration if the two artifacts are built
  from different source identities. The same-source-identity requirement (§22)
  is therefore part of the coverage, not an assumption outside it. Link-time
  symbol presence does not check arity.

### Gates at `a07c341ad` (unchanged source; this audit edits no `.rs`)

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: 0 errors, 0 warnings.
- `cargo test --lib -- --test-threads=4`: **2829 passed; 0 failed; 56 ignored**
  (floor 2829/0/56 met; ignored unchanged).
- `python3 forensics/tools/docs_consistency.py`: exit 0.
- `python3 forensics/tools/abi_signature_manifest.py --check`: **exit 1**,
  `agree=272 disagree=5 unresolved=29`. The expectation of `disagree=1` does
  not hold at this HEAD: besides `EVP_PKEY_get0_EC_KEY` (the recorded
  disagreement, left untouched), the four `PEM_ASN1_{read,read_bio,write,write_bio}`
  items are flagged because the declaration spells the callback type out while
  the definition names `crate::asn1::layout::{D2iOfVoid,I2dOfVoid}`. Those
  aliases expand to exactly the declared types (`src/asn1/layout.rs:172,178`),
  so the source text differs but the type is the same — a resolver limitation
  for cross-module aliases, not a signature change, and pre-existing at this
  HEAD. Recorded as `NOT_FIXED` here.

### Memory / OOM record (§6.1, §24)

- Host `free -g` before the gated checks: **available 28 GiB**; cap =
  `min(4g, 28 − 8) = 4g`; the court container was already capped at
  `mem=4294967296`, `memswap=4294967296`; one heavy command at a time; debug
  info disabled (`CARGO_PROFILE_TEST_DEBUG=0`). No OOM.

---

## OSSL_PARAM / EC / ENGINE ABI batch (2026-12-06, HEAD `789c6229c`)

A fresh datapoint on the current `staging` HEAD and one coherent batch that
removes three more implementation-module edges from the SSL tree. **A
gated-compile error count is a source-coupling metric, not evidence of a working
split artifact.** It measures how much of the SSL tree still names an
implementation module the SSL-artifact build gates out; it says nothing about
link, load or runtime behaviour of a two-DSO product, which this document does
not claim.

### Gate used

Scratch `court/rt-split-scratch-b/` (`git archive HEAD | tar -x`, `forensics/`
symlinked so `build.rs` resolves). `#[cfg(not(ossl_rs_artifact_ssl))]` was added
to the same **71 crypto-only modules**; the six shared-boundary modules
(`crypto_abi`, `evp_leaf`, `asn1_leaf`, `asn1_flags`, `err_shim`, `err_reasons`)
were left ungated. Command, inside the court:

```
env PATH=... CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 \
  RUSTFLAGS="--cfg ossl_rs_artifact_ssl" \
  cargo check --lib --manifest-path court/rt-split-scratch-b/Cargo.toml --message-format=short
```

### Before (HEAD `789c6229c`)

- Raw whole-check count: **810** (no abort cap). By code `E0433` 756, `E0432`
  54. By area: `src/apps` 615, `src/ssl` **171**, shared-internal 24
  (`crypto_abi` 17, `x509_leaf` 5, `evp_leaf` 2).
- **libssl-artifact residual = 171 + 24 = 195.**

### Top 12 `src/ssl` clusters by missing symbol/path (counted)

| # | sites | missing symbol/path | files | routable under the stateless-entry-point rule? |
|---|-------|---------------------|-------|-----------------------------------------------|
| 1 | 19 | `crate::ffi::guard_ffi` | 19 | no — Rust-ABI helper living in a stateful module; needs a leaf split |
| 2 | 17 | `crate::runtime::mem_coords::SeamFile` | 17 | no — Rust owner type |
| 3 | 15 | `crate::runtime::owned_buf::OwnedBuf` | 15 | no — Rust owner type |
| 4 | 8 | `crate::runtime::bio` (module: `Bio` + ~40 `BIO_*` constants + helper submodules) | 8 | no — not a stateless-function cluster |
| 5 | 8 | `crate::runtime::stack::OpenSslStack` | 8 | no — Rust owner type |
| 6 | 5 | `crate::runtime::owned_str::OwnedCStr` | 5 | no — Rust owner type |
| 7 | 5 | `crate::runtime::obj` | 3 | no — constant/accessor module |
| 8 | 5 | `crate::runtime::secret::SecretArray` | 4 | no — Rust owner type |
| 9 | 4 | `crate::runtime::obj::NID_undef` | 2 | no — constant |
| 10 | 4 | `crate::runtime::bio::Bio` | 3 | no — type (leaf-clean, but a type, not an entry point) |
| 11 | 3 | `crate::runtime::bio::owned` | 3 | no — Rust helper types |
| 12 | 3 | `crate::runtime::refcount` | 3 | no — Rust generic helpers |

Ties at 3 (not shown): `crate::packet`, `crate::ec::key::EC_KEY_get0_group`,
`crate::packet::WPACKET_memcpy`. `crate::packet` (15 at module level) is **not**
routable as a cluster: `WPACKET_*` take `*mut Wpacket`, whose pointee is the
gated, `pub(crate)` `packet::Wpacket`, so declaring them at the boundary would
just move the edge.

None of the top 12 is a stateless exported entry point. Descending, the three
largest genuinely routable clusters are **`params` (8), `ec` (6), `engine`
(5)**. Each was routed by declaring the exported entry point at `crypto_abi`
(ungated declaration-side coercion, `#[cfg(not(ossl_rs_artifact_ssl))]`
definition-side coercion) and repointing the libssl sites:

- **`params` (−6 of 8).** `OSSL_PARAM_construct_end`/`_utf8_string`/
  `_octet_string` were already declared; `OSSL_PARAM_construct_uint` and
  `OSSL_PARAM_free` were added. Signatures name only `core` types and the
  `evp_leaf::OsslParam` leaf. `OSSL_PARAM_construct_end` stays declared `unsafe`
  (the crate's established shape), so its three new call sites carry `SAFETY`
  comments. Remaining: `params::build` (a Rust `OSSL_PARAM_BLD` builder, not an
  entry point) and `params::END` (a constant, not a function) — both counted.
- **`ec` (−6 of 6).** `EC_KEY_get0_group` and `EC_GROUP_get_curve_name` read
  only the object handed to them. `EcKey`/`EcGroup` live in the gated `ec` tree
  and are not FFI-safe, so the declarations erase the pointers to `void *` — the
  same ABI-preserving erasure already used for `EVP_PKEY_get0_EC_KEY` — and the
  gated definition-side coercions name the real types. The two libssl
  `.cast::<crate::ec::EcKey>()` sites were dropped (the accessor already returns
  `*const c_void`).
- **`engine` (−5 of 5).** `ENGINE_finish`, `ENGINE_init` and
  `ENGINE_get_ssl_client_cert_function` operate solely on the engine passed in;
  their signatures name the `evp_leaf::Engine` leaf and the
  `EngineSslClientCertPtr` alias. The two `crate::engine::eng_lib::Engine`
  imports were repointed to `crate::evp_leaf::Engine` (the same type).

### After

- Raw whole-check count: **793** (−17). By code `E0433` 741, `E0432` 52 —
  **no new codes**.
- By area: `src/apps` 615 (unchanged), `src/ssl` **154** (−17), shared-internal
  24 (unchanged).
- **libssl-artifact residual = 154 + 24 = 178** (−17).
- Attribution: `params` 8→2 (−6), `ec` 6→0 (−6), `engine` 5→0 (−5). No error
  appeared elsewhere.

### Census (`split_owner_deps.py`, regenerated TSVs)

- `ssl → STATEFUL`: **188 → 177** (−11); `ssl → STATELESS`: 487 → 493 (+6);
  `ssl` total edges 675 → 670 (−5). The routed `ec` edge carried state
  (`EcKey`/`EcGroup`), so its removal also lowers the STATEFUL count; the
  `params`/`engine` targets are classified stateless, so those edges move from
  STATEFUL to STATELESS rather than disappearing.

### Gates (this change, default build)

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0, 0 errors, 0 warnings.
- `cargo test --lib -- --test-threads=4`: **2830 passed; 0 failed; 56 ignored**
  (floor 2829/0/56 met; the +1 is the new `OSSL_PARAM` terminator test; ignored
  unchanged).
- `python3 forensics/tools/docs_consistency.py`: exit 0.
- `python3 forensics/tools/split_owner_deps.py --check`: exit 0.
- `python3 forensics/tools/abi_signature_manifest.py --check`: **exit 1**,
  `agree=281 disagree=3 unresolved=29`. The pre-existing recorded disagreement
  is `EVP_PKEY_get0_EC_KEY`. Two new ones, **reported not hidden**, are
  `EC_KEY_get0_group` and `EC_GROUP_get_curve_name`: their declarations erase the
  pointee to `void *` for the same FFI-safety reason as `EVP_PKEY_get0_EC_KEY`,
  so the source-level resolver sees a different spelling of an ABI-identical
  signature. That is a resolver limitation for ABI-preserving erasure, the same
  class as the recorded item.

### Files changed

`src/crypto_abi.rs` (OSSL_PARAM `construct_uint`/`free`, EC group-accessor
section, ENGINE lifecycle section, one parity test), `src/ssl/statem/statem_srvr.rs`,
`src/ssl/tls13_enc.rs`, `src/ssl/statem/statem_clnt.rs`, `src/ssl/ssl_lib.rs`,
`src/ssl/tls_depr.rs`, plus the regenerated `SPLIT-OWNER-DEPS.tsv` /
`SPLIT-OWNER-CLASS.tsv` and this document.

### Memory / OOM record (§6.1, §24)

- Host `free -g` before the gated run: **available 28 GiB**; before the gates:
  **27 GiB**; cap = `min(4g, available − 8) = 4g`; floor 2g met; one heavy
  command at a time. Debug info disabled (`CARGO_PROFILE_TEST_DEBUG=0`,
  `CARGO_PROFILE_DEV_DEBUG=0`). No cgroup OOM and no `RLIMIT_DATA` abort.

## BIO printf / BIO poll / COMP accessor ABI batch (2026-12-06, HEAD `a6f1c72bc`)

A fresh datapoint on `staging` `a6f1c72bc` and one coherent batch that removes
the last three `src/ssl` clusters that are stateless libcrypto entry points
without a `void *` erasure. **A gated-compile error count is a source-coupling
metric, not evidence of a working split artifact**; it measures how much of the
SSL tree still names a gated implementation module and makes no link/load/runtime
claim.

### Gate used

Scratch `court/rt-split-scratch-d/` (`git archive HEAD` plus the eight changed
source files copied over the archive, `forensics/` symlinked so `build.rs`
resolves). `#[cfg(not(ossl_rs_artifact_ssl))]` was added to the same **71
crypto-only modules**; the six shared-boundary modules (`crypto_abi`, `evp_leaf`,
`asn1_leaf`, `asn1_flags`, `err_shim`, `err_reasons`) stayed ungated. Command,
inside the 4 GiB court:

```
env PATH=... CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 \
  RUSTFLAGS="--cfg ossl_rs_artifact_ssl" \
  cargo check --lib --manifest-path court/rt-split-scratch-d/Cargo.toml --message-format=short
```

### Before (HEAD `a6f1c72bc`)

- Raw whole-check count: **793**. By code `E0433` 741, `E0432` 52 — no other codes.
- By area: `src/apps` 615, `src/ssl` **154**, shared-internal 24
  (`crypto_abi` 17, `x509_leaf` 5, `evp_leaf` 2).
- **libssl-artifact residual = 154 + 24 = 178.**

### Top 12 `src/ssl` clusters by missing symbol/path (counted)

| # | sites | missing symbol/path | files | routable as a stateless entry point? |
|---|-------|---------------------|-------|--------------------------------------|
| 1 | 19 | `crate::ffi::guard_ffi` | 19 | no — Rust-ABI helper; leaf split |
| 2 | 17 | `crate::runtime::mem_coords::SeamFile` | 17 | no — Rust owner type |
| 3 | 15 | `crate::runtime::owned_buf::OwnedBuf` | 15 | no — Rust owner type |
| 4 | 8 | `crate::runtime::bio` (module: `Bio` + constants + helpers) | 8 | no — mixed module |
| 5 | 8 | `crate::runtime::stack::OpenSslStack` | 8 | no — Rust owner type |
| 6 | 5 | `crate::runtime::owned_str::OwnedCStr` | 5 | no — Rust owner type |
| 7 | 4 | `crate::runtime::obj::NID_undef` | 2 | no — constant |
| 8 | 4 | `crate::runtime::bio::Bio` | 3 | type — leaf-clean, a type not an entry point |
| 9 | 4 | `crate::runtime::secret::SecretArray` | 3 | no — Rust owner type |
| 10 | 3 | `crate::runtime::bio::owned` | 3 | no — Rust helper types |
| 11 | 3 | `crate::runtime::refcount` | 3 | no — Rust generic helpers |
| 12 | 3 | `crate::packet` (`WPACKET_*`, `Wpacket`) | 3 | no — gated `Wpacket` pointee |

Ties at 3 (not shown): `crate::packet::WPACKET_memcpy`. None of the top 12 is a
stateless exported entry point. Descending past the Rust-owner/helper mass, the
three remaining clusters that *are* exported `#[no_mangle] extern "C"` entry
points and can be routed **without** a `void *` erasure were chosen.

### Three routed clusters

1. **BIO printf (−2).** `BIO_printf` (C-variadic, defined in `bio_variadic.c`)
   is now declared in `crypto_abi` over the shared `evp_leaf::Bio`; the
   definition-side coercion names `runtime::bio::print::BIO_printf`. Both it and
   `t1_trce.rs` name the declaration. `Bio` was already a leaf re-export, so no
   type move was needed.
2. **BIO poll descriptors (−1).** `BIO_get_rpoll_descriptor` and
   `BIO_get_wpoll_descriptor` are declared over `evp_leaf::Bio` and
   `evp_leaf::BioPollDescriptor`. `BioPollDescriptor`/`BioPollValue` are
   `#[repr(C)]` unions of integers and pointers, so they were relocated verbatim
   to `evp_leaf` (the existing `Bio` pattern: define in the leaf, re-export from
   the gated module, keep the impls). `ssl_lib.rs` names the declarations.
3. **COMP accessors (−1).** `COMP_get_name`/`COMP_get_type` are declared over
   `evp_leaf::CompMethod`. `CompMethod`/`CompCtx` are `#[repr(C)]` records of
   integers, pointers and `extern "C"` fn pointers, so they were relocated to
   `evp_leaf` the same way. `ssl_ciph.rs` names the declarations and the leaf
   `CompMethod`.

No `void *` erasure was introduced. The rejected clusters, and why:

- `crate::srp::srp_lib` (1): `SRP_get_default_gN` is a global-table accessor and
  returns the gated `SrpGN`; the rule excludes global tables.
- `crate::store::store_lib` (1), `crate::ct::ct_log` (1),
  `crate::crypto_async::async_wait` (1), `crate::mac::hmac` (2+): their pointees
  (`OsslStoreCtx`, `CtlogStore`, `AsyncWaitCtx`, `HmacCtx`) are gated and not
  FFI-safe (trait objects / `Vec`-backed state), so routing them requires a new
  `void *` erasure — ABI-parity debt, so they were not routed.
- `crate::context::*` (registry/global), `crate::runtime::init` (initialiser),
  `crate::runtime::*` owner types/helpers, `crate::packet`, `crate::params::build`
  and `params::END`, `crate::provider::capabilities::tls_group_tls_name` and the
  `ml_kem` constant: not stateless C entry points — they need a shared leaf split
  or are types/constants; reported, not routed.

### After

- Raw whole-check count: **789** (−4). By code `E0433` 737, `E0432` 52 —
  **no new codes**.
- By area: `src/apps` 615 (unchanged), `src/ssl` **150** (−4), shared-internal
  24 (unchanged).
- **libssl-artifact residual = 150 + 24 = 174** (−4).
- Attribution: `crate::runtime::bio::print::BIO_printf` 2→0, `::iolib` 1→0,
  `::comp` 1→0. No other symbol's count moved and no new symbol appeared.

### Census (`split_owner_deps.py`, regenerated TSVs)

- `ssl → STATEFUL`: **177 → 173** (−4); `ssl → STATELESS`: 493 → 497 (+4);
  `ssl` total edges 670 → 670. The four routed targets (`runtime::bio::print`,
  `::iolib`, `::comp`) are gated `runtime` and were classified stateful, so those
  edges move to the stateless ABI boundary rather than vanishing.

### ABI manifest (`abi_signature_manifest.py`)

- Before: `agree=281 disagree=3 unresolved=29`.
- After: `agree=286 disagree=3 unresolved=29` — **disagree stayed 3**. The five
  new declarations all agree with their definitions.
- **Finding, recorded exactly:** the first wiring reported `disagree=5`. The two
  new disagreements were the poll descriptors, because the definition wrote
  `*mut super::BioPollDescriptor`, which the source resolver does not
  canonicalise through the newly added `pub use`, while the declaration wrote
  `*mut crate::evp_leaf::BioPollDescriptor`. The fix was to spell the definition
  with the canonical leaf path (`runtime/bio/iolib.rs`); the types are
  ABI-identical either way. `disagree` never rose in the final tree, and no
  erasure was added to hide it.

### Files changed

`src/evp_leaf.rs` (relocated `CompMethod`, `CompCtx`, `BioPollValue`,
`BioPollDescriptor`), `src/runtime/bio/comp.rs` and `src/runtime/bio/mod.rs`
(re-exports), `src/runtime/bio/iolib.rs` (definition path), `src/crypto_abi.rs`
(three declaration/coercion sections plus one parity test), `src/ssl/ssl_txt.rs`,
`src/ssl/t1_trce.rs`, `src/ssl/ssl_lib.rs`, `src/ssl/ssl_ciph.rs` (repoint),
`forensics/rt-split/SPLIT-OWNER-DEPS.tsv` and `SPLIT-OWNER-CLASS.tsv`
(regenerated), `forensics/rt-split/TYPED-RESTORATION.md` (§12),
`docs/TODO-LEDGER.json` + `docs/TODO-LEDGER.md` (ABI parity debt), and this file.

### Gates (this change, default build)

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0, 0 errors, 0 warnings.
- `cargo test --lib -- --test-threads=4`: **2831 passed; 0 failed; 56 ignored**
  (floor 2830/0/56 met; the +1 is `comp_accessors_treat_null_as_nid_undef`;
  ignored unchanged).
- `python3 forensics/tools/docs_consistency.py`: exit 0.
- `python3 forensics/tools/split_owner_deps.py --check`: exit 0.
- `python3 forensics/tools/abi_signature_manifest.py --check`: exit 1,
  `agree=286 disagree=3 unresolved=29`; the three disagreements are the recorded
  `EVP_PKEY_get0_EC_KEY` (§10) and `EC_KEY_get0_group`/`EC_GROUP_get_curve_name`
  (§12).

### Memory / OOM record (§6.1, §24)

- Host `free -g` before the gated run: **available 27 GiB**; cap =
  `min(4g, available − 8) = 4g`; floor 2g met; one heavy command at a time. Court
  `memory.max = 4294967296`, `memory.events oom=0 oom_kill=0` throughout. Debug
  info disabled (`CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_PROFILE_DEV_DEBUG=0`). No
  cgroup OOM and no `RLIMIT_DATA` abort.

## Rust-internal leaf moves: `SeamFile` and the refcount protocol (2026-12-06, HEAD `6eacab0d9`)

The remaining `src/ssl` residual is dominated by Rust-internal helpers and owner
types that no `crypto_abi` declaration can absorb. This batch classifies the
eight largest clusters at their definitions and moves only the ones whose
interior reaches no `static`, `thread_local!`, `OnceLock`/`OnceCell`, allocator
seam or error queue — directly or transitively. A safe-looking relocation of a
stateful wrapper would only move the reference, so it is not done.

### Gate used

Pristine `git archive HEAD` at `court/rt-split-scratch-e/` (host filesystem,
not tmpfs; `forensics/` symlinked so `build.rs` resolves).
`court/rt-split-gate.py` applied `#[cfg(not(ossl_rs_artifact_ssl))]` to the same
**71 crypto-only modules**; `crypto_abi`, `evp_leaf`, `asn1_leaf`, `asn1_flags`,
`err_shim`, `err_reasons` and the new root leaves stayed ungated. Command, inside
the 4 GiB court:

```
env PATH=... CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 \
  RUSTFLAGS="--cfg ossl_rs_artifact_ssl" \
  cargo check --lib --manifest-path court/rt-split-scratch-e/Cargo.toml --message-format=short
```

### Before (`6eacab0d9`)

- Raw whole-check count: **789**. By code `E0433` 737, `E0432` 52 — no other codes.
- By area: `src/apps` 615, `src/ssl` **150**, shared-internal 24
  (`crypto_abi` 17, `x509_leaf` 5, `evp_leaf` 2).
- **libssl-artifact residual = 150 + 24 = 174.**

### Classification (eight clusters)

| sites | cluster | state reached | verdict |
|---|---|---|---|
| 19 | `crate::ffi::guard_ffi` | `static PANICS_CAUGHT: AtomicUsize`, `stderr` write, future thread-local `ERR` push | NOT_LEAFABLE |
| 17 | `crate::runtime::mem_coords::SeamFile` | none: one `*const c_char`, `const` ctors | LEAFABLE → moved |
| 15 | `crate::runtime::owned_buf::OwnedBuf` | `runtime::mem::CRYPTO_*` seam calls; `runtime::secure` | NOT_LEAFABLE |
| 8 | `crate::runtime::bio` (module) | module calls `CRYPTO_free`/`CRYPTO_zalloc`, owns BIO method tables | NOT_LEAFABLE as a module; `Bio` already leaf, constants pure |
| 8 | `crate::runtime::stack::OpenSslStack` | `runtime::err::raise_site*` (thread-local `ERR`), `ffi::guard_ffi` (static) | NOT_LEAFABLE |
| 5 | `crate::runtime::owned_str::OwnedCStr` | `runtime::mem::CRYPTO_*` seam calls | NOT_LEAFABLE |
| 6 | `crate::runtime::secret::SecretArray` | `runtime::mem::cleanse` (gated); `cfg(test)` `cleanse_hooks` (thread-local) | NOT_LEAFABLE |
| 3 | `crate::runtime::refcount` | none in the protocol: operates on the caller's `&AtomicI32` | LEAFABLE → moved |

`runtime::bio` is mixed: the four standalone `Bio` sites are already
`evp_leaf::Bio` and were repointed; the integer `BIO_*` constants are pure but
moving their table is a constant relocation, and `owned::{CtxDestroy,OwnedCtx}` /
`sys::{strlen,memcmp}` stay. The real fix for every NOT_LEAFABLE cluster is
recorded in `STATEFUL-PLAN.md` (single-owner ABI accessor, not a type move; for
`guard_ffi`, no change to catch/never-resume or error-code semantics).

### Moves

1. **`SeamFile` (−17).** Moved verbatim from `src/runtime/mem_coords.rs` to the
   shared leaf `src/mem_coords.rs` (declared at the crate root);
   `runtime::mem_coords` is now `pub(crate) use crate::mem_coords;`, preserving
   every existing crypto-tree path. The SSL sites name `crate::mem_coords`.
   `size_of`/`align_of` const assertions pin the one-pointer layout.
2. **`refcount` protocol (−3).** The non-test protocol (`RefAtomic`,
   `REF_DESTROYING`, `DownRef`, `down_ref`, `up_ref`) moved verbatim to
   `src/refcount.rs`. `src/runtime/refcount.rs` keeps the protocol tests (they
   construct crypto-tree objects) and re-exports the leaf, so
   `crate::runtime::refcount::*` and the `runtime::refcount::loom_tests` path are
   unchanged. The leaf imports only `core`.
3. **`Bio` repoint (−4).** `t1_trce.rs`, `ssl_rsa_legacy.rs` and two `ssl_sess.rs`
   signatures now name `crate::evp_leaf::Bio`, which is the same type.

No `#[repr(C)]` type's layout changed; no ABI declaration was added or altered.

### After

- Raw whole-check count: **765** (−24). By code `E0433` 713, `E0432` 52 —
  **no new codes**.
- By area: `src/apps` 615 (unchanged), `src/ssl` **126** (−24), shared-internal
  24 (unchanged).
- **libssl-artifact residual = 126 + 24 = 150** (−24).
- Attribution: `crate::runtime::mem_coords::SeamFile` 17→0,
  `crate::runtime::refcount::*` 3→0 (the fourth source line is `cfg(test)` and
  is not in the non-test gated check), `crate::runtime::bio::Bio` 4→0. No other
  symbol's count moved and the two new root leaves produce no unresolved
  reference of their own.

### Census (`split_owner_deps.py`, regenerated TSVs)

- `ssl → STATEFUL`: **173 → 148** (−25); `ssl → STATELESS`: 497 → 518 (+21);
  `ssl` total edges 670 → 666 (−4).
- `mem_coords` (17 edges) and `refcount` (4 edges, including the `cfg(test)`
  line the census counts) were registered as owner trees and classify
  `STATELESS`; those 21 edges moved from `STATEFUL` to `STATELESS`. The four
  `Bio` edges now terminate at the already-shared `crate::evp_leaf::Bio`, which
  is not a registered census owner tree (the established treatment for every
  existing `evp_leaf` reference), so they leave the total rather than becoming
  `STATELESS`. No edges were hidden: total 670 − 4 = 666 is the four `Bio`
  edges, and `STATEFUL` fell by 21 + 4 = 25.

### ABI manifest (`abi_signature_manifest.py`)

- Before (pristine `git archive HEAD`, `--root court/pristine-head`):
  `agree=286 disagree=3 unresolved=29`.
- After: `agree=286 disagree=3 unresolved=29` — **disagree stayed 3**. The
  three are the recorded `EVP_PKEY_get0_EC_KEY` and
  `EC_KEY_get0_group`/`EC_GROUP_get_curve_name` disagreements; `--check` exits 1
  on them, unchanged by this batch.

### Files changed

`src/mem_coords.rs` (new, moved from `src/runtime/mem_coords.rs`),
`src/refcount.rs` (new), `src/runtime/refcount.rs` (shim + tests),
`src/runtime/mod.rs`, `src/lib.rs`, and the 17 `src/ssl` files whose
`SeamFile` import moved (`ssl_lib`, `ssl_sess`, `ssl_cert_comp`, `ssl_ciph`,
`ssl_conf`, `ssl_rsa`, `ssl_asn1`, `s3_lib`, `t1_enc`, `t1_lib`, `tls13_enc`,
`tls_srp`, `record/rec_layer_s3`, `statem/{statem_clnt,statem_srvr,extensions_clnt,extensions_srvr}`),
plus the `refcount` and `Bio` import repoints in `ssl_cert_comp`, `ssl_lib`,
`ssl_sess`, `t1_trce`, `ssl_rsa_legacy`; `forensics/tools/split_owner_deps.py`
(the two new owner trees), the regenerated `SPLIT-OWNER-DEPS.tsv` /
`SPLIT-OWNER-CLASS.tsv`, `STATEFUL-PLAN.md` and this file.

### Gates (this change, default build)

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0, 0 errors, 0 warnings.
- Focused: `cargo test --lib -- mem_coords` **3 passed; 0 failed; 0 ignored**;
  `cargo test --lib -- runtime::refcount` **21 passed; 0 failed; 0 ignored**.
- `cargo test --lib -- --test-threads=4`: **2831 passed; 0 failed; 56 ignored**
  (floor met; ignored unchanged).
- `python3 forensics/tools/docs_consistency.py`: exit 0.
- `python3 forensics/tools/split_owner_deps.py --check`: exit 0.
- `python3 forensics/tools/abi_signature_manifest.py --check`: exit 1,
  `agree=286 disagree=3 unresolved=29` (the three recorded disagreements).

### Memory / OOM record (§6.1, §24)

- Host `free -g` before each heavy command: **available 25–26 GiB**; cap =
  `min(4g, available − 8) = 4g`; floor 2g met. The existing court was reused
  (its `memory.max = 4294967296`); the command's peak is below half of
  `available`. One heavy command at a time; `CARGO_BUILD_JOBS=4`,
  `CARGO_PROFILE_TEST_DEBUG=0`, `--test-threads=4`.
- Court `memory.events`: `oom=0 oom_kill=0`; `memory.peak = 4294967296` (the cap)
  with `max 414382`. The peak and the `max` counter are cumulative since the
  court started (≈39 h, shared with earlier sessions), so they are not a
  per-command RSS attribution; no per-command `memory.peak` reset was performed.
  No cgroup OOM and no `RLIMIT_DATA` abort.

## `guard_ffi`: counter behind the internal ABI, boundary moved to a leaf (2026-12-06, HEAD `6adf02b8d`)

`crate::ffi::guard_ffi` was the largest remaining `src/ssl` gated cluster
(19 sites). It could not be moved verbatim because `ffi` owns a process-global
counter, so this batch splits the counter from the boundary: the boundary moves
to a stateless leaf and reaches the counter through the existing
`OPENSSL_RS_INTERNAL_1.0` node. Catch/never-resume, `AssertUnwindSafe` and the
error-code semantics are unchanged.

### Part A — exact reachable state

`guard_ffi` itself reaches:

| item | class |
|---|---|
| `catch_unwind`, `AssertUnwindSafe`, the `PANIC_DIAGNOSTIC` byte slice | pure |
| `static PANICS_CAUGHT: AtomicUsize` (and the `panics_caught()` reader) | **process-global state** |
| `std::io::stderr().write_all(..)` | std global I/O, not module state |
| thread-local `ERR` queue | **not reached** — the Phase-3 note only *plans* a future push; no push is inside `guard_ffi` |

So the only project state is one counter plus its reader, which is exactly the
shape the single-owner ABI accessor pattern handles.

### Move

- New stateless leaf `src/ffi_guard.rs` holds `guard_ffi` and the diagnostic
  write. It contains no `static`, `thread_local!`, once-cell or allocator/queue
  item; it calls `crate::crypto_abi::openssl_rs_ffi_panic_recorded()` to bump the
  counter, then writes `stderr`. The increment-then-write order is preserved.
- `src/ffi/mod.rs` (crypto-only) keeps `PANICS_CAUGHT`, `panics_caught()` and the
  new `#[no_mangle] openssl_rs_ffi_panic_recorded`, and re-exports `guard_ffi`
  so the 100+ crypto-tree `crate::ffi::guard_ffi` paths are unchanged.
- `src/crypto_abi.rs` declares `openssl_rs_ffi_panic_recorded` (`safe fn`, no
  preconditions) with the established declaration-side/definition-side coercion
  pair, the definition side gated `#[cfg(not(ossl_rs_artifact_ssl))]`.
- `forensics/tools/internal_exports.py` lists it in `libcrypto`'s
  `OPENSSL_RS_INTERNAL_1.0`; `OPENSSL_3.0.0` is untouched.
- The 19 `src/ssl` imports repoint `crate::ffi::guard_ffi` →
  `crate::ffi_guard::guard_ffi`.
- `forensics/tools/split_owner_deps.py` registers `ffi_guard` as an owner tree
  (STATELESS), so the 19 edges are reclassified rather than disappearing.

### Gated measurement (`--cfg ossl_rs_artifact_ssl`, 71 modules gated)

| quantity | before (`6adf02b8d`) | after |
|---|---:|---:|
| total errors | 765 | **746** (−19) |
| `E0433` | 713 | 713 |
| `E0432` | 52 | **33** |
| `src/apps` sites | 615 | 615 |
| `src/ssl` sites | 126 | **107** (−19) |
| shared-internal | 24 (`crypto_abi` 17, `evp_leaf` 2, `x509_leaf` 5) | 24 |
| **libssl-artifact residual** | **150** | **131** (−19) |

No new error codes appeared. The 19 removed sites are exactly the
`crate::ffi` `E0432` sites in the 19 ssl files; `crate::ffi` references in the
gated compile are now zero. `src/apps` is unchanged.

### Census (`split_owner_deps.py`, regenerated TSVs)

- `ssl → STATEFUL`: **148 → 129** (−19).
- `ssl → STATELESS`: 518 → **537** (+19).
- `ssl` total edges: 666 → 666 (unchanged; the edges moved, not vanished).
- owners: 37 → 38 (`ffi_guard` STATELESS). `ffi` remains STATEFUL by its
  `PANICS_CAUGHT` static but now has 0 ssl edges.

### ABI manifest (`abi_signature_manifest.py`)

- Before (pristine `git archive HEAD`, `--root court/pristine-head`):
  `agree=286 disagree=3 unresolved=29`.
- After: `agree=287 disagree=3 unresolved=29`. The +1 agree is
  `openssl_rs_ffi_panic_recorded` itself (declaration matches definition,
  confirmed by direct manifest lookup); **disagree stayed 3** (the recorded
  `EVP_PKEY_get0_EC_KEY`, `EC_KEY_get0_group`, `EC_GROUP_get_curve_name`).
  `--check` exits 1 on those three, unchanged.

### Export node verification (rebuilt shell)

`forensics/tools/phase2_shell.py --emit-version-scripts` emits the node with 5
members. The shell was then rebuilt (`forensics/tools/build_phase2.sh`, release,
`OPENSSL_RS_SUBAGENT=1`) and `phase2_courts.py` re-run:

- `ABI-SYMBOL`: libcrypto **pass**, `candidate_exported=5901` (5896 authority +
  5 internal), `OPENSSL_3.0.0=5374/5374`, `internal_declared=5`,
  `internal_missing=[]`; libssl **pass**, `candidate_exported=603`,
  `OPENSSL_3.0.0=517/517`, internal 0.
- `ABI-VERSION`: libcrypto **pass**, `OPENSSL_RS_INTERNAL_1.0` present with 5
  symbols, `OPENSSL_3.0.0=5374`; libssl **pass**, `OPENSSL_3.0.0=517`.
- The rebuild also regenerated `forensics/atlas/implemented-surface.json`
  (plain C identifiers 512 → 513, the new internal symbol), which made the
  hand-written `docs/CI.md` count stale; it is updated to 513.

### Gates

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0, 0 errors, 0 warnings.
- Focused `cargo test --lib ffi::`: **4 passed; 0 failed; 0 ignored**.
- `cargo test --lib -- --test-threads=4`: **2831 passed; 0 failed; 56 ignored**
  (floor met; ignored unchanged).
- `python3 forensics/tools/docs_consistency.py`: exit 0.
- `python3 forensics/tools/split_owner_deps.py --check`: exit 0.
- `python3 forensics/tools/abi_signature_manifest.py --check`: exit 1,
  `agree=287 disagree=3 unresolved=29` (the three recorded disagreements).

### Files changed

New `src/ffi_guard.rs`; `src/ffi/mod.rs` (counter + bump + re-export);
`src/crypto_abi.rs` (declaration/coercion); `src/lib.rs` (module); the 19
`src/ssl` imports; `forensics/tools/internal_exports.py`;
`forensics/tools/split_owner_deps.py`; regenerated `SPLIT-OWNER-*.tsv`;
`forensics/atlas/implemented-surface.json`; `docs/CI.md`; `STATEFUL-PLAN.md` and
this file.

### Memory / OOM record (§6.1, §24)

- Host `free -g` before each heavy command: **available 25 GiB**; cap =
  `min(4g, 25 − 8) = 4g`; floor 2g met; one heavy command at a time;
  `CARGO_BUILD_JOBS=4`, `CARGO_PROFILE_TEST_DEBUG=0`, `--test-threads=4`.
- Court `memory.events`: `oom=0 oom_kill=0`; `memory.peak = memory.max =
  4294967296` (the cap; cumulative since the court started, not per-command); no
  `RLIMIT_DATA` abort.

### Cleanup

Scratch `court/rt-split-scratch-f/`, `court/pristine-head/`, `court/ld-out/`,
the gate/symbol helpers and the per-command logs are working artefacts and were
removed; no tracked source is affected by removing them.

---

## Allocator-seam owner leaf: `OwnedBuf`, `OwnedCStr`, `SecretArray` (2026-12-06, HEAD `536cf1a3a`)

This batch tests the observation that the remaining `src/ssl` Rust owner types
reach the allocator through the *exported* `CRYPTO_*` symbols, so they can be
driven to a stateless shared leaf by declaring at the ABI boundary instead of
the implementing `runtime` module — exactly how upstream libssl reaches the
allocator. **A gated-compile count is a source-coupling metric, not evidence of
a working split artifact.** It measures how much of the SSL tree names a gated
module; it says nothing about link, load or runtime behaviour.

### Why redirection is not a behaviour change

`runtime::mem`'s `CRYPTO_malloc`/`CRYPTO_free`/`CRYPTO_zalloc`/… and
`runtime::secure`'s `CRYPTO_secure_malloc`/`_zalloc`/`_clear_free` are
`#[no_mangle] pub unsafe extern "C"` definitions. The `crypto_abi` declarations
name the same symbols, so in the monolithic build the declaration and the
definition are one function and call redirection changes nothing. In a split
build the symbol is the single owner's (the crypto artifact's), which is the
intended one-allocator model. Cleansing is likewise unchanged: `SecretArray`'s
`Drop` calls the same volatile `cleanse` body, moved verbatim.

### Part A — reachability assessment

| type | non-core item reached | authority-exported? | already in `crypto_abi`? | verdict |
|---|---|---|---|---|
| `OwnedBuf` (15 sites) | `runtime::mem::{CRYPTO_malloc,_zalloc,_malloc_array,_memdup,_free,_clear_free,_strdup,_strndup}`; `runtime::secure::{CRYPTO_secure_malloc,_zalloc,_clear_free}`; `runtime::mem_coords::SeamFile` | yes (all in the `OPENSSL_3.0.0` symbol set); `SeamFile` is the existing `crate::mem_coords` leaf | malloc set yes; the three `secure` entries **absent → added** | LEAFABLE |
| `OwnedCStr` (5 sites) | `runtime::mem::{CRYPTO_malloc,_zalloc,_strdup,_strndup,_free}`; `SeamFile` | yes | yes | LEAFABLE |
| `SecretArray` (6 sites) | `runtime::mem::cleanse`; cfg(test) `cleanse_hooks` | `cleanse` is **not** an export — it is the crate's volatile primitive. `OPENSSL_cleanse` *is* an export but wraps `cleanse` in `guard_ffi`, so mapping to it would change the `Drop` path (verified, not assumed) | — | LEAFABLE via a leaf-moved `cleanse` |
| `SecretBuf` (1 non-test ssl import) | `runtime::alloc::try_zeroed` (thread-local instrumentation state) | — | — | **NOT** leafable this batch — left as residual |

### Gated measurement (`--cfg ossl_rs_artifact_ssl`, 71 modules gated)

| quantity | before (`536cf1a3a`) | after |
|---|---:|---:|
| total errors | 746 | **721** (−25) |
| `E0433` | 713 | 688 |
| `E0432` | 33 | 33 |
| `src/apps` sites | 615 | 615 |
| `src/ssl` sites | 107 | **82** (−25) |
| shared-internal | 24 | 24 |
| **libssl-artifact residual** | **131** | **106** (−25) |

No new error codes. Per-cluster `src/ssl` attribution by source line:
`owned_buf` 15→0, `owned_str` 5→0, `secret` 6→1 (the surviving `SecretBuf`
import), `bio` 17, `stack` 8, `obj` 9, `packet` 15, runtime-other 13 and
non-`runtime` other 19 all unchanged.

### Census (`split_owner_deps.py`, regenerated TSVs)

- `ssl → STATEFUL`: **129 → 100** (−29); `ssl → STATELESS`: 537 → **567**
  (+30); `ssl` total edges 666 → 667; owners 38 → 39 (`owned_leaf` STATELESS).
- The +1 total is the grouped `statem_clnt.rs` import
  (`secret::{SecretArray, SecretBuf}`) split into a leaf `SecretArray` line and
  a runtime `SecretBuf` line: one owner occurrence became two, while the
  `STATEFUL` edge for that construct stayed.

### ABI manifest (`abi_signature_manifest.py`)

- Before: `agree=287 disagree=3 unresolved=29`. After: `agree=290` (+3, the three
  secure declarations) `disagree=3 unresolved=29`. **`disagree` stayed 3** — the
  recorded `EVP_PKEY_get0_EC_KEY`, `EC_KEY_get0_group`,
  `EC_GROUP_get_curve_name`. `--check` exits 1 on those three, unchanged.

### `internal_export_check.py`

`6538 exported definitions, 246 non-authority, 7 declared internal, 267
crypto_abi foreign declarations` — **ok**. The three secure entries live in the
plain `extern "C"` allocator block and are authority symbols, so the
foreign-declaration count (which scans only `unsafe extern "C"` blocks) is
unchanged.

### `CRYPTO_*` seam (hard constraint)

No `#[no_mangle]` `CRYPTO_*` / `OPENSSL_cleanse` definition moved. Line numbers
are identical to `HEAD`: `CRYPTO_malloc` 662, `CRYPTO_zalloc` 679,
`CRYPTO_realloc` 874, `CRYPTO_free` 998, `CRYPTO_clear_free` 1014,
`CRYPTO_memdup` 1043, `CRYPTO_strdup` 1070, `CRYPTO_strndup` 1101,
`OPENSSL_cleanse` 1172. The `cleanse` re-export sits after the last seam
definition.

### Layout

The moved types are opaque `pub(crate)` Rust types (not `#[repr(C)]`, never named
in an exported signature or `#[no_mangle]` item). `src/owned_leaf/mod.rs` pins
their size/align to the verbatim pre-move values: `OwnedBuf` 32/8, `OwnedStr`
24/8, `OwnedCStr` 24/8, `SecretArray<32>` 32/1, `SecretRef<'_, u8>` 16/8.

### What changed

- New stateless root leaf `src/owned_leaf/` (`mod.rs`, `owned_buf.rs`,
  `owned_str.rs`, `secret.rs`). `owned_buf.rs`/`owned_str.rs` moved verbatim from
  `src/runtime/` — only the allocator imports and the model-test `#[path]`
  changed. `secret.rs` receives the moved `cleanse`, `SecretRef`, `SecretArray`
  and cfg(test) `cleanse_hooks`.
- Shims preserve every crypto-tree path: `runtime::owned_buf` and
  `runtime::owned_str` re-export the leaf; `runtime::secret` keeps
  `SecretBuf`/`SecretElement`/`SecretLimbs`/tests and re-exports
  `SecretArray`/`SecretRef`/`cleanse_hooks`; `runtime::mem` re-exports `cleanse`.
- `crypto_abi` gains `CRYPTO_secure_malloc`/`_zalloc`/`_clear_free` with the
  established ungated declaration-side / `#[cfg(not(ossl_rs_artifact_ssl))]`
  definition-side coercion pair.
- The 17 affected `src/ssl` files name `crate::owned_leaf::…`; the grouped
  `SecretBuf` import was split and stays on `runtime::secret`.
- `split_owner_deps.py` registers `owned_leaf`; TSVs regenerated.

### Gates (this change, default build)

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0, 0 warnings.
- Focused `cargo test --lib owned`: **88 passed; 0 failed**;
  `cargo test --lib secret`: **46 passed; 0 failed**.
- `cargo test --lib -- --test-threads=4`: **2831 passed; 0 failed; 56 ignored**
  (floor met; ignored unchanged).
- `python3 forensics/tools/docs_consistency.py`: exit 0.
- `python3 forensics/tools/split_owner_deps.py --check`: exit 0.
- `python3 forensics/tools/abi_signature_manifest.py --check`: exit 1
  (`agree=290 disagree=3 unresolved=29`, the three recorded disagreements).
- `python3 forensics/tools/internal_export_check.py`: exit 0.

### Memory / OOM record (§6.1, §24)

- Host `free -g` before the heavy commands: **available 24–25 GiB**; cap =
  `min(4g, available − 8) = 4g`; floor 2g met; one heavy command at a time;
  `CARGO_BUILD_JOBS=4`, `CARGO_PROFILE_TEST_DEBUG=0`, `--test-threads=4`. The
  existing 4 GiB court was reused. No cgroup OOM and no `RLIMIT_DATA` abort.

### Residual (not done here)

- `SecretBuf` stays in `runtime::secret` because `alloc::try_zeroed` carries
  state; `statem_clnt.rs` keeps one `crate::runtime::secret::SecretBuf` import.
- `bio` (17), `stack` (8), `obj` (9), `packet` (15), runtime-other (13) and the
  non-`runtime` other (19) clusters are unchanged.
- This claims a source-coupling reduction only; it makes no link/load/runtime
  claim about a two-DSO product.

---

## Stack leaf relabel and the `obj` constant cluster (2026-12-06, HEAD `70aaed1dc`)

This batch addresses two of the six remaining `src/ssl` `runtime` clusters:
`stack` (8 gated sites) and `obj` (9 gated sites). **A gated-compile count is a
source-coupling metric, not evidence of a working split artifact.**

### Cluster 1 — `runtime::stack::OpenSslStack` (leafable, done)

`OpenSslStack` was already the opaque `#[repr(C)] { _private: [u8; 0] }` handle
defined in `src/evp_leaf.rs`; `runtime::stack` merely re-exported it. Every
`OPENSSL_sk_*` entry point the SSL tree calls was already declared in
`src/crypto_abi.rs`, and `guard_ffi` is already the stateless
`crate::ffi_guard` leaf. The error-raising path (`raise_site`/`raise_site_data`
→ `ERR_*`) lives inside the `OPENSSL_sk_*` implementations, which the SSL tree
never names: it calls the exported entry points, exactly as upstream libssl
does.

Verdict: **already leaf-resident; no move, no new ABI declaration, no seam
change.** The eight live sites (and the one `cfg(test)`-only site at
`statem_srvr.rs:9221`) now name `crate::evp_leaf::OpenSslStack` instead of the
`runtime::stack` shim. Moving the type to `owned_leaf` would have split it from
`CryptoExData`/`crypto_abi`, which already reference it in `evp_leaf`;
`evp_leaf` is the correct ungated home.

Layout pin added in `src/evp_leaf.rs`: `size_of::<OpenSslStack>() == 0`,
`align_of::<OpenSslStack>() == 1`. The growth/order contract is private in
`runtime::stack::Inner` and is unchanged: the functions did not move, and the
same `OPENSSL_sk_*` definitions still run.

### Cluster 2 — `runtime::obj` (pure constants; not reduced — recorded)

The nine gated sites name only `NID_*` **constants**: `NID_undef`, `NID_sha256`,
`NID_sha512`, the `t1_lib` digest/PKCS list (`NID_sha1`,
`NID_ecdsa_with_SHA*`, `NID_*WithRSAEncryption`, `NID_ML_DSA_*`, ...), and
`use crate::runtime::obj as o;` bound to `o::NID_*`. No site reads the NID
registry; every `o::` use is a `const` numeric.

They are, however, emitted by `forensics/tools/gen_nid_table.py` into
`src/runtime/obj_table.rs` alongside the immutable static registry tables
(`SO`, `NID_OBJS`, `SN_ORDER`, `LN_ORDER`, `OBJ_ORDER`, `SIGOID_*`). Extracting
the constants to a leaf therefore requires a generator change, and here that is
not a bounded conversion:

- The committed `obj_table.rs` is **stale relative to the current generator**.
  HEAD's file spells each `Asn1Object` entry over eight lines with `c"..."`
  literals; the current generator emits one line per entry, and chunks `SO` at
  12 values/line where the committed file has 16. Re-running `gen_nid_table.py`
  rewrites ~14,000 lines of unrelated static data (2567 insertions / 14365
  deletions), which would make this batch's diff unreviewable and would silently
  "fix" a pre-existing reproducibility divergence inside a conversion batch.
- Hand-editing a file whose own header says "GENERATED … do not edit by hand" is
  barred; copying the numbers into a hand-written leaf is barred by the module's
  documented rule ("say `crate::runtime::obj::NID_undef` rather than copy the
  number").

Verdict: `obj` stays counted at **9** gated sites. This is not a registry read at
the sites; it is generated-registry-data ownership. The stale-generator
divergence is recorded as a standing finding, not fixed here. (The
`use crate::runtime::obj as o;` at `statem_srvr.rs:7121` and
`statem_clnt.rs:5837` are `cfg(test)`-only and are also left as-is.)

### Gated measurement (`--cfg ossl_rs_artifact_ssl`, 71 modules gated)

| quantity | before (`70aaed1dc`) | after |
|---|---:|---:|
| total errors | 721 | **713** (−8) |
| `E0433` | 688 | 680 |
| `E0432` | 33 | 33 |
| `src/apps` | 615 | 615 |
| `src/ssl` | 82 | **74** (−8) |
| shared-internal | 24 | 24 |
| **libssl-artifact residual** | **106** | **98** (−8) |

No new error codes. Per-cluster `src/ssl` attribution: `stack` 8→0; `bio` 17,
`obj` 9, `ex_data` 3, `dso_shared` 3, `thread` 2, `foreign` 2, `secret` 1,
`member_slot` 1, `init` 1, `dir` 1 unchanged; non-`runtime` other 34 unchanged.

### Census (`split_owner_deps.py`, regenerated TSVs)

- `ssl → STATEFUL`: **100 → 91** (−9). The nine are the eight live site lines
  plus the `cfg(test)` line at `statem_srvr.rs:9221`.
- `ssl → STATELESS`: 567 (unchanged); `ssl` total owner edges: 667 → **658**
  (−9), because the nine edges now name `crate::evp_leaf`, a shared leaf that is
  deliberately not an `OWNER_TREES` entry (as for `ffi_guard`/`*_leaf`).
- `--check`: exit 0.

### ABI manifest (`abi_signature_manifest.py`)

Before and after identical: `agree=290 disagree=3 unresolved=29`; `--check`
exits 1 on the recorded `EVP_PKEY_get0_EC_KEY`, `EC_KEY_get0_group`,
`EC_GROUP_get_curve_name`. **`disagree` stayed 3.**

### `internal_export_check.py`

`6538 exported definitions, 246 non-authority, 7 declared internal, 267
crypto_abi foreign declarations` — **ok**.

### Seam (hard constraint)

No `#[no_mangle]` `CRYPTO_*` / `OPENSSL_sk_*` / `ERR_*` / `OBJ_*` /
`OPENSSL_cleanse` definition moved or changed: `src/runtime/stack.rs` and
`src/crypto_abi.rs` are byte-identical to `HEAD`.

### Gates (this change, default build)

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0, 0 errors, 0 warnings.
- Focused `cargo test --lib stack`: **19 passed; 0 failed**. `cargo test --lib
  obj`: **103 passed; 0 failed; 4 ignored**.
- `cargo test --lib -- --test-threads=4`: **2831 passed; 0 failed; 56 ignored**
  (floor met; ignored unchanged).
- `python3 forensics/tools/docs_consistency.py`: exit 0.
- `python3 forensics/tools/split_owner_deps.py --check`: exit 0.

### Memory / OOM record (§6.1, §24)

- Host `free -g` before the heavy commands: **available 24–25 GiB**; cap =
  `min(4g, available − 8) = 4g`; floor 2g met; one heavy command at a time;
  `CARGO_BUILD_JOBS=4`, `CARGO_PROFILE_TEST_DEBUG=0`, `--test-threads=4`. The
  existing court (`openssl-rs-court`) already ran at a 4 GiB cap; reused. No
  cgroup OOM and no `RLIMIT_DATA` abort (the gated `cargo check` exited 101, the
  expected resolution failure, not an abort). A leftover interposition probe
  from a prior session was spinning at 99% of one core; it is not this batch's
  and was not interrupted.

### Files changed

- `src/evp_leaf.rs` — size/align pin for `OpenSslStack`.
- `src/ssl/{d1_srtp,ssl_cert,ssl_ciph,ssl_conf,ssl_lib,ssl_rsa}.rs` and
  `src/ssl/statem/{statem_clnt,statem_srvr}.rs` — name
  `crate::evp_leaf::OpenSslStack`.
- `forensics/rt-split/SPLIT-OWNER-{DEPS,CLASS}.tsv` — regenerated.

### Residual (not done here)

- `bio` (17), `obj` (9, above), `packet` (15), runtime-other (14) and
  non-`runtime` other (34).
- This claims a source-coupling reduction only; it makes no link/load/runtime
  claim about a two-DSO product.

---

## Shared-leaf purity: the seven remaining leaf errors removed (2026-12-06, HEAD `e19e18fdf`)

A leaf-only repair. The six shared boundary modules (`crypto_abi`, `evp_leaf`,
`asn1_leaf`, `asn1_flags`, `err_shim`, `err_reasons`) are deliberately built into
both artifacts, so none of them may name a gated implementation module. The
`x509_leaf` leaf (also shared) is measured here because five of the seven leaf
references were in it. Candidate: `e19e18fdf` + this change. **A gated-compile
error count is a source-coupling metric, not evidence of a working split
artifact.**

### Gate used

Scratch `court/rt-split-scratch-e/` (`git archive HEAD | tar -x`, then the
working `src/` overlaid so the tree under repair is measured; `forensics/`
copied from the archive so `build.rs` resolves). `#[cfg(not(ossl_rs_artifact_ssl))]`
added to the same 71 crypto-only modules; the six shared modules were not gated.
Command, inside the court: `RUSTFLAGS="--cfg ossl_rs_artifact_ssl" cargo check
--lib --manifest-path court/rt-split-scratch-e/Cargo.toml --message-format=short`.

### The seven errors, verbatim (before)

```
src/evp_leaf.rs:24:12: error[E0433]: cannot find `bn` in `crate`: could not find `bn` in the crate root
src/evp_leaf.rs:25:12: error[E0433]: cannot find `runtime` in `crate`: could not find `runtime` in the crate root
src/x509_leaf.rs:34:12: error[E0433]: cannot find `runtime` in `crate`: could not find `runtime` in the crate root
src/x509_leaf.rs:35:12: error[E0433]: cannot find `runtime` in `crate`: could not find `runtime` in the crate root
src/x509_leaf.rs:36:12: error[E0433]: cannot find `runtime` in `crate`: could not find `runtime` in the crate root
src/x509_leaf.rs:37:12: error[E0433]: cannot find `runtime` in `crate`: could not find `runtime` in the crate root
src/x509_leaf.rs:38:12: error[E0433]: cannot find `runtime` in `crate`: could not find `runtime` in the crate root
```

### Per-item disposition

| error | gated item | why it was there | disposition |
|---|---|---|---|
| `evp_leaf.rs:24` | `crate::bn::limbs::Limb` | pure alias `type Limb = u64`, used as the element type of `BigNum.d: Vec<Limb>` | **moved to a leaf**: the alias now lives in `evp_leaf` (where `BigNum` is defined) with `size_of`/`align_of` pins; `bn::limbs` re-exports it. |
| `evp_leaf.rs:25` | `crate::runtime::thread::CryptoRwlock` | pointer-only fields `lock: *mut CryptoRwlock` in `EvpPkey` and `Dh` | **opaque handle**: `CryptoRwlockHandle { _opaque: [u8; 0] }` in `evp_leaf` (size/align pinned); owners cast to `runtime::thread::CryptoRwlock` at the lock/unlock boundary. |
| `x509_leaf.rs:34` | `crate::runtime::mem_coords::SeamFile` | parameter type of `PropqSlot::clear`/`StoreCtxPropqSlot::clear` | **repointed**: `SeamFile` already lives in the shared leaf `crate::mem_coords`; the import now names it directly. |
| `x509_leaf.rs:35` | `crate::runtime::member_slot::{CStrSlot, EmptyCStrSlot}` | field/return types of the `PropqSlot`/`StoreCtxPropqSlot` wrappers | **moved to a leaf**: `member_slot` is stateless, so it became `crate::member_slot`, reaching `CRYPTO_free` through `crypto_abi` and `OwnedCStr` through `owned_leaf`; `runtime::member_slot` re-exports it, and the private-`propq` compile-time one-writer invariant is preserved. |
| `x509_leaf.rs:36` | `crate::runtime::stack::OPENSSL_sk_num` | call in the `danetls_enabled` predicate | **repointed**: the symbol is already declared at the shared boundary as `crypto_abi::OPENSSL_sk_num`; the import (and the `#[cfg(test)]` `OPENSSL_sk_{free,new_null,push}` helpers) now name `crypto_abi`. |
| `x509_leaf.rs:37` | `crate::runtime::thread::CryptoRwlock` | pointer-only fields `lock` in `X509` and `X509Store` | **opaque handle**: same `CryptoRwlockHandle`; owners cast at the boundary. |
| `x509_leaf.rs:38` | `crate::runtime::time::TimeT` | field type `check_time: TimeT` in `X509VerifyParam` | **moved to a leaf**: the pure alias `type TimeT = c_long` now lives in the new shared leaf `crate::time_leaf` with size/align pins; `runtime::time` re-exports it. |

No `#[allow(...)]` was added, no shared module was gated, and no state was
moved into a leaf. `CryptoRwlockHandle`, `Limb` and `TimeT` are pure
layout/alias types; the four `lock` fields are pointer-only, so casting at the
lock boundary asserts nothing about `CryptoRwlock`'s layout. The existing
`size_of`/`offset_of` pins on `EvpPkey`, `Dh`, `X509`, `X509Store` and
`X509VerifyParam` still hold (the pointer-width field type is unchanged in
extent and alignment).

### Leaf purity (six shared modules + `x509_leaf`)

Counts are code occurrences, excluding comment lines (the `static` /
`thread_local!` / `OnceLock` hits in `err_shim`, `evp_leaf`, `asn1_leaf` and
`crypto_abi` are doc comments that *state the absence* of such state). The
modules are single files; there are no direct submodules.

| module | file | `static` | `thread_local!` | `OnceLock`/`OnceCell` | gated `use crate::<gated>` |
|---|---|---:|---:|---:|---:|
| `crypto_abi` | `src/crypto_abi.rs` | 0 | 0 | 0 | **1** (`pub(crate) use crate::evp::pkey::evp_pkey_keygen` — recorded deliberate remainder) |
| `evp_leaf` | `src/evp_leaf.rs` | 0 | 0 | 0 | 0 |
| `asn1_leaf` | `src/asn1_leaf.rs` | 0 | 0 | 0 | 0 |
| `asn1_flags` | `src/asn1_flags.rs` | 0 | 0 | 0 | 0 |
| `err_shim` | `src/err_shim.rs` | 0 | 0 | 0 | 0 (`use crate::crypto_abi` is shared) |
| `err_reasons` | `src/runtime/err_reasons.rs` | 0 | 0 | 0 | 0 |
| `x509_leaf` | `src/x509_leaf.rs` | 0 | 0 | 0 | 0 |

No shared leaf reaches real state. The single remaining gated reference in the
six is `crypto_abi`'s recorded `evp_pkey_keygen` re-export, which is not touched
here.

### Gated measurement (before → after)

| quantity | before | after |
|---|---:|---:|
| raw whole-check | 696 | **689** (−7) |
| `E0433` | 664 | 657 |
| `E0432` | 32 | 32 |
| `src/apps` | 615 | 615 |
| `src/ssl` | 73 | 73 |
| `shared-internal` | 8 (`crypto_abi` 1, `x509_leaf` 5, `evp_leaf` 2) | **1** (`crypto_abi` 1) |
| **libssl-artifact residual** | **81** | **74** (−7) |

Per-file attribution of the removed seven: `x509_leaf` 5→0, `evp_leaf` 2→0.
`crypto_abi` stays at 1 (`evp_pkey_keygen`, recorded deliberate remainder). No
new error codes (still only `E0432`/`E0433`); the rustc cap is absent.

### Gates (this change, default build)

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0, 0 errors.
- Focused: `member_slot` 22, `x509_leaf` 3, `pkey` 70, `dh` 102 (2 ignored),
  `x509_lu` 6, `v3_purp` 8, `pcy_cache` 4 — all 0 failed; `evp_leaf`/`time_leaf`
  have no tests.
- `cargo test --lib -- --test-threads=4`: **2831 passed; 0 failed; 56 ignored**
  (floor met; ignored unchanged).
- `forensics/tools/abi_signature_manifest.py --check`: exit 0,
  `agree=312 disagree=0 unresolved=10`.
- `forensics/tools/internal_export_check.py`: exit 0, `6538 exported definitions,
  246 non-authority, 7 declared internal, 267 crypto_abi foreign declarations`.
- `forensics/tools/docs_consistency.py`: exit 0.

### Memory / OOM record (§6.1, §24)

- Host `free -g`: **available 36 GiB** at admission, 37 GiB before the full
  suite. Running court `openssl-rs-court` cap `10737418240` B (10 GiB),
  `--memory-swap` equal; `OPENSSL_RS_COURT_DATA=16 GiB` per exec; one heavy
  command at a time; `CARGO_BUILD_JOBS=4`, `--test-threads=4`. No cgroup OOM, no
  `RLIMIT_DATA` abort (the gated check's exit 101 is the expected resolution
  failure).

### Files changed

- `src/evp_leaf.rs` — `Limb` alias + pins, `CryptoRwlockHandle`; two `lock`
  fields.
- `src/x509_leaf.rs` — imports repointed (`crypto_abi`, `mem_coords`,
  `member_slot`, `time_leaf`, `CryptoRwlockHandle`); two `lock` fields; test-only
  sk helpers repointed.
- `src/bn/limbs.rs` — re-export `crate::evp_leaf::Limb`.
- `src/time_leaf.rs` (new) — `TimeT` alias + pins; `src/lib.rs` declares it;
  `src/runtime/time.rs` re-exports it.
- `src/member_slot.rs` (moved from `src/runtime/`), `src/runtime/mod.rs`
  re-exports it; its imports now name `crypto_abi`/`mem_coords`/`owned_leaf`.
- `src/evp/{pkey,keymgmt_lib}.rs`, `src/dh/{key,object}.rs`,
  - `src/x509/{pcy_cache,v3_purp,x509_lu}.rs` — cast the four `lock` fields to the
  concrete `CryptoRwlock` at the lock/unlock boundary.

## SSL residual: four clusters routed through shared leaves (2026-12-06, HEAD `6c78fe229`)

**A gated-compile error count is a source-coupling metric, not evidence of a working
split artifact.** Candidate: `6c78fe229` + this change. The gate is
`court/rt-split-scratch-e/` refreshed from the working `src/`, the 71 crypto-only
modules gated with `#[cfg(not(ossl_rs_artifact_ssl))]` by `court/rt-split-gate.py`;
inside the court:
`RUSTFLAGS="--cfg ossl_rs_artifact_ssl" cargo check --lib --manifest-path court/rt-split-scratch-e/Cargo.toml --message-format=short`.
The new leaves (`bio_leaf`, `bio_sys_leaf`, `bio_owned_leaf`) and the other shared
modules are **not** gated.

### `src/ssl` clusters (before: 73 errors)

Counts are error occurrences; a multi-name `use` is one error but may yield several
census edges.

| # | cluster | before | files | technique | disposition |
|---:|---|---:|---:|---|---|
| 1 | `runtime::bio` type + `BIO_*` constants | 12 | 9 | **(D)** `Bio`/`BioMethod`/`BioPollDescriptor` already in `evp_leaf`; **(C)** constants to `bio_leaf` | cleared 12 |
| 2 | `packet` (`Wpacket`/`Packet`, `WPACKET_*`) | 15 | 5 | needs-design | retained |
| 3 | `runtime::obj` (`NID_*`) | 9 | 4 | needs-design | retained (`obj_table` has `static` tables + `Asn1Object`) |
| 4 | `mac::hmac` (`HMAC_*`, `HmacCtx`) | 5 | 1 | needs-design | retained (reaches gated `evp::digest`/`evp::mac`) |
| 5 | `runtime::bio::owned` (`OwnedCtx`/`CtxDestroy`) | 3 | 3 | **(C)** `owned.rs` → `bio_owned_leaf` | cleared 3 |
| 6 | `runtime::ex_data` (`CRYPTO_get/set_ex_data`, `CRYPTO_EX_INDEX_*`) | 3 | 3 | **(A)** ABI in `crypto_abi`; **(C)** index consts in `evp_leaf` | cleared 3 |
| 7 | `runtime::dso_shared` | 3 | 3 | needs-design | retained (Rust fns, not `extern "C"`) |
| 8 | `context` (`OSSL_LIB_CTX`, dispatch) | 3 | 3 | needs-design | retained |
| 9 | `runtime::bio::sys` (`strlen`, `memcmp`) | 2 | 2 | **(C)** `sys.rs` → `bio_sys_leaf` | cleared 2 |
| 10 | `runtime::thread` (`CRYPTO_THREAD_*`, `CryptoRwlock`) | 2 | 2 | needs-design | retained (definitions take gated `CryptoRwlock`) |
| 11 | `runtime::foreign` (`OwnedCtx`) | 2 | 2 | needs-design | retained (`FreeOnDrop` impls name gated types) |
| 12 | `store` (`store_lib`, `OSSL_STORE_INFO_*`) | 2 | 1 | needs-design | retained |
| 13 | `params` (`params::build`, `params::END`) | 2 | 2 | needs-design | retained |
| 14 | `runtime::init` (`OpenSslInitSettings`, `OPENSSL_INIT_*`) | 1 | 1 | **(D)** type to `init_leaf`; **(C)** consts to `init_leaf` | cleared 1 |
| 15 | `runtime::member_slot` (`CStrSlot`) | 1 | 1 | **(D)** repoint to `crate::member_slot` | cleared 1 |

Retained singles: `runtime::dir` 1, `runtime::secret` 1,
`crypto_async`/`ct`/`srp`/`dh`/`ml_kem`/`provider` 1 each.

### What changed (per cluster)

- **bio_leaf (C+D)** — moved the contiguous `bio.h` constant block (258 `pub const`)
out of `runtime/bio/mod.rs` into a new `pub mod bio_leaf`, re-exporting the BIO
ABI types from `evp_leaf`; `runtime::bio` now `pub use crate::bio_leaf::*;`.
`BioMethod`'s `unsafe impl Sync` moved beside the type in `evp_leaf`: it had been
in the gated `runtime::bio`, which made `bio_ssl`'s `static METHODS_SSLP: BioMethod`
fail `Sync` once the type resolved — the single new error the first pass surfaced,
fixed at the type's home rather than at the use site.
- **bio_sys_leaf (C)** — `src/runtime/bio/sys.rs` → `src/bio_sys_leaf.rs` (pure libc
declarations, no Rust state); `runtime::bio::sys` is a `pub(crate) use` alias.
- **bio_owned_leaf (C)** — `src/runtime/bio/owned.rs` → `src/bio_owned_leaf.rs`;
its only non-test gated deps were `runtime::mem` (repointed to `crypto_abi` for
`CRYPTO_*`) and `SEAM_MALLOC_ALIGN` (moved to `mem_coords`); the `release_probe`
calls are `#[cfg(test)]`. The `#[path]` model file moved to `src/owned_ctx_model.rs`.
- **init_leaf (C+D)** — `OPENSSL_INIT_{ADD_ALL_CIPHERS,ADD_ALL_DIGESTS,LOAD_CONFIG}`
moved to `init_leaf`; `OpenSslInitSettings` was already there.
- **ex_data (A)** — `CRYPTO_get_ex_data`/`CRYPTO_set_ex_data` declared in
`crypto_abi` with `# Safety`, an ungated declaration-side coercion and a
`#[cfg(not(ossl_rs_artifact_ssl))]` definition-side coercion (definitions stay in
`runtime::ex_data`); `CRYPTO_EX_INDEX_{SSL,SSL_CTX,SSL_SESSION,X509_STORE_CTX}`
moved to `evp_leaf` beside `CryptoExData`. The accessors keep `*const/*mut CryptoExData`.
- **member_slot (D)** — `crate::runtime::member_slot::CStrSlot` → `crate::member_slot::CStrSlot`.

No `#[allow(...)]` added; no shared module gated; no state moved into a leaf; no
`Rust`-ABI helper turned into a fabricated C export; no `void *` erasure.

### Gated measurement (before → after)

| quantity | before | after |
|---|---:|---:|
| raw whole-check | 689 | 667 |
| `E0433` | 657 | 635 |
| `E0432` | 32 | 32 |
| `src/apps` | 615 | 615 |
| `src/ssl` | 73 | **51** |
| shared-internal (`crypto_abi`) | 1 | 1 |
| **libssl residual** | **74** | **52** (−22) |

No new error codes (still only `E0432`/`E0433`). Per-cluster: bio type/consts −12,
bio::sys −2, bio::owned −3, ex_data −3, init −1, member_slot −1.

### Census (`split_owner_deps.py`, regenerated TSVs)

Before verified from a pristine `git archive HEAD` export → after:

- `ssl → STATEFUL`: **90 → 67** (−23)
- `ssl → STATELESS`: 567 → 569
- `ssl` total (old metric): 657 → 636

### ABI manifest (`abi_signature_manifest.py --check`)

exit 0, `agree=314 disagree=0 unresolved=10` (was 312; +2 for the ex_data
accessors). `disagree` stayed 0.

### `internal_export_check.py`

`--static-only`: exit 0 (`6538 exported definitions, 246 non-authority, 7 declared
internal, 267 crypto_abi foreign declarations`). Full mode (reads the prebuilt
`artifacts/phase2` DSO) exits 1 on that **stale** DSO: `openssl_rs_thread_local_*`,
`openssl_rs_thread_event_*`, `openssl_rs_evp_pkey_q_keygen`, `openssl_rs_err_set_error`,
`openssl_rs_ffi_panic_recorded` are `LOCAL` in the older `libcrypto.so.3`. None is
touched by this batch; a full-mode pass needs the DSO rebuilt (recorded, not claimed).

### Other checks

- `docs_consistency.py`: exit 0.
- `generated_obj_table_check.py`: exit 0.

### Gates (this change, default build)

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0, 0 warnings/errors.
- `cargo test --lib -- --test-threads=4`: **2831 passed; 0 failed; 56 ignored**
  (floor met; ignored unchanged).

### Memory / OOM record (§6.1, §24)

Host `free -g` available 33–34 GiB at every admission. Running court
`openssl-rs-court` cap `10737418240` B (10 GiB), `--memory-swap` equal;
`OPENSSL_RS_COURT_DATA=16 GiB` per exec; one heavy command at a time;
`CARGO_BUILD_JOBS=4`, `--test-threads=4`. No cgroup OOM, no `RLIMIT_DATA` abort
(the gated check's exit 101 is the expected resolution failure).

### Files changed

- `src/bio_leaf.rs` (new) — 258 `bio.h` constants + BIO type re-exports.
- `src/bio_sys_leaf.rs` (moved from `src/runtime/bio/sys.rs`),
  `src/bio_owned_leaf.rs` (moved from `src/runtime/bio/owned.rs`),
  `src/owned_ctx_model.rs` (moved test model).
- `src/lib.rs` — declares the three leaves.
- `src/runtime/bio/mod.rs` — `owned`/`sys` aliases, constants re-exported from
  `bio_leaf`, `Sync for BioMethod` removed (moved to `evp_leaf`).
- `src/evp_leaf.rs` — `CRYPTO_EX_INDEX_*` constants + shared `Sync for BioMethod`.
- `src/init_leaf.rs` — `OPENSSL_INIT_*` constants.
- `src/mem_coords.rs` — `SEAM_MALLOC_ALIGN`; `src/runtime/mem.rs` re-exports it.
- `src/runtime/init.rs`, `src/runtime/ex_data.rs` — re-export moved items.
- `src/crypto_abi.rs` — ex_data ABI declarations + coercions.
- `src/ssl/{bio_ssl,d1_lib,ssl_cert,ssl_ciph,ssl_sess,ssl_rsa,ssl_rsa_legacy,ssl_txt,s3_lib,ssl_init,ssl_lib}.rs`,
  `src/ssl/record/rec_layer_s3.rs`, `src/ssl/rio/poll_immediate.rs` — repointed imports/expressions.
- `forensics/rt-split/SPLIT-OWNER-{DEPS,CLASS}.tsv` — regenerated.

### Residual (not done here)

`src/ssl` 51: `packet` 15; `runtime::obj` 9; `mac::hmac` 5; `context` 3;
`runtime::dso_shared` 3; `store` 2; `params` 2; `runtime::thread` 2;
`runtime::foreign` 2; `runtime::dir` 1; `runtime::secret` 1;
`crypto_async`/`ct`/`srp`/`dh`/`ml_kem`/`provider` 1 each. `crypto_abi`'s recorded
`evp_pkey_keygen` remainder (1) untouched.

---

## Re-derived blockers and shared-leaf batch (2026-12-06, HEAD `dd492ad3e` + this change)

**A gated-compile error count is a source-coupling metric, not evidence of a working
split artifact.** Candidate: `dd492ad3e` + this change. Gate: `court/rt-split-scratch-e/`
refreshed from the working `src/`, the 71 crypto-only modules gated by
`court/rt-split-gate.py`, the shared boundary modules and the new leaves **ungated**;
inside the court:
`RUSTFLAGS="--cfg ossl_rs_artifact_ssl" cargo check --lib --manifest-path court/rt-split-scratch-e/Cargo.toml --message-format=short`.

### Re-derived blocker table (today's tree, not the recorded reason)

The recorded reasons were re-checked against the current source. Where a reason no
longer holds it is corrected below rather than silently replaced.

| cluster | n | recorded reason | re-derived on today's tree |
|---|---:|---|---|
| `packet` (`WPACKET_*`, `Wpacket`) | 15 | reaches gated runtime subtrees | **stale.** The non-test reach is `BufMem` (already `x509_leaf`), `BUF_MEM_grow`, and `quic_vlint`. `WPACKET_*` are `pub(crate) unsafe extern "C" fn` but **not** `#[no_mangle]`, so (A) was not used and no C export was fabricated. |
| `runtime::obj` (`NID_*`) | 9 | `obj_table` has static tables | **holds.** `src/runtime/obj_table.rs` is generator-owned (`gen_nid_table.py`) and interleaves 1504 `NID_*` constants with `Asn1Object` static tables; no static-free slice is addressable without a generator change. |
| `mac::hmac` | 5 | reaches `evp::digest`/`evp::mac` | **holds.** `HmacCtx` is concrete and embeds gated `evp` types; the module owns `static mut STATIC_MD`. The functions are `#[no_mangle]`, but (B) cannot satisfy `OwnedCtx<HmacCtx>` because its `FreeOnDrop` impl is on the gated type. |
| `context` | 3 | registry/global | **partly stale.** `OSSL_LIB_CTX_*` are exported and (A)-declarable; `OsslDispatch`/`function_ptr_for`/`OSSL_DISPATCH_END` in `src/context/dispatch.rs` have no non-test state (its only `static` is inside `mod tests`), so (C) is available. Not implemented in this batch. |
| `runtime::dso_shared` | 3 | not `extern "C"` | **holds.** The module owns `static LIBCRYPTO_HANDLE`/`_STATE`/`BRIDGE_LAYOUT` and reaches gated `runtime::conf`/`runtime::err`; its functions are Rust fns, so (A) is unavailable. |
| `store` | 2 | by-value types / stateful | **holds.** `OsslStoreCtx`/`OsslStoreInfo` are concrete structs in gated `store_lib`; the exported functions would need the (B) handle-wrapper pattern. The `OSSL_STORE_INFO_*` constants are pure and (C)-clearable. |
| `params` | 2 | — | **split.** `params::END` is pure and was cleared (D); `params::build::OSSL_PARAM_BLD_*` operate on a concrete stateful `OSSL_PARAM_BLD`, so the handle-wrapper pattern remains. |
| `runtime::thread` | 2 | definitions take gated `CryptoRwlock` | **stale.** `CryptoRwlock` is already the opaque `[u8; 0]` handle; (B) moved it to `thread_leaf`, (A) declared the exported `CRYPTO_THREAD_*` functions. |
| `runtime::foreign` | 2 | `FreeOnDrop` impls name gated types | **partly stale.** `OwnedCtx<T>` is pure (C). Its EVP `FreeOnDrop` impls had to be repointed to `evp_leaf` types + `crypto_abi` releases; the HMAC impl stays gated. |
| singleton `ml_kem` | 1 | — | **stale.** `ML_KEM_SHARED_SECRET_BYTES` is a pure `usize` constant; cleared (C). |
| singleton `runtime::dir` | 1 | — | **holds.** `OpenSslDirCtx` is a concrete struct in gated `runtime::dir`; handle-wrapper needed. |
| singleton `runtime::secret` | 1 | — | **holds.** `SecretBuf` calls gated `runtime::alloc::try_zeroed` and `runtime::mem::cleanse`. |
| singleton `crypto_async` | 1 | — | **holds.** `AsyncWaitCtx`/`OsslAsyncFd` are concrete in gated `src/async/async_wait.rs`; handle-wrapper needed. |
| singleton `ct` | 1 | — | **holds.** `CtlogStore` is concrete in gated `src/ct/ct_log.rs`; handle-wrapper needed. |
| singleton `provider` | 1 | — | **holds.** `tls_group_tls_name` reads `static PARAM_GROUP_LIST`/`GROUP_LIST` in `src/provider/capabilities.rs`. |
| singleton `dh` | 1 | — | **holds.** `dh::Dh` is a concrete stateful type. |
| singleton `srp` | 1 | — | **holds.** `SRP_*` are exported but operate on the module's default-group state. |

**Count correction.** The earlier table said "six singletons | 1 each" (49 sites), but the
residual is 51. There are **eight** singleton clusters: `dir`, `secret`, `crypto_async`,
`ct`, `ml_kem`, `provider`, `dh`, `srp`. The earlier "six" is corrected here; it is not
a seventh cluster that disappeared.

### Implemented (21 cleared)

| cluster | n | technique | what moved |
|---|---:|---|---|
| `packet` | 15 | **(C)** | `src/packet.rs` → `src/packet_leaf.rs` (no non-test state; `thread_local` is `#[cfg(test)]`). `src/packet.rs` is a gated re-export. `ssl` imports `crate::packet_leaf::*`. |
| `quic_vlint` dependency | — | **(C)** | `src/quic_vlint.rs` → `src/quic_vlint_leaf.rs` (pure constants + arithmetic). Gated alias retained so the 71-module gate is unchanged; `packet_leaf` selects the canonical crypto path in the default build and the leaf under `ossl_rs_artifact_ssl`. |
| `BUF_MEM_grow` dependency | — | **(A)** | Declared in `crypto_abi` (the definition is `#[no_mangle]` in gated `runtime::buffer`); declaration- and definition-side coercions added. |
| `runtime::thread` | 2 | **(B)+(A)** | `CryptoRwlock` (`[u8; 0]`) moved to `src/thread_leaf.rs`; five `CRYPTO_THREAD_*` functions declared in `crypto_abi`. `ssl_lib`/`ssl_sess` repointed. |
| `runtime::foreign` | 2 | **(C)/(D)** | `src/runtime/foreign.rs` → `src/foreign_leaf.rs`; the stale crypto-side stub was deleted. EVP `FreeOnDrop` impls repointed to `evp_leaf` + `crypto_abi`; HMAC impl gated `#[cfg(not(ossl_rs_artifact_ssl))]`. |
| `ml_kem` singleton | 1 | **(C)** | `ML_KEM_SHARED_SECRET_BYTES` → `src/ml_kem_leaf.rs`; `ml_kem` re-exports it. |
| `params::END` | 1 | **(C)/(D)** | `OSSL_PARAM_END` moved beside `OsslParam` in `evp_leaf`; `params::END` aliases it. |

No `#[allow(...)]` added; no shared module gated; no static moved into a leaf; no
Rust-ABI helper turned into a fabricated C export; no `void *` erasure.

### Gated measurement (before → after)

| quantity | before | after |
|---|---:|---:|
| raw whole-check | 667 | **646** |
| `E0433` | 635 | **619** |
| `E0432` | 32 | **27** |
| `src/apps` | 615 | 615 |
| `src/ssl` | 51 | **30** |
| shared-internal (`crypto_abi`) | 1 | 1 |
| **libssl residual** | **52** | **31** (−21) |

No new error codes (still only `E0432`/`E0433`). Per-cluster: `packet` −15,
`runtime::thread` −2, `runtime::foreign` −2, `ml_kem` −1, `params::END` −1. The `1`
shared-internal site is the recorded `crypto_abi` `evp_pkey_keygen` remainder, untouched.

### Census (`split_owner_deps.py`, regenerated TSVs)

- `ssl → STATEFUL`: **67 → 61** (−6)
- `ssl → STATELESS`: 569 → **547**
- `ssl` total (old metric): 636 → **608**
- `ssl → UNRESOLVED`: 0

### Checks

- `abi_signature_manifest.py --check`: exit 0, `agree=320 disagree=0 unresolved=10`
  (was 314; +6 for `BUF_MEM_grow` and the five `CRYPTO_THREAD_*` declarations).
  `disagree` stayed 0.
- `internal_export_check.py --static-only`: exit 0 (`6538 exported definitions, 246
  non-authority, 7 declared internal, 267 crypto_abi foreign declarations`).
- `docs_consistency.py`: exit 0 (the 5 declared kernel non-passes remain non-passes).
- `generated_obj_table_check.py`: exit 0 (`obj_table.rs` byte-identical; untouched).

### Gates (this change, default build)

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0, 0 errors/warnings.
- `cargo test --lib -- --test-threads=4`: **2831 passed; 0 failed; 56 ignored**
  (floor met; ignored unchanged).

### Memory / OOM record (§6.1, §24)

Host `free -g` available 33–34 GiB at every admission. Running court
`openssl-rs-court` cap `10737418240` B (10 GiB), `--memory-swap` equal;
`OPENSSL_RS_COURT_DATA=16 GiB` per exec; one heavy command at a time;
`CARGO_BUILD_JOBS=4`, `--test-threads=4`. Court `memory.events`: `oom=0 oom_kill=0`;
`memory.peak` 4.51 GiB. No `RLIMIT_DATA` abort (the gated check's exit 101 is the
expected resolution failure).

### Files changed

- New leaves: `src/packet_leaf.rs`, `src/quic_vlint_leaf.rs`, `src/thread_leaf.rs`,
  `src/foreign_leaf.rs`, `src/ml_kem_leaf.rs`.
- `src/packet.rs`, `src/quic_vlint.rs` — gated re-exports of the moved code.
- `src/runtime/foreign.rs` — deleted (its only users were repointed; the old re-export
  became unused).
- `src/runtime/thread.rs` — re-exports `CryptoRwlock` from `thread_leaf`.
- `src/runtime/mod.rs`, `src/lib.rs` — module declarations.
- `src/crypto_abi.rs` — `BUF_MEM_grow` + `CRYPTO_THREAD_*` declarations and coercions.
- `src/evp_leaf.rs` — `OSSL_PARAM_END` beside `OsslParam`.
- `src/foreign_leaf.rs` — EVP `FreeOnDrop` impls repointed to leaves; HMAC impl gated.
- `src/params/mod.rs`, `src/ml_kem/mod.rs` — re-export the moved constants.
- `src/ssl/{ssl_lib,ssl_sess,ssl_t1_lib,ssl_tls13_enc}.rs`,
  `src/ssl/statem/{statem_clnt,statem_srvr,extensions_clnt,extensions_srvr}.rs` — repointed.
- `forensics/rt-split/SPLIT-OWNER-{DEPS,CLASS}.tsv` — regenerated.

### Residual (not done here)

`src/ssl` 30: `runtime::obj` 9; `mac::hmac` 5; `context` 3; `runtime::dso_shared` 3;
`store` 2; `params::build` 1; `runtime::secret` 1; `crypto_async` 1; `ct` 1;
`provider` 1; `runtime::dir` 1; `dh` 1; `srp` 1. Plus the `crypto_abi`
`evp_pkey_keygen` remainder (1). Each remaining item names its current blocker in the
re-derived table above; none is claimed discharged.

---

## NID leaf and context leaf/ABI batch (2026-12-06, HEAD `da4339231` + this change)

**A gated-compile error count is a source-coupling metric, not evidence of a working
split artifact.** Candidate: `da4339231` + this change. Gate: `court/rt-split-scratch-e/`
refreshed from the working `src/` (changed files copied, `lib.rs` re-gated), the 71
crypto-only modules gated by `court/rt-split-gate.py`, the shared boundary modules and
the new leaves (`nid_leaf`, `dispatch_leaf`) **ungated**; inside the court:
`RUSTFLAGS="--cfg ossl_rs_artifact_ssl" cargo check --lib --manifest-path court/rt-split-scratch-e/Cargo.toml --message-format=short`.

### Target 1 — `runtime::obj` (`NID_*`): generator change, 9 sites

`src/runtime/obj_table.rs` interleaved 1504 `NID_*` constants with the `Asn1Object`
static tables, so naming any constant named the tables. `forensics/tools/gen_nid_table.py`
now emits **two** files from the same parsed authority data:

- `src/nid_leaf.rs` — the `NID_*` constants only (`pub(crate) const NID_*: c_int`),
  with the `c_int` import; no static tables, no `Asn1Object`.
- `src/runtime/obj_table.rs` — `NUM_*`, `SO`, `NID_OBJS`, the sort orders and the
  sigoid tables (unchanged content).

`src/runtime/obj.rs` adds `pub(crate) use crate::nid_leaf::*;` beside the existing
`pub(crate) use obj_table::*;`, so every `crate::runtime::obj::NID_*` path still
resolves; `src/lib.rs` declares `pub(crate) mod nid_leaf;`. The nine `src/ssl` sites now
name `crate::nid_leaf`:

| file | sites |
|---|---:|
| `ssl/statem/statem_srvr.rs` | 4 (`3200`, `3243`, `3248`, `3253`) |
| `ssl/t1_lib.rs` | 3 (`84`, `1207`, `1230`) |
| `ssl/ssl_ciph.rs` | 1 (`64`) |
| `ssl/ssl_lib.rs` | 1 (`120`) |

**Value identity (semantic, not byte count).** Parsing
`pub(crate) const (NID_\w+): c_int = (-?\w+);` over the pre-change table and the new leaf:
**1504 names and values before, 1504 after, maps identical** (`a == b`, 0 only-before,
0 only-after, 0 value differences). The table suffix from `// --- Serialized OID content
octets` onward is **byte-identical** to the committed pre-change file (391,092 bytes);
`grep -c 'pub(crate) const NID_' src/runtime/obj_table.rs` is now **0**.

`forensics/tools/generated_obj_table_check.py` now has a second `Spec` (`nid_leaf`) and
redirects both generator outputs to scratch for each run, so **both** `src/nid_leaf.rs`
and `src/runtime/obj_table.rs` are compared byte-for-byte; `--only nid_leaf
--negative-control` fires on a one-byte perturbation. No output was hand-edited.

### Target 2 — `context`: 3 sites, re-derived and implemented

The recorded reason ("registry/global; `dispatch.rs` has no non-test state — not
implemented") was **re-verified and holds**: `src/context/dispatch.rs` had only
`use core::ffi::{c_int, c_long, c_void};` and a `#[cfg(test)]` module; its only `static`
was inside the tests. The three sites split soundly:

| technique | site | what changed |
|---|---|---|
| **(C) leaf** | `quic/quic_tls_api.rs:25` (`function_ptr_for`, `OsslDispatch`, `OSSL_DISPATCH_END`) | whole `dispatch.rs` moved to `src/dispatch_leaf.rs` (no non-test state, `core::ffi` only); `src/context/dispatch.rs` is now `pub use crate::dispatch_leaf::*;`, keeping the existing paths; `src/lib.rs` declares `pub(crate) mod dispatch_leaf;`. |
| **(A) ABI** | `ssl/ssl_ciph.rs:43` (`OSSL_LIB_CTX_get_data`), `ssl/ssl_mcnf.rs:27` (`OSSL_LIB_CTX_get_conf_diagnostics`, `OSSL_LIB_CTX_set0_default`) | declared in `crypto_abi` as `unsafe extern "C"` with `# Safety`; both take/return the opaque `OSSL_LIB_CTX *` as `*mut c_void`, so no gated type is named. Gated `#[cfg(not(ossl_rs_artifact_ssl))]` definition-side coercions point at `crate::context::*`. The two call sites repointed to `crate::crypto_abi::*`. |

No `#[allow(...)]` added; no shared module gated; no static moved into a leaf; no C export
fabricated (the leaf is pure Rust and the two functions are already `#[no_mangle]`
exports); no type erased to `void *` beyond the authority's own opaque-handle form.

### Gated measurement (before → after)

| quantity | before | after |
|---|---:|---:|
| raw whole-check | 646 | **634** |
| `E0433` | 619 | **612** |
| `E0432` | 27 | **22** |
| `src/apps` | 615 | 615 |
| `src/ssl` | 30 | **18** |
| shared-internal (`crypto_abi`) | 1 | 1 |
| **libssl residual** | **31** | **19** (−12) |

No new error codes (still only `E0432`/`E0433`). Per-cluster: `runtime::obj` −9,
`context` −3. `src/ssl` `runtime::obj`/`context` hits are now **0**. The `1` shared-internal
site is still the recorded `crypto_abi` `evp_pkey_keygen` remainder, untouched.

### Census (`split_owner_deps.py`, regenerated TSVs)

- `ssl → STATEFUL`: **61 → 49** (−12)
- `ssl → STATELESS`: 547 → **549** (+2: the two new leaves)
- `ssl` total (old metric): 608 → **598**
- `ssl → UNRESOLVED`: 0

### Checks

- `abi_signature_manifest.py --check`: exit 0, `agree=323 disagree=0 unresolved=10`
  (was 320; +3 for the three `OSSL_LIB_CTX_*` declarations). `disagree` stayed 0.
- `internal_export_check.py --static-only`: exit 0 (`6538 exported definitions, 246
  non-authority, 7 declared internal, 270 crypto_abi foreign declarations`; was 267, +3).
- `docs_consistency.py`: exit 0 (the 5 declared kernel non-passes remain non-passes).
- `generated_obj_table_check.py`: exit 0 (both `obj_table.rs` and `nid_leaf.rs`
  byte-identical; negative control fires).

### Gates (this change, default build)

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0, 0 errors/warnings.
- `cargo test --lib obj -- --test-threads=4`: 103 passed; 0 failed; 4 ignored.
- `cargo test --lib -- --test-threads=4`: **2831 passed; 0 failed; 56 ignored**
  (floor met; ignored unchanged).

### Memory / OOM record (§6.1, §24)

Host `free -g` available 32–34 GiB at every admission. Running court
`openssl-rs-court` cap `10737418240` B (10 GiB), `--memory-swap` equal;
`OPENSSL_RS_COURT_DATA=16777216` KiB (16 GiB) per exec; one heavy command at a time;
`CARGO_BUILD_JOBS=4`, `--test-threads=4`; full suite 137.64 s. No OOM; the gated
check's exit 101 is the expected resolution failure, not an abort.

### Files changed

- Generator: `forensics/tools/gen_nid_table.py` (two outputs, `NID_LEAF_OUT`).
- Generated: `src/nid_leaf.rs` (new), `src/runtime/obj_table.rs` (constants removed).
- `src/lib.rs` (`nid_leaf`, `dispatch_leaf` module declarations).
- `src/runtime/obj.rs` (re-export `nid_leaf`).
- `src/context/dispatch.rs` → `src/dispatch_leaf.rs` (+ re-export stub).
- `src/crypto_abi.rs` (3 `OSSL_LIB_CTX_*` declarations + gated coercions).
- `src/ssl/{ssl_ciph,ssl_lib,ssl_mcnf,t1_lib}.rs`,
  `src/ssl/statem/statem_srvr.rs`, `src/ssl/quic/quic_tls_api.rs` — repointed.
- `forensics/tools/generated_obj_table_check.py`, `forensics/tools/docs_consistency.py`
  (cover the second generated output).
- `forensics/rt-split/SPLIT-OWNER-{DEPS,CLASS}.tsv` — regenerated.

### Residual (not done here)

`src/ssl` 18: `mac::hmac` 5; `runtime::dso_shared` 3; `runtime::dir` 1;
`runtime::secret` 1; `srp` 1; `provider` 2; plus `ssl_lib`/`ssl_cert`/`statem_clnt`
sites (6). Plus the `crypto_abi` `evp_pkey_keygen` remainder (1). Each remaining item
still names its blocker in the re-derived table above; none is claimed discharged.

### ABI-LOAD probe compile regression (2026-12-06)

`forensics/tools/phase2_courts.py` reported `all_pass=False` with only
`ABI-LOAD` failing. The generated load probe (source assembled in
`court_abi_load`, compiled by the `clang ... -ldl` call there) called `dlvsym`
without defining `_GNU_SOURCE`. The harness compiles C with `clang -std=c11`,
which suppresses GNU extensions in `<dlfcn.h>`, so the declaration was absent
and the current clang rejected the implicit call (`call to undeclared function
'dlvsym'`). The other ten courts passed and the probe never reached `dlopen`.

Fix: emit `#define _GNU_SOURCE` as the first line of the generated probe,
before `<dlfcn.h>`. Compiling with `-std=gnu11` was tested and is *not*
sufficient in this toolchain (only `_GNU_SOURCE` exposes the declaration), so
the feature-test macro is the correct fix rather than a flag change. `dlvsym`
is present and available; the facility is not `NOT_RUN`.

After the fix `python3 forensics/tools/phase2_courts.py` exits 0 with all 11
courts `pass` (`ABI-SYMBOL`, `ABI-VERSION`, `ABI-DYNAMIC`, `ABI-LAYOUT`,
`ABI-LINK`, `ABI-LOAD`, `ABI-CONSTANTS`, `ABI-MATRIX`, `ABI-SUBSTITUTION`,
`ABI-INSTALL-LAYOUT`, `libcrypto-contamination`) and `all_pass=True`;
`internal_export_check.py` (full mode) and `docs_consistency.py` exit 0.
Earlier `all_pass=True` runs are not claimed wrong here: the generated probe
was written and compiled on each run, and nothing shows it skipped the compile
step. This note records that the probe failed to compile in the current
toolchain, not that an earlier check was silently dropped. As always, a
passing probe-compile court is an ABI-surface check, not a functional or
safety result.

---

## Zero `src/ssl` gated residual (2026-12-06, HEAD `2aaa08841` + this change)

**A gated-compile error count is a source-coupling metric, not evidence of a working
split artifact.** Candidate: `2aaa08841` + this change. Gate: `court/rt-split-scratch-e/`
refreshed from the working `src/`, the 71 crypto-only modules gated by
`court/rt-split-gate.py`, the shared boundary modules and every leaf **ungated**; inside
the court:
`RUSTFLAGS="--cfg ossl_rs_artifact_ssl" cargo check --lib --manifest-path court/rt-split-scratch-e/Cargo.toml --message-format=short`.

### Residual before → after

| quantity | before | after |
|---|---:|---:|
| raw whole-check | 634 | 615 |
| `E0433` | 612 | 596 |
| `E0432` | 22 | 19 |
| `src/ssl` | 18 | **0** |
| shared-internal | 1 (`crypto_abi`) | **0** |
| `src/apps` | 615 | 615 |
| **libssl-artifact residual** | **19** | **0** |

Error codes are still only `E0432`/`E0433`; no `E0277`/`E0599` remains (the first pass
of this batch surfaced those on the HMAC owner and they were fixed before the final
measurement). `src/apps` is unchanged and is not part of the libssl-artifact residual.

### What cleared the 18 `src/ssl` + 1 shared site

| cluster | n | technique | what changed |
|---|---:|---|---|
| `mac::hmac` | 5 | **(C)+(A)+(B)** | `HmacCtx` and its `CtxDestroy` member body moved to `src/mac_leaf.rs` (no `static` reach); `static mut STATIC_MD` stays in gated `mac::hmac`. `HMAC_CTX_new/free/Update/Final/size` and `EVP_MD_CTX_reset` declared in `crypto_abi` with gated definition-side coercions. The `FreeOnDrop` impl in `foreign_leaf` is now ungated and calls the `crypto_abi` release. `ssl/statem/statem_srvr.rs` uses `mac_leaf::HmacCtx` + `crypto_abi`. |
| `runtime::dso_shared` | 3 | **(B2)** | Five internal-ABI accessors in `dso_shared` (`openssl_rs_init_crypto`, `…_default`, `..._conf_ssl_name_find/get/get_cmd`), added to `INTERNAL_EXPORTS`; `SslConfCmd` is passed as the opaque `dso_leaf::SslConfCmdHandle` the SSL side never dereferences; `OpenSslInitSettings` is already `init_leaf`. `ssl_{mcnf,err_legacy,init}.rs` repointed. |
| `provider` | 1 | **(B2)** | `openssl_rs_tls_group_tls_name` accessor in `provider::capabilities`; the `PARAM_GROUP_LIST`/`GROUP_LIST` statics stay in libcrypto. `t1_lib.rs` calls the accessor. |
| `runtime::dir` | 1 | **(C)+(A)** | `OpenSslDirCtx` moved verbatim to `dir_leaf`; `OPENSSL_DIR_read/end` declared in `crypto_abi` with gated coercions. `ssl_cert.rs` repointed. |
| `runtime::secret` | 1 | **(C)+(B2)** | `SecretBuf`/`SecretElement` moved to `owned_leaf::secret`; its refusal record is `openssl_rs_alloc_report_refused` (libcrypto owns the quiet scope). Test builds route through `runtime::alloc::try_zeroed` so the allocation seams still observe these buffers; production builds use the local body. |
| `srp` | 1 | **(C)+(A)** | `SrpGN` moved to `srp_leaf` (field `N` → `n`, still `#[repr(C)]`); `SRP_get_default_gN`, `SRP_Calc_A`, `SRP_Calc_B_ex` declared in `crypto_abi`. |
| `dh` | 1 | **(B)** | `TmpDhCb` returns `dh_leaf::DhHandle` (opaque, `size_of == 0`); the concrete `dh::Dh` stays gated. |
| `params` | 1 | **(B)** | `params_leaf::ParamBldHandle` + gated `params_bld_abi` wrappers for the four `OSSL_PARAM_BLD_*` exports; typed bodies renamed snake_case with `pub(crate) use` aliases. |
| `crypto_async` | 1 | **(B)** | `async_leaf::{AsyncWaitCtx, OsslAsyncFd}` + gated `async_abi` wrappers for the three wait-context accessors. |
| `ct` | 1 | **(B)** | `ct_leaf::CtlogStoreHandle` + gated `ct_abi` wrappers for the four log-store entry points. |
| `store` | 2 | **(B)** | `store_leaf` handles for `OsslStoreCtx`/`OsslStoreInfo`/`UI_METHOD` and the `OSSL_STORE_INFO_*` numbers; gated `store_abi` wrappers for the nine entry points the certificate/URI loaders call. |
| `crypto_abi` `evp_pkey_keygen` | 1 | **(C)** | The Rust-ABI helper moved verbatim to `keygen_leaf.rs` (only `crypto_abi` declarations + `evp_leaf` handles); `crypto_abi`'s re-export now points at the leaf. No public export was fabricated. |

No `#[allow(...)]` was added; no shared module was gated; no static moved into a leaf;
no C export fabricated beyond the internal-ABI accessors that §B2 defines; every new
`unsafe` item carries a `# Safety` contract. Where an extern block names a pointee that
carries Rust storage (`BigNum`, `EvpMdCtx`, `EvpPkeyCtx`), the declaration was placed
inside the module's **existing** documented `#[allow(improper_ctypes)]` block rather
than creating a new exemption.

### Census (`split_owner_deps.py`, regenerated TSVs)

- `ssl → STATEFUL`: **49 → 32** (−17)
- `ssl → STATELESS`: 549 → **561**
- `ssl` total (old metric): 598 → **593**
- `ssl → UNRESOLVED`: **0**
- `split_owner_deps.py --check`: both TSVs match their derived table.

### Checks (actual exit codes)

- `abi_signature_manifest.py --check`: exit 0, `agree=362 disagree=0 unresolved=10`
  (was 323; +39 for the new declarations). `disagree` stayed 0.
- `internal_export_check.py` (full mode): exit 0 — `6545 exported definitions, 253
  non-authority, 14 declared internal, 304 crypto_abi foreign declarations`; all seven
  new internal symbols are present in `OPENSSL_RS_INTERNAL_1.0` and in the rebuilt DSO.
- `docs_consistency.py`: exit 0 (the `implemented-surface` count in `docs/CI.md` was
  updated 513 → 520 to match the regenerated atlas; 5 declared kernel non-passes remain).
- `generated_obj_table_check.py`: exit 0 (both generated sources byte-identical).
- `phase2_courts.py`: exit 0, `all_pass=True` (all 11 courts).
- `phase2_shell.py --emit-version-scripts` + `build_phase2.sh`: exit 0; the tracked
  `artifacts/phase2/libcrypto.ld` and DSO pair were regenerated from this candidate.

### Gates (this change)

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0, 0 errors.
- Focused: `hmac` 12 passed/0 failed/1 ignored; `secret` 47 passed/0 failed;
  `srp` 4 passed/0 failed.
- `cargo test --lib -- --test-threads=4`: **2833 passed; 0 failed; 56 ignored**.

### Memory / OOM record (§6.1, §24)

Host `free -g` available 31–33 GiB at every admission; running court `openssl-rs-court`
cap 10 GiB, `OPENSSL_RS_COURT_DATA=16777216` KiB (16 GiB); one heavy command at a time;
`CARGO_BUILD_JOBS=4`, `--test-threads=4`. Phase-2 rebuild peaked well below the cap;
no OOM. The gated check's exit 101 is the expected resolution failure, not an abort.

### What a zero gated residual does and does not prove

**It proves:** with the 71 crypto-only modules replaced by `#[cfg]`, the SSL artifact's
source tree (plus the six shared boundary modules and the leaves) **compiles and
resolves its names** against the shared declarations. Every `src/ssl` reference is either
eliminated (moved to a leaf), satisfied by a `crypto_abi`/internal-ABI declaration, or
served by an ungated shared module. No `src/ssl` site names a gated module.

**It does not prove:** that a split `libssl.so.3` has been **linked, loaded or run**. No
split artifact was produced in this batch, and none was exercised. In particular the
measurement does not establish:

- that the linker resolves every declared symbol in a libssl-only DSO (the gate is a
  `cargo check`, and the Phase-2 DSO built here is still the monolithic libcrypto+libssl
  pair, not two independently linked artifacts);
- that the internal-ABI accessors behave correctly across a real DSO boundary (dynamic
  loading, symbol versioning at runtime, same-object guards);
- functional or cryptographic parity of any consumer against the split artifacts;
- anything about `src/apps` (615 errors remain) or about the safety axes of §§8–20.

It is a **source-coupling result at one candidate identity**, nothing more.
