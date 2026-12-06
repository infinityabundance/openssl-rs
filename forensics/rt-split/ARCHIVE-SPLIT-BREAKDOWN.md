# Archive-split breakdown — measured, scratch-only (RT-SPLIT number)

**Status: measurement only. RT-ALLOC ledger status is unchanged.** This file is
the pointer target; no tracked file was modified to produce it.

- Candidate: `HEAD 5f28be722297dcdbbc7fb9a87a8c23d76fe339a1`.
- Scratch copy: `court/rt-split-scratch/` (gitignored, container-visible), since
  deleted. The main checkout was not touched.
- Gate: `#[cfg(not(ossl_rs_artifact_ssl))]` added to the **72 crypto modules** in
  `src/lib.rs` (all `mod` declarations except `apps`, `ssl`, `status`,
  `test_support`; `apps`/`ssl` keep their existing
  `#[cfg(not(ossl_rs_artifact_crypto))]`). `status` is project metadata, not
  crypto; `test_support` is `cfg(test)`.
- Command: `cargo check --lib` in the scratch crate, first default, then
  `RUSTFLAGS="--cfg ossl_rs_artifact_ssl"`, inside
  `sh docker/openssl-rs-court.sh exec` with `CARGO_BUILD_JOBS=4`.

## Default-check sanity

`exit=0`, `Finished dev profile ... in 10.86s`. The scratch crate (copied
sources + symlinked read-only `docs/`/`forensics/`) is sane before the gate.

## Gated check (SSL artifact: crypto modules absent)

| quantity | value |
|---|---|
| exit | 101 |
| total errors | **1,197** (`could not compile ... due to 1197 previous errors`) |
| `error[E0433]` | **1,080** (`cannot find X in crate`) |
| `error[E0432]` | **60** (unresolved import) |
| `error[E0425]` | **57** (cannot find value / const) |
| rustc error cap | none (`aborting`/`too many errors` absent) |

All `E0433` misses are at `crate::<module>` (scope `crate`): the compiler stops
at the first missing segment, so this is a **resolution-stage lower bound**, not
the full leaf-symbol count.

Site attribution: **582** errors in `src/ssl/` (35 of 44 files) and **615** in
`src/apps/` (42 of 59 files). `src/apps` is a consumer CLI, not the `libssl`
DSO; its 615 sites may be out of the two-library split or satisfied by the
public C ABI.

### Top 15 missing items (item, code, reference sites)

| # | sites | code | item |
|---|---|---|---|
| 1 | 438 | E0433 | `crate::runtime` |
| 2 | 289 | E0433 | `crate::evp` |
| 3 | 143 | E0433 | `crate::x509` |
| 4 | 43 | E0433 | `crate::asn1` |
| 5 | 38 | E0433 | `crate::pem` |
| 6 | 21 | E0425 | `ASN1_TFLG_OPTIONAL` |
| 7 | 20 | E0433 | `crate::engine` |
| 8 | 20 | E0425 | `ASN1_TFLG_EXPLICIT` |
| 9 | 19 | E0433 | `crate::bn` |
| 10 | 19 | E0432 | `crate::ffi` |
| 11 | 11 | E0425 | `ASN1_TFLG_EMBED` |
| 12 | 10 | E0433 | `crate::rand` |
| 13 | 10 | E0433 | `crate::packet` |
| 14 | 8 | E0433 | `crate::params` |
| 15 | 7 | E0433 | `crate::rsa` |

Also: the 57 `E0425` sites name **8** constants (`ASN1_TFLG_*`, `V_ASN1_*`,
`ASN1_ITYPE_SEQUENCE`, `ASN1_STRING_FLAG_EMBED`); the 60 `E0432` sites span
**12** import paths (dominated by `crate::ffi` 19, `crate::crypto_abi` 6, each
`encoder_*` 5, `params`/`packet` 5). The remaining `E0433` families below the
top 15: `mac` 7, `pkcs7`/`ec`/`crypto_abi` 6, `cms`/`ocsp` 5, `ts` 4, `store`/
`pkcs12`/`digest` 3, `srp` 2, `context`/`crypto_async`/`ct`/`ml_kem`/`provider`
1 each.

## Hardest part: crypto types used by value / fields accessed directly

Most `ssl`↔crypto use is `*mut`/`*const` and is opaque-friendly. These are the
exceptions that **cannot** be met by opaque `extern` declarations:

**By value**
- `Asn1Template` (`src/asn1/layout.rs:177`) held as a `static
  [Asn1Template; 26]` with struct literals — `src/ssl/ssl_asn1.rs:155` (elements
  at 156, 163, 170, …). Requires the full field layout.
- `CryptoExData` (`src/runtime/ex_data.rs:134`) embedded **as a struct field** —
  `src/ssl/ssl_lib.rs:1471`, `:1952`, `:2735`.
- `DaneCtx` (`src/x509/dane.rs:183`, `pub(crate)`) — field at
  `src/ssl/ssl_lib.rs:1576`; `SslDane` (`src/x509/dane.rs:207`) — field at
  `src/ssl/ssl_lib.rs:2036`.
- `Wpacket` (`src/packet.rs:73`, `pub(crate)`) created on the SSL stack with
  `core::mem::zeroed()` — `src/ssl/statem/statem_clnt.rs:1054`,
  `statem_srvr.rs:2813`, `extensions_clnt.rs:488`,
  `extensions_srvr.rs:341/362/383/407`.
- `SeamFile` (`src/runtime/mem_coords.rs:21`, `pub(crate)`) as by-value consts
  (11 annotation sites, 66 mentions) — e.g. `src/ssl/s3_lib.rs:55`,
  `src/ssl/ssl_asn1.rs:58`.
- RAII owner wrappers used by value: `OwnedCtx` (`ssl_lib.rs:802`), `OwnedBlock`
  (`t1_lib.rs:1371`), `OwnedBuf` (`rec_layer_s3.rs:268`, `ssl_ciph.rs:1268`),
  `OwnedCStr` (`s3_lib.rs:94`).

**Direct crypto-struct field access**
- `Asn1String` (`src/asn1/layout.rs:55`) `.length`/`.data` —
  `src/ssl/ssl_asn1.rs:778, 783, 784`.
- `X509VerifyParam` (`src/x509/x509_vpm.rs:189`) `.hosts` —
  `src/ssl/ssl_lib.rs:8434`.
- `SslDane`/`DaneCtx` fields `.trecs/.certs/.mcert/.mtlsa/.mdpth/.pdpth/.dctx`
  — `src/ssl/ssl_lib.rs:12069-12077, 12091, 12196, 12218, 12317`.
- Apps-side: `Pkcs7` `.type_`/`.d.sign` — `src/apps/crl2pkcs7.rs:314, 317`,
  `src/apps/pkcs7.rs:236`; `size_of::<OsslParam>()` — `src/apps/kdf.rs:115`,
  `src/apps/mac.rs:143`.
- Test-only (not in the lib DSO): `(*pkey).references` —
  `src/ssl/ssl_lib.rs:14095/14117/14120`; `(*x).cert_info` —
  `src/ssl/statem/statem_clnt.rs:5892+` (module starts at 5796).

Note `pub(crate)` on `Wpacket`, `DaneCtx`, `SeamFile` means visibility must
widen before they can even be named across a crate boundary.

## Dependency-ordered work breakdown

Sites = gated `E0433` count; paths = distinct `crate::mod::…` paths statically
observed in `src/ssl`+`src/apps` (lower bound; grouped `use::{…}` undercounts).

| order | family cluster | families (sites) | ~distinct paths |
|---|---|---|---|
| 1 | shared runtime + ABI façade | `runtime` 438 (bio 291, err 39, stack 38, obj 20, mem_coords 19, owned_buf 16); `ffi` 19; `crypto_abi` 12; `context` 3 | ~107 |
| 2 | foundation codecs/primitives | `asn1` 43; `bn` 19; `params` 13; `packet` 15; `rand` 10; `digest` 3; `mac` 7 (+ 8 `ASN1_*` consts) | ~61 |
| 3 | core object model | `evp` 289 (pkey 167, pkey_ctx 46, digest 29, legacy_sha 23); `x509` 143; `pem` 38; `engine` 20 | ~177 |
| 4 | key algorithms | `rsa` 7; `ec` 6; `dh` 1; `ml_kem` 1; `srp` 2; `crypto_async` 1 | ~25 |
| 5 | containers / protocol | `pkcs7` 6; `cms` 5; `ocsp` 5; `ts` 4; `store` 5; `pkcs12` 3; `ct` 1; `provider` 1; `encoder_*` 15 | ~47 |

Total: ~371 distinct referenced paths (lower bound) over 27 module families,
1,197 error sites.

**Batch estimate** (campaign 10–25 files/checkpoint). Consumers carrying errors:
35/44 `src/ssl` files and 42/59 `src/apps` files. Boundary declarations ~27
family files (or ~5 cluster files). So:
- `libssl` + shared boundary: ~62 files → **3–6 checkpoints**.
- Include the CLI: ~104 files → **5–8 checkpoints**.
- Recommended: **5 checkpoints** on the family clusters above, front-loading
  decision 1 because "shared crate vs extern declarations" changes every later
  batch.

## Honest caveats

- 1,197 is a resolution-stage lower bound; the true function/type/const count is
  larger than ~371 because grouped imports hide leaves. Stubbing modules to
  continue type-checking would add `E0412/E0609/E0616/E0308`.
- If `runtime`/`crypto_abi`/`context` (457 sites) move to a shared crate rather
  than opaque `extern`, the pure-extern surface is ~740 sites across ~24
  families; that design choice is the first thing to settle, not a later detail.
- `apps` is a separate consumer; its 615 sites should not be counted as
  `libssl` difficulty.

## Memory / OOM (mandatory record)

- Host `free -g` before: **available 28 GiB** (swap 2 free / 43 used); top RSS
  `zed-editor` 1.77 G, `node-MainThread` 1.75 G, `rust-analyzer` 0.80 G.
- `cap = min(4g, 28-8) = 4g`; §24.4 floor (2g) met; one heavy command at a time.
- Court: existing `openssl-rs-court` idle at a 4 GiB cgroup, exec
  `RLIMIT_DATA=4 GiB`; container `MemAvailable` 30,106,488 kB.
- After both checks: cgroup `memory.events` `oom 0`, `oom_kill 0`;
  `memory.peak 4294967296` (== cap, historical — no OOM occurred in these runs).
