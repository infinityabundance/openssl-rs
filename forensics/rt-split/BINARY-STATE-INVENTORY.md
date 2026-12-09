# BINARY-STATE-INVENTORY — state actually emitted into each DSO (2026-12-05)

The occurrence/edge census in `RT-ALLOC.md` §10–§12 measures **source** coupling.
This document is the reviewer's third metric: what writable state each shared
object actually **emits**. It is a baseline for the split, not a source metric.

## 1. Artefacts measured (used as-is)

| file | SHA-256 | version string |
|---|---|---|
| `artifacts/phase2/install/lib/libcrypto.so.3` | `605ae6c24fae1bb2f671f991cabafa847bb4a9b29bbe10768503261260e51b8c` | `OpenSSL 3.6.4 25 Aug 2026` |
| `artifacts/phase2/install/lib/libssl.so.3` | `a281a7578557a0e10f744f182e85f2a28924a59962b29ebe33086370934a0b33` | `OpenSSL 3.6.4 25 Aug 2026` |

The DSOs carry no commit stamp, so the task HEAD (`73c24020a`) could **not** be
confirmed from the binaries; they are reported by the digests above and used
as-is. Both retain a full `.symtab`, so nothing is stripped and `nm`/`readelf -s`
resolve all names. (`readelf -sW libcrypto.so.3` shows e.g. `ERR_get_state`,
`OSSL_ERR_STATE_save` as `FUNC GLOBAL`; no fallback was needed.)

## 2. Writable global state, per library

`nm -C --defined-only` filtered to `[BbDdGgSs]` (BSS, data, small/other):

| library | raw entries | unique names | BSS (`b`) | data (`d`) | bytes |
|---|---:|---:|---:|---:|---:|
| `libcrypto.so.3` | 3,740 | 3,732 | 228 | 3,512 | 657,973 |
| `libssl.so.3` | 3,740 | 3,732 | 228 | 3,512 | 657,973 |

The **writable symbol sets are byte-identical** between the two DSOs
(`md5` of the extracted `name/size/type` list: `2c82dac1d7465cf62c0366fc55cabe48`
for both). This is the duplication at its bluntest: each DSO emits the same
state, at the same sizes, and differs only in which symbols are bound `GLOBAL`
(exported) vs `LOCAL`.

## 3. State that MUST be single-owner, and where it appears

Every symbol below exists in **both** libraries, with the same size. Sizes are
from `nm -C -S`; a `TLS` marker means the object is `thread_local!` storage
(`.tbss`/`.tdata`), which still exists twice, once per load instance.

### 3.1 Error queue / per-thread error state — 12 objects, 1,287 B

| symbol | size | kind |
|---|---:|---|
| `openssl_rs::runtime::err::STATE::{…}__RUST_STD_INTERNAL_VAL` | 912 | TLS |
| `openssl_rs::runtime::err::PENDING_RELEASES::{…}` | 40 | TLS |
| `openssl_rs::runtime::err::STATE_READY::{…}` | 1 | TLS |
| `openssl_rs::runtime::err::STATE_IN_USE::{…}` | 1 | TLS |
| `openssl_rs::runtime::err::ERR_STRING_BUF` | 256 | BSS |
| `openssl_rs::runtime::dso_shared::ERR_GET_STATE` | 16 | BSS |
| `openssl_rs::runtime::err::err_strings::LIBS` | 16 | data |
| `openssl_rs::runtime::err::err_strings::CRYPTO_LIBS` | 16 | data |
| `openssl_rs::runtime::err::err_strings::REASONS` | 16 | data |
| `openssl_rs::runtime::err::LIB_LOADED` | 8 | BSS |
| `openssl_rs::runtime::err::NEXT_LIB` | 4 | BSS |
| `openssl_rs::runtime::err::GENERIC_LOADED` | 1 | BSS |

### 3.2 Allocator hooks (`MALLOC_FN` and friends) — 4 objects, 25 B

| symbol | size |
|---|---:|
| `openssl_rs::runtime::mem::MALLOC_FN` | 8 |
| `openssl_rs::runtime::mem::REALLOC_FN` | 8 |
| `openssl_rs::runtime::mem::FREE_FN` | 8 |
| `openssl_rs::runtime::mem::ALLOW_CUSTOMIZE` | 1 |

### 3.3 Initialisation / `STOPPED` flags — 9 objects, 36 B

`runtime::init::STOPPED` (1), `BASE_INITED` (1), `ASYNC_INITED` (1),
`OPTSDONE` (8), `STOP_HANDLERS` (8), `CONF_SETTINGS` (8);
`runtime::threads_common::MASTER_KEY` (4), `MASTER_KEY_INIT` (1), `MASTER_ONCE` (4).
All under the `openssl_rs::runtime::` prefix.

### 3.4 Thread-event lifecycle guards — 5 objects, 28 B

`runtime::thread_events::GLOB_TEVENT_REG` (8), `DESTRUCTOR_VALUE` (4),
`DESTRUCTOR_SANE` (8), `INIT_THREAD_RUNONCE` (4),
`TEVENT_REGISTER_RUNONCE` (4).

### 3.5 RNG / DRBG state — 15 objects, 148 B

`rand::rand_lib::RAND_INIT` (4), `RAND_INIT_RET` (4), `RAND_ENGINE_LOCK` (8),
`RAND_METH_LOCK` (8), `DEFAULT_RAND_METH` (8), `OSSL_RAND_METH` (48);
`rand::unix::SEEDED` (4); and the `provider::seeding` callback slots
`C_GET_ENTROPY`, `C_GET_NONCE`, `C_GET_USER_ENTROPY`, `C_GET_USER_NONCE`,
`C_CLEANUP_ENTROPY`, `C_CLEANUP_NONCE`, `C_CLEANUP_USER_ENTROPY`,
`C_CLEANUP_USER_NONCE` (8 B each = 64; these hold the seeding nonce/entropy
selectors and therefore the DRBG's seed provenance).

### 3.6 Provider store / property seed — 6 objects, 156 B

`store::store_register::REGISTRY_LOCK` (8), `REGISTRY_ONCE` (4),
`LOADER_REGISTER` (8); `property::store::GLOBAL_SEED` (4);
`provider::PREDEFINED_PROVIDERS` (128);
`provider::cipher::EXPORTED_CIPHERS_INIT` (4).

### 3.7 Object / NID database — 7 objects, 60,220 B

`runtime::obj::obj_table::NID_OBJS` (**60,040**), `runtime::obj::NEXT_NID` (4),
`runtime::obj::OBJ_DB` (32), `runtime::obj::NAMES` (96),
`runtime::obj::SIG_ADDED` (32); `asn1::a_strnid::STABLE` (8),
`asn1::a_strnid::GLOBAL_MASK` (8).

## 4. Duplicated single-owner state — the defect

| category | objects | bytes (each copy) |
|---|---:|---:|
| error queue / per-thread error state | 12 | 1,287 |
| allocator hooks | 4 | 25 |
| init / `STOPPED` | 9 | 36 |
| thread-event guards | 5 | 28 |
| RNG / DRBG | 15 | 148 |
| provider store | 6 | 156 |
| OBJ / NID database | 7 | 60,220 |
| **total (present in BOTH)** | **58** | **61,900** |

**All 58 objects are duplicated**: the same name and size appears in
`libcrypto.so.3` and again in `libssl.so.3` (identical extracted set, verified by
`md5`). With both DSOs loaded, `libssl`'s calls can reach `libssl`'s own
`ERR_STATE`, its own `MALLOC_FN`/`FREE_FN`, its own `STOPPED`/`MASTER_KEY`, its
own `RAND_INIT`/`OSSL_RAND_METH`/`SEEDED`, its own `REGISTRY_*` provider store,
and its own `NID_OBJS` table. A pointer allocated through one copy's allocator
and freed through the other's is a concrete cross-allocator defect; an error
pushed on one queue is invisible to the other. This is exactly the duplicated
state the split exists to remove.

**Correction, 2026-12-05 — the error-queue half of the paragraph above is
contradicted by measurement.** `RUNTIME-WITNESS.md` exercised the shipped
`605ae6c2…`/`a281a757…` pair at runtime and observed
`(E_C, E_C, E_S, E_S)`: an error raised through either library's code is
visible through the other's peek, and `ERR_get_state()` through either
handle returns the **same pointer**. The reason is explicit code, not the
loader: both DSOs' `ERR_*` call `runtime::dso_shared::err_state_ptr`, which
resolves libcrypto's exported `ERR_get_state` whenever
`allocator().is_shared()`. The 912-byte `STATE` is still emitted but the
queue path bypasses it.

So the paragraph above conflates **emitted duplication** with **effective
ownership**. This inventory measures the former only. The claim stands for
the allocator hooks, init/`STOPPED`, RNG and the provider store; it is
withdrawn for the error queue, and even there the sharing is *conditional*
on `allocator().is_shared()`, which is not itself witnessed here. Every
other class needs its own runtime witness before it can be called a live
cross-DSO defect (ledger `RT-RUNTIME-STATE-WITNESSES`).

## 5. Read-only duplication baseline (contrast, not the defect)

Text symbols (`[TtWw]`) defined in each DSO:

| metric | value |
|---|---:|
| unique text symbol names in `libcrypto.so.3` | 18,206 |
| unique text symbol names in `libssl.so.3` | 18,206 |
| **names defined in both** | **18,206** |
| raw text definitions per library | 18,376 |

Every text symbol is emitted twice. This is expected today (both DSOs are built
from the same whole archive; only `GLOBAL`/`LOCAL` binding differs — e.g.
`SSL_new` is `T` in `libssl` and `t` in `libcrypto`, `EVP_EncryptInit_ex` is `T`
in `libcrypto` and `t` in `libssl`). It is **not** the defect, but it is the
18,206-symbol figure the split should reduce to the genuine per-library surface.

## 6. Method

`nm -C --defined-only` / `nm -C -S --defined-only` on the two DSOs above;
writable = type in `[BbDdGgSs]`, text = type in `[TtWw]`; names extracted and
compared per library; sizes read from the `-S` field. No build was run (host
memory at floor); only the existing artefacts were inspected.
