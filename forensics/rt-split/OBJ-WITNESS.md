# OBJ-WITNESS — is the OBJ/NID database emitted in both DSOs *effectively* split at runtime?

**Question.** `BINARY-STATE-INVENTORY.md` §3.7/§4 records the object/NID database as
duplicated writable state emitted in **both** `libcrypto.so.3` and `libssl.so.3`
(`NID_OBJS` 60,040 B, `NEXT_NID`, `OBJ_DB`, `NAMES`, `SIG_ADDED`, `STABLE`,
`GLOBAL_MASK`). The reviewer's concern is consumer-visible: if `OBJ_create` extends
libcrypto's table and libssl's local copy does not learn it, an application-registered
OID is unknown inside the handshake.

**Answer.** The pair **is split**. On the shipped artefacts, `OBJ_create()` through
**libcrypto** returns a new NID and libcrypto's `OBJ_txt2nid` finds it, but **libssl's
LOCAL `OBJ_txt2nid` returns `NID_undef` (0)** for the same OID. Built-in OIDs resolve
through both copies. Unlike the error queue (`RUNTIME-WITNESS.md`), the OBJ/NID path
has **no `dso_shared` bridge**: libssl's OBJ code calls its own local table.

## 1. Artefacts (used as-is, no rebuild)

The pair is the **same pair** the earlier witnesses used — no change to state:

| file | SHA-256 | SONAME | NEEDED |
|---|---|---|---|
| `artifacts/phase2/install/lib/libcrypto.so.3` | `605ae6c24fae1bb2f671f991cabafa847bb4a9b29bbe10768503261260e51b8c` | `libcrypto.so.3` | `libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2` |
| `artifacts/phase2/install/lib/libssl.so.3` | `a281a7578557a0e10f744f182e85f2a28924a59962b29ebe33086370934a0b33` | `libssl.so.3` | **`libcrypto.so.3`**, `libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2` |

`libssl.so.3` does **not export** its OBJ copies: `readelf -sW` shows `OBJ_create`
and `OBJ_txt2nid` `LOCAL`, while `libcrypto.so.3` exports the same names `GLOBAL`.
So `dlsym(libssl_handle,"OBJ_txt2nid")` falls through the NEEDED edge and returns
libcrypto's address (observed: identical pointers). libssl's *local* copies are
reached at `dladdr(SSL_new)->dli_fbase + st_value`.

### Offsets used (bound to the digests above)

```
libcrypto (GLOBAL):  OBJ_create 0x3a64c0   OBJ_txt2nid 0x3a8650
libssl   (LOCAL):    OBJ_create 0x35f4b0   OBJ_txt2nid 0x361640
```

Local call targets seen (libssl): `OBJ_txt2obj 0x3616e0`, `OBJ_obj2nid 0x360560`,
`OBJ_ln2nid 0x3601f0`, `OBJ_sn2nid 0x361530`; `runtime::obj::db_insert 0x381ac0`,
`parse_oid_text 0x380890`, `static_data_to_nid 0x3818c0`,
`added_data_to_nid 0x381540`, `raise_site 0x4bb780`.

## 2. Command (court container; no Rust build)

`free -g` before the run: **available = 34 GiB**. §24.4 cap = `min(4g, 34−8g)` = **4g**,
set explicitly as `OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g`. A ~120-line C
file is compiled with `gcc`; it touches no Rust and no build profile. One command at a time.

```
$ OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g \
    sh docker/openssl-rs-court.sh exec env \
    LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib \
    /bin/sh -c '/usr/bin/gcc -O0 -g -o /tmp/objw \
        /work/forensics/rt-split/obj-witness.c -ldl && /tmp/objw'
```

Court cgroup after the run: `memory.max` = `4294967296` (4 GiB),
`memory.peak` = `4294967296` (lifetime peak, at the cap — **not** attributable to this
tiny compile/run; `memory.current` was 54 MiB), `memory.events`:
**`oom 0`, `oom_kill 0`, `oom_group_kill 0`**. Host `available` before it was 34 GiB.

## 3. Observed output (verbatim, one run)

```
handle libcrypto = 0x562a928f82e0
handle libssl   = 0x562a928f9cd0
-- objects the loader actually mapped --
LOADED: linux-vdso.so.1
LOADED: /lib/x86_64-linux-gnu/libc.so.6
LOADED: /lib64/ld-linux-x86-64.so.2
LOADED: /work/artifacts/phase2/install/lib/libcrypto.so.3
LOADED: /lib/x86_64-linux-gnu/libgcc_s.so.1
LOADED: /work/artifacts/phase2/install/lib/libssl.so.3
dlsym(libcrypto,"OBJ_create")  = 0x7efff3ba64c0
dlsym(libssl,   "OBJ_create")  = 0x7efff3ba64c0
dlsym(libcrypto,"OBJ_txt2nid") = 0x7efff3ba8650
dlsym(libssl,   "OBJ_txt2nid") = 0x7efff3ba8650
SSL_new is in /work/artifacts/phase2/install/lib/libssl.so.3 at base 0x7efff2e00000
libssl base = 0x7efff2e00000; LOCAL OBJ_create = 0x7efff315f4b0 (st_value 0x35f4b0); LOCAL OBJ_txt2nid = 0x7efff3161640 (st_value 0x361640)
OBJ_create via libcrypto("1.3.6.1.4.1.99999.1") returned nid = 1501
OBJ_txt2nid via libcrypto       ("1.3.6.1.4.1.99999.1") = 1501
OBJ_txt2nid via libssl LOCAL    ("1.3.6.1.4.1.99999.1") = 0
OBJ_txt2nid via libcrypto       ("1.2.840.113549.1.1.11") = 668
OBJ_txt2nid via libssl LOCAL    ("1.2.840.113549.1.1.11") = 668
OBJ_txt2nid via libcrypto       ("commonName") = 13
OBJ_txt2nid via libssl LOCAL    ("commonName") = 13
-- verdict inputs --
created_nid=1501 crypto_lookup=1501 ssl_local_lookup=0 (NID_undef=0)
builtin crypto_lookup=668 ssl_local_lookup=668
VERDICT: split -- libssl LOCAL copy returns NID_undef for the OID libcrypto registered
```

| query | libcrypto | libssl LOCAL |
|---|---:|---:|
| created `1.3.6.1.4.1.99999.1` (`OBJ_create` → 1501 via libcrypto) | **1501** | **0 (`NID_undef`)** |
| built-in `1.2.840.113549.1.1.11` (sha256WithRSAEncryption) | 668 | 668 |
| built-in `commonName` | 13 | 13 |

The built-in row is the control: libssl's local copy is not broken — it is a
*separate table* that simply never learned libcrypto's runtime addition.

## 4. Disassembly — does the OBJ path route through `dso_shared`?

**No.** This is the contrast with `ERR_*`.

- libssl LOCAL `OBJ_txt2nid` (`0x361640`, 157 B) makes no `dso_shared` call. Its only
  calls are through GOT slots that resolve (`objdump -R`, all `R_X86_64_RELATIVE`) to
  its **own** local `OBJ_txt2obj` (`0x3616e0`) and `OBJ_obj2nid` (`0x360560`), plus
  `free@GLIBC`. It parses the text into a local object and looks the object up in the
  local table.
- libssl LOCAL `OBJ_create` (`0x35f4b0`, 652 B) calls local `OBJ_ln2nid` (`0x3601f0`),
  `OBJ_sn2nid` (`0x361530`) and `runtime::obj::{db_insert, parse_oid_text,
  static_data_to_nid, added_data_to_nid, raise_site}` — all local symbols, one of them
  (`_RNvNtNt…runtime3obj…`) the table insert.
- The exported libcrypto copies carry the same bodies but write libcrypto's table.
- `readelf -sW libssl.so.3` lists **19 `dso_shared` functions**: `err_state_ptr`,
  `crypto_malloc/realloc/free`, `shared_crypto_*`, `conf_ssl_*`, `openssl_init_crypto`,
  `init_crypto_impl`, `shared_default_lib_ctx`, `shared_lib_ctx_*`, `allocator`,
  `foreign_symbol`, `ResolveGuard::drop`. **None** resolves OBJ/NID. There is no
  `OBJ_*`/NID entry analogous to `ERR_GET_STATE`.

So the emitted `NID_OBJS` duplication is *effective* duplication for this class:
unlike the error queue, nothing bridges the two tables.

## 5. Verdict and consumer-visible consequence

**Verdict: `split`.**

Consumer-visible consequence: an application that calls the exported
`OBJ_create()` (or `OBJ_create_objects`/config-driven OID registration) through
`libcrypto.so.3` gets a valid NID from libcrypto, but the same OID queried through
libssl's OBJ/NID code returns `NID_undef`. In a process that loads both DSOs, code
inside the handshake / certificate-extension handling that resolves an OID via
libssl's local `OBJ_txt2nid`/`OBJ_obj2nid` will not recognise the application's
registered OID — the exact reviewer scenario. This is a **live cross-DSO defect** for
the OBJ/NID class (no fix attempted here, per the task).

Per the `RUNTIME-WITNESS.md` rule, emitted duplication alone was not enough; this
witness is the runtime evidence that the signal actually diverges.

## 6. What this establishes, and what it does not

**Establishes**
- The OBJ/NID database is **effectively split** across the two shipped DSOs: NID 1501
  is visible through libcrypto and `NID_undef` through libssl's local copy, while
  built-ins resolve in both.
- The split is explained by construction: the local OBJ path calls local OBJ/table
  functions and does **not** use `dso_shared`, so it is not conditional on
  `allocator().is_shared()` the way the error queue is.

**Does not establish**
- The full consumer surface: this witness tests `OBJ_txt2nid` entry points. It does not
  enumerate every libssl call site that consults NIDs (e.g. certificate-policy or
  extension parsing) and assert each one returns `NID_undef`; it establishes the table
  divergence those call sites would observe.
- Any node of the other classes (init/`STOPPED`, thread events, RNG/DRBG, provider
  store) — each still needs its own digest-bound witness.
- Generality beyond the recorded digests: offsets are tied to `a281a757…`; a new build
  needs fresh `st_value`s.

## 7. After-state — the OBJ/NID bridge closes the split (2026-12-05)

The `dso_shared` OBJ bridge (working tree at source `d46ea0151` plus the `OBJ_new_nid` /
`OBJ_add_object` additions) routes the whole OBJ lookup/creation family across the two DSOs
when `allocator().is_shared()` and the `LazySymbol` resolve is not this DSO's own definition
(`p == local` → local body, so no self-recursion). `OBJ_new_nid` and `OBJ_add_object` are
bridged **together** because a caller that allocates a NID and then registers it must land in
the same registry/counter: bridging only the allocator would take the NID from libcrypto's
counter while `OBJ_add_object` still inserted into libssl's local table. `OBJ_create` was
already bridged wholesale (it allocates and inserts entirely in the sibling). The pair was
rebuilt and re-digested; the witness was re-run against it.

| file | SHA-256 |
|---|---|
| `artifacts/phase2/install/lib/libcrypto.so.3` | `ade004377144dab96c0e23c3dbd3eb88dcd2c75859b4d4d6f8f4dc95df778a75` |
| `artifacts/phase2/install/lib/libssl.so.3` | `6e7dc2ace0a740a95ee129eb413bc1416058317d04537a6db6e674a5cd4a00ca` |

`libssl.so.3` LOCAL `OBJ_create` `st_value 0x4d47a0`, LOCAL `OBJ_txt2nid` `0x4d7190`,
LOCAL `OBJ_new_nid` `0x4d59e0`, LOCAL `OBJ_add_object` `0x4d3e80`
(offsets in `obj-witness.c` are bound to the digest above). Phase-2 ABI courts: 11/11 pass
(`artifacts/phase2/COURTS.json all_pass=True`).

Observed (verbatim run, 4 GiB court, `oom 0`):

```
OBJ_create via libcrypto("1.3.6.1.4.1.99999.1") returned nid = 1501
OBJ_txt2nid via libcrypto       ("1.3.6.1.4.1.99999.1") = 1501
OBJ_txt2nid via libssl LOCAL    ("1.3.6.1.4.1.99999.1") = 1501
OBJ_txt2nid via libcrypto       ("1.2.840.113549.1.1.11") = 668
OBJ_txt2nid via libssl LOCAL    ("1.2.840.113549.1.1.11") = 668
OBJ_txt2nid via libcrypto       ("commonName") = 13
OBJ_txt2nid via libssl LOCAL    ("commonName") = 13
OBJ_new_nid via libcrypto       (1) = 1502
OBJ_new_nid via libssl LOCAL    (1) = 1503
NID counter: libcrypto 1502, next via libssl LOCAL 1503 -> shared (successor)
VERDICT: shared -- both copies see the new NID 1501
```

| query | libcrypto | libssl LOCAL |
|---|---:|---:|
| created `1.3.6.1.4.1.99999.1` (`OBJ_create` → 1501 via libcrypto) | **1501** | **1501** |
| built-in `1.2.840.113549.1.1.11` | 668 | 668 |
| built-in `commonName` | 13 | 13 |
| `OBJ_new_nid(1)` (successive calls) | 1502 | 1503 |

**Verdict: `shared`.** The OID registered through libcrypto is now visible through libssl's
LOCAL copy; the built-in controls still agree, so the shared path did not break local
resolution. The NID counter is shared too: a NID allocated through libcrypto (1502) is
immediately followed by one allocated through libssl's LOCAL copy (1503), i.e. both advance
one counter. This supersedes §3/§5 for the bridge-enabled pair, and closes the earlier
residual that direct `OBJ_new_nid` callers kept a separate counter.

Gates on this source: `cargo check --lib` ok; `cargo test --lib -- --test-threads=4`
**2817 passed / 0 failed / 56 ignored**; `cargo fmt --all -- --check` clean;
`cargo clippy --all-targets -- -D warnings` clean; `RUSTFLAGS=--cfg ossl_rs_artifact_ssl
cargo check --lib` exit 0 (9 dead-code warnings, no `-D warnings`).

## Appendix — `obj-witness.c`

The buildable program is `forensics/rt-split/obj-witness.c` (same directory).
