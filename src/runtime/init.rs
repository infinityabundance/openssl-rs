//! Phase 3 core runtime — initialisation, cleanup and runtime identity.
//!
//! This module owns three things a caller can observe about the library as a
//! whole: the initialisation entry points (`OPENSSL_init`, `OPENSSL_init_crypto`,
//! `OPENSSL_cleanup`), and the **runtime identity** surface (`OpenSSL_version*`,
//! `OPENSSL_info`) that answers "what am I talking to?".
//!
//! ## Option handling: honest refusal instead of silent pretence
//!
//! `OPENSSL_init_crypto` is a bitmask of requests, each owned by a subsystem.
//! Only the Phase 3 runtime exists so far, so each option is placed in one of
//! two groups and the choice is justified here rather than hidden:
//!
//! **Accepted and recorded** (the option bit is stored in the process-wide
//! `OPTSDONE` mask and the call succeeds). Everything in this group is either a
//! literal no-op in the authority or is already a *recorded* no-op deviation in
//! this crate, so accepting it does not assert anything false:
//!
//! | option | why accepting is honest |
//! |---|---|
//! | `NO_LOAD_CRYPTO_STRINGS` | the authority's alternative initialiser is empty, and it wins over `LOAD_CRYPTO_STRINGS` when both bits are set, exactly as `RUN_ONCE_ALT` does |
//! | `LOAD_CRYPTO_STRINGS` | **implemented**: loads the generic ERR tables and every library in `ossl_err_load_crypto_strings`, which is what makes a reason string visible at all (`docs/DECISIONS.md` D19) |
//! | `NO_LOAD_SSL_STRINGS` | as `NO_LOAD_CRYPTO_STRINGS` |
//! | `LOAD_SSL_STRINGS` | **implemented**: loads library 20's reason table, which `err_all.c` deliberately excludes from the crypto set |
//! | `NO_ADD_ALL_CIPHERS`, `NO_ADD_ALL_DIGESTS` | the authority's alternative initialisers are empty |
//! | `NO_LOAD_CONFIG` | **implemented**: runs the authority's alternative initialiser, `ossl_no_config_int`, which sets the process-wide `openssl_configured` flag and loads nothing. It is the *same* once `LOAD_CONFIG` claims, so `NO_LOAD_CONFIG | LOAD_CONFIG` sets the flag and then loads nothing — the authority's behaviour, not an accident of ordering |
//! | `LOAD_CONFIG` | **implemented**: runs `ossl_config_int`, which is `CONF_modules_load_file_ex` against the global default context with the caller's settings, or with `DEFAULT_CONF_MFLAGS` when there are none. A missing file is not an error — `DEFAULT_CONF_MFLAGS` carries `CONF_MFLAGS_IGNORE_MISSING_FILE` — so the no-configuration-file case is a *successful* no-op, which is what `ASN1_STRING_TABLE_get` observes first. 6.10c; supersedes D86, which recorded the load as absent |
//! | `OPENSSL_INIT_ATFORK` | the authority's `openssl_init_fork_handlers()` is `return 1`, i.e. a no-op on the admitted pthread profile (verified in the 3.6.4 source) |
//! | `OPENSSL_INIT_NO_ATEXIT` | fully honoured: it suppresses the `atexit` registration |
//! | `OPENSSL_INIT_BASE_ONLY` | internal flag; base init is all this build has |
//! | `OPENSSL_INIT_ASYNC` | **implemented** (13.7): runs `async_init()`, which creates the fibre-memory lock. The authority's `ossl_init_async` runs it at the authority's own position, after the config step and before the engine steps; `crypto/async` landed with 13.7, so the bit left the refused set |
//! | `OPENSSL_INIT_ENGINE_DYNAMIC` | **implemented** (16.2): runs `engine_load_dynamic_int()`, which registers the `dynamic` engine. The authority's `ossl_init_engine_dynamic` runs it after the `engine_openssl`/`engine_rdrand` steps and before the platform engines (`crypto/init.c:660-662`); `crypto/engine/eng_dyn.c` landed with 16.2 |
//! | `ADD_ALL_CIPHERS`, `ADD_ALL_DIGESTS` | **implemented**: `add_all_legacy_methods` runs the authority's two `RUN_ONCE` adders at their own positions (D161) |
//! | `OPENSSL_INIT_ENGINE_OPENSSL`, `_RDRAND`, `_CRYPTODEV`, `_PADLOCK`, `_CAPI`, `_AFALG` | **accepted** (D565): every authority `ossl_init_engine_*` body returns 1 unconditionally (`crypto/init.c:312-380`), so the step cannot fail the initialisation. The crate does not carry those engine loaders yet, so the step is a successful no-op and **no engine is registered** — a recorded contents divergence, not a return-value divergence. Refusing the bits was itself the divergence bind9 measured: `OPENSSL_init_ssl(ENGINE_ALL_BUILTIN \| LOAD_CONFIG)` answered 0 with `ERR_R_INIT_FAIL` where the authority answers 1 (V5b) |
//! | `OPENSSL_INIT_ENGINE_ALL_BUILTIN` | the union of the seven engine bits above. As in the authority it additionally runs `ENGINE_register_all_complete()` after the engine steps (`crypto/init.c:685-688`); this crate's walk sees only engines a caller registered, because the built-in loaders are absent |
//! | unknown bits | the authority ORs unknown bits into its done-mask and ignores them |
//!
//! **No option is refused any more.** The refusal machinery (`ERR_LIB_CRYPTO`/
//! `ERR_R_INIT_FAIL` plus a `0` return) had been the honest answer while an option's
//! authority action was observable and its subsystem absent. D161 retired it for the
//! two legacy-adder bits; D565 retires it for the engine bits, because the authority
//! answers 1 for both families whatever the subsystem does. A caller that requires an
//! actual built-in engine (`ENGINE_by_id("rdrand")`, say) still observes the contents
//! divergence, and that is recorded rather than disguised as an initialisation failure.
//!
//! The engine steps keep the authority's ordering: `engine_openssl`, `engine_rdrand`,
//! `engine_dynamic`, the platform engines, and finally `ENGINE_register_all_complete`.
//! Of those, only `engine_dynamic` has a body in this crate; the others are the recorded
//! no-ops above. The `OPENSSL_INIT_ASYNC` step the authority places *after* config and
//! *before* the engines remains where 13.7 put it (D565).
//!
//! ## Idempotency, and being safe from a constructor or `atexit` frame
//!
//! State is process-global and guarded with atomics, so `OPENSSL_init_crypto`
//! may be called from any thread, including concurrently, and from a library
//! constructor or an `atexit` handler.
//!
//! Base initialisation **can** now fail, and it is the authority's failure shape:
//! the authority allocates two locks and a TLS key there and returns 0 on
//! exhaustion; this implementation's locks are `CRYPTO_atomic_*` calls, which
//! cannot fail, but the TLS key is a real `pthread_key_create`, which can. So
//! `ossl_init_base`'s run-once is modelled with a sticky result rather than as a
//! flag that is simply set: a base initialisation that failed leaves
//! `base_inited` clear and every later `OPENSSL_init_crypto` answers 0, exactly as
//! `RUN_ONCE(&base, ossl_init_base)` does once `base_ossl_ret_` holds 0.
//!
//! ## `OPENSSL_cleanup`
//!
//! The authority's cleanup is terminal: it sets a `stopped` flag, and every
//! later `OPENSSL_init_crypto` returns 0 (raising `ERR_R_INIT_FAIL` unless
//! `BASE_ONLY` was requested). That is reproduced. The authority assumes
//! cleanup is single-threaded ("We assume we are single-threaded for this
//! function"); this implementation makes the guard itself an atomic
//! compare-and-swap so concurrent or repeated calls are safe, which is a
//! strictly stronger property.
//!
//! Cleanup also calls `err_cleanup()`, which releases the error-string registry.
//! Because `ossl_err_get_state_int` begins with
//! `OPENSSL_init_crypto(OPENSSL_INIT_BASE_ONLY)`, a stopped library hands out no
//! `ERR_STATE` at all: every `ERR_*` call becomes a no-op and **no** error is
//! recorded, including the one a refused `OPENSSL_init_crypto` would otherwise
//! raise. That is measured by the RT-ERR probe's `stopped` section. The rest of
//! the authority's teardown (compression, async, RAND, ENGINE, STORE, the default
//! `OSSL_LIB_CTX`, BIO, OBJ, secure memory, CMP, tracing) is empty here; each
//! entry is unlocked by the phase named in `docs/RELEASE_GATES.md` §1, and the
//! Phase 3 ledger records what is deferred. `evp_cleanup_int()` is the one
//! exception in that list: Phase 8 landed it, and this function now calls it at
//! the authority's own coordinate (`crypto/init.c:468`).
//!
//! ## Runtime identity — captured from the authority, and where it would lie
//!
//! Every string below was **captured by probing the admitted authority**, not
//! guessed. The probe compiles against the authority's installed prefix and was
//! run in the court container (`court/scratch/probe_version_init.c`); the raw
//! output is reproduced beside each constant.
//!
//! Identity strings are returned verbatim because they are true of `openssl-rs`
//! as a reconstruction of the OpenSSL 3.6.4 contract:
//!
//! ```text
//! OpenSSL_version_num()        -> 0x30600040
//! OpenSSL_version(0)           -> "OpenSSL 3.6.4 25 Aug 2026"
//! OpenSSL_version(3)           -> "platform: linux-x86_64"
//! OpenSSL_version(6)           -> "3.6.4"
//! OpenSSL_version(7)           -> "3.6.4"
//! OpenSSL_version(10)          -> "OSSL_WINCTX: Undefined"
//! OpenSSL_version(unknown)     -> "not available"
//! OPENSSL_info(1001)           -> the build's OPENSSL_RS_OPENSSLDIR (empty when unset)
//! OPENSSL_info(1004)           -> ".so"
//! OPENSSL_info(1005)           -> "/"
//! OPENSSL_info(1006)           -> ":"
//! OPENSSL_info(1009)           -> "Undefined"
//! OPENSSL_info(unknown)        -> NULL
//! ```
//!
//! The remaining types describe the **authority's own build, host or
//! installation**, and emitting those bytes would be a false statement about
//! this implementation (`docs/NON_CLAIMS.md`; `build.rs` deliberately embeds no
//! wall-clock time or host paths). They are deliberately divergent, each with
//! the captured authority value recorded next to the constant, and are recorded
//! as open obligations:
//!
//! ```text
//! OpenSSL_version(1)  authority: "compiler: gcc -fPIC -pthread -m64 ... -O3 ..."
//! OpenSSL_version(2)  authority: "built on: Mon Sep 14 03:15:22 2026 UTC"
//! OpenSSL_version(4)  authority: "OPENSSLDIR: \"/work/.../openssl-3.6.4-production/ssl\""
//! OpenSSL_version(5)  authority: "ENGINESDIR: \"/work/.../lib/engines-3\""
//! OpenSSL_version(8)  authority: "MODULESDIR: \"/work/.../lib/ossl-modules\""
//! OpenSSL_version(9)  authority: "CPUINFO: OPENSSL_ia32cap=0x7ed8320b078bffff:..."
//! OPENSSL_info(1001)  authority: "/work/.../openssl-3.6.4-production/ssl"
//! OPENSSL_info(1002)  authority: "/work/.../openssl-3.6.4-production/lib/engines-3"
//! OPENSSL_info(1003)  authority: "/work/.../openssl-3.6.4-production/lib/ossl-modules"
//! OPENSSL_info(1007)  authority: "os-specific"
//! OPENSSL_info(1008)  authority: "OPENSSL_ia32cap=0x7ed8320b078bffff:..."
//! ```
//!
//! The replacements use the authority's own "not available" vocabulary
//! (`CPUINFO: N/A`) or `NULL` for `OPENSSL_info`, which the header documents as
//! the "information is not available" result. **Phase 16.3 moved the directory
//! plane off that list for the crate**: `OPENSSL_info(1001/1002/1003)` now return
//! the landed `crypto/defaults.c` functions, so 1001 answers this build's
//! `OPENSSL_RS_OPENSSLDIR` (a *value* divergence, empty when unset rather than
//! NULL) and 1002/1003 answer NULL only because this build configured no
//! engines/modules prefix. Where the divergent surface is a *subsystem* (CPU
//! dispatch, Phase 19; seed source, Phase 9) the open obligation names the phase
//! that will make it real; where it is build provenance (`CFLAGS`, `BUILT_ON`) no
//! phase can make the authority's own string true, so the obligation is to decide
//! and document this build's provenance string once the distribution profile is
//! fixed.

use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CStr};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use std::sync::Once;

use crate::ffi::guard_ffi;
use crate::runtime::conf::sap::{ossl_config_int, ossl_no_config_int};
use crate::runtime::confmod::ossl_config_modules_free;
use crate::runtime::thread::{
    CRYPTO_THREAD_cleanup_local, CRYPTO_THREAD_get_local, CRYPTO_THREAD_init_local,
    CRYPTO_THREAD_run_once, CRYPTO_THREAD_set_local,
};

// ---------------------------------------------------------------------------
// `OPENSSL_INIT_*` option bits — values from the authority's `crypto.h`
// ---------------------------------------------------------------------------

// The accepted-only options below are referenced by the tests and by the module
// documentation table. The product path now classifies options by the steps it runs,
// not by a complementary refusal mask (D565 retired the last one).
/// `OPENSSL_INIT_NO_LOAD_CRYPTO_STRINGS` — the authority's alternative
/// initialiser is empty, and this registry starts empty, so nothing is needed.
const OPENSSL_INIT_NO_LOAD_CRYPTO_STRINGS: u64 = 0x0000_0001;
/// `OPENSSL_INIT_LOAD_CRYPTO_STRINGS` — loads the generic tables and the crypto
/// set of library reason tables.
const OPENSSL_INIT_LOAD_CRYPTO_STRINGS: u64 = 0x0000_0002;
/// `OPENSSL_INIT_ADD_ALL_CIPHERS`
pub(crate) const OPENSSL_INIT_ADD_ALL_CIPHERS: u64 = 0x0000_0004;
/// `OPENSSL_INIT_ADD_ALL_DIGESTS`
pub(crate) const OPENSSL_INIT_ADD_ALL_DIGESTS: u64 = 0x0000_0008;
/// `OPENSSL_INIT_NO_ADD_ALL_CIPHERS` — accepted no-op.
#[allow(dead_code)]
const OPENSSL_INIT_NO_ADD_ALL_CIPHERS: u64 = 0x0000_0010;
/// `OPENSSL_INIT_NO_ADD_ALL_DIGESTS` — accepted no-op.
#[allow(dead_code)]
const OPENSSL_INIT_NO_ADD_ALL_DIGESTS: u64 = 0x0000_0020;
/// `OPENSSL_INIT_LOAD_CONFIG`
pub(crate) const OPENSSL_INIT_LOAD_CONFIG: u64 = 0x0000_0040;
/// `OPENSSL_INIT_NO_LOAD_CONFIG`
const OPENSSL_INIT_NO_LOAD_CONFIG: u64 = 0x0000_0080;
/// `OPENSSL_INIT_ASYNC`
///
/// Enabled by Phase 13.7: the authority's `ossl_init_async` runs `async_init()`
/// (`crypto/init.c:301`), and every `ASYNC_*` entry point reaches it through this bit. It left
/// `INIT_UNSUPPORTED` when `crypto/async` landed.
pub(crate) const OPENSSL_INIT_ASYNC: u64 = 0x0000_0100;
/// `OPENSSL_INIT_ENGINE_RDRAND`
const OPENSSL_INIT_ENGINE_RDRAND: u64 = 0x0000_0200;
/// `OPENSSL_INIT_ENGINE_DYNAMIC`
const OPENSSL_INIT_ENGINE_DYNAMIC: u64 = 0x0000_0400;
/// `OPENSSL_INIT_ENGINE_OPENSSL`
const OPENSSL_INIT_ENGINE_OPENSSL: u64 = 0x0000_0800;
/// `OPENSSL_INIT_ENGINE_CRYPTODEV`
const OPENSSL_INIT_ENGINE_CRYPTODEV: u64 = 0x0000_1000;
/// `OPENSSL_INIT_ENGINE_CAPI`
const OPENSSL_INIT_ENGINE_CAPI: u64 = 0x0000_2000;
/// `OPENSSL_INIT_ENGINE_PADLOCK`
const OPENSSL_INIT_ENGINE_PADLOCK: u64 = 0x0000_4000;
/// `OPENSSL_INIT_ENGINE_AFALG`
const OPENSSL_INIT_ENGINE_AFALG: u64 = 0x0000_8000;
/// `OPENSSL_INIT_ENGINE_ALL_BUILTIN` — the union of the seven engine bits above
/// (`crypto.h`). The authority also registers every engine after these steps when this
/// bit, `_OPENSSL` or `_AFALG` is set (`crypto/init.c:685-688`).
const OPENSSL_INIT_ENGINE_ALL_BUILTIN: u64 = OPENSSL_INIT_ENGINE_RDRAND
    | OPENSSL_INIT_ENGINE_DYNAMIC
    | OPENSSL_INIT_ENGINE_OPENSSL
    | OPENSSL_INIT_ENGINE_CRYPTODEV
    | OPENSSL_INIT_ENGINE_CAPI
    | OPENSSL_INIT_ENGINE_PADLOCK
    | OPENSSL_INIT_ENGINE_AFALG;
// The libssl string flags come from `ssl.h`: `NO_LOAD_SSL_STRINGS` 0x00100000
// and `LOAD_SSL_STRINGS` 0x00200000. The SSL reason table lives in libcrypto
// (`crypto/ssl_err.c`) but is loaded by its own flag, which is why they are not
// part of the crypto set.
/// `OPENSSL_INIT_NO_LOAD_SSL_STRINGS` — empty alternative initialiser.
const OPENSSL_INIT_NO_LOAD_SSL_STRINGS: u64 = 0x0010_0000;
/// `OPENSSL_INIT_LOAD_SSL_STRINGS` — loads library 20's reason table.
const OPENSSL_INIT_LOAD_SSL_STRINGS: u64 = 0x0020_0000;
/// `OPENSSL_INIT_ATFORK` — accepted: a no-op on this profile.
#[allow(dead_code)]
const OPENSSL_INIT_ATFORK: u64 = 0x0002_0000;
/// `OPENSSL_INIT_BASE_ONLY` — internal to the authority; not a public macro. `pub(crate)` because
/// `rand_lib.c`'s `ossl_rand_ctx_new` calls `OPENSSL_init_crypto(OPENSSL_INIT_BASE_ONLY, NULL)`,
/// and a second literal for the same flag is a second thing that can drift.
pub(crate) const OPENSSL_INIT_BASE_ONLY: u64 = 0x0004_0000;
/// The two legacy-adder bits, which register the crate's deprecated `EVP_CIPHER`/`EVP_MD`
/// statics in the `OBJ_NAME` table.
///
/// The authority's action for `OPENSSL_INIT_ADD_ALL_CIPHERS` is `openssl_add_all_ciphers_int()`
/// and for `OPENSSL_INIT_ADD_ALL_DIGESTS` is `openssl_add_all_digests_int()`, under
/// `RUN_ONCE(&add_all_ciphers, ...)` / `RUN_ONCE(&add_all_digests, ...)`. Those two functions are
/// Phase 13's `crypto/evp/c_allc.c` and `c_alld.c`, and the crate's transcribed copies are
/// `crate::evp::c_allc::openssl_add_all_ciphers_int` and
/// `crate::evp::c_alld::openssl_add_all_digests_int`. What the authority *returns* is 1 with
/// nothing raised, and `OpenSSL_add_all_algorithms_noconf()` is a macro over exactly these two
/// bits -- so a refusal here is a caller-visible failure where the authority has none.
///
/// They were refused until D161, which is the decision entry that retired them and
/// the one that records why: the table staying empty is a contents divergence recorded in
/// `docs/PHASE-7-SUBPHASES.md`, and the call *failing* was a behaviour divergence that no record
/// named. `RT-EVP-NAMES` measured the difference, because `EVP_CIPHER_do_all`'s first statement is
/// one of these calls and the probe reads the error queue after it.
///
/// The two branches are written out rather than folded into one call because the authority's two
/// `RUN_ONCE` objects are separate: a caller that sets only one bit runs only that half.
fn add_all_legacy_methods(opts: u64) {
    if opts & OPENSSL_INIT_ADD_ALL_CIPHERS != 0 {
        crate::evp::c_allc::openssl_add_all_ciphers_int();
    }
    if opts & OPENSSL_INIT_ADD_ALL_DIGESTS != 0 {
        crate::evp::c_alld::openssl_add_all_digests_int();
    }
}

/// The **registration-only** part of the legacy-adder step, for a DSO whose stateful
/// initialisation is routed to a sibling (`runtime::dso_shared`).
///
/// `add_all_legacy_methods` populates *this DSO's* `OBJ_NAME` tables with the deprecated
/// `EVP_CIPHER`/`EVP_MD` statics. It sets no init state -- not `BASE_INITED`, `OPTSDONE`,
/// `STOPPED` or the configuration slot -- and neither adder can fail in this profile.
///
/// When `OPENSSL_init_crypto` is routed, the sibling runs the adders in *its own* registry,
/// so this DSO's registry would otherwise stay empty. That is the 0.0.63 regression: libssl's
/// verify path reads its local MD table through `EVP_get_digestbyname` (`x509_set.rs`), which
/// therefore returned NULL. Running this before forwarding makes the local registry complete
/// while the DSO still holds no init state of its own.
///
/// Idempotent per half: each adder is guarded by its own `Once`, mirroring the authority's two
/// `RUN_ONCE` objects, so a repeated call -- or one that requests only the other bit -- is
/// harmless. The adders also replace rather than append a repeated name in the registry.
pub(crate) fn local_registration(opts: u64) {
    static CIPHERS: Once = Once::new();
    static DIGESTS: Once = Once::new();
    if opts & OPENSSL_INIT_ADD_ALL_CIPHERS != 0 {
        CIPHERS.call_once(crate::evp::c_allc::openssl_add_all_ciphers_int);
    }
    if opts & OPENSSL_INIT_ADD_ALL_DIGESTS != 0 {
        DIGESTS.call_once(crate::evp::c_alld::openssl_add_all_digests_int);
    }
}

/// `OPENSSL_INIT_NO_ATEXIT` — fully honoured: suppresses the `atexit` handler.
const OPENSSL_INIT_NO_ATEXIT: u64 = 0x0008_0000;

/// `ERR_LIB_CRYPTO` (`err.h`).
const ERR_LIB_CRYPTO: c_int = 15;
/// Reason-code flag bits (`err.h`): `ERR_RFLAG_FATAL`, `ERR_RFLAG_COMMON`.
const ERR_RFLAG_FATAL: c_int = 0x1 << 18;
/// `ERR_RFLAG_COMMON`.
const ERR_RFLAG_COMMON: c_int = 0x2 << 18;
/// `ERR_R_INIT_FAIL` (`err.h`): `(261 | ERR_R_FATAL)`.
const ERR_R_INIT_FAIL: c_int = 261 | ERR_RFLAG_FATAL | ERR_RFLAG_COMMON;

// ---------------------------------------------------------------------------
// Version identity, from `opensslv.h`
// ---------------------------------------------------------------------------

/// `OPENSSL_VERSION_NUMBER`: `(3<<28) | (6<<20) | (4<<4) | 0`.
const OPENSSL_VERSION_NUMBER: c_ulong = 0x3060_0040;
/// `OPENSSL_VERSION_MAJOR`.
const OPENSSL_VERSION_MAJOR_VAL: c_uint = 3;
/// `OPENSSL_VERSION_MINOR`.
const OPENSSL_VERSION_MINOR_VAL: c_uint = 6;
/// `OPENSSL_VERSION_PATCH`.
const OPENSSL_VERSION_PATCH_VAL: c_uint = 4;
/// `OPENSSL_VERSION_PRE_RELEASE` — empty for this release.
const VERSION_PRE_RELEASE: &CStr = c"";
/// `OPENSSL_VERSION_BUILD_METADATA` — the OpenSSL Project always leaves it empty.
const VERSION_BUILD_METADATA: &CStr = c"";

// `OpenSSL_version()` type codes (`crypto.h`).
/// `OPENSSL_VERSION`
const OPENSSL_VERSION: c_int = 0;
/// `OPENSSL_CFLAGS`
const OPENSSL_CFLAGS: c_int = 1;
/// `OPENSSL_BUILT_ON`
const OPENSSL_BUILT_ON: c_int = 2;
/// `OPENSSL_PLATFORM`
const OPENSSL_PLATFORM: c_int = 3;
/// `OPENSSL_DIR`
const OPENSSL_DIR: c_int = 4;
/// `OPENSSL_ENGINES_DIR`
const OPENSSL_ENGINES_DIR: c_int = 5;
/// `OPENSSL_VERSION_STRING`
const OPENSSL_VERSION_STRING: c_int = 6;
/// `OPENSSL_FULL_VERSION_STRING`
const OPENSSL_FULL_VERSION_STRING: c_int = 7;
/// `OPENSSL_MODULES_DIR`
const OPENSSL_MODULES_DIR: c_int = 8;
/// `OPENSSL_CPU_INFO`
const OPENSSL_CPU_INFO: c_int = 9;
/// `OPENSSL_WINCTX`
const OPENSSL_WINCTX: c_int = 10;

// `OPENSSL_info()` type codes (`crypto.h`).
/// `OPENSSL_INFO_CONFIG_DIR`
const OPENSSL_INFO_CONFIG_DIR: c_int = 1001;
/// `OPENSSL_INFO_ENGINES_DIR`
const OPENSSL_INFO_ENGINES_DIR: c_int = 1002;
/// `OPENSSL_INFO_MODULES_DIR`
const OPENSSL_INFO_MODULES_DIR: c_int = 1003;
/// `OPENSSL_INFO_DSO_EXTENSION`
const OPENSSL_INFO_DSO_EXTENSION: c_int = 1004;
/// `OPENSSL_INFO_DIR_FILENAME_SEPARATOR`
const OPENSSL_INFO_DIR_FILENAME_SEPARATOR: c_int = 1005;
/// `OPENSSL_INFO_LIST_SEPARATOR`
const OPENSSL_INFO_LIST_SEPARATOR: c_int = 1006;
/// `OPENSSL_INFO_SEED_SOURCE`
const OPENSSL_INFO_SEED_SOURCE: c_int = 1007;
/// `OPENSSL_INFO_CPU_SETTINGS`
const OPENSSL_INFO_CPU_SETTINGS: c_int = 1008;
/// `OPENSSL_INFO_WINDOWS_CONTEXT`
const OPENSSL_INFO_WINDOWS_CONTEXT: c_int = 1009;

/// Captured authority `OpenSSL_version(0)` / `OPENSSL_VERSION_TEXT`. True of this
/// implementation: it reconstructs the OpenSSL 3.6.4 release identity.
const VERSION_TEXT: &CStr = c"OpenSSL 3.6.4 25 Aug 2026";
/// Captured authority `OpenSSL_version(6)` / `OPENSSL_VERSION_STR`.
///
/// `providers`' `core_get_params` answers this for `OSSL_PROV_PARAM_CORE_VERSION`, which is
/// why it is `pub(crate)` rather than private to this module.
pub(crate) const VERSION_STRING: &CStr = c"3.6.4";
/// Captured authority `OpenSSL_version(3)` / `PLATFORM`.
const VERSION_PLATFORM: &CStr = c"platform: linux-x86_64";
/// Captured authority `OpenSSL_version(10)` (non-Windows branch).
const VERSION_WINCTX: &CStr = c"OSSL_WINCTX: Undefined";
/// Captured authority string for an unknown type.
const VERSION_NOT_AVAILABLE: &CStr = c"not available";

/// Divergent replacement for `OpenSSL_version(1)`.
///
/// Authority (captured): `compiler: gcc -fPIC -pthread -m64 -Wa,--noexecstack
/// -Wall -O3 -DOPENSSL_USE_NODELETE -DL_ENDIAN -DOPENSSL_PIC
/// -DOPENSSL_BUILDING_OPENSSL -DNDEBUG`. That describes the authority's C build;
/// `openssl-rs` is compiled by rustc, so reproducing it would assert a false
/// build provenance. Open obligation: fix this build's provenance string once
/// the Phase 2 distribution profile is frozen.
const VERSION_CFLAGS: &CStr = c"compiler: rustc";
/// Divergent replacement for `OpenSSL_version(2)`.
///
/// Authority (captured): `built on: Mon Sep 14 03:15:22 2026 UTC`. Reproducing
/// it would claim a build timestamp that is not this build's; `build.rs`
/// deliberately embeds no wall-clock time. Open obligation: Phase 2 provenance.
const VERSION_BUILT_ON: &CStr = c"built on: N/A";

// Open obligations, recorded here because only this module may be edited for the
// `init` work item:
//   OBL-INIT-VERSION-CFLAGS        VERSION_CFLAGS  diverges (authority's C flags)
//   OBL-INIT-VERSION-BUILT-ON      VERSION_BUILT_ON diverges (authority's clock)
//   OBL-INIT-VERSION-DIRS          OPENSSLDIR/ENGINESDIR/MODULESDIR are "N/A"
//   OBL-INIT-VERSION-CPU-INFO      CPUINFO is "N/A" (Phase 19 CPU dispatch)
//   OBL-INIT-INFO-DIRS             OPENSSL_info(1001) is the build's own OPENSSLDIR (empty
//                                  when unset, non-NULL); OPENSSL_info(1002/1003) are the
//                                  landed defaults functions, NULL when no prefix was built
//   OBL-INIT-INFO-SEED-SOURCE      OPENSSL_info(1007) returns NULL (Phase 9)
//   OBL-INIT-INFO-CPU-SETTINGS     OPENSSL_info(1008) returns NULL (Phase 19)

// ---------------------------------------------------------------------------
// Process-global initialisation state
// ---------------------------------------------------------------------------

/// Set once `OPENSSL_cleanup` has run; terminal, exactly as in the authority.
static STOPPED: AtomicBool = AtomicBool::new(false);
/// Whether base initialisation has happened. Cleared again by cleanup, and only ever set on
/// **success**, so it is the authority's `base_inited` rather than a "we tried" flag.
static BASE_INITED: AtomicBool = AtomicBool::new(false);
/// The authority's `optsdone`: every option bit whose request has been recorded.
static OPTSDONE: AtomicU64 = AtomicU64::new(0);

/// Guards the one-time `atexit(OPENSSL_cleanup)` registration.
static ATEXIT_ONCE: Once = Once::new();
/// The authority's cached `RUN_ONCE` result for the atexit initialiser. Unlike a
/// failed authority `RUN_ONCE`, this is readable before the once has run; the
/// initial `true` is overwritten only on a genuine `atexit` failure.
static ATEXIT_OK: AtomicBool = AtomicBool::new(true);

extern "C" {
    fn atexit(callback: extern "C" fn()) -> c_int;
}

/// Opaque handle matching the C `OPENSSL_INIT_SETTINGS`.
///
/// Only meaningful together with `OPENSSL_INIT_LOAD_CONFIG`, whose settings form
/// is not implemented: the non-null form is accepted and unread, and the null form
/// — the one `ASN1_STRING_TABLE_get` uses — loads nothing and succeeds. See
/// `docs/DECISIONS.md` D86.
///
/// **There is one definition of this type, and it lives with the code that fills
/// it.** It used to be a zero-sized opaque placeholder here, because this module
/// never reads the settings: `OPENSSL_INIT_LOAD_CONFIG` is *accepted* having loaded
/// nothing, which is the authority's answer when no configuration file exists, so
/// the pointer its callers pass was never dereferenced. That was fine while nothing
/// produced a real one, and it stopped being fine the moment `OPENSSL_config` did:
/// two `#[repr(C)]` types with the same name and different definitions is a
/// placeholder that will silently accept a wrong pointer when Phase 6.9 teaches
/// this function to read the settings.
///
/// So the definition is re-exported from `crypto/conf/conf_lib.c`'s Rust home,
/// which is where `OPENSSL_INIT_new` and the setters already are. A module cycle is
/// the price, and it is not a real one: Rust modules are not compilation units, and
/// the authority has the same shape — `crypto.h` declares
/// `OPENSSL_init_crypto` and `types.h` declares the settings struct, neither
/// owning the other.
pub use crate::runtime::conf::init_settings::OpenSslInitSettings;

/// Raises `ERR_LIB_CRYPTO`/`ERR_R_INIT_FAIL`, the authority's error for a failed
/// initialisation, **at the authority's own raise site**.
///
/// `crypto/init.c:504` inside `OPENSSL_init_crypto` is where the authority raises
/// this, and `ERR_get_error_all` hands the translation unit, line and function
/// straight to the caller, so the coordinates come from the generated table
/// rather than being left blank.
fn raise_init_fail() {
    // The generated table must agree with the reason this module documents; a
    // drift in the generator would otherwise silently change the raised code.
    debug_assert_eq!(crate::runtime::err::err_sites::INIT_504.lib, ERR_LIB_CRYPTO);
    debug_assert_eq!(
        crate::runtime::err::err_sites::INIT_504.reason,
        ERR_R_INIT_FAIL
    );
    // SAFETY: the site is a compile-time constant whose pointers are static.
    unsafe { crate::runtime::err::raise_site(&crate::runtime::err::err_sites::INIT_504) };
}

/// `static CRYPTO_ONCE base = CRYPTO_ONCE_STATIC_INIT;`
///
/// `pthread_once` writes this field and nothing else does, so it is storage rather than state
/// this crate interprets; an `AtomicI32` is the crate's way of having addressable mutable
/// storage without a `static mut`.
static BASE_ONCE: AtomicI32 = AtomicI32::new(0);

/// The `RUN_ONCE` macro's own `base_ossl_ret_` — what `ossl_init_base` answered, kept for
/// every later `RUN_ONCE(&base, ossl_init_base)` to read.
///
/// This is **not** `BASE_INITED`, and the difference is not cosmetic: `OPENSSL_cleanup`
/// clears `base_inited` on the way out, while `base_ossl_ret_` stays 1 forever, because
/// a `CRYPTO_ONCE` cannot be un-run. A reader who took `base_init`'s answer from
/// `BASE_INITED` would make a second `OPENSSL_init_crypto` after a cleanup report a
/// *base-initialisation failure* rather than the terminal refusal the authority gives —
/// which is what the unit tests caught the moment this pair was split.
static BASE_ONCE_RET: AtomicI32 = AtomicI32::new(0);

/// `static CRYPTO_THREAD_LOCAL in_init_config_local;` — `crypto/init.c`.
///
/// The **re-entrancy guard** around configuration loading. `OPENSSL_init_crypto`'s `LOAD_CONFIG`
/// step sets this thread's slot to a non-NULL sentinel before it loads a configuration, and
/// because a module's initialiser may create an object — which calls `OBJ_` functions, which
/// call `OPENSSL_init_crypto` — the nested call sees a non-NULL slot and skips the config step
/// rather than parsing the same file again.
///
/// The authority **never clears it**. That is not an oversight to correct: the slot stays set
/// for the life of the thread, and the observable consequence is that after a failed
/// configuration load, a second `OPENSSL_init_crypto(LOAD_CONFIG)` on the *same* thread takes
/// the skip path and answers 1, while the same call on a *different* thread re-enters the once
/// and answers the once's recorded 0. The crate reproduces both halves, which is why this slot
/// is set and not restored. `OPENSSL_cleanup` deletes the key, which is the only release.
static IN_INIT_CONFIG_LOCAL: AtomicU32 = AtomicU32::new(0);

/// `(void *)-1` — the sentinel the authority stores in the slot above.
///
/// Any non-NULL value would serve the test the authority makes, and the exact value is
/// unobservable through the API, so the authority's own is used rather than a fresh `1`.
const CONFIG_LOADING: *mut c_void = usize::MAX as *mut c_void;

/// `static CRYPTO_ONCE config = CRYPTO_ONCE_STATIC_INIT;` — `crypto/init.c`.
///
/// One `CRYPTO_ONCE` shared by three bodies: `ossl_init_config`, `ossl_init_config_settings`
/// and `ossl_init_no_config`. Which one runs is decided by *which entry point reaches it first*
/// — that is what the authority's `RUN_ONCE`/`RUN_ONCE_ALT` pair means — and the value it
/// recorded is what every later reader gets.
static CONFIG_ONCE: AtomicI32 = AtomicI32::new(0);

/// The `RUN_ONCE` macro's `config_ossl_ret_`. Written by whichever body ran, read by every
/// later `RUN_ONCE`/`RUN_ONCE_ALT` on [`CONFIG_ONCE`].
static CONFIG_ONCE_RET: AtomicI32 = AtomicI32::new(0);

/// `static const OPENSSL_INIT_SETTINGS *conf_settings = NULL;` — `crypto/init.c`.
///
/// The authority publishes the caller's settings pointer here under `init_lock` for the duration
/// of the `RUN_ONCE_ALT`, so that the alternative body can read it. An `AtomicPtr` store/load
/// provides exactly what the lock provides — the alternative body sees the pointer the caller
/// published and no other — so the lock itself is not modelled. It is stored and cleared around
/// the once, as the authority stores and clears it.
static CONF_SETTINGS: AtomicPtr<OpenSslInitSettings> = AtomicPtr::new(core::ptr::null_mut());

/// `DEFINE_RUN_ONCE_STATIC(ossl_init_config)` — the `settings == NULL` body.
///
/// A **safe** `extern "C" fn` of no arguments, because that is the type
/// [`CRYPTO_THREAD_run_once`] takes.
extern "C" fn ossl_init_config() {
    // SAFETY: NULL is the argument that asks for the default file and the default flag word,
    // and does not dereference anything.
    let ret = unsafe { ossl_config_int(core::ptr::null()) };
    CONFIG_ONCE_RET.store(ret, Ordering::Release);
}

/// `DEFINE_RUN_ONCE_STATIC_ALT(ossl_init_config_settings, ossl_init_config)`.
///
/// Read `CONF_SETTINGS` rather than taking a parameter, because a once body takes none. The
/// pointer is published by the caller that is inside the once, so this read sees it.
extern "C" fn ossl_init_config_settings() {
    let settings = CONF_SETTINGS.load(Ordering::Acquire);
    // SAFETY: `settings` was published by the caller inside this once and is the caller's live
    // object; `ossl_config_int`'s contract is exactly that.
    let ret = unsafe { ossl_config_int(settings) };
    CONFIG_ONCE_RET.store(ret, Ordering::Release);
}

/// `DEFINE_RUN_ONCE_STATIC_ALT(ossl_init_no_config, ossl_init_config)`.
///
/// The `OSSL_TRACE(INIT, "ossl_no_config_int()\n")` above its body is compiled out in this
/// profile, which is `no-trace`.
extern "C" fn ossl_init_no_config() {
    ossl_no_config_int();
    CONFIG_ONCE_RET.store(1, Ordering::Release);
}

/// `RUN_ONCE`/`RUN_ONCE_ALT` over [`CONFIG_ONCE`] with `body` as the alternative initialiser.
///
/// Both macros, and the single shape they share: run the body if the once has not run, then
/// answer the recorded result. `RUN_ONCE_ALT(once, initalt, init)` expands to
/// `(CRYPTO_THREAD_run_once(once, initalt##_ossl_) ? init##_ossl_ret_ : 0)` and
/// `RUN_ONCE(once, init)` to `(CRYPTO_THREAD_run_once(once, init##_ossl_) ? init##_ossl_ret_ : 0)`
/// — and because `DEFINE_RUN_ONCE_STATIC_ALT` writes the **same** `init##_ossl_ret_` as its
/// primary, both are this function with a different body.
fn run_config_once(body: extern "C" fn()) -> c_int {
    // SAFETY: the once is this module's own static, initially zero, and the body is a safe
    // `extern "C" fn` of no arguments.
    let ran = unsafe { CRYPTO_THREAD_run_once(CONFIG_ONCE.as_ptr(), Some(body)) };
    if ran == 0 {
        // `pthread_once` failed, which is what makes the authority's `RUN_ONCE` answer 0 rather
        // than the recorded value.
        return 0;
    }
    CONFIG_ONCE_RET.load(Ordering::Acquire)
}

/// `static CRYPTO_ONCE async = CRYPTO_ONCE_STATIC_INIT;` — `crypto/init.c:299`.
static ASYNC_ONCE: AtomicI32 = AtomicI32::new(0);

/// The `RUN_ONCE` macro's `async_ossl_ret_` — what `ossl_init_async` answered, kept for every
/// later `RUN_ONCE(&async, ossl_init_async)` to read.
static ASYNC_ONCE_RET: AtomicI32 = AtomicI32::new(0);

/// `static int async_inited = 0;` — `crypto/init.c:300`, read by `OPENSSL_cleanup`.
static ASYNC_INITED: AtomicBool = AtomicBool::new(false);

/// `DEFINE_RUN_ONCE_STATIC(ossl_init_async)` — `crypto/init.c:301-308`.
///
/// `async_init()` is `crypto/async/arch/async_posix.c`'s `async_local_init`, which creates the
/// fibre-memory lock; a failure leaves `async_inited` clear, so cleanup does not free a lock
/// that was never made.
extern "C" fn ossl_init_async() {
    let ret = crate::crypto_async::job::async_init();
    ASYNC_ONCE_RET.store(ret, Ordering::Release);
    if ret != 0 {
        ASYNC_INITED.store(true, Ordering::Release);
    }
}

/// `RUN_ONCE(&async, ossl_init_async)`: run the body once, then answer its recorded result.
fn run_async_once() -> c_int {
    // SAFETY: the once is this module's own static, initially zero, and the body is a safe
    // `extern "C" fn` of no arguments.
    let ran = unsafe { CRYPTO_THREAD_run_once(ASYNC_ONCE.as_ptr(), Some(ossl_init_async)) };
    if ran == 0 {
        return 0;
    }
    ASYNC_ONCE_RET.load(Ordering::Acquire)
}

/// `static CRYPTO_ONCE engine_dynamic = CRYPTO_ONCE_STATIC_INIT;` — `crypto/init.c:327`.
static ENGINE_DYNAMIC_ONCE: AtomicI32 = AtomicI32::new(0);

/// The `RUN_ONCE` macro's `engine_dynamic_ossl_ret_` — what `ossl_init_engine_dynamic`
/// answered. The authority's body always returns 1.
static ENGINE_DYNAMIC_ONCE_RET: AtomicI32 = AtomicI32::new(0);

/// `DEFINE_RUN_ONCE_STATIC(ossl_init_engine_dynamic)` — `crypto/init.c:328-333`.
///
/// The one call is `engine_load_dynamic_int()`, which Phase 16.2 landed as
/// `crate::engine::eng_dyn::engine_load_dynamic_int`.
extern "C" fn ossl_init_engine_dynamic() {
    // SAFETY: the loader registers the `dynamic` engine in the process-global registry; the
    // caller asked for that bit.
    unsafe { crate::engine::eng_dyn::engine_load_dynamic_int() };
    ENGINE_DYNAMIC_ONCE_RET.store(1, Ordering::Release);
}

/// `RUN_ONCE(&engine_dynamic, ossl_init_engine_dynamic)`: run the body once, then answer its
/// recorded result.
fn run_engine_dynamic_once() -> c_int {
    // SAFETY: the once is this module's own static, initially zero, and the body is a safe
    // `extern "C" fn` of no arguments.
    let ran = unsafe {
        CRYPTO_THREAD_run_once(ENGINE_DYNAMIC_ONCE.as_ptr(), Some(ossl_init_engine_dynamic))
    };
    if ran == 0 {
        return 0;
    }
    ENGINE_DYNAMIC_ONCE_RET.load(Ordering::Acquire)
}

/// `int loading = CRYPTO_THREAD_get_local(&in_init_config_local) != NULL;`
fn config_loading() -> bool {
    // SAFETY: the key was created by `base_init` and this function is only reachable through
    // `OPENSSL_init_crypto`, which returns 0 when `base_init` failed. It has not been deleted,
    // because `OPENSSL_cleanup` is the only deleter and every caller past it is refused.
    let value = unsafe { CRYPTO_THREAD_get_local(IN_INIT_CONFIG_LOCAL.as_ptr()) };
    !value.is_null()
}

/// `CRYPTO_THREAD_set_local(&in_init_config_local, (void *)-1)`.
///
/// Answers false only when the platform refuses the store, which the authority treats as a
/// failed initialisation rather than a warning.
fn set_config_loading() -> bool {
    // SAFETY: as `config_loading`, and the value is a sentinel that is never dereferenced and
    // never freed — the authority's own `(void *)-1`.
    unsafe { CRYPTO_THREAD_set_local(IN_INIT_CONFIG_LOCAL.as_ptr(), CONFIG_LOADING) != 0 }
}

/// `DEFINE_RUN_ONCE_STATIC(ossl_init_base)` — the authority's base step, minus the two locks
/// this crate's equivalents do not need.
///
/// The authority's body allocates `optsdone_lock` and `init_lock`, calls `OPENSSL_cpuid_setup()`,
/// calls `ossl_init_thread()`, creates the configuration re-entrancy key, and sets `base_inited`.
/// This crate's `OPTSDONE` and `CONF_SETTINGS` are atomics, so neither lock has anything to
/// protect. The capability half of `OPENSSL_cpuid_setup` — reading and caching
/// `OPENSSL_ia32cap` — is [`crate::runtime::cpu::init`], called here at the authority's point;
/// the per-algorithm dispatch predicates live in the modules that use them. What is left is the
/// two calls that can fail, and both are made.
///
/// `ossl_init_thread()` is reached through [`CRYPTO_THREAD_init_local`], which calls it first
/// for exactly the reason the authority's body calls it first: a key created before the thread
/// event machinery exists would be usable by a caller who then registered a handler against a
/// thread-local list that had nowhere to go. The relative order is therefore the authority's,
/// and it is not an accident of which function happens to contain the call.
fn base_init() -> bool {
    // SAFETY: the once is this module's own static, initially zero, and the body is a safe
    // `extern "C" fn` of no arguments.
    let ran = unsafe { CRYPTO_THREAD_run_once(BASE_ONCE.as_ptr(), Some(init_base_body)) };
    if ran == 0 {
        // `pthread_once` failed, which is what makes `RUN_ONCE` answer 0 rather than the
        // recorded value.
        return false;
    }
    BASE_ONCE_RET.load(Ordering::Acquire) != 0
}

/// The `ossl_init_base` body, in the shape `CRYPTO_THREAD_run_once` takes.
extern "C" fn init_base_body() {
    // The authority calls `OPENSSL_cpuid_setup()` before anything else in this body; this is
    // where `OPENSSL_ia32cap` is read, so a consumer that set it before initialising the
    // library is honoured by every dispatcher.
    crate::runtime::cpu::init();
    // SAFETY: the key is this module's own static and the destructor is NULL, which is the
    // authority's argument. A second call would leak a key, which is why this body is inside a
    // run-once.
    if unsafe { CRYPTO_THREAD_init_local(IN_INIT_CONFIG_LOCAL.as_ptr(), None) } == 0 {
        BASE_ONCE_RET.store(0, Ordering::Release);
        return;
    }
    BASE_INITED.store(true, Ordering::Release);
    BASE_ONCE_RET.store(1, Ordering::Release);
}

/// Registers `OPENSSL_cleanup` with `atexit`, unless suppressed, exactly once.
///
/// Mirrors the authority's `RUN_ONCE`/`RUN_ONCE_ALT` over `register_atexit`: the
/// first call decides whether the handler is registered, and the decision (and
/// any failure) is cached.
fn register_atexit(no_atexit: bool) -> bool {
    ATEXIT_ONCE.call_once(|| {
        if !no_atexit {
            // SAFETY: `atexit` is thread-safe and `OPENSSL_cleanup` is a valid
            // `extern "C"` function with the required signature.
            if unsafe { atexit(OPENSSL_cleanup) } != 0 {
                ATEXIT_OK.store(false, Ordering::Release);
            }
        }
    });
    ATEXIT_OK.load(Ordering::Acquire)
}

/// `void OPENSSL_init(void)`
///
/// The authority's implementation is an empty function (its own comment says
/// "Currently does nothing"). Reproduced verbatim.
#[no_mangle]
pub extern "C" fn OPENSSL_init() {
    guard_ffi((), || {})
}

/// `int OPENSSL_init_crypto(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings)`
///
/// Returns 1 on success, 0 on failure (raising `ERR_R_INIT_FAIL` for the refused
/// options and for a call made after `OPENSSL_cleanup`). See the module note for
/// the option-by-option disposition.
///
/// # Safety
///
/// With `settings` NULL (the overwhelmingly common call, and every call whose
/// `opts` do not include `OPENSSL_INIT_LOAD_CONFIG`) the function is total: no
/// caller memory is read. A non-NULL `settings` must be a live, properly aligned
/// `OPENSSL_INIT_SETTINGS` whose three fields are valid for the **whole call**:
/// `filename` and `appname` are each NULL or NUL-terminated C strings that stay
/// live until this function returns, and the object itself is neither moved,
/// freed, nor concurrently written while the call is in progress. The pointer is
/// published to `CONF_SETTINGS` for the duration of the configuration once and is
/// read by `ossl_config_int` in this same call, which is why the lifetime is the
/// call and not the process: the authority requires a non-NULL-settings call to
/// happen before any other thread uses the library. Provenance is the caller's
/// (a stack `OpenSSLInitSettings`, or one from `OPENSSL_INIT_new`); ownership is
/// not taken and the object is not released here.
#[no_mangle]
pub unsafe extern "C" fn OPENSSL_init_crypto(
    opts: u64,
    settings: *const OpenSslInitSettings,
) -> c_int {
    guard_ffi(0, || {
        // Route through the sibling artifact's exported owner when one is genuinely
        // resolved. The `dso_shared` same-object guard answers null in libcrypto's own
        // copy (so it runs the local body) and in any standalone build; in the paired
        // configuration libssl's internal callers therefore reach libcrypto's one
        // `BASE_INITED`/`OPTSDONE`/`STOPPED` state instead of setting a private copy.
        // The return value is unchanged on every path: the sibling runs the same body.
        // SAFETY: `settings` is forwarded unchanged to the sibling or to
        // `local_init_crypto`, each of which imposes exactly this function's contract.
        unsafe { crate::runtime::dso_shared::openssl_init_crypto(opts, settings) }
    })
}

/// The local `OPENSSL_init_crypto` body, run by whichever DSO owns the one init
/// state (libcrypto in the paired build, or the sole copy in a standalone build).
///
/// # Safety
/// As documented on [`OPENSSL_init_crypto`]: `settings` NULL is total; otherwise it
/// must be a live, aligned `OPENSSL_INIT_SETTINGS` valid for the whole call.
pub(crate) unsafe fn local_init_crypto(opts: u64, settings: *const OpenSslInitSettings) -> c_int {
    guard_ffi(0, || {
        // Terminal after cleanup. `BASE_ONLY` is the authority's one silent case.
        if STOPPED.load(Ordering::Acquire) {
            if opts & OPENSSL_INIT_BASE_ONLY == 0 {
                raise_init_fail();
            }
            return 0;
        }

        // Fast path: everything requested has already been done. With `opts == 0`
        // this returns 1 without touching base, which is the authority's
        // observable behaviour.
        if (OPTSDONE.load(Ordering::Acquire) & opts) == opts {
            return 1;
        }

        if !base_init() {
            return 0;
        }

        if opts & OPENSSL_INIT_BASE_ONLY != 0 {
            return 1;
        }

        // Error strings, in the authority's order: the crypto tables (which
        // `err_all.c` defines as the generic tables plus the crypto set, and
        // deliberately excludes SSL) and then the SSL ones.
        //
        // Each pair is a `RUN_ONCE_ALT` partnership in the authority, and the
        // *first* of the pair to be seen wins. That matters when a caller sets
        // both bits: `NO_LOAD | LOAD` marks the once as done without loading, so
        // the `LOAD` branch is skipped. The `NO_LOAD` body is otherwise empty,
        // and the registry already starts empty, so nothing is undone.
        if opts & OPENSSL_INIT_NO_LOAD_CRYPTO_STRINGS != 0 {
            // The alternative initialiser ran; it does nothing.
        } else if opts & OPENSSL_INIT_LOAD_CRYPTO_STRINGS != 0 {
            crate::runtime::err::load_crypto_strings();
        }
        if opts & OPENSSL_INIT_NO_LOAD_SSL_STRINGS != 0 {
            // The alternative initialiser ran; it does nothing.
        } else if opts & OPENSSL_INIT_LOAD_SSL_STRINGS != 0 {
            crate::runtime::err::load_ssl_strings();
        }

        // The authority repeats the done-check once `optsdone_lock` exists.
        if (OPTSDONE.load(Ordering::Acquire) & opts) == opts {
            return 1;
        }

        // Exit-handler registration precedes the subsystem steps in the
        // authority, so a refused call still registers cleanup.
        if !register_atexit(opts & OPENSSL_INIT_NO_ATEXIT != 0) {
            return 0;
        }

        // The two legacy-adder bits, at the authority's own position in the sequence:
        // after the `atexit` registration and the two string loads, and **before** the
        // config step. The action is `add_all_legacy_methods`'s, and the answer is
        // ignored exactly as the authority ignores the adders' -- neither can fail in
        // this profile.
        add_all_legacy_methods(
            opts & (OPENSSL_INIT_ADD_ALL_CIPHERS | OPENSSL_INIT_ADD_ALL_DIGESTS),
        );

        // The config step, in the authority's own two-part shape.
        //
        // The two tests are **not** symmetric, and the asymmetry is observable. The
        // first is `RUN_ONCE_ALT(&config, ossl_init_no_config, ossl_init_config)`, so
        // `NO_LOAD_CONFIG` claims the shared `config` once and records 1; the second is
        // a plain `if (opts & OPENSSL_INIT_LOAD_CONFIG)` block that then reaches
        // `RUN_ONCE(&config, ossl_init_config)` — which, the once already having run,
        // answers the recorded 1 without calling the loader. So
        // `NO_LOAD_CONFIG | LOAD_CONFIG` marks the process configured and loads
        // nothing, which is why the two bits are two `if`s here and not an `else if`.
        //
        // The re-entrancy guard is the authority's and is load-bearing now that a
        // configuration really is parsed: a module's initialiser creates objects, and
        // `OBJ_create` calls `OPENSSL_init_crypto`, so without the guard a load would
        // call itself. The slot is **set and never cleared**, exactly as upstream —
        // see [`IN_INIT_CONFIG_LOCAL`] for why that is reproduced rather than tidied.
        if opts & OPENSSL_INIT_NO_LOAD_CONFIG != 0 && run_config_once(ossl_init_no_config) == 0 {
            return 0;
        }
        if opts & OPENSSL_INIT_LOAD_CONFIG != 0 && !config_loading() {
            if !set_config_loading() {
                return 0;
            }
            let ret = if settings.is_null() {
                run_config_once(ossl_init_config)
            } else {
                // The authority publishes the pointer for the duration of the once,
                // under `init_lock`, and clears it after.
                CONF_SETTINGS.store(settings.cast_mut(), Ordering::Release);
                let r = run_config_once(ossl_init_config_settings);
                CONF_SETTINGS.store(core::ptr::null_mut(), Ordering::Release);
                r
            };
            // `if (ret <= 0) return 0;` — a failed configuration load fails the
            // initialisation, and because the step is above the `OPTSDONE` union
            // the failure is not recorded as done. It is *sticky* all the same: the
            // once has run, so a later call reads the recorded 0 rather than
            // retrying.
            if ret <= 0 {
                return 0;
            }
        }

        // The async step, at the authority's own position: after the configuration step and
        // before the engine steps (`crypto/init.c:647-649`).
        if opts & OPENSSL_INIT_ASYNC != 0 && run_async_once() == 0 {
            return 0;
        }

        // The engine steps, in the authority's own order (`crypto/init.c:652-682`):
        // `engine_openssl`, `engine_rdrand`, `engine_dynamic`, `engine_devcrypto`,
        // `engine_padlock`, `engine_capi`, `engine_afalg`. Every authority body returns 1
        // unconditionally, so none of these steps can fail the initialisation. Only
        // `engine_dynamic` has a loader in this crate; the other bits are accepted and
        // their steps are successful no-ops, which is a recorded contents divergence
        // (D565), never a return-value divergence.
        if opts & OPENSSL_INIT_ENGINE_DYNAMIC != 0 && run_engine_dynamic_once() == 0 {
            return 0;
        }

        // `if (opts & (ENGINE_ALL_BUILTIN | ENGINE_OPENSSL | ENGINE_AFALG))
        //      ENGINE_register_all_complete();` (`crypto/init.c:685-688`). `ALL_BUILTIN`
        // already contains the other two bits, so the authority's condition reduces to this
        // union test. The walk visits this crate's registry, so it registers only engines a
        // caller added: the built-in loaders that would populate the authority's registry
        // are precisely the absent ones above.
        if opts & OPENSSL_INIT_ENGINE_ALL_BUILTIN != 0 {
            // SAFETY: `ENGINE_register_all_complete` is a safe C entry point over the
            // registry's own iteration contract, which `ENGINE_get_first`/`ENGINE_get_next`
            // publish; it validates each engine it visits and reports through its return
            // value.
            unsafe { crate::engine::eng_fat::ENGINE_register_all_complete() };
        }

        // Everything remaining is accepted and recorded.
        OPTSDONE.fetch_or(opts, Ordering::AcqRel);
        1
    })
}

// ABI-shape control: the parameter/return types are pinned, so an ABI change stops
// this file compiling. (It does not pin the `unsafe` qualifier: a safe `extern "C"
// fn` item also coerces to an `unsafe extern "C" fn` pointer. The qualifier is
// controlled by `the_initialiser_is_an_unsafe_fn` in the test module.)
const _: unsafe extern "C" fn(u64, *const OpenSslInitSettings) -> c_int = OPENSSL_init_crypto;

/// `typedef struct ossl_init_stop_st OPENSSL_INIT_STOP` — `crypto/init.c`.
///
/// The block is the authority's, and its `next` field stays a raw pointer because the list is
/// the intrusive, lock-free-push singly-linked list the authority's atomics make it. Ownership
/// of the block itself is [`OwnedInitStop`]'s, not a bare `CRYPTO_free` at a call site.
#[repr(C)]
struct OpenSslInitStop {
    /// The handler `OPENSSL_atexit` was given.
    handler: extern "C" fn(),
    /// The next node, or NULL.
    next: *mut OpenSslInitStop,
}

/// An owned `OPENSSL_INIT_STOP` node.
///
/// `OPENSSL_atexit` allocates the node with `OPENSSL_malloc` at its own (`file`, `line`) and
/// `OPENSSL_cleanup` releases it with `OPENSSL_free`; both route through
/// `CRYPTO_set_mem_functions`' dispatch, so an application that installs its own allocator
/// observes every node, and Phase 3's memory-debug court reads the coordinates back. A `Box`
/// would allocate through Rust's global allocator (invisible to those hooks) and abort on
/// exhaustion instead of returning the authority's `0`, so the block stays a
/// `CRYPTO_malloc`/`CRYPTO_free` at the authority's exact coordinates and ownership is expressed
/// *above* the seam: this owner holds the block, [`Self::into_raw`]/[`Self::from_raw`] move it
/// to and from the intrusive list, and `Drop` is its single release.
///
/// The one remaining raw boundary is the list traversal in [`run_atexit_handlers`], which reads
/// each node's `next` before reclaiming that node.
struct OwnedInitStop(core::ptr::NonNull<OpenSslInitStop>);

impl OwnedInitStop {
    /// Allocate a fresh node for `handler` linked to `next`, or `None` when the installed
    /// allocator answers NULL.
    fn new(handler: extern "C" fn(), next: *mut OpenSslInitStop) -> Option<OwnedInitStop> {
        // `CRYPTO_malloc` is a safe function: it answers NULL or a fresh, writable block of
        // `size_of::<OpenSslInitStop>()` bytes at the authority's own (file, line).
        let raw = unsafe {
            // SAFETY: `file` is NULL or a NUL-terminated coordinate valid for the call (a static literal/default, or a precondition established by the calling boundary), so `malloc_request`/the installed hook may read it.
            crate::runtime::mem::CRYPTO_malloc(
                core::mem::size_of::<OpenSslInitStop>(),
                FILE_INIT,
                L_ATEXIT_NEWHAND,
            )
        }
        .cast::<OpenSslInitStop>();
        let ptr = core::ptr::NonNull::new(raw)?;
        let dst = ptr.as_ptr();
        // SAFETY: `dst` is a fresh, uniquely-owned, writable block of `OpenSslInitStop`'s size,
        // so writing the whole value in place initialises it.
        unsafe { dst.write(OpenSslInitStop { handler, next }) };
        Some(OwnedInitStop(ptr))
    }

    /// Give the block to the intrusive list, which takes it over.
    fn into_raw(self) -> *mut OpenSslInitStop {
        let p = self.0.as_ptr();
        core::mem::forget(self);
        p
    }

    /// Reclaim a node the list handed back, for release by `Drop`.
    ///
    /// # Safety
    /// `ptr` must be NULL or a live node this list owns and has not released.
    unsafe fn from_raw(ptr: *mut OpenSslInitStop) -> Option<OwnedInitStop> {
        core::ptr::NonNull::new(ptr).map(OwnedInitStop)
    }
}

impl Drop for OwnedInitStop {
    /// The authority's `OPENSSL_cleanup` release, `OPENSSL_free(lasthandler)`, at its own
    /// coordinates and through the same allocator seam the node was allocated on.
    fn drop(&mut self) {
        let p = self.0.as_ptr().cast::<c_void>();
        // SAFETY: `p` is the live node this owner uniquely owns; `Drop` runs once, so this is its
        // single release.
        unsafe { crate::runtime::mem::CRYPTO_free(p, FILE_INIT, L_CLEANUP_FREE_HANDLER) };
    }
}

/// `static OPENSSL_INIT_STOP *stop_handlers = NULL`.
///
/// An atomic pointer rather than a `static mut`, because `OPENSSL_atexit` has no lock in the
/// authority either — the list is a lock-free push, and the drain in `OPENSSL_cleanup` is
/// single-threaded by the same assumption the authority states for that whole function.
static STOP_HANDLERS: AtomicPtr<OpenSslInitStop> = AtomicPtr::new(core::ptr::null_mut());

/// The authority's translation unit and line, so a failing allocation records what a
/// consumer would see from the authority.
const FILE_INIT: *const c_char = c"../../src/openssl-3.6.4/crypto/init.c".as_ptr();
/// `OPENSSL_atexit`'s `OPENSSL_malloc(sizeof(*newhand))`.
const L_ATEXIT_NEWHAND: c_int = 750;
/// `OPENSSL_cleanup`'s `OPENSSL_free(lasthandler)`.
const L_CLEANUP_FREE_HANDLER: c_int = 403;

/// `int OPENSSL_atexit(void (*handler)(void))`
///
/// Registers `handler` to run when the library is cleaned up, and answers 0 only when the
/// node cannot be allocated.
///
/// **The DSO-pinning block is not compiled in this profile, and that is a build fact rather
/// than a simplification.** The authority guards it with
/// `#if !defined(OPENSSL_USE_NODELETE) && !defined(OPENSSL_NO_PINSHARED)`, and this profile's
/// `configdata.pm` records `lib_cppflags => "-DOPENSSL_USE_NODELETE -DL_ENDIAN"`. So
/// `OPENSSL_USE_NODELETE` **is** defined, the whole block — the Win32
/// `GetModuleHandleEx` route and the `DSO_dsobyaddr(handler, DSO_FLAG_NO_UNLOAD_ON_FREE)`
/// route with it — is skipped, and what remains is the three-line push below. A reader
/// comparing this against `init.c` will find the block and should find this paragraph with
/// it: the `DSO_dsobyaddr` call is *not* missing, it is absent from the authority's compiled
/// form too.
///
/// There is no `OPENSSL_INIT_NO_ATEXIT` check here, and there should not be: that flag
/// suppresses the **`atexit(OPENSSL_cleanup)` registration**, which is a different mechanism
/// (`register_atexit` above), not the registration of a caller's own handler.
///
/// # Safety
/// `handler` must be a valid `extern "C"` function with no parameters.
#[no_mangle]
pub unsafe extern "C" fn OPENSSL_atexit(handler: Option<extern "C" fn()>) -> c_int {
    guard_ffi(0, || {
        // The authority dereferences `handlersym.func = handler` without a NULL test when the
        // pinning block is compiled in; with it out, a NULL handler would be stored and then
        // *called* by `OPENSSL_cleanup`. Refusing it here is a divergence, and it is the
        // narrow, fail-closed kind the project takes deliberately: calling NULL in the
        // library's own teardown is a fault, and a NULL handler is meaningless either way.
        let Some(handler) = handler else {
            return 0;
        };
        // A compare-exchange loop, not the authority's `load; store`: concurrent
        // registrations must all survive. The C code's unsynchronised publish is a
        // data race there; this crate refuses to reproduce the race and completes
        // the lock-free push the `AtomicPtr` already implies.
        let node = match OwnedInitStop::new(handler, core::ptr::null_mut()) {
            Some(node) => node,
            None => return 0,
        };
        loop {
            let head = STOP_HANDLERS.load(Ordering::Acquire);
            // SAFETY: `node` is not published until the successful exchange, so it
            // is uniquely owned and its `next` may be rewritten between attempts.
            unsafe { (*node.0.as_ptr()).next = head };
            match STOP_HANDLERS.compare_exchange_weak(
                head,
                node.0.as_ptr(),
                Ordering::Release,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    // The store published the node and transferred ownership of the
                    // block to the list.
                    let _ = node.into_raw();
                    return 1;
                }
                Err(_) => continue,
            }
        }
    })
}

/// The drain, called from `OPENSSL_cleanup` after `OPENSSL_thread_stop`.
///
/// One pass, exactly as the authority: it walks the list that was published when
/// the drain began and then clears the slot. A node pushed by a handler while
/// this walk runs is therefore not called by it (and the authority never calls it
/// later either: the library is terminal). Looping would let a handler extend its
/// own teardown and, if it re-registers itself each time, hang `OPENSSL_cleanup`.
fn run_atexit_handlers() {
    let mut curr = STOP_HANDLERS.swap(core::ptr::null_mut(), Ordering::AcqRel);
    while !curr.is_null() {
        // SAFETY: `curr` is a node this list owns; its `handler` and `next` are read here,
        // before the node is reclaimed, so the walk can continue and the authority's order
        // (call the handler, then read `next`, then free) is preserved.
        let (handler, next) = unsafe { ((*curr).handler, (*curr).next) };
        handler();
        // SAFETY: `curr` is a live node the list owns and has not released; `from_raw`
        // reclaims it, and the binding's `Drop` performs its single release at the
        // authority's own coordinates.
        let owned = unsafe { OwnedInitStop::from_raw(curr) };
        drop(owned);
        curr = next;
    }
    // The authority's `stop_handlers = NULL` after its walk. Nothing can drain a
    // node registered during this pass: `STOPPED` is set for the life of the
    // process, so this is the same terminal discard (and the same leak) it makes.
    STOP_HANDLERS.store(core::ptr::null_mut(), Ordering::Release);
}

/// `void OPENSSL_cleanup(void)`
///
/// Idempotent, and concurrent calls to *it* are safe. The authority assumes a
/// single-threaded caller; the atomic swap here makes the guard robust anyway.
///
/// **It must not run concurrently with any other library call.** That is the
/// authority's assumption ("We assume we are single-threaded for this function"):
/// the teardown deletes pthread keys and releases registries that an in-flight
/// `OPENSSL_init_crypto` or subsystem call would still use. Only cleanup-vs-cleanup
/// is made safe here; init-vs-cleanup is outside the C contract, as it is upstream.
///
/// The authority's teardown sequence ends with `err_cleanup()` (via
/// `crypto/init.c`), which frees the error-string hash. That is observable: after
/// cleanup, `ERR_*` operations are refused because
/// `ossl_err_get_state_int`'s `OPENSSL_init_crypto(OPENSSL_INIT_BASE_ONLY)`
/// returns 0, and string lookups see an empty registry. Both are reproduced
/// here, and the RT-ERR probe measures them.
///
/// The rest of the authority's teardown (compression, async, RAND, ENGINE,
/// STORE, the default `OSSL_LIB_CTX`, BIO, OBJ, secure memory, CMP, tracing) is
/// empty here; each entry is unlocked by the phase named in
/// `docs/RELEASE_GATES.md` §1. This is a recorded open obligation rather than a
/// pretence. `evp_cleanup_int()` is the exception and is called at its authority
/// position: the Phase 8 slice that landed its last call is what made the name
/// reachable.
#[no_mangle]
pub extern "C" fn OPENSSL_cleanup() {
    guard_ffi((), || {
        // Route teardown through the sibling artifact's exported owner when one is
        // genuinely resolved. In the paired configuration any libssl-side caller of
        // the LOCAL copy therefore runs libcrypto's single terminal cleanup (whose
        // `BASE_INITED` gate and `STOPPED` swap admit it exactly once) instead of
        // touching a private libssl flag; libcrypto's own copy and standalone builds
        // run `local_openssl_cleanup`, because the same-object guard answers null.
        crate::runtime::dso_shared::openssl_cleanup();
    })
}

/// The local `OPENSSL_cleanup` body, run by whichever DSO owns the one terminal
/// state.
pub(crate) fn local_openssl_cleanup() {
    guard_ffi((), || {
        // Not inited: nothing to do, and `stopped` must stay clear so a later
        // init can still succeed (the authority checks `base_inited` first too).
        if !BASE_INITED.load(Ordering::Acquire) {
            return;
        }
        // Exactly one caller wins the swap; the rest observe `true` and return.
        if STOPPED.swap(true, Ordering::AcqRel) {
            return;
        }
        BASE_INITED.store(false, Ordering::Release);
        // The authority's order inside `OPENSSL_cleanup`, for the three it has: stop this
        // thread's event handlers first (`OPENSSL_thread_stop`, which the authority calls
        // directly because the thread library does not always run the destructor for the last
        // thread), then the caller's `OPENSSL_atexit` handlers, then the thread-event
        // machinery itself.
        crate::runtime::thread_events::OPENSSL_thread_stop();
        run_atexit_handlers();
        // The authority frees its two locks here and then releases the configuration
        // re-entrancy key. The locks have no counterpart, but the key does, and it must go
        // before `ossl_cleanup_thread` for the authority's reason: deleting a key does not run
        // destructors in other threads, so the thread-event teardown is what actually drains
        // them and it comes later.
        // SAFETY: the key was created by `base_init`, which is what got us here — `BASE_INITED`
        // is set only after it succeeded — and this is its only deleter.
        unsafe { CRYPTO_THREAD_cleanup_local(IN_INIT_CONFIG_LOCAL.as_ptr()) };
        // `async_deinit()`, at the authority's position (`crypto/init.c:428-431`): after the
        // configuration key is released and before `ossl_config_modules_free()`. Guarded on
        // `async_inited`, the authority's own condition.
        if ASYNC_INITED.swap(false, Ordering::AcqRel) {
            crate::crypto_async::job::async_deinit();
        }
        // `ossl_config_modules_free()`. The authority's comment places it here for a
        // dependency reason and not for tidiness: *"ossl_config_modules_free() can end up in
        // ENGINE code so must be called before engine_cleanup_int()"*. It is
        // `CONF_modules_unload(1)` followed by the registry's own teardown, so an unload that
        // a module's `finish` callback triggers still finds a live registry, and a second
        // unload after it returns early rather than walking a freed list.
        ossl_config_modules_free();
        crate::runtime::thread_events::ossl_cleanup_thread();
        // `evp_cleanup_int()`. The authority calls it after `bio_cleanup()` and before
        // `ossl_obj_cleanup_int()`, so its place in the modelled subset is here: the thread
        // machinery has been torn down, and `err_cleanup()`'s `unload_strings()` is still ahead.
        // It releases the four `OBJ_NAME` tables, the PBE application registry, the signature-id
        // cache and the application `EVP_PKEY_METHOD` registry -- the EVP teardown whose callees
        // Phase 8 landed, measured by RT-EVP-NAMES and RT-AMETH rather than assumed.
        // SAFETY: every registry it touches is this crate's own, and nothing uses one afterwards:
        // `STOPPED` refuses every later `OPENSSL_init_crypto`, and the two probes that call
        // `OPENSSL_cleanup` (RT-ERR's `stopped` section and RT-THREADDATA's `atexit` section)
        // observe only the terminal flag and the atexit count.
        unsafe { crate::evp::legacy_evp::evp_cleanup_int() };
        // `err_cleanup()`: the string registry is released.
        crate::runtime::err::unload_strings();
    })
}

/// Whether `OPENSSL_cleanup` has run. Exposed so the `ERR` subsystem can model
/// `ossl_err_get_state_int`'s refusal to hand out a state once the library is
/// stopped.
pub(crate) fn stopped() -> bool {
    STOPPED.load(Ordering::Acquire)
}

// ---------------------------------------------------------------------------
// Fatal reporting, and the fork hooks
// ---------------------------------------------------------------------------

/// `void OPENSSL_die(const char *message, const char *file, int line)`
///
/// The authority's fatal-error path: `OPENSSL_showfatal("%s:%d: OpenSSL internal
/// error: %s\n", file, line, message)` and then, on every non-Windows platform,
/// `abort()`.
///
/// Three details are contract rather than cosmetics, and each is reproduced:
///
/// * the text goes to **fd 2 directly**, so it is not interleaved with anything
///   `stdio` has buffered — the authority's `vfprintf(stderr, ...)` is unbuffered
///   for the same reason;
/// * a NULL `file` renders as `(null)`, which is what glibc's `%s` does and what
///   the authority therefore prints;
/// * `abort()` follows unconditionally. A caller that reached here has decided the
///   process cannot continue, so there is no fall-through to a return value.
///
/// A court can observe this exactly: run it in a child, and compare the exit
/// status (SIGABRT) and the bytes on stderr. Nothing else in this module may be
/// relied on afterwards, which is what `abort` means.
///
/// # Safety
/// `message` and `file` must each be NULL or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn OPENSSL_die(message: *const c_char, file: *const c_char, line: c_int) {
    let mut out: Vec<u8> = Vec::with_capacity(128);
    // SAFETY: `file` and `message` are each NULL or NUL-terminated per the
    // caller's contract, which `c_str_bytes` documents.
    let (file_bytes, message_bytes) = unsafe { (c_str_bytes(file), c_str_bytes(message)) };
    out.extend_from_slice(file_bytes.unwrap_or(b"(null)"));
    out.push(b':');
    out.extend_from_slice(line.to_string().as_bytes());
    out.extend_from_slice(b": OpenSSL internal error: ");
    out.extend_from_slice(message_bytes.unwrap_or(b"(null)"));
    out.push(b'\n');
    write_all_fd2(&out);
    // SAFETY: `abort` has no preconditions and does not return, so nothing after
    // this line runs. The declared return type is `void` because that is the
    // authority's, and `ABI-PROTOTYPE` compares it; `!` here would be a different
    // declaration of the same call.
    unsafe { abort() }
}

/// The bytes of a NUL-terminated C string, or `None` for NULL.
///
/// # Safety
/// `p` must be NULL or a NUL-terminated C string.
unsafe fn c_str_bytes<'a>(p: *const c_char) -> Option<&'a [u8]> {
    if p.is_null() {
        return None;
    }
    // SAFETY: `p` is NUL-terminated per the caller's contract.
    Some(unsafe { core::ffi::CStr::from_ptr(p) }.to_bytes())
}

/// Write to fd 2, ignoring the result exactly as `vfprintf(stderr, ...)`'s caller
/// does: there is nothing useful to do if stderr is closed, and the authority
/// continues to `abort()` regardless.
fn write_all_fd2(bytes: &[u8]) {
    let mut written = 0usize;
    while written < bytes.len() {
        // SAFETY: `bytes` is a live slice and the offsets stay inside it.
        let n = unsafe {
            crate::runtime::bio::sys::write(
                2,
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
            )
        };
        if n <= 0 {
            return;
        }
        written += n as usize;
    }
}

/// `void OPENSSL_fork_prepare(void)`
///
/// An empty function on this profile, and that is the authority's own body:
/// `crypto/threads_lib.c` compiles the three hooks only for `OPENSSL_SYS_UNIX`
/// and `!OPENSSL_NO_DEPRECATED_3_0`, and gives all three an empty body because
/// glibc's `pthread_atfork` machinery already covers what they used to do. The
/// profile defines neither exclusion, which was measured rather than assumed.
///
/// They remain real exports because a precompiled binary links against them, and
/// the Phase 2 loader court resolves them at their declared ELF version.
#[no_mangle]
pub extern "C" fn OPENSSL_fork_prepare() {}

/// `void OPENSSL_fork_parent(void)` — empty on this profile; see
/// [`OPENSSL_fork_prepare`].
#[no_mangle]
pub extern "C" fn OPENSSL_fork_parent() {}

/// `void OPENSSL_fork_child(void)` — empty on this profile; see
/// [`OPENSSL_fork_prepare`].
#[no_mangle]
pub extern "C" fn OPENSSL_fork_child() {}

// SAFETY: `abort` is the C standard library's `void abort(void)`, resolved from the
// same process libc that supplies the crate's other `extern "C"` system symbols. It
// takes no arguments and dereferences no memory, so no pointer validity, alignment,
// extent, initialisation or ownership precondition applies, and it never returns —
// which is what the `-> !` declaration states. The `<stdlib.h>` signature is the ABI
// contract; the symbol must not be interposed by a definition with a different one.
unsafe extern "C" {
    /// `void abort(void)`, from `<stdlib.h>`.
    fn abort() -> !;
}

// ---------------------------------------------------------------------------
// Runtime identity
// ---------------------------------------------------------------------------

/// `unsigned long OpenSSL_version_num(void)`
#[no_mangle]
pub extern "C" fn OpenSSL_version_num() -> c_ulong {
    guard_ffi(OPENSSL_VERSION_NUMBER, || OPENSSL_VERSION_NUMBER)
}

/// `unsigned int OPENSSL_version_major(void)`
#[no_mangle]
pub extern "C" fn OPENSSL_version_major() -> c_uint {
    guard_ffi(OPENSSL_VERSION_MAJOR_VAL, || OPENSSL_VERSION_MAJOR_VAL)
}

/// `unsigned int OPENSSL_version_minor(void)`
#[no_mangle]
pub extern "C" fn OPENSSL_version_minor() -> c_uint {
    guard_ffi(OPENSSL_VERSION_MINOR_VAL, || OPENSSL_VERSION_MINOR_VAL)
}

/// `unsigned int OPENSSL_version_patch(void)`
#[no_mangle]
pub extern "C" fn OPENSSL_version_patch() -> c_uint {
    guard_ffi(OPENSSL_VERSION_PATCH_VAL, || OPENSSL_VERSION_PATCH_VAL)
}

/// `const char *OPENSSL_version_pre_release(void)`
#[no_mangle]
pub extern "C" fn OPENSSL_version_pre_release() -> *const c_char {
    guard_ffi(VERSION_PRE_RELEASE.as_ptr(), || {
        VERSION_PRE_RELEASE.as_ptr()
    })
}

/// `const char *OPENSSL_version_build_metadata(void)`
#[no_mangle]
pub extern "C" fn OPENSSL_version_build_metadata() -> *const c_char {
    guard_ffi(VERSION_BUILD_METADATA.as_ptr(), || {
        VERSION_BUILD_METADATA.as_ptr()
    })
}

/// `const char *OpenSSL_version(int type)`
///
/// Returns a pointer to a static string for every input, including unknown types
/// (which yield `"not available"`), exactly as the authority's `switch` does.
/// Never NULL.
///
/// The strings marked divergent in the module note are this build's truthful
/// replacements for the authority's own build/installation metadata.
#[no_mangle]
pub extern "C" fn OpenSSL_version(t: c_int) -> *const c_char {
    guard_ffi(VERSION_NOT_AVAILABLE.as_ptr(), || match t {
        OPENSSL_VERSION => VERSION_TEXT.as_ptr(),
        OPENSSL_VERSION_STRING | OPENSSL_FULL_VERSION_STRING => VERSION_STRING.as_ptr(),
        OPENSSL_PLATFORM => VERSION_PLATFORM.as_ptr(),
        OPENSSL_WINCTX => VERSION_WINCTX.as_ptr(),
        // Divergent: build provenance and installation layout.
        OPENSSL_CFLAGS => VERSION_CFLAGS.as_ptr(),
        OPENSSL_BUILT_ON => VERSION_BUILT_ON.as_ptr(),
        OPENSSL_DIR => c"OPENSSLDIR: N/A".as_ptr(),
        OPENSSL_ENGINES_DIR => c"ENGINESDIR: N/A".as_ptr(),
        OPENSSL_MODULES_DIR => c"MODULESDIR: N/A".as_ptr(),
        OPENSSL_CPU_INFO => c"CPUINFO: N/A".as_ptr(),
        _ => VERSION_NOT_AVAILABLE.as_ptr(),
    })
}

/// `const char *OPENSSL_info(int type)`
///
/// `crypto/info.c:243-291`. Returns NULL when the information is not available, which is
/// the authority's documented result for an unrecognised type and for CPU settings it
/// could not initialise. The structural strings (DSO extension, separators) are returned
/// verbatim. Phase 16.3 routed the directory and install-context codes to the landed
/// `crypto/defaults.c` functions: `OPENSSL_INFO_CONFIG_DIR` is `ossl_get_openssldir()`,
/// `ENGINES_DIR`/`MODULES_DIR` are `ossl_get_enginesdir()`/`ossl_get_modulesdir()` (both
/// NULL when the build configured no prefix), and `WINDOWS_CONTEXT` is
/// `ossl_get_wininstallcontext()`. The seed-source and CPU strings still describe
/// subsystems that do not exist yet and return NULL.
#[no_mangle]
pub extern "C" fn OPENSSL_info(t: c_int) -> *const c_char {
    guard_ffi(core::ptr::null(), || match t {
        OPENSSL_INFO_DSO_EXTENSION => c".so".as_ptr(),
        OPENSSL_INFO_DIR_FILENAME_SEPARATOR => c"/".as_ptr(),
        OPENSSL_INFO_LIST_SEPARATOR => c":".as_ptr(),
        OPENSSL_INFO_CONFIG_DIR => crate::runtime::defaults::ossl_get_openssldir(),
        OPENSSL_INFO_ENGINES_DIR => crate::runtime::defaults::ossl_get_enginesdir(),
        OPENSSL_INFO_MODULES_DIR => crate::runtime::defaults::ossl_get_modulesdir(),
        OPENSSL_INFO_WINDOWS_CONTEXT => crate::runtime::defaults::ossl_get_wininstallcontext(),
        // SEED_SOURCE: RAND is Phase 9. CPU_SETTINGS: Phase 19.
        OPENSSL_INFO_SEED_SOURCE | OPENSSL_INFO_CPU_SETTINGS => core::ptr::null(),
        _ => core::ptr::null(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::err::{ERR_clear_error, ERR_peek_error};

    /// Qualifier control: `OPENSSL_init_crypto` may publish and read a caller's
    /// `OPENSSL_INIT_SETTINGS` during the call, so it must not be callable from
    /// safe Rust with an unchecked pointer. A type-level "is an unsafe fn"
    /// assertion is not expressible on stable Rust (a safe fn item coerces to an
    /// `unsafe fn` pointer), so the declaration is pinned in the production source
    /// text, which is read from disk and truncated at the first `#[cfg(test)]`
    /// module. This test's own assertion text is therefore never searched, and the
    /// needle is assembled from fragments, so only removing the `unsafe` qualifier
    /// can make it fail.
    #[test]
    #[allow(clippy::expect_used)]
    fn the_initialiser_is_an_unsafe_fn() {
        let path = crate::test_support::manifest_path("src/runtime/init.rs");
        let src = std::fs::read_to_string(path).expect("production source must be readable");
        let prod = src
            .split_once("\n#[cfg(test)]")
            .map_or(src.as_str(), |(prod, _)| prod);
        let needle = concat!("pub unsafe extern ", "\"C\" fn OPENSSL_init_crypto(");
        assert!(prod.contains(needle), "missing {needle}");
    }

    /// Takes the crate-wide global-state lock for the duration of `f`, then
    /// restores a clean state afterwards.
    ///
    /// Initialisation state is process-global — `OPENSSL_init_crypto`'s option
    /// flags, `OPENSSL_cleanup`'s terminal teardown, and the default
    /// `OSSL_LIB_CTX` those install — so the exclusion is crate-wide:
    /// [`crate::test_support::lock_global_state`] is the one lock every
    /// global-touching test shares, not a lock local to this module.
    /// `reset_for_test` exists only because the
    /// production `stopped` flag is terminal: without it, one cleanup test would
    /// poison every later test in the same binary (the authority has the same
    /// terminal behaviour, which is exactly why it cannot be tested in-process
    /// without a reset).
    fn with_init_lock<R>(f: impl FnOnce() -> R) -> R {
        let guard = crate::test_support::lock_global_state();
        let result = f();
        reset_for_test();
        drop(guard);
        result
    }

    /// Restores the process-global state a `with_init_lock` test may have destroyed.
    ///
    /// `STOPPED`, `BASE_INITED` and `OPTSDONE` are the three flags the tests set or clear, but
    /// they are not the whole of what `OPENSSL_cleanup` tears down: it also **deletes pthread
    /// keys**, and a key cannot be brought back by a flag. The `base` `CRYPTO_ONCE` cannot
    /// un-run, so `base_init` will never re-create the configuration re-entrancy key, and
    /// `CRYPTO_THREAD_set_local` on the deleted key answers `EINVAL` -- which is why a later
    /// `OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG)` on this process is refused. Through
    /// `ossl_method_store_fetch`'s default-context config load that refusal surfaces as a
    /// cache-missing `EVP_*_fetch` reporting `ERR_R_UNSUPPORTED`.
    ///
    /// The thread-event destructor key has the same problem and
    /// [`crate::runtime::thread_events::rearm_for_test`] repairs it; this is that repair's other
    /// half, and `rearm_for_test`'s own note on the leaked key applies here too. The machinery
    /// has to be live before a key can be created, so it is re-armed first.
    fn reset_for_test() {
        STOPPED.store(false, Ordering::Release);
        // `BASE_INITED` is restored to what the **once** recorded, not to `false`:
        // `ossl_init_base` runs under a `CRYPTO_ONCE`, and a `CRYPTO_ONCE` cannot be
        // un-run, so a test that cleared this flag would be asserting a state the
        // authority's own structures cannot reach. `BASE_ONCE_RET` is the authority's
        // `base_ossl_ret_` and is what `base_init` answers from — which is what makes
        // this the right value to restore rather than an arbitrary `true`.
        BASE_INITED.store(
            BASE_ONCE_RET.load(Ordering::Acquire) != 0,
            Ordering::Release,
        );
        OPTSDONE.store(0, Ordering::Release);

        crate::runtime::thread_events::ensure_thread_machinery_for_test();
        // SAFETY: `IN_INIT_CONFIG_LOCAL` is this module's own key storage, `base_init` created it
        // once and `OPENSSL_cleanup` released it, and this re-creates it in place with the
        // authority's NULL destructor. Every reader takes its address, so replacing the value is
        // what makes the key usable again.
        unsafe {
            let _ = CRYPTO_THREAD_init_local(IN_INIT_CONFIG_LOCAL.as_ptr(), None);
        }
    }

    fn to_bytes(p: *const c_char) -> Vec<u8> {
        if p.is_null() {
            return Vec::new();
        }
        // SAFETY: `p` is a NUL-terminated static C string returned by this module.
        unsafe {
            let mut n = 0usize;
            while *p.add(n) != 0 {
                n += 1;
            }
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                out.push(*p.add(i) as u8);
            }
            out
        }
    }

    #[test]
    fn version_number_and_components_match_the_authority() {
        assert_eq!(OpenSSL_version_num(), 0x3060_0040);
        assert_eq!(OPENSSL_version_major(), 3);
        assert_eq!(OPENSSL_version_minor(), 6);
        assert_eq!(OPENSSL_version_patch(), 4);
        assert_eq!(to_bytes(OPENSSL_version_pre_release()), b"");
        assert_eq!(to_bytes(OPENSSL_version_build_metadata()), b"");
    }

    #[test]
    fn version_identity_strings_are_the_captured_authority_values() {
        assert_eq!(
            to_bytes(OpenSSL_version(OPENSSL_VERSION)),
            b"OpenSSL 3.6.4 25 Aug 2026"
        );
        assert_eq!(to_bytes(OpenSSL_version(OPENSSL_VERSION_STRING)), b"3.6.4");
        assert_eq!(
            to_bytes(OpenSSL_version(OPENSSL_FULL_VERSION_STRING)),
            b"3.6.4"
        );
        assert_eq!(
            to_bytes(OpenSSL_version(OPENSSL_PLATFORM)),
            b"platform: linux-x86_64"
        );
        assert_eq!(
            to_bytes(OpenSSL_version(OPENSSL_WINCTX)),
            b"OSSL_WINCTX: Undefined"
        );
        // Unknown types are non-NULL, exactly as in the authority.
        assert_eq!(to_bytes(OpenSSL_version(11)), b"not available");
        assert_eq!(to_bytes(OpenSSL_version(-1)), b"not available");
    }

    #[test]
    fn version_metadata_is_divergent_and_truthful() {
        // These are the documented divergences: the authority returns its own
        // compiler flags, build clock, install paths and host CPU string.
        assert_eq!(
            to_bytes(OpenSSL_version(OPENSSL_CFLAGS)),
            b"compiler: rustc"
        );
        assert_eq!(
            to_bytes(OpenSSL_version(OPENSSL_BUILT_ON)),
            b"built on: N/A"
        );
        assert_eq!(to_bytes(OpenSSL_version(OPENSSL_DIR)), b"OPENSSLDIR: N/A");
        assert_eq!(
            to_bytes(OpenSSL_version(OPENSSL_ENGINES_DIR)),
            b"ENGINESDIR: N/A"
        );
        assert_eq!(
            to_bytes(OpenSSL_version(OPENSSL_MODULES_DIR)),
            b"MODULESDIR: N/A"
        );
        assert_eq!(to_bytes(OpenSSL_version(OPENSSL_CPU_INFO)), b"CPUINFO: N/A");
    }

    #[test]
    fn info_strings_are_the_captured_structural_values() {
        assert_eq!(to_bytes(OPENSSL_info(OPENSSL_INFO_DSO_EXTENSION)), b".so");
        assert_eq!(
            to_bytes(OPENSSL_info(OPENSSL_INFO_DIR_FILENAME_SEPARATOR)),
            b"/"
        );
        assert_eq!(to_bytes(OPENSSL_info(OPENSSL_INFO_LIST_SEPARATOR)), b":");
        assert_eq!(
            to_bytes(OPENSSL_info(OPENSSL_INFO_WINDOWS_CONTEXT)),
            b"Undefined"
        );
        // Phase 16.3 routed the directory plane to `crypto/defaults.c`. An unset
        // `OPENSSL_RS_OPENSSLDIR` is the empty C string, never NULL; the engines and
        // modules dirs answer NULL when the build configured no prefix; the seed-source
        // and CPU strings still describe absent subsystems.
        let openssldir = OPENSSL_info(OPENSSL_INFO_CONFIG_DIR);
        assert!(
            !openssldir.is_null(),
            "the build's OPENSSLDIR is always a C string"
        );
        assert!(OPENSSL_info(OPENSSL_INFO_ENGINES_DIR).is_null());
        assert!(OPENSSL_info(OPENSSL_INFO_MODULES_DIR).is_null());
        assert!(OPENSSL_info(OPENSSL_INFO_SEED_SOURCE).is_null());
        assert!(OPENSSL_info(OPENSSL_INFO_CPU_SETTINGS).is_null());
        // Unrecognised types are NULL, as in the authority.
        assert!(OPENSSL_info(0).is_null());
        assert!(OPENSSL_info(11).is_null());
        assert!(OPENSSL_info(1010).is_null());
    }

    #[test]
    fn open_ssl_init_is_a_noop() {
        OPENSSL_init();
    }

    #[test]
    fn init_is_idempotent_across_threads() {
        with_init_lock(|| {
            let mut handles = Vec::new();
            for _ in 0..8 {
                handles.push(std::thread::spawn(|| {
                    // SAFETY: NULL settings, so the initialiser reads no caller memory;
                    // `opts` carries no pointer.
                    let r = unsafe {
                        OPENSSL_init_crypto(
                            OPENSSL_INIT_LOAD_CRYPTO_STRINGS
                                | OPENSSL_INIT_NO_LOAD_CRYPTO_STRINGS
                                | OPENSSL_INIT_NO_ADD_ALL_CIPHERS
                                | OPENSSL_INIT_NO_ADD_ALL_DIGESTS
                                | OPENSSL_INIT_NO_LOAD_CONFIG
                                | OPENSSL_INIT_ATFORK
                                | OPENSSL_INIT_NO_ATEXIT,
                            core::ptr::null(),
                        )
                    };
                    assert_eq!(r, 1);
                    // A second call is the fast path and must still succeed.
                    assert_eq!(
                        unsafe {
                            // SAFETY: as above.
                            OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CRYPTO_STRINGS, core::ptr::null())
                        },
                        1
                    );
                }));
            }
            for handle in handles {
                let _ = handle.join();
            }
        });
    }

    /// The refused options are the ones whose subsystem is genuinely absent. **The two
    /// legacy-adder bits are not among them**, and the test says so in its own name: they were
    /// until D161, which is the entry that retired them because the authority answers 1 and
    /// `OpenSSL_add_all_algorithms_noconf()` is a macro over exactly those two bits.
    #[test]
    fn the_legacy_adder_bits_are_accepted_and_raise_nothing() {
        with_init_lock(|| {
            for opts in [OPENSSL_INIT_ADD_ALL_CIPHERS, OPENSSL_INIT_ADD_ALL_DIGESTS] {
                ERR_clear_error();
                // SAFETY: NULL settings, so the initialiser reads no caller memory.
                unsafe {
                    assert_eq!(
                        OPENSSL_init_crypto(opts, core::ptr::null()),
                        1,
                        "option {opts:#x} must be accepted"
                    );
                    assert_eq!(ERR_peek_error(), 0, "an accepted option raises nothing");
                    /* And it is recorded, so the second call takes the fast path and still answers 1. */
                    assert_eq!(OPENSSL_init_crypto(opts, core::ptr::null()), 1);
                }
                assert_eq!(ERR_peek_error(), 0);
            }
        });
    }

    /// `bind9`'s `lib/isc/tls.c:88` calls
    /// `OPENSSL_init_ssl(OPENSSL_INIT_ENGINE_ALL_BUILTIN | OPENSSL_INIT_LOAD_CONFIG, NULL)`.
    /// The authority answers 1: every `ossl_init_engine_*` body in `crypto/init.c` returns 1, and
    /// a missing default configuration file is a successful no-op under `DEFAULT_CONF_MFLAGS`.
    ///
    /// This is the measured V5b defect, so the test names the exact pair rather than an
    /// approximation of it.
    #[test]
    fn init_engine_all_builtin_with_load_config_succeeds_like_the_authority() {
        with_init_lock(|| {
            ERR_clear_error();
            const ALL_BUILTIN: u64 = 0x0000_FE00;
            // SAFETY: a NULL settings pointer is the argument the authority's own callers pass
            // and is explicitly accepted by `OPENSSL_init_ssl`.
            let ret =
                unsafe { crate::ssl::ssl_init::OPENSSL_init_ssl(ALL_BUILTIN, core::ptr::null()) };
            assert_eq!(
                ret, 1,
                "ENGINE_ALL_BUILTIN | LOAD_CONFIG must succeed, as it does in the authority"
            );
            assert_eq!(
                ERR_peek_error(),
                0,
                "a successful initialisation raises nothing"
            );
        });
    }

    /// `LOAD_CONFIG` must not fail merely because the named configuration file does not exist:
    /// `DEFAULT_CONF_MFLAGS` carries `CONF_MFLAGS_IGNORE_MISSING_FILE`, so
    /// `CONF_modules_load_file_ex` answers 1 after the `CONF_R_NO_SUCH_FILE` failure.
    #[test]
    fn init_load_config_succeeds_when_the_file_is_missing() {
        with_init_lock(|| {
            ERR_clear_error();
            // SAFETY: both strings are static NUL-terminated literals and the context is NULL,
            // which asks for the global default context.
            let ret = unsafe {
                crate::runtime::confmod::CONF_modules_load_file_ex(
                    core::ptr::null_mut(),
                    c"/nonexistent/openssl-rs-v5b-missing.cnf".as_ptr(),
                    core::ptr::null(),
                    crate::runtime::confmod::DEFAULT_CONF_MFLAGS,
                )
            };
            assert_eq!(
                ret, 1,
                "a missing configuration file is a successful no-op under IGNORE_MISSING_FILE"
            );
            assert_eq!(ERR_peek_error(), 0);
        });
    }

    #[test]
    fn the_async_bit_is_accepted_and_raises_nothing() {
        with_init_lock(|| {
            ERR_clear_error();
            // SAFETY: NULL settings, so the initialiser reads no caller memory.
            unsafe {
                assert_eq!(
                    OPENSSL_init_crypto(OPENSSL_INIT_ASYNC, core::ptr::null()),
                    1,
                    "OPENSSL_INIT_ASYNC must be accepted now that crypto/async landed"
                );
                assert_eq!(ERR_peek_error(), 0, "an accepted option raises nothing");
                /* And it is recorded, so the second call takes the fast path and still answers 1. */
                assert_eq!(
                    OPENSSL_init_crypto(OPENSSL_INIT_ASYNC, core::ptr::null()),
                    1
                );
            }
            assert_eq!(ERR_peek_error(), 0);
        });
    }

    #[test]
    fn the_dynamic_engine_bit_is_accepted_and_raises_nothing() {
        with_init_lock(|| {
            ERR_clear_error();
            // SAFETY: NULL settings, so the initialiser reads no caller memory.
            unsafe {
                assert_eq!(
                    OPENSSL_init_crypto(OPENSSL_INIT_ENGINE_DYNAMIC, core::ptr::null()),
                    1,
                    "OPENSSL_INIT_ENGINE_DYNAMIC must be accepted now that eng_dyn landed"
                );
                assert_eq!(ERR_peek_error(), 0, "an accepted option raises nothing");
                /* The engine is registered, and the once makes a second call a fast path. */
                assert_eq!(
                    OPENSSL_init_crypto(OPENSSL_INIT_ENGINE_DYNAMIC, core::ptr::null()),
                    1
                );
            }
            assert_eq!(ERR_peek_error(), 0);
        });
    }

    /// The remaining engine bits are **accepted**, for the reason D565 records: every
    /// authority `ossl_init_engine_*` body answers 1 whatever the engine does, so refusing
    /// the bit was a return-value divergence (bind9's `ENGINE_ALL_BUILTIN | LOAD_CONFIG`
    /// was the measured witness). The contents divergence that remains — no built-in engine
    /// is registered — is named in the module note instead of being encoded as a failure.
    #[test]
    fn the_remaining_engine_bits_are_accepted_and_raise_nothing() {
        with_init_lock(|| {
            let cases = [
                OPENSSL_INIT_ENGINE_RDRAND,
                OPENSSL_INIT_ENGINE_OPENSSL,
                OPENSSL_INIT_ENGINE_CRYPTODEV,
                OPENSSL_INIT_ENGINE_CAPI,
                OPENSSL_INIT_ENGINE_PADLOCK,
                OPENSSL_INIT_ENGINE_AFALG,
                OPENSSL_INIT_ENGINE_ALL_BUILTIN,
            ];
            for opts in cases {
                ERR_clear_error();
                // SAFETY: NULL settings, so the initialiser reads no caller memory.
                unsafe {
                    assert_eq!(
                        OPENSSL_init_crypto(opts, core::ptr::null()),
                        1,
                        "option {opts:#x} must be accepted"
                    );
                    assert_eq!(ERR_peek_error(), 0, "an accepted option raises nothing");
                    // Recording an accepted option makes the second call a fast path answering 1.
                    assert_eq!(OPENSSL_init_crypto(opts, core::ptr::null()), 1);
                }
                assert_eq!(ERR_peek_error(), 0);
            }
        });
    }

    /// The authority's contract is that `OPENSSL_cleanup` "must not run
    /// concurrently with any other library call", and afterwards the process is
    /// terminal: `stopped` is set for the life of the process and every later `ERR_*`
    /// call is a no-op. Running that inside a test binary therefore poisons every test
    /// scheduled beside it — measured as the T32 failure, where the integer-overflow
    /// raise in `runtime::mem` was silently dropped whenever this test overlapped it.
    /// The body runs in a child process instead, so "terminal" is terminal only for
    /// the child.
    #[test]
    #[allow(clippy::expect_used)]
    fn cleanup_is_idempotent_and_terminal() {
        let exe = std::env::current_exe().expect("the test binary has a path");
        let out = std::process::Command::new(exe)
            .args([
                "--exact",
                "runtime::init::tests::cleanup_is_idempotent_and_terminal_child",
                "--nocapture",
            ])
            .env("OPENSSL_RS_CLEANUP_CHILD", "1")
            .output()
            .expect("the test binary can be re-executed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "the child process failed:\nstdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("1 passed"),
            "the child must have run the case, not skipped it:\n{stdout}"
        );
    }

    /// The child half of [`cleanup_is_idempotent_and_terminal`]. It is a normal test
    /// that does nothing unless the parent named it, so a whole-suite run cannot set
    /// `stopped` in the process that owns the other tests.
    #[test]
    fn cleanup_is_idempotent_and_terminal_child() {
        if std::env::var_os("OPENSSL_RS_CLEANUP_CHILD").is_none() {
            return;
        }
        with_init_lock(|| {
            // SAFETY: NULL settings throughout; `opts` carries no pointer.
            unsafe {
                assert_eq!(
                    OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CRYPTO_STRINGS, core::ptr::null()),
                    1
                );
                OPENSSL_cleanup();
                OPENSSL_cleanup();

                ERR_clear_error();
                assert_eq!(OPENSSL_init_crypto(0, core::ptr::null()), 0);
                // The refusal raises ... nothing. `err_cleanup()` has released the
                // string registry and `ossl_err_get_state_int` now returns NULL,
                // because its `OPENSSL_init_crypto(OPENSSL_INIT_BASE_ONLY)` fails
                // once `stopped` is set. Every `ERR_*` call is therefore a no-op and
                // the queue stays empty. Measured by the RT-ERR probe's `stopped`
                // section, which asserts code 0 on both sides.
                assert_eq!(ERR_peek_error(), 0);

                // BASE_ONLY after cleanup returns 0 without raising, per the authority.
                assert_eq!(
                    OPENSSL_init_crypto(OPENSSL_INIT_BASE_ONLY, core::ptr::null()),
                    0
                );
            }
            assert_eq!(ERR_peek_error(), 0);
        });
    }

    /// The two `OPENSSL_atexit` node tests below share these counters.
    static ATEXIT_CALLS: AtomicI32 = AtomicI32::new(0);
    static LATE_CALLS: AtomicI32 = AtomicI32::new(0);
    static LATE_REGISTERED: AtomicI32 = AtomicI32::new(-1);

    extern "C" fn count_atexit_handler() {
        ATEXIT_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    extern "C" fn late_handler() {
        LATE_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    extern "C" fn registers_late_handler() {
        // SAFETY: `late_handler` is a valid `extern "C"` function with the
        // required signature; the node allocation is the function's own.
        let r = unsafe { OPENSSL_atexit(Some(late_handler)) };
        LATE_REGISTERED.store(r, Ordering::SeqCst);
    }

    /// `OPENSSL_atexit`'s publication must not lose a concurrent registration.
    ///
    /// The authority's C code does a plain `load; store`, which is a data race
    /// there; this crate's `AtomicPtr` makes the store sound but a plain store is
    /// still a lost update. The push is a compare-exchange loop, so every node
    /// survives and every handler runs.
    #[test]
    fn concurrent_atexit_registrations_all_survive() {
        with_init_lock(|| {
            ATEXIT_CALLS.store(0, Ordering::SeqCst);
            const THREADS: usize = 8;
            const EACH: usize = 64;
            let barrier = std::sync::Barrier::new(THREADS);
            std::thread::scope(|scope| {
                for _ in 0..THREADS {
                    scope.spawn(|| {
                        barrier.wait();
                        for _ in 0..EACH {
                            // SAFETY: the handler is this module's own valid fn.
                            assert_eq!(unsafe { OPENSSL_atexit(Some(count_atexit_handler)) }, 1);
                        }
                    });
                }
            });
            run_atexit_handlers();
            assert_eq!(ATEXIT_CALLS.load(Ordering::SeqCst), (THREADS * EACH) as i32);
        });
    }

    /// A handler registered *while* the drain is running is not run by that
    /// drain. The authority walks the list once and then clears `stop_handlers`;
    /// a self-registering handler therefore cannot extend its own teardown (and
    /// cannot make `OPENSSL_cleanup` loop forever).
    #[test]
    fn a_handler_registered_during_the_drain_is_not_run_by_it() {
        with_init_lock(|| {
            LATE_CALLS.store(0, Ordering::SeqCst);
            LATE_REGISTERED.store(-1, Ordering::SeqCst);
            // SAFETY: the handler is this module's own valid fn.
            assert_eq!(unsafe { OPENSSL_atexit(Some(registers_late_handler)) }, 1);
            run_atexit_handlers();
            assert_eq!(LATE_REGISTERED.load(Ordering::SeqCst), 1);
            assert_eq!(
                LATE_CALLS.load(Ordering::SeqCst),
                0,
                "the authority's single pass does not run a node pushed behind the cursor"
            );
        });
    }
}
