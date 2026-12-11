//! Phase 6 — `OSSL_LIB_CTX`, the object the rest of OpenSSL 3 is parameterised by.
//!
//! `docs/PROVIDER_MODEL.md` is this stratum's constitution. This module is its
//! first piece: the library context that a provider, a method store and a
//! property query all hang off. The authority's implementation is
//! `crypto/context.c` (658 lines), and the ten exports that declare it are in
//! `crypto.h`.
//!
//! ## The three behaviours a caller can observe
//!
//! Almost none of this is in the documentation, and all of it is in the
//! authority's source. Measured against the admitted authority by `RT-LIBCTX`
//! (`courts/phase6/rt_libctx_probe.c`):
//!
//! **1. The default chain.** A NULL context resolves to *this thread's* default
//! if one was set, and to the global default otherwise
//! ([`get_default_context`]). `OSSL_LIB_CTX_set0_default` is therefore not a
//! setter: it returns the **previous** default and sets a new one, and with a
//! NULL argument it is a pure query. One asymmetry is easy to miss and is part
//! of the contract: passing the *global* default as the new default does not
//! store it, it **clears** the thread's slot
//! ([`set_default_context`] rewrites it to NULL), which is observable because the
//! NULL context then resolves to the global object again.
//!
//! **2. Two of the three values `free` accepts are no-ops.** `ossl_lib_ctx_is_default`
//! answers 1 for NULL and for whatever the current thread's default resolves to,
//! so `OSSL_LIB_CTX_free(NULL)` and `OSSL_LIB_CTX_free(get0_global_default())`
//! return without releasing anything — and so does freeing a context that a
//! thread made its default, which means a caller who does that and keeps using
//! the context is *not* using freed memory. Only a context that is not the
//! default is actually released. `RT-LIBCTX` observes all three.
//!
//! **3. The index registry.** `OSSL_LIB_CTX_get_data(ctx, index)` is a plain
//! `switch` with **no bounds check**: the index space is fixed by
//! `include/internal/cryptlib.h`, and which numbers answer a pointer, which
//! answer NULL, and which answer an address *inside* the object are all
//! observable by a caller that passes integers. The authority's table, measured:
//!
//! ```text
//!  index  0..6   live   7,8,9 dead   10,11,12 live   13 dead   14..22 live   23+ dead
//! ```
//!
//! ## Which slots this stratum fills, and which are owed to a later one
//!
//! The switch below has an arm for every **live** index, and every arm reads the
//! field that will hold the sub-object. The fields a later stratum owns are
//! still NULL, so those arms answer NULL today and become correct the moment the
//! owning stratum fills its field. That is deliberate: the *shape* of the table
//! — the part a consumer can see through the exported function alone — is
//! already exact, and what is missing is named rather than faked.
//!
//! | index | slot | owner |
//! |---|---|---|
//! | 0 | `evp_method_store` | Phase 7 (EVP) |
//! | 1 | `provider_store` | **filled by 6.8b-slot** |
//! | 2 | `property_defns` | 6.7 |
//! | 3 | `property_string_data` | 6.7 |
//! | 4 | `namemap` | **6.6b** |
//! | 5 | `drbg` | Phase 9 (RAND) |
//! | 6 | `drbg_nonce` | Phase 9 |
//! | 10 | `encoder_store` | Phase 7 |
//! | 11 | `decoder_store` | Phase 7 |
//! | 12 | `self_test_cb` | 6.11 |
//! | 14 | `global_properties` | 6.7 |
//! | 15 | `store_loader_store` | Phase 10 |
//! | 16 | `provider_conf` | 6.8 |
//! | 17 | `bio_core` | **6.6c** |
//! | 18 | `child_provider` | 6.8 |
//! | 19 | `threads` | 6.6e |
//! | 20 | `decoder_cache` | Phase 7 |
//! | 21 | `comp_methods` | **this module** — the arm answers the address of the field itself, which is what the authority's arm does, so it is already exact |
//! | 22 | `indicator_cb` | 6.11 |
//!
//! The **stratum cannot close** while any of those slots is unfilled: a slot is
//! an obligation of the same kind as an unimplemented export, and
//! `docs/PHASE-6-SUBPHASES.md` carries the same table so it is not only here.
//! Filling one with a placeholder to make it non-NULL would be a fake-success
//! stub — the value is a live object of a type a later stratum owns — so the
//! arms answer NULL until their owner lands and the court's probe observes only
//! the slots this stratum owns.
//!
//! ## Allocation coordinates
//!
//! The context is allocated with [`CRYPTO_zalloc`](crate::crypto_abi::CRYPTO_zalloc)
//! and released with [`CRYPTO_free`](crate::crypto_abi::CRYPTO_free), not with a Rust `Box`, so
//! that an application which installs
//! its own allocator through `CRYPTO_set_mem_functions` sees these allocations
//! exactly as it sees the authority's. The reported source coordinates are the
//! authority's own, from `crypto/context.c`, because they are what a failing
//! allocation records in the error queue (`docs/ERROR_MODEL.md`).
//!
//! ## What is deliberately not built here
//!
//! * `context_init` in the authority constructs ~20 sub-objects and fails the
//!   context if any of them cannot be built. Only the fields this stratum owns
//!   are constructed here; the rest are the table above.
//! * `ossl_do_ex_data_init(ctx)` gives each context its own ex-data registry.
//!   `src/runtime/ex_data.rs` documents a single process-global registry as a
//!   Phase 3 deferral, and this module does not change it: `CRYPTO_EX_INDEX_OSSL_LIB_CTX`
//!   is observable only through the ex-data API, which `RT-EXDATA` already
//!   covers as a process-global one. It stays a recorded deferral.
//! * `ossl_ctx_thread_stop(ctx)` runs in `context_deinit` in the authority and
//!   is made first there too; it landed with 6.6e-ii's per-thread event-handler
//!   table. `ossl_do_ex_data_init`/`ossl_crypto_cleanup_all_ex_data_int` remain
//!   the process-global ex-data deferral described just above.

use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};

use std::sync::Mutex;

use crate::ffi::guard_ffi;
use crate::runtime::bio::owned::{CtxDestroy, OwnedCtx, RawCtx};
use crate::runtime::mem_coords::SeamFile;
use crate::runtime::thread::{
    CRYPTO_THREAD_cleanup_local, CRYPTO_THREAD_get_local, CRYPTO_THREAD_init_local,
    CRYPTO_THREAD_lock_free, CRYPTO_THREAD_lock_new, CRYPTO_THREAD_read_lock,
    CRYPTO_THREAD_run_once, CRYPTO_THREAD_set_local, CRYPTO_THREAD_unlock,
    CRYPTO_THREAD_write_lock, CryptoOnce, CryptoRwlock, CryptoThreadLocal,
};

pub mod core_bio;
pub mod dispatch;
pub mod namemap;
pub mod thread_data;

/// `OSSL_LIB_CTX_PROPERTY_STRING_INDEX`, from `include/internal/cryptlib.h`. Slot 3,
/// filled by 6.7a: the property name/value string tables.
pub(crate) const OSSL_LIB_CTX_PROPERTY_STRING_INDEX: c_int = 3;

/// `OSSL_LIB_CTX_PROPERTY_DEFN_INDEX`, from `include/internal/cryptlib.h`. Slot 2,
/// filled by 6.7a: the per-context property definition cache.
pub(crate) const OSSL_LIB_CTX_PROPERTY_DEFN_INDEX: c_int = 2;

/// `OSSL_LIB_CTX_GLOBAL_PROPERTIES`, from `include/internal/cryptlib.h`. Slot 14,
/// filled by 6.7a: the per-context global properties holder.
pub(crate) const OSSL_LIB_CTX_GLOBAL_PROPERTIES_INDEX: c_int = 14;

/// `OSSL_LIB_CTX_BIO_CORE_INDEX`, from `include/internal/cryptlib.h`. Slot 17,
/// filled by 6.6c.
pub(crate) const OSSL_LIB_CTX_BIO_CORE_INDEX: c_int = 17;

/// `OSSL_LIB_CTX_NAMEMAP_INDEX`, from `include/internal/cryptlib.h`. Slot 4,
/// filled by 6.6b.
#[allow(dead_code)] // unreachable until the stratum that calls it lands
pub(crate) const OSSL_LIB_CTX_NAMEMAP_INDEX: c_int = 4;

/// `OSSL_LIB_CTX_DRBG_INDEX`, from `include/internal/cryptlib.h`. Slot 5: the RAND front's
/// per-context DRBG holder. `context_init` fills it through
/// `crate::rand::rand_lib::ossl_rand_ctx_new`, and `context_deinit` releases it through
/// `ossl_rand_ctx_free` -- the order `context.c` uses (D309).
pub(crate) const OSSL_LIB_CTX_DRBG_INDEX: c_int = 5;

/// `OSSL_LIB_CTX_DRBG_NONCE_INDEX`, from `include/internal/cryptlib.h`. Slot 6: the DRBG
/// nonce counter and its lock, built by `context_init` from `ossl_prov_drbg_nonce_ctx_new`.
///
/// It is **load-bearing for every DRBG instantiation with `min_noncelen > 0`** (all three
/// default-provider rows): `prov_drbg_get_nonce` reads the slot and answers 0 when it is NULL,
/// which the caller reports as `PROV_R_ERROR_RETRIEVING_NONCE`. RT-DRBG found the slot
/// unfilled on the first run.
pub(crate) const OSSL_LIB_CTX_DRBG_NONCE_INDEX: c_int = 6;

/// `OSSL_LIB_CTX_SELF_TEST_CB_INDEX`, from `include/internal/cryptlib.h`. Slot 12,
/// filled by 6.11.
pub(crate) const OSSL_LIB_CTX_SELF_TEST_CB_INDEX: c_int = 12;

/// `OSSL_LIB_CTX_INDICATOR_CB_INDEX`. Slot 22, filled by 6.11.
pub(crate) const OSSL_LIB_CTX_INDICATOR_CB_INDEX: c_int = 22;

/// `OSSL_LIB_CTX_THREAD_INDEX`, from `include/internal/cryptlib.h`. Slot 19,
/// filled by 6.6e.
pub(crate) const OSSL_LIB_CTX_THREAD_INDEX: c_int = 19;

// The four method-store slots, named here because 6.8c's store bridges read them
// and a bridge that spelled its own `0` would be the one place the slot table's
// numbering was duplicated. Each is a *read* by this stratum and a *fill* by the
// stratum recorded beside it: `docs/PHASE-6-SUBPHASES.md` carries the same table.

/// `OSSL_LIB_CTX_EVP_METHOD_STORE_INDEX`. Slot 0, filled by Phase 7.
pub(crate) const OSSL_LIB_CTX_EVP_METHOD_STORE_INDEX: c_int = 0;

/// `OSSL_LIB_CTX_ENCODER_STORE_INDEX`. Slot 10, filled by D357 with the encoder landing.
pub(crate) const OSSL_LIB_CTX_ENCODER_STORE_INDEX: c_int = 10;

/// `OSSL_LIB_CTX_DECODER_STORE_INDEX`. Slot 11, filled by Phase 7.
pub(crate) const OSSL_LIB_CTX_DECODER_STORE_INDEX: c_int = 11;

/// `OSSL_LIB_CTX_STORE_LOADER_STORE_INDEX`. Slot 15, filled by Phase 10.
pub(crate) const OSSL_LIB_CTX_STORE_LOADER_STORE_INDEX: c_int = 15;

/// The authority's translation unit, as its compiler spelled it, so a failing
/// allocation records the coordinates a consumer would see from the authority.
/// Derived from the admitted build record (`forensics/authorities/`), never
/// hand-typed.
const FILE: *const c_char = c"../../src/openssl-3.6.4/crypto/context.c".as_ptr();
const FILE_SEAM: SeamFile = SeamFile::new(c"../../src/openssl-3.6.4/crypto/context.c");

/// `OPENSSL_zalloc(sizeof(*ctx))` is at `crypto/context.c:436`, `OPENSSL_free(ctx)`
/// at 439 (the failed-`context_init` arm) and at 495 (`OSSL_LIB_CTX_free`).
const LINE_ZALLOC_CTX: c_int = 436;
const LINE_FREE_INIT_FAILURE: c_int = 439;
const LINE_FREE: c_int = 495;

// ---------------------------------------------------------------------------
// The object
// ---------------------------------------------------------------------------

/// `struct ossl_lib_ctx_st`, from the authority's `crypto/context.c`.
///
/// Every slot is a `*mut c_void` because each holds an object of a type another
/// module owns and this one only stores and releases. The two scalars at the end
/// are the only state this module interprets.
///
/// The dead indices — 7, 8, 9 and 13 — have **no field**, deliberately: the
/// authority's `switch` has no arm for them either, so they answer NULL from the
/// `default:` arm. Giving them a field would invite an arm, and an arm would be
/// a divergence.
#[repr(C)]
struct OsslLibCtx {
    /// The context's own lock, which the authority's `ossl_lib_ctx_write_lock`
    /// and friends take for the property and provider paths. Created here
    /// because `context_init` creates it before anything else.
    lock: *mut CryptoRwlock,

    /// `OSSL_LIB_CTX_EVP_METHOD_STORE_INDEX` (0) — Phase 7.
    evp_method_store: *mut c_void,
    /// `OSSL_LIB_CTX_PROVIDER_STORE_INDEX` (1) — filled by `context_init` in
    /// 6.8b-slot, and **the first slot object the authority builds**. See
    /// `context_init` for why its position is first and the thread slot's is last.
    provider_store: *mut c_void,
    /// `OSSL_LIB_CTX_PROPERTY_DEFN_INDEX` (2) — 6.7.
    property_defns: *mut c_void,
    /// `OSSL_LIB_CTX_PROPERTY_STRING_INDEX` (3) — 6.7.
    property_string_data: *mut c_void,
    /// `OSSL_LIB_CTX_NAMEMAP_INDEX` (4) — **6.6b**.
    namemap: *mut c_void,
    /// `OSSL_LIB_CTX_DRBG_INDEX` (5) — Phase 9.
    drbg: *mut c_void,
    /// `OSSL_LIB_CTX_DRBG_NONCE_INDEX` (6) — Phase 9.
    drbg_nonce: *mut c_void,
    /// `OSSL_LIB_CTX_ENCODER_STORE_INDEX` (10) — built by `context_init`, D357.
    encoder_store: *mut c_void,
    /// `OSSL_LIB_CTX_DECODER_STORE_INDEX` (11) — Phase 7.
    decoder_store: *mut c_void,
    /// `OSSL_LIB_CTX_SELF_TEST_CB_INDEX` (12) — 6.11.
    self_test_cb: *mut c_void,
    /// `OSSL_LIB_CTX_GLOBAL_PROPERTIES` (14) — 6.7.
    global_properties: *mut c_void,
    /// `OSSL_LIB_CTX_STORE_LOADER_STORE_INDEX` (15) — Phase 10.
    store_loader_store: *mut c_void,
    /// `OSSL_LIB_CTX_PROVIDER_CONF_INDEX` (16) — 6.8.
    provider_conf: *mut c_void,
    /// `OSSL_LIB_CTX_BIO_CORE_INDEX` (17) — **6.6c**.
    bio_core: *mut c_void,
    /// `OSSL_LIB_CTX_CHILD_PROVIDER_INDEX` (18) — 6.8.
    child_provider: *mut c_void,
    /// `OSSL_LIB_CTX_THREAD_INDEX` (19) — 6.6e, the thread pool context.
    threads: *mut c_void,
    /// `OSSL_LIB_CTX_DECODER_CACHE_INDEX` (20) — Phase 7.
    decoder_cache: *mut c_void,
    /// `OSSL_LIB_CTX_COMP_METHODS` (21). The arm answers the **address of this
    /// field**, not its value, which is the whole of that slot's behaviour: it is
    /// non-NULL for every context, including one whose compression-method stack
    /// is empty. The stack itself is a build-time list (`ossl_load_builtin_compressions`),
    /// which is a legacy-stratum obligation.
    comp_methods: *mut c_void,
    /// `OSSL_LIB_CTX_INDICATOR_CB_INDEX` (22) — 6.11.
    indicator_cb: *mut c_void,

    /// `int ischild;` — set by `OSSL_LIB_CTX_new_child` (6.6d), and read by
    /// `OSSL_LIB_CTX_free` to decide whether to deinit child-provider state.
    ischild: c_int,
    /// `int conf_diagnostics;` — the only interpreted scalar state.
    conf_diagnostics: c_int,
}

// The cross-DSO bridge (`runtime::dso_shared`) reads exactly one field of a foreign
// `ossl_lib_ctx_st` — `lock` — and only because it is the first member. This assertion makes the
// half of that invariant that this DSO controls mechanical: `lock` must stay at offset 0. The
// authority's `crypto/context.c` also places it first. The full `#[repr(C)]` layouts are *not*
// identical (the authority interposes `OSSL_EX_DATA_GLOBAL global` and has more fields); nothing
// else is read through a foreign layout, and `runtime::dso_shared` refuses the foreign owner at
// run time when it is not the sibling artifact or when the sibling's slot registry disagrees with
// this layout.
const _: () = assert!(core::mem::offset_of!(OsslLibCtx, lock) == 0);

/// Byte offset of the `COMP_METHODS` slot (index 21) in this DSO's layout.
///
/// `runtime::dso_shared` uses this once, at the first shared-default lookup, as a layout witness:
/// the sibling's own `OSSL_LIB_CTX_get_data(ctx, 21)` answers `ctx + its offset`, so a mismatch
/// means the two DSOs were not built from the same layout and the bridge is poisoned.
pub(crate) const COMP_METHODS_OFFSET: usize = core::mem::offset_of!(OsslLibCtx, comp_methods);

impl OsslLibCtx {
    /// A zeroed context, as `OPENSSL_zalloc` produces. Written as a struct
    /// literal so that every field is accounted for at compile time: a field
    /// added later cannot be forgotten here, which a `MaybeUninit` zeroing would
    /// not catch.
    const ZEROED: OsslLibCtx = OsslLibCtx {
        lock: ptr::null_mut(),
        evp_method_store: ptr::null_mut(),
        provider_store: ptr::null_mut(),
        property_defns: ptr::null_mut(),
        property_string_data: ptr::null_mut(),
        namemap: ptr::null_mut(),
        drbg: ptr::null_mut(),
        drbg_nonce: ptr::null_mut(),
        encoder_store: ptr::null_mut(),
        decoder_store: ptr::null_mut(),
        self_test_cb: ptr::null_mut(),
        global_properties: ptr::null_mut(),
        store_loader_store: ptr::null_mut(),
        provider_conf: ptr::null_mut(),
        bio_core: ptr::null_mut(),
        child_provider: ptr::null_mut(),
        threads: ptr::null_mut(),
        decoder_cache: ptr::null_mut(),
        comp_methods: ptr::null_mut(),
        indicator_cb: ptr::null_mut(),
        ischild: 0,
        conf_diagnostics: 0,
    };
}

// SAFETY: (a) the free body this impl runs is `OSSL_LIB_CTX_free`'s member teardown -- the
// child deregistration, then `context_deinit` -- which releases each slot exactly once and
// never the enclosing block; `context_deinit`/`context_deinit_objs` accept the all-NULL state of
// a zeroed or partially initialised context (every slot release is NULL-guarded or accepts
// NULL). (b) an all-zero block is the authority's own constructed input: `context_init` reads no
// field before writing it, and `context_deinit` on it is a no-op set of NULL releases.
//
// `LINE_FREE_INIT_FAILURE` is the authority's failed-`context_init` arm
// (`crypto/context.c:439`), the only release a `RawCtx` performs when initialisation refuses.
// Success validates the block with `RawCtx::assume_init` and publishes it with `OwnedCtx::into_raw`;
// `OSSL_LIB_CTX_free` then reclaims it with `OwnedCtx::from_raw_at(.., :495)`, so the same
// `destroy_body` runs for both the shared owner and the C lifecycle.
unsafe impl CtxDestroy for OsslLibCtx {
    const FILE: *const c_char = FILE;
    const LINE_ALLOC: c_int = LINE_ZALLOC_CTX;
    const LINE_FREE: c_int = LINE_FREE_INIT_FAILURE;

    /// `OSSL_LIB_CTX_free`'s member body, without the block release: the child deregistration
    /// (skipped for the zeroed `ischild == 0` state) followed by [`context_deinit`].
    ///
    /// # Safety
    /// `ptr` must be a live context whose block the caller owns the single release of (the
    /// `CtxDestroy` contract), in either the fully initialised state or the authority's own
    /// zeroed/partially initialised failed-`context_init` state: `ischild`, every slot and the
    /// lock must be readable at the `OsslLibCtx` layout. The body deregisters the child at most
    /// once and releases each slot exactly once; it never releases the enclosing block, which
    /// `OwnedCtx::Drop` reclaims.
    unsafe fn destroy_body(ptr: *mut OsslLibCtx) {
        // SAFETY: `ptr` is a live context per the trait contract; the branch and the teardown
        // are the authority's own, and both accept a zeroed/partially built object.
        unsafe {
            if (*ptr).ischild != 0 {
                crate::provider::child::ossl_provider_deinit_child(ptr.cast::<c_void>());
            }
            context_deinit(ptr);
            // Retire the liveness entry **after** the body has run, not before it: the child
            // deregistration above resolves slot 18 through `lib_ctx_get_data`, which answers
            // NULL for a context the registry has already dropped, so unregistering first made
            // `ossl_provider_deinit_child` return early and skip the parent's
            // `deregister_child_cb` (authority calls it once, the crate called it zero times).
            // The authority's context is valid for the whole of its teardown; this keeps the
            // entry until then and still removes it before `OwnedCtx::drop` releases the block.
            unregister_live_context(ptr);
        }
    }
}

/// The process-global default context, with a stable address.
///
/// The authority declares it as `static OSSL_LIB_CTX default_context_int;` — a
/// real static object, not a heap allocation — and that is observable:
/// `OSSL_LIB_CTX_get0_global_default` hands the same address to every thread, and
/// it is the address `get_data` answers interior pointers relative to.
///
/// `UnsafeCell` rather than `static mut`, following `src/asn1/a_strnid.rs` and
/// `src/runtime/conf/conf_ssl.rs`: `UnsafeCell::get` yields the address without
/// materialising a reference to a mutable static, which this crate does not do.
struct SyncCtx(UnsafeCell<OsslLibCtx>);

// SAFETY: every access goes through the authority's own discipline. The object is
// written only by `context_init` inside `RUN_ONCE` (which is `pthread_once`, so
// exactly one thread runs it and every other thread synchronises on it), and
// after that only `conf_diagnostics` is written, which the authority also writes
// without a lock. No `&mut` to the whole object is ever created.
unsafe impl Sync for SyncCtx {}

static DEFAULT_CONTEXT: SyncCtx = SyncCtx(UnsafeCell::new(OsslLibCtx::ZEROED));

/// `static CRYPTO_ONCE default_context_init = CRYPTO_ONCE_STATIC_INIT;`
///
/// `pthread_once` writes this field and nothing else does, so it is storage
/// rather than state this crate interprets; an `AtomicI32` is the crate's way of
/// having addressable mutable storage without a `static mut`. The declared type is
/// `CRYPTO_ONCE`, a [`CryptoOnce`], and `CRYPTO_ONCE_STATIC_INIT` is zero on this
/// platform.
static DEFAULT_CONTEXT_INIT: AtomicI32 = AtomicI32::new(0);

/// `static CRYPTO_THREAD_LOCAL default_context_thread_local;`
///
/// The `pthread_key_t` itself, stored in an `AtomicU32` for the same reason. The
/// declared type is `CRYPTO_THREAD_LOCAL`, a [`CryptoThreadLocal`]. Zero is a
/// *valid* key, so this value is only meaningful once [`DEFAULT_CONTEXT_INIT`] has
/// run — which is why every read of it goes through
/// [`get_thread_default_context`] and never through this static directly.
static DEFAULT_CONTEXT_THREAD_LOCAL: AtomicU32 = AtomicU32::new(0);

/// `static int default_context_inited = 0;`
///
/// The authority also carries the `RUN_ONCE` macro's own `default_context_init_ossl_ret_`,
/// which is set from the initialiser's return value. The two are always equal
/// here — the initialiser sets this one only on success and the macro records the
/// same success — so one `AtomicBool` carries both, and the equality is why
/// reading it outside `RUN_ONCE` is sound: every caller has already run the once.
static DEFAULT_CONTEXT_INITED: AtomicBool = AtomicBool::new(false);

/// The address of the global default object. Never NULL; the object exists from
/// process start, exactly as a C `static` does.
///
/// This is **this DSO's own** static, and it is only the process-global default when this DSO
/// owns it. [`process_default`] is the object a NULL context actually resolves to.
fn global_default() -> *mut OsslLibCtx {
    DEFAULT_CONTEXT.0.get()
}

/// The process-global default owned by the other DSO, or NULL when this DSO owns it.
///
/// In the admitted authority there is one `static OSSL_LIB_CTX default_context_int`, so every
/// provider store, method store and DRBG lives in that one object's slots. The distribution shell
/// links the crate archive into both DSOs, so each carries a private `DEFAULT_CONTEXT`; when
/// libcrypto owns the process-global default, this DSO must observe *that* object. The identity
/// rule is `runtime::dso_shared`'s: `dlsym` finds this DSO's own
/// `OSSL_LIB_CTX_get0_global_default` in libcrypto (so it keeps its own default) and libcrypto's
/// export in libssl (so it shares libcrypto's), and a static link finds neither.
fn shared_default() -> *mut OsslLibCtx {
    crate::runtime::dso_shared::shared_default_lib_ctx(
        OSSL_LIB_CTX_get0_global_default as *const () as *mut c_void,
    )
    .cast::<OsslLibCtx>()
}

/// The object a NULL context resolves to in this process: libcrypto's global default when this
/// DSO is not its owner, and this DSO's own static otherwise.
fn process_default() -> *mut OsslLibCtx {
    let shared = shared_default();
    if shared.is_null() {
        global_default()
    } else {
        shared
    }
}

// ---------------------------------------------------------------------------
// The default chain
// ---------------------------------------------------------------------------

/// `context_init(OSSL_LIB_CTX *ctx)` — create what this stratum owns.
///
/// Returns false only when the context's own lock cannot be allocated, which is
/// the one construction the authority performs that this stratum also performs.
/// The remaining ~19 constructions are the table in the module documentation;
/// none of them can be attempted before its owning stratum exists, and the
/// authority fails the whole context when one of them fails, so a partial
/// initialisation must not be reported as success. It is not: the arms in
/// [`OSSL_LIB_CTX_get_data`] answer NULL for exactly those slots.
fn context_init(ctx: *mut OsslLibCtx) -> bool {
    let lock = CRYPTO_THREAD_lock_new();
    if lock.is_null() {
        return false;
    }
    // SAFETY: `ctx` is either a fresh `CRYPTO_zalloc` block of at least
    // `size_of::<OsslLibCtx>()` bytes, or the process-global default during its
    // own `RUN_ONCE` — in both cases a live object no other thread can observe
    // yet, and this is the only write that publishes the lock.
    unsafe { (*ctx).lock = lock };

    // The EVP method store, slot 0. **This is the authority's first `P2` slot object**, and its
    // position here is therefore the authority's: `context_init` builds it immediately after the
    // context's lock and `ossl_do_ex_data_init`, ahead of the provider-config object, because
    // `P2` means "released before the provider store" and the seven objects that follow it before
    // `provider_store` are all in that class. Slots 11 and 15 are the *same* constructor and are
    // handled elsewhere: slot 10 (the encoder store) is built below with the encoder landing
    // (D357), and slots 11 and 15 are not built at all, because their readers are
    // `decoder_meth.c` and `store_meth.c`, which are Phase 10's, so they land with the strata that
    // read them.
    //
    // SAFETY: `ctx` is the live context being initialised, and the store constructor only stores
    // the pointer it is given.
    let evp_method_store =
        unsafe { crate::property::store::ossl_method_store_new(ctx.cast::<c_void>()) };
    if evp_method_store.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above; the slot is published once, here.
    unsafe { (*ctx).evp_method_store = evp_method_store.cast::<c_void>() };

    // The provider-config object, slot 16 — the **first** slot object in this crate, and in
    // the authority it is built third, after `evp_method_store` (Phase 7) and before `drbg`
    // (Phase 9). Of the slots this crate has landed it is therefore first, and the P2 marker
    // on it is the same one the authority writes: it must be released *before* the provider
    // store, because a provider this module activated is recorded in the store.
    //
    // SAFETY: `ctx` is the live context being initialised — either a fresh `CRYPTO_zalloc`
    // block or the process-global default during its own `RUN_ONCE` — so it is a live object
    // no other thread can observe yet.
    let provider_conf = crate::provider::conf::ossl_prov_conf_ctx_new(ctx.cast::<c_void>());
    if provider_conf.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above; the slot is published once, here.
    unsafe { (*ctx).provider_conf = provider_conf.cast::<c_void>() };

    // The per-context RAND state, slot 5. The authority builds it **third**, after
    // `evp_method_store` and `provider_conf` and before the decoder stores; this is that
    // position. It is what `ossl_rand_get0_seed_noncreating` and every DRBG's nonce read, and
    // an unfilled slot is why `PROV_R_ERROR_RETRIEVING_NONCE` refused every instantiation
    // before D309 -- measured by RT-DRBG, not inferred.
    // SAFETY: `ctx` is the live context being initialised; the constructor allocates and
    // releases the thread-handling base first, as `rand_lib.c` does.
    let drbg = unsafe { crate::rand::rand_lib::ossl_rand_ctx_new(ctx.cast::<c_void>()) };
    if drbg.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above; the slot is published once, here.
    unsafe { (*ctx).drbg = drbg };

    // The decoder method store, slot 11, and the decoder cache, slot 20. The authority builds the
    // two together here, *after* `drbg` and *before* `encoder_store` (`crypto/context.c:123-137`),
    // with the same `P2` comment on both lines; D365 fills them. Neither is entangled with the
    // encoder store: they are independent objects the same initialiser builds in order.
    //
    // SAFETY: `ctx` is the live context being initialised, and each constructor only stores the
    // pointer it is given.
    let decoder_store =
        unsafe { crate::property::store::ossl_method_store_new(ctx.cast::<c_void>()) };
    if decoder_store.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above; the slot is published once, here.
    unsafe { (*ctx).decoder_store = decoder_store.cast::<c_void>() };

    // SAFETY: as above. The cache constructor reads no field of the context.
    let decoder_cache =
        unsafe { crate::decoder_pkey::ossl_decoder_cache_new(ctx.cast::<c_void>()) };
    if decoder_cache.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above; the slot is published once, here.
    unsafe { (*ctx).decoder_cache = decoder_cache };

    // The encoder method store, slot 10. The authority builds it *after* the decoder store and
    // cache and releases it before the provider store -- the `P2` comment on its line
    // (`crypto/context.c:133-136`) says so, and P2 is the relation that matters: a method store
    // holds references to provider-owned methods, so it must be released before the store that owns
    // the providers.
    //
    // SAFETY: `ctx` is the live context being initialised, and the store constructor only stores
    // the pointer it is given.
    let encoder_store =
        unsafe { crate::property::store::ossl_method_store_new(ctx.cast::<c_void>()) };
    if encoder_store.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above; the slot is published once, here.
    unsafe { (*ctx).encoder_store = encoder_store.cast::<c_void>() };

    // The store-loader method store, slot 15. The authority builds it **immediately after**
    // `encoder_store` and before `provider_store` (`crypto/context.c:139`, the `P2` comment
    // "We want loader_store to be cleaned up before the provider store"), which is this
    // position. D-10.5 fills it with `src/store/store_meth.rs`; `get_loader_store` reads it and
    // the two bridges in `src/provider/stores.rs` now delegate to it for real.
    //
    // SAFETY: `ctx` is the live context being initialised, and the store constructor only stores
    // the pointer it is given.
    let store_loader_store =
        unsafe { crate::property::store::ossl_method_store_new(ctx.cast::<c_void>()) };
    if store_loader_store.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above; the slot is published once, here.
    unsafe { (*ctx).store_loader_store = store_loader_store.cast::<c_void>() };

    // The child-provider globals, slot 18. Built here and **filled later**:
    // `ossl_provider_init_as_child` is what creates the lock and stores the upcalls, so a
    // context that is not a child has a zeroed object with a NULL lock — which
    // `ossl_child_prov_ctx_free` releases unconditionally, because `CRYPTO_THREAD_lock_free`
    // accepts NULL. That is why the constructor is `OPENSSL_zalloc` and nothing else.
    // SAFETY: `ctx` is the live context being initialised, and the constructor reads no field.
    let child_provider = crate::provider::child::ossl_child_prov_ctx_new(ctx.cast::<c_void>());
    if child_provider.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above; the slot is published once, here.
    unsafe { (*ctx).child_provider = child_provider };

    // The provider store. **This is the first slot object the authority builds** among
    // those this crate has landed, and its position is not arbitrary: the authority's own
    // comment marks it *P1 -- needs to be freed before the child provider data is freed*,
    // while the seven slots it builds before this one are marked *P2 -- cleaned up before
    // the provider store*. The P2 slots are Phases 7, 9 and 10's, so in this crate the
    // provider store is simply first.
    //
    // Reading `context_init` to find this position is also what exposed that the *thread*
    // slot was being built first here and is the authority's **ninth** among the landed
    // set. Construction order is not directly observable -- a caller sees the finished
    // table, and this profile disables the allocation-failure injection that would expose
    // the cascade -- but `context_deinit`'s order is observable in principle, because a slot
    // object's destructor has side effects. Both orders are now the authority's.
    // SAFETY: `ctx` is the live context being initialised, and the store constructor only
    // stores the pointer it is given.
    let provider_store = unsafe { crate::provider::ossl_provider_store_new(ctx.cast::<c_void>()) };
    if provider_store.is_null() {
        // The authority's `err:` arm: release what was built, then report failure.
        // `OSSL_LIB_CTX_new` frees the block itself.
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above; the slot is published once, here.
    unsafe { (*ctx).provider_store = provider_store.cast::<c_void>() };

    // The property string table. The authority builds it **first** among the
    // slot objects this crate builds, before the namemap; and `property_parse_init`
    // below is what fills it. Its position relative to the namemap and the core BIO
    // globals is the authority's.
    let property_string_data = crate::property::ossl_property_string_data_new(ctx.cast::<c_void>());
    if property_string_data.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above; the slot is published once, here.
    unsafe { (*ctx).property_string_data = property_string_data.cast::<c_void>() };

    // The namemap. The authority builds it after `property_string_data` and
    // before `property_defns`; of those three this stratum builds only the one, and
    // its position relative to the two callback holders and the thread slot below
    // is the authority's.
    let namemap = crate::context::namemap::ossl_stored_namemap_new(ctx.cast::<c_void>());
    if namemap.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above.
    unsafe { (*ctx).namemap = namemap.cast::<c_void>() };

    // The property definition cache. The authority builds it immediately after the
    // namemap and before `global_properties`.
    let property_defns = crate::property::ossl_property_defns_new(ctx.cast::<c_void>());
    if property_defns.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above.
    unsafe { (*ctx).property_defns = property_defns.cast::<c_void>() };

    // The global properties holder. The authority builds it after `property_defns`
    // and before the core BIO globals. It is a zeroed block with a NULL `list`, which
    // is a valid empty holder rather than an uninitialised slot: the grammar that
    // could fill it is 6.7b's.
    let global_properties = crate::property::ossl_ctx_global_properties_new(ctx.cast::<c_void>());
    if global_properties.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above.
    unsafe { (*ctx).global_properties = global_properties.cast::<c_void>() };

    // The core BIO globals. The authority builds them after `global_properties`
    // (not this stratum's) and before `drbg_nonce`; their position relative to
    // the two callback holders and the thread slot below is the authority's.
    let bio_core = crate::context::core_bio::ossl_bio_core_globals_new(ctx.cast::<c_void>());
    if bio_core.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above.
    unsafe { (*ctx).bio_core = bio_core.cast::<c_void>() };

    // The DRBG nonce counter and its lock. The authority builds it after `bio_core` and before
    // the two callback holders, and it is **the slot every DRBG instantiate with a nonce reads**:
    // `prov_drbg_get_nonce` answers 0 for a NULL slot, which `ossl_prov_drbg_instantiate` reports
    // as `PROV_R_ERROR_RETRIEVING_NONCE`. RT-DRBG measured that refusal on the first run.
    let drbg_nonce =
        // SAFETY: `ctx` is the live context being built; the constructor only allocates.
        unsafe { crate::provider::rand::ossl_prov_drbg_nonce_ctx_new(ctx.cast::<c_void>()) };
    if drbg_nonce.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above; the slot is published once, here.
    unsafe { (*ctx).drbg_nonce = drbg_nonce };

    // The two callback holders. The authority builds them after `drbg_nonce` and
    // before the thread slot, and each is a plain `OPENSSL_zalloc`ed pair.
    let self_test_cb = crate::selftest::ossl_self_test_set_callback_new(ctx.cast::<c_void>());
    if self_test_cb.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above.
    unsafe { (*ctx).self_test_cb = self_test_cb.cast::<c_void>() };

    let indicator_cb =
        crate::selftest::indicator::ossl_indicator_set_callback_new(ctx.cast::<c_void>());
    if indicator_cb.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above.
    unsafe { (*ctx).indicator_cb = indicator_cb.cast::<c_void>() };

    // The thread slot, which is **last** among the slot objects this crate builds.
    // `context_init` guards it with `#ifndef OPENSSL_NO_THREAD_POOL`, and this profile has
    // the pool compiled in -- which is not something any installed header says. It was
    // **measured**: index 19 answers a pointer from `OSSL_LIB_CTX_get_data`, and
    // `OSSL_get_thread_support_flags` answers the thread-pool flag. Both are observations
    // of the same build fact, and `RT-LIBCTX` re-measures the first on every run.
    //
    // In the authority this slot follows the FIPS-only pair and `indicator_cb`, and is
    // followed only by the child-provider context (6.8e) and the compression methods
    // (Phase 13) -- so among the objects that exist here it is correctly last.
    let threads = crate::context::thread_data::ossl_threads_ctx_new(ctx.cast::<c_void>());
    if threads.is_null() {
        context_deinit(ctx);
        return false;
    }
    // SAFETY: as above; the slot is published once, here.
    unsafe { (*ctx).threads = threads.cast::<c_void>() };

    // The property engine's pre-initialisation. The authority calls it last among
    // the objects it builds -- after the child-provider context, which is 6.8's, and
    // before the builtin compression methods, which are Phase 13's -- so it is the
    // last step here too. It needs only slot 3, filled above.
    //
    // This is where "yes" and "no" receive OSSL_PROPERTY_TRUE (1) and
    // OSSL_PROPERTY_FALSE (2). It is a start-up check, not an optimisation: a value
    // table numbered in another order makes every boolean property answer wrongly,
    // and the authority asserts the order here.
    // SAFETY: `ctx` is live and its slot 3 was built above.
    if unsafe { crate::property::ossl_property_parse_init(ctx.cast::<c_void>()) } == 0 {
        context_deinit(ctx);
        return false;
    }
    true
}

/// `context_deinit_objs(OSSL_LIB_CTX *ctx)` — release the slots this stratum owns.
///
/// Written as an explicit sequence rather than a loop so that each release names
/// its owner, matching the authority's own comment structure (`P1`/`P2` ordering
/// with respect to the provider store). Only slot 21 has no release: it is an
/// interior address, not an allocation.
fn context_deinit_objs(ctx: *mut OsslLibCtx) {
    // The EVP method store, released **first**, which is the authority's order and the reason
    // its slot is built before the provider-config one: `context_deinit_objs` starts with
    // `evp_method_store`, then `drbg` (Phase 9), then the provider-config object.
    // SAFETY: `ctx` is a live context being torn down; the slot is released once and re-NULLed.
    unsafe {
        if !(*ctx).evp_method_store.is_null() {
            crate::property::store::ossl_method_store_free(
                (*ctx)
                    .evp_method_store
                    .cast::<crate::property::store::OsslMethodStore>(),
            );
            (*ctx).evp_method_store = ptr::null_mut();
        }
    }

    // The per-context RAND state, released **immediately after the EVP method store**, which is
    // the authority's P2 order -- and it has to be, because the DRBG this slot holds is fetched
    // *through* the method store.
    // SAFETY: as above; the slot is released once and re-NULLed.
    unsafe {
        if !(*ctx).drbg.is_null() {
            crate::rand::rand_lib::ossl_rand_ctx_free((*ctx).drbg);
            (*ctx).drbg = ptr::null_mut();
        }
    }

    // The provider-config object, released next among the slot objects, which is the
    // authority's order: `context_deinit_objs` releases `evp_method_store` (Phase 7),
    // `drbg` (Phase 9) and then this one, all before the provider store's *P1* position.
    // Releasing it here is what makes the P2 relation hold: a provider this module
    // activated lives in the store, and the module's list is what points at it.
    // SAFETY: `ctx` is a live context being torn down by `context_deinit`, and no other
    // thread holds a reference to it -- `OSSL_LIB_CTX_free` is the only caller and the
    // caller contract is that the object is no longer in use. Each slot is released exactly
    // once and re-NULLed.
    unsafe {
        if !(*ctx).provider_conf.is_null() {
            crate::provider::conf::ossl_prov_conf_ctx_free((*ctx).provider_conf);
            (*ctx).provider_conf = ptr::null_mut();
        }
    }

    // The decoder method store, slot 11, and the decoder cache, slot 20 -- released in the
    // authority's `P2` position, immediately before the encoder store, and in its internal order:
    // `context_deinit_objs` frees `decoder_store` before `decoder_cache`. Both own provider-backed
    // implementations, so both must go before the provider store.
    // SAFETY: `ctx` is a live context being torn down by `context_deinit`, and no other thread
    // holds a reference to it -- `OSSL_LIB_CTX_free` is the only caller and the caller contract is
    // that the object is no longer in use. Each slot is released exactly once and re-NULLed.
    unsafe {
        if !(*ctx).decoder_store.is_null() {
            crate::property::store::ossl_method_store_free(
                (*ctx)
                    .decoder_store
                    .cast::<crate::property::store::OsslMethodStore>(),
            );
            (*ctx).decoder_store = ptr::null_mut();
        }
        if !(*ctx).decoder_cache.is_null() {
            crate::decoder_pkey::ossl_decoder_cache_free((*ctx).decoder_cache);
            (*ctx).decoder_cache = ptr::null_mut();
        }
    }

    // The encoder method store, slot 10 -- released in the authority's `P2` position, after the
    // provider-config object and before the provider store. The order is load-bearing for the same
    // reason it is at construction: the store's implementations point at providers, so the store
    // must go first.
    // SAFETY: `ctx` is a live context being torn down by `context_deinit`, and no other thread
    // holds a reference to it -- `OSSL_LIB_CTX_free` is the only caller and the caller contract is
    // that the object is no longer in use. The slot is released exactly once and re-NULLed.
    unsafe {
        if !(*ctx).encoder_store.is_null() {
            crate::property::store::ossl_method_store_free(
                (*ctx)
                    .encoder_store
                    .cast::<crate::property::store::OsslMethodStore>(),
            );
            (*ctx).encoder_store = ptr::null_mut();
        }
    }

    // The store-loader method store, slot 15 -- built immediately after the encoder store and
    // released in the same `P2` band, before the provider store it holds references into. D-10.5
    // builds it; this is its release counterpart.
    // SAFETY: `ctx` is a live context being torn down by `context_deinit`, and no other thread
    // holds a reference to it. The slot is released exactly once and re-NULLed.
    unsafe {
        if !(*ctx).store_loader_store.is_null() {
            crate::property::store::ossl_method_store_free(
                (*ctx)
                    .store_loader_store
                    .cast::<crate::property::store::OsslMethodStore>(),
            );
            (*ctx).store_loader_store = ptr::null_mut();
        }
    }

    // The provider store, released **first among the slot objects the authority marks P1**,
    // because the child-provider data that 6.8e lands must be freed after it. Releasing it
    // here is what makes the P1 relation hold: during this release each provider is
    // deactivated, and a child provider's parent-reference callbacks read the slot 18 globals
    // (`ossl_provider_up_ref_parent`/`ossl_provider_free_parent`).
    // SAFETY: `ctx` is a live context being torn down by `context_deinit`, and no other
    // thread holds a reference to it -- `OSSL_LIB_CTX_free` is the only caller and the
    // caller contract is that the object is no longer in use. Each slot is released exactly
    // once and re-NULLed.
    unsafe {
        if !(*ctx).provider_store.is_null() {
            crate::provider::ossl_provider_store_free((*ctx).provider_store);
            (*ctx).provider_store = ptr::null_mut();
        }
    }

    // The property string table, released next among the slot objects, as the
    // authority releases them (before the namemap).
    // SAFETY: `ctx` is a live context being torn down by `context_deinit`, and no
    // other thread holds a reference to it -- `OSSL_LIB_CTX_free` is the only
    // caller and the caller contract is that the object is no longer in use. Each
    // slot is released exactly once and re-NULLed.
    unsafe {
        if !(*ctx).property_string_data.is_null() {
            crate::property::ossl_property_string_data_free((*ctx).property_string_data);
            (*ctx).property_string_data = ptr::null_mut();
        }
    }

    // SAFETY: as above.
    unsafe {
        if !(*ctx).namemap.is_null() {
            crate::context::namemap::ossl_stored_namemap_free(
                (*ctx)
                    .namemap
                    .cast::<crate::context::namemap::OsslNamemap>(),
            );
            (*ctx).namemap = ptr::null_mut();
        }
    }

    // The property definition cache and the global properties holder, released
    // after the namemap and before the core BIO globals -- the authority's order
    // exactly: `property_string_data`, `namemap`, `property_defns`,
    // `global_properties`, `bio_core`.
    // SAFETY: as above.
    unsafe {
        if !(*ctx).property_defns.is_null() {
            crate::property::ossl_property_defns_free((*ctx).property_defns);
            (*ctx).property_defns = ptr::null_mut();
        }
        if !(*ctx).global_properties.is_null() {
            crate::property::ossl_ctx_global_properties_free((*ctx).global_properties);
            (*ctx).global_properties = ptr::null_mut();
        }
    }

    // The core BIO globals, released before the two callback holders, as the
    // authority releases them (`bio_core` follows `global_properties` and precedes
    // `drbg_nonce` in its order too).
    // SAFETY: `ctx` is a live context being torn down by `context_deinit`, and no
    // other thread holds a reference to it -- `OSSL_LIB_CTX_free` is the only
    // caller and the caller contract is that the object is no longer in use. Each
    // slot is released exactly once and re-NULLed.
    unsafe {
        if !(*ctx).bio_core.is_null() {
            crate::context::core_bio::ossl_bio_core_globals_free(
                (*ctx)
                    .bio_core
                    .cast::<crate::context::core_bio::BioCoreGlobals>(),
            );
            (*ctx).bio_core = ptr::null_mut();
        }
    }

    // The DRBG nonce counter, released after the core BIO globals and before the two callback
    // holders, which is the authority's own order.
    // SAFETY: `ctx` is a live context being torn down by `context_deinit`, and no other thread
    // holds a reference to it. The slot is released exactly once and re-NULLed.
    unsafe {
        if !(*ctx).drbg_nonce.is_null() {
            crate::provider::rand::ossl_prov_drbg_nonce_ctx_free((*ctx).drbg_nonce);
            (*ctx).drbg_nonce = ptr::null_mut();
        }
    }

    // The two callback holders, in the authority's order: `indicator_cb` first,
    // then `self_test_cb`, both after `drbg_nonce` and before the thread slot.
    // SAFETY: as above.
    unsafe {
        if !(*ctx).indicator_cb.is_null() {
            crate::selftest::indicator::ossl_indicator_set_callback_free(
                (*ctx)
                    .indicator_cb
                    .cast::<crate::selftest::indicator::IndicatorCb>(),
            );
            (*ctx).indicator_cb = ptr::null_mut();
        }
        if !(*ctx).self_test_cb.is_null() {
            crate::selftest::ossl_self_test_set_callback_free(
                (*ctx).self_test_cb.cast::<crate::selftest::SelfTestCb>(),
            );
            (*ctx).self_test_cb = ptr::null_mut();
        }
    }

    // `#ifndef OPENSSL_NO_THREAD_POOL` in the authority, released after the two
    // callback slots and before `child_provider` and `comp_methods`.
    // SAFETY: as above.
    unsafe {
        if !(*ctx).threads.is_null() {
            crate::context::thread_data::ossl_threads_ctx_free(
                (*ctx)
                    .threads
                    .cast::<crate::context::thread_data::OsslLibCtxThreads>(),
            );
            (*ctx).threads = ptr::null_mut();
        }
    }

    // The child-provider globals, released **last among the slot objects that own memory**, which
    // is the authority's low-priority position: after the provider store (P1) and after the thread
    // slot. The provider store's deactivation path reads these globals through
    // `ossl_lib_ctx_get_data(.., OSSL_LIB_CTX_CHILD_PROVIDER_INDEX)`, so freeing them earlier
    // would silently skip the parent-reference callbacks. The deregistration itself
    // (`ossl_provider_deinit_child`) is `destroy_body`'s, before `context_deinit`.
    // SAFETY: `ctx` is a live context being torn down; each slot is released once.
    unsafe {
        if !(*ctx).child_provider.is_null() {
            crate::provider::child::ossl_child_prov_ctx_free((*ctx).child_provider);
            (*ctx).child_provider = ptr::null_mut();
        }
    }

    // SAFETY: as above.
    unsafe {
        (*ctx).comp_methods = ptr::null_mut();
    }
}

/// `context_deinit(OSSL_LIB_CTX *ctx)`.
///
/// The authority calls `ossl_ctx_thread_stop(ctx)` **first**, before any of the
/// context's sub-objects are released: it stops the handlers registered for this
/// context on whatever threads still hold them, and those handlers may reach the
/// objects the release below is about to free. It landed with 6.6e-ii, which is
/// where the per-thread event-handler table comes from.
fn context_deinit(ctx: *mut OsslLibCtx) {
    // SAFETY: `ctx` is live, and `ossl_ctx_thread_stop` accepts NULL or live; the
    // context is passed as the concrete object, which is what the authority's own
    // call reaches through `ossl_lib_ctx_get_concrete`.
    unsafe { crate::runtime::thread_events::ossl_ctx_thread_stop(ctx.cast::<c_void>()) };
    context_deinit_objs(ctx);
    // SAFETY: `ctx->lock` was created by `context_init` (or is NULL for a
    // context whose initialisation failed before the lock, which cannot be freed
    // and cannot reach here) and is released exactly once, here, as the last step
    // of the object's life. `CRYPTO_THREAD_lock_free` accepts NULL.
    unsafe {
        CRYPTO_THREAD_lock_free((*ctx).lock);
        (*ctx).lock = ptr::null_mut();
    }
}

/// The authority's `default_context_do_init`, wrapped as `pthread_once` wants it:
/// no arguments, no return value, and the result stored where `RUN_ONCE` reads it.
extern "C" fn default_context_do_init() {
    // `CRYPTO_THREAD_init_local(&key, NULL)` — no destructor, because the value
    // stored in the slot is a borrowed pointer the context does not own.
    // SAFETY: `DEFAULT_CONTEXT_THREAD_LOCAL` is this module's storage for the
    // key and is written only by this initialiser.
    if unsafe { CRYPTO_THREAD_init_local(DEFAULT_CONTEXT_THREAD_LOCAL.as_ptr(), None) } == 0 {
        return;
    }
    // When libcrypto owns the process-global default — the distribution shell links the crate
    // into both DSOs — this DSO does not build a second one: the object and every slot in it
    // belong to libcrypto, and [`process_default`] answers that object. Only a static link or the
    // owner itself runs `context_init` on its own static. The thread key is created either way, so
    // a thread default can still be installed.
    if shared_default().is_null() && !context_init(global_default()) {
        // SAFETY: the key was created three lines above and the initialisation
        // that would have used it failed, so this thread is the only one that can
        // observe it.
        unsafe { CRYPTO_THREAD_cleanup_local(DEFAULT_CONTEXT_THREAD_LOCAL.as_ptr()) };
        return;
    }
    DEFAULT_CONTEXT_INITED.store(true, Ordering::Release);
}

/// `RUN_ONCE(&default_context_init, default_context_do_init)`: run the
/// initialiser once, and answer whether it **succeeded** — the macro's contract
/// is `run_once(...) ? ret_ : 0`, so a once that ran and failed is a failure, not
/// a success.
fn run_once_default_context() -> bool {
    // SAFETY: `DEFAULT_CONTEXT_INIT` is this module's storage for the once
    // control word, and `default_context_do_init` is a plain `extern "C" fn()`
    // with no arguments, which is what `pthread_once` requires.
    let ran = unsafe {
        CRYPTO_THREAD_run_once(
            DEFAULT_CONTEXT_INIT.as_ptr().cast::<CryptoOnce>(),
            Some(default_context_do_init),
        )
    } != 0;
    ran && DEFAULT_CONTEXT_INITED.load(Ordering::Acquire)
}

/// `get_thread_default_context(void)` — NULL when no default was set for *this*
/// thread, and NULL when the initialiser failed.
fn get_thread_default_context() -> *mut OsslLibCtx {
    if !run_once_default_context() {
        return ptr::null_mut();
    }
    // SAFETY: the key was created by the once that just succeeded on this thread.
    unsafe {
        CRYPTO_THREAD_get_local(
            DEFAULT_CONTEXT_THREAD_LOCAL
                .as_ptr()
                .cast::<CryptoThreadLocal>(),
        )
    }
    .cast::<OsslLibCtx>()
}

/// `get_default_context(void)` — the thread's default, or the global one, or NULL
/// if the initialiser failed.
fn get_default_context() -> *mut OsslLibCtx {
    let current = get_thread_default_context();
    if current.is_null() && DEFAULT_CONTEXT_INITED.load(Ordering::Acquire) {
        return process_default();
    }
    current
}

/// `set_default_context(OSSL_LIB_CTX *defctx)`.
///
/// The rewrite of the global default to NULL is the authority's, and it is the
/// reason `OSSL_LIB_CTX_set0_default(OSSL_LIB_CTX_get0_global_default())` is a
/// *clear* rather than a store: the thread slot then holds NULL, which
/// [`get_default_context`] resolves to the same global object — but
/// `OSSL_LIB_CTX_set0_default(NULL)` afterwards reports the global default rather
/// than the pointer that was passed in. `RT-LIBCTX` observes that difference.
fn set_default_context(defctx: *mut OsslLibCtx) -> bool {
    let defctx = if defctx == process_default() {
        ptr::null_mut()
    } else {
        defctx
    };
    // SAFETY: the key is initialised by the once, which every caller of this
    // function has already run (`OSSL_LIB_CTX_set0_default` reaches it only
    // through `get_default_context`). The value stored is a borrowed pointer, so
    // the slot has no destructor to run.
    unsafe {
        CRYPTO_THREAD_set_local(
            DEFAULT_CONTEXT_THREAD_LOCAL
                .as_ptr()
                .cast::<CryptoThreadLocal>(),
            defctx.cast::<c_void>(),
        ) != 0
    }
}

/// The addresses of the heap contexts this crate has handed out and not yet
/// released.
///
/// The authority has no such registry, because in C a caller that passes a
/// released `OSSL_LIB_CTX *` is simply invoking undefined behaviour. The safe
/// internal accessor [`lib_ctx_get_data`] is reachable from safe Rust, so it
/// cannot inherit that contract: it consults this registry before it
/// dereferences anything and answers NULL for an address that is not live. That
/// turns a use-after-free into the documented "slot is absent" answer, which is
/// recorded in the module documentation as a deliberate safety improvement
/// (§17: do not reproduce UB).
///
/// The global default is a process-static object and is always live; it is not
/// stored here, and [`is_live_context`] answers it directly so the common NULL /
/// default path never takes the lock.
static LIVE_CONTEXTS: Mutex<Vec<usize>> = Mutex::new(Vec::new());

/// Record `ctx` as live. Called once per heap context, before `context_init`
/// publishes it, so a slot read performed during initialisation also validates.
fn register_live_context(ctx: *mut OsslLibCtx) {
    let mut live = match LIVE_CONTEXTS.lock() {
        Ok(live) => live,
        // No code under this lock can panic, so poisoning is unreachable; if it
        // somehow happens, the mapping is still the correct one.
        Err(poisoned) => poisoned.into_inner(),
    };
    live.push(ctx as usize);
}

/// Drop `ctx` from the registry. Called by the failed-`context_init` path and by
/// [`OsslLibCtx`]'s `destroy_body`, in the latter **after** the child deregistration
/// and `context_deinit` have run -- the authority keeps the context valid for its whole
/// teardown, and `lib_ctx_get_data` needs the entry live through it -- but still before
/// the block is released, so a concurrent reader sees it as dead rather than dangling.
fn unregister_live_context(ctx: *mut OsslLibCtx) {
    let mut live = match LIVE_CONTEXTS.lock() {
        Ok(live) => live,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(at) = live.iter().position(|&p| p == ctx as usize) {
        live.swap_remove(at);
    }
}

/// Whether `ctx` names a context this process may dereference.
fn is_live_context(ctx: *mut OsslLibCtx) -> bool {
    if ctx == global_default() || ctx == process_default() {
        return true;
    }
    let live = match LIVE_CONTEXTS.lock() {
        Ok(live) => live,
        Err(poisoned) => poisoned.into_inner(),
    };
    live.contains(&(ctx as usize))
}

/// `ossl_lib_ctx_get_concrete(OSSL_LIB_CTX *ctx)` — resolve NULL to the default.
fn concrete(ctx: *mut OsslLibCtx) -> *mut OsslLibCtx {
    if ctx.is_null() {
        get_default_context()
    } else {
        ctx
    }
}

/// `ossl_lib_ctx_is_default(OSSL_LIB_CTX *ctx)` — the predicate `free` consults.
fn lib_ctx_is_default(ctx: *mut OsslLibCtx) -> c_int {
    if ctx.is_null() || ctx == get_default_context() {
        1
    } else {
        0
    }
}

// ---------------------------------------------------------------------------
// The exported surface
// ---------------------------------------------------------------------------

/// `OSSL_LIB_CTX *OSSL_LIB_CTX_new(void)`
///
/// A fresh context, distinct from every other, or NULL when either the
/// allocation or the initialisation failed. A context that fails to initialise is
/// released rather than returned, so a caller never sees a half-built object.
#[no_mangle]
pub extern "C" fn OSSL_LIB_CTX_new() -> *mut c_void {
    guard_ffi(ptr::null_mut(), || {
        // `RawCtx::zalloc` is the authority's `OPENSSL_zalloc(sizeof(*ctx))` at
        // `crypto/context.c:436`. The block is not a valid context until `context_init`
        // publishes every slot, so it stays a `RawCtx` (whose `Drop` releases the block alone)
        // through initialisation.
        let Some(ctx) = RawCtx::<OsslLibCtx>::zalloc() else {
            return ptr::null_mut();
        };
        // Published before `context_init`, because initialisation builds slot objects
        // that read this context's own slots through `lib_ctx_get_data`; the liveness
        // check must already recognise the block the frame owns.
        register_live_context(ctx.as_ptr());
        if !context_init(ctx.as_ptr()) {
            // The owner's `Drop` is the authority's failed-`context_init` release at
            // `crypto/context.c:439`: the block alone, never a slot teardown.
            unregister_live_context(ctx.as_ptr());
            return ptr::null_mut();
        }
        // Success publishes the stable address; the C lifecycle then owns it until
        // `OSSL_LIB_CTX_free` reclaims it through `OwnedCtx::from_raw_at(.., :495)`.
        // SAFETY: `context_init` wrote every slot this crate builds and the allocator zeroed
        // the rest, so the block holds a fully initialised `OsslLibCtx`; `destroy_body` is sound
        // on it and only this frame hands it out.
        unsafe { ctx.assume_init() }.into_raw().cast::<c_void>()
    })
}

/// `OSSL_LIB_CTX *OSSL_LIB_CTX_new_from_dispatch(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in)`
///
/// A context whose core BIO callbacks come from an application-supplied dispatch
/// table. It is exactly [`OSSL_LIB_CTX_new`] followed by the table walk, and the
/// context is released if the walk fails, so a caller never sees a half-built
/// one.
///
/// `handle` is accepted and unused — the authority passes it to nothing in this
/// path; a provider child context is `OSSL_LIB_CTX_new_child` (6.6d), which is
/// what actually uses a core handle.
///
/// # Safety
/// `disp` must be NULL or a `OSSL_DISPATCH_END`-terminated table whose function
/// pointers remain callable for as long as the context may use them, and whose
/// callbacks accept whatever handle [`crate::context::core_bio::BIO_new_from_core_bio`]
/// is later given.
#[no_mangle]
pub unsafe extern "C" fn OSSL_LIB_CTX_new_from_dispatch(
    handle: *const c_void,
    disp: *const crate::context::dispatch::OsslDispatch,
) -> *mut c_void {
    guard_ffi(ptr::null_mut(), || {
        let _ = handle;
        let ctx = OSSL_LIB_CTX_new();
        if ctx.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: `ctx` was just created and has not been published, so this
        // thread is the only one that can observe the table walk's writes.
        if unsafe { crate::context::core_bio::ossl_bio_init_core(ctx, disp) } == 0 {
            // SAFETY: `ctx` is live and not the default, so this releases it.
            unsafe { OSSL_LIB_CTX_free(ctx) };
            return ptr::null_mut();
        }
        ctx
    })
}

/// `OSSL_LIB_CTX *OSSL_LIB_CTX_new_child(const OSSL_CORE_HANDLE *handle,
/// const OSSL_DISPATCH *in)`.
///
/// The context a **third-party provider** creates for its own use. It is
/// `OSSL_LIB_CTX_new_from_dispatch` first — so the core BIO and the algorithm walk are
/// reachable through it — then 6.8e's `ossl_provider_init_as_child`, which stores the
/// parent's handle and its seven upcalls in slot 18 and hands the parent the three callbacks
/// that make this context's provider set the parent's. Only then is `ischild` set.
///
/// The order is the contract: `ischild` is set **last**, so a failure anywhere above leaves a
/// context that `OSSL_LIB_CTX_free` tears down as an ordinary one. Setting it first would
/// make the failure path call `ossl_provider_deinit_child` on globals whose upcalls are NULL.
///
/// # Safety
/// `handle` must be the caller's own `OSSL_CORE_HANDLE` and `in` the terminated dispatch
/// table it was handed; both are passed through to the child-provider globals, which the
/// parent's callbacks read.
#[no_mangle]
pub unsafe extern "C" fn OSSL_LIB_CTX_new_child(
    handle: *const c_void,
    r#in: *const crate::context::dispatch::OsslDispatch,
) -> *mut c_void {
    guard_ffi(ptr::null_mut(), || {
        // SAFETY: `handle` and `in` are the caller's, and the callee's contract is this
        // function's.
        let ctx = unsafe { OSSL_LIB_CTX_new_from_dispatch(handle, r#in) };
        if ctx.is_null() {
            return ptr::null_mut();
        }

        // SAFETY: `ctx` is this call's own live context.
        if unsafe { crate::provider::child::ossl_provider_init_as_child(ctx, handle, r#in) } == 0 {
            // SAFETY: `ctx` is this call's own context and `ischild` is still clear, so the
            // free is the ordinary one.
            unsafe { OSSL_LIB_CTX_free(ctx) };
            return ptr::null_mut();
        }

        // SAFETY: `ctx` is this call's own live context, and this is the write that makes it
        // a child.
        unsafe { (*ctx.cast::<OsslLibCtx>()).ischild = 1 };
        ctx
    })
}

/// `OSSL_LIB_CTX *OSSL_LIB_CTX_get0_global_default(void)`
///
/// The process-global object, the same address for every caller in every thread,
/// or NULL if the initialiser failed.
#[no_mangle]
pub extern "C" fn OSSL_LIB_CTX_get0_global_default() -> *mut c_void {
    guard_ffi(ptr::null_mut(), || {
        if !run_once_default_context() {
            return ptr::null_mut();
        }
        process_default().cast::<c_void>()
    })
}

/// `int OSSL_LIB_CTX_load_config(OSSL_LIB_CTX *ctx, const char *config_file)`
///
/// The one-line forward `crypto/context.c` has, and it is a forward to a *different*
/// entry point than the initialiser's: `CONF_modules_load_file_ex(ctx, config_file, NULL, 0)`
/// with an explicit **zero** flag word, not `DEFAULT_CONF_MFLAGS`. Three consequences
/// follow from that and each is a behaviour a caller can see:
///
/// * the section that is read is `openssl_conf`, because `CONF_MFLAGS_DEFAULT_SECTION` is
///   not set — and yet `CONF_modules_load`'s fallback is `!appname ||`, so with a NULL
///   `appname` the file's `openssl_conf` is used either way;
/// * a missing file is an **error**, because `CONF_MFLAGS_IGNORE_MISSING_FILE` is not set:
///   this function answers 0 where the automatic loader would answer 1;
/// * a module that fails is an error for the same reason. The initialiser's flags tolerate
///   a failure and this call's do not.
///
/// The return is `> 0` and not `!= 0`, which matters and is not a style choice:
/// `CONF_modules_load_file_ex` answers **-1** when a module fails, so a `!= 0` test would
/// report success for it. The authority's `> 0` collapses the -1 to 0.
///
/// # Safety
/// `ctx` must be NULL or live, and `config_file` NULL or NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn OSSL_LIB_CTX_load_config(
    ctx: *mut c_void,
    config_file: *const c_char,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: `ctx` is NULL or live and `config_file` is NULL or NUL-terminated, which is
        // exactly `CONF_modules_load_file_ex`'s contract; `appname` is NULL and `flags` is the
        // explicit zero the authority passes.
        let ret = unsafe {
            crate::runtime::confmod::CONF_modules_load_file_ex(ctx, config_file, ptr::null(), 0)
        };
        if ret > 0 {
            1
        } else {
            0
        }
    })
}

/// `OSSL_LIB_CTX *OSSL_LIB_CTX_set0_default(OSSL_LIB_CTX *libctx)`
///
/// Returns the **previous** default and installs `libctx` as this thread's
/// default; with NULL it returns the current default and changes nothing. The
/// return value of the store is ignored, so a caller sees the previous default
/// even if the store failed — the authority's behaviour, kept.
///
/// # Safety
/// `libctx` must be NULL or a live context that has not been released. A context
/// installed here is *not* owned by the library; the authority leaves it to the
/// caller to release, and `OSSL_LIB_CTX_free` deliberately refuses to release the
/// one this thread has installed.
#[no_mangle]
pub unsafe extern "C" fn OSSL_LIB_CTX_set0_default(libctx: *mut c_void) -> *mut c_void {
    guard_ffi(ptr::null_mut(), || {
        let libctx = libctx.cast::<OsslLibCtx>();
        let current = get_default_context();
        if current.is_null() {
            return ptr::null_mut();
        }
        if !libctx.is_null() {
            set_default_context(libctx);
        }
        current.cast::<c_void>()
    })
}

/// `void OSSL_LIB_CTX_free(OSSL_LIB_CTX *ctx)`
///
/// Releases the context, unless it is NULL or is the default this thread would
/// resolve to — see the module documentation, and note that the second case
/// includes the global default in a thread that has not changed its default.
///
/// # Safety
/// `ctx` must be NULL or a context returned by one of the constructors and not
/// already released. A context that is the current default is *not* released by
/// this call, so the caller keeps ownership until it clears the default.
#[no_mangle]
pub unsafe extern "C" fn OSSL_LIB_CTX_free(ctx: *mut c_void) {
    guard_ffi((), || {
        let ctx = ctx.cast::<OsslLibCtx>();
        if ctx.is_null() || lib_ctx_is_default(ctx) != 0 {
            return;
        }
        // `unregister_live_context` is `destroy_body`'s, called there **after** the child
        // deregistration and `context_deinit`; unregistering here would make
        // `ossl_provider_deinit_child`'s slot-18 lookup answer NULL and skip the callback.
        // `if (ctx->ischild) ossl_provider_deinit_child(ctx);` -- before the slot objects
        // are released, because the deregistration tells the parent that this child is
        // gone and the parent may reach back through the globals it stored in slot 18. The
        // reclaim runs the authority's own `destroy_body` (that branch and `context_deinit`)
        // and `Drop` releases the block at `crypto/context.c:495`.
        // SAFETY: `ctx` is not the default, so this call owns it; `from_raw_at` reclaims the
        // block a previous `into_raw` published, and `Drop` runs the destructor body followed
        // by the block release. It is freed exactly once.
        unsafe {
            drop(OwnedCtx::<OsslLibCtx>::from_raw_at(
                ctx, FILE_SEAM, LINE_FREE,
            ))
        };
    })
}

/// `int OSSL_LIB_CTX_get_conf_diagnostics(OSSL_LIB_CTX *ctx)`
///
/// A NULL context reads the default's value, which is how a caller sets or reads
/// this on the default context without naming it.
///
/// # Safety
/// `ctx` must be NULL or a live context.
#[no_mangle]
pub unsafe extern "C" fn OSSL_LIB_CTX_get_conf_diagnostics(ctx: *mut c_void) -> c_int {
    guard_ffi(0, || {
        let ctx = concrete(ctx.cast::<OsslLibCtx>());
        if ctx.is_null() {
            return 0;
        }
        let shared = shared_default();
        if !shared.is_null() && ctx == shared {
            // SAFETY: `ctx` is libcrypto's live global default (the object `shared_default`
            // resolved). Its `conf_diagnostics` is libcrypto's field, so read it through
            // libcrypto's own exported accessor rather than this DSO's layout.
            return unsafe {
                crate::runtime::dso_shared::shared_lib_ctx_get_conf_diagnostics(
                    ctx.cast::<c_void>(),
                    OSSL_LIB_CTX_get_conf_diagnostics as *const () as *mut c_void,
                )
            };
        }
        // SAFETY: `concrete` answers either the caller's live context or this DSO's own
        // process-global default, and the field is a plain `int` read.
        unsafe { (*ctx).conf_diagnostics }
    })
}

/// `void OSSL_LIB_CTX_set_conf_diagnostics(OSSL_LIB_CTX *ctx, int value)`
///
/// The value is stored verbatim; the authority does not range-check it, so a
/// negative value is a legal thing to set and to read back.
///
/// # Safety
/// `ctx` must be NULL or a live context.
#[no_mangle]
pub unsafe extern "C" fn OSSL_LIB_CTX_set_conf_diagnostics(ctx: *mut c_void, value: c_int) {
    guard_ffi((), || {
        let ctx = concrete(ctx.cast::<OsslLibCtx>());
        if ctx.is_null() {
            return;
        }
        let shared = shared_default();
        if !shared.is_null() && ctx == shared {
            // SAFETY: `ctx` is libcrypto's live global default; the write is forwarded to the
            // accessor that owns its `conf_diagnostics` field.
            unsafe {
                crate::runtime::dso_shared::shared_lib_ctx_set_conf_diagnostics(
                    ctx.cast::<c_void>(),
                    value,
                    OSSL_LIB_CTX_set_conf_diagnostics as *const () as *mut c_void,
                )
            };
            return;
        }
        // SAFETY: as `OSSL_LIB_CTX_get_conf_diagnostics`; the write is to a plain `int` field of
        // a context this DSO owns.
        unsafe { (*ctx).conf_diagnostics = value };
    })
}

/// `void *OSSL_LIB_CTX_get_data(OSSL_LIB_CTX *ctx, int index)`
///
/// The index registry. The arms are the authority's, in the authority's order,
/// and there is deliberately **no bounds check** and no range guard: out-of-range
/// indices — negative ones and 23 and above — fall through to NULL exactly as
/// they do in the authority, and indices 7, 8, 9 and 13 are dead in the same way,
/// because the authority's `switch` has no arm for them either.
///
/// A slot whose owning stratum has not landed answers NULL. That is a **recorded
/// obligation, not a divergence that has been accepted**: the module
/// documentation carries the per-slot owner table, and
/// `docs/PHASE-6-SUBPHASES.md` requires every one of them to be filled before
/// this stratum can close.
///
/// # Safety
/// `ctx` must be NULL or a live context.
#[no_mangle]
pub unsafe extern "C" fn OSSL_LIB_CTX_get_data(ctx: *mut c_void, index: c_int) -> *mut c_void {
    guard_ffi(ptr::null_mut(), || {
        let ctx = concrete(ctx.cast::<OsslLibCtx>());
        if ctx.is_null() {
            return ptr::null_mut();
        }
        // When libcrypto owns the process-global default, its slots hold libcrypto's objects
        // (the provider store, the `RAND_GLOBAL` that owns the primary DRBG, every method store).
        // Read them through libcrypto's own exported accessor: that is the owner of the object,
        // and it avoids dereferencing a foreign `ossl_lib_ctx_st` through this DSO's layout.
        let shared = shared_default();
        if !shared.is_null() && ctx == shared {
            // SAFETY: `ctx` is libcrypto's live global default and `index` is forwarded
            // unchanged to the accessor that owns its slot registry.
            return unsafe {
                crate::runtime::dso_shared::shared_lib_ctx_get_data(
                    ctx.cast::<c_void>(),
                    index,
                    OSSL_LIB_CTX_get_data as *const () as *mut c_void,
                )
            };
        }
        // SAFETY: `concrete` answers the caller's live context or this DSO's own
        // process-global default; every read below is of a plain pointer field.
        // `COMP_METHODS` takes the field's *address*, which is the authority's
        // own arm and is why that slot is non-NULL for an empty context.
        unsafe {
            match index {
                0 => (*ctx).evp_method_store,
                1 => (*ctx).provider_store,
                OSSL_LIB_CTX_PROPERTY_DEFN_INDEX => (*ctx).property_defns,
                3 => (*ctx).property_string_data,
                4 => (*ctx).namemap,
                5 => (*ctx).drbg,
                6 => (*ctx).drbg_nonce,
                10 => (*ctx).encoder_store,
                11 => (*ctx).decoder_store,
                12 => (*ctx).self_test_cb,
                OSSL_LIB_CTX_GLOBAL_PROPERTIES_INDEX => (*ctx).global_properties,
                15 => (*ctx).store_loader_store,
                16 => (*ctx).provider_conf,
                17 => (*ctx).bio_core,
                18 => (*ctx).child_provider,
                19 => (*ctx).threads,
                20 => (*ctx).decoder_cache,
                21 => ptr::addr_of_mut!((*ctx).comp_methods).cast::<c_void>(),
                22 => (*ctx).indicator_cb,
                // 7, 8 and 13 were slots the authority reuses or leaves
                // unassigned, 9 is FIPS-only and this profile is not a FIPS
                // build, and anything outside the index space is the authority's
                // `default:` arm. All of them answer NULL there and here.
                _ => ptr::null_mut(),
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Internals later subphases call
// ---------------------------------------------------------------------------
//
// These are the parts of `crypto/context.c` that are not exports. They are
// `pub(crate)` and carry no `#[no_mangle]`, because they are not part of the
// authority's ABI surface (`docs/PARITY_MODEL.md`: only exported symbols are).
//
// Nothing in this crate calls them yet, so each carries a `dead_code` allowance
// rather than being removed: they are the interfaces the next subphases are
// written against, and a removal would be a silent narrowing of the module.

/// `void *ossl_lib_ctx_get_data(OSSL_LIB_CTX *ctx, int index)` — the internal
/// spelling of the export. The public function is a direct forward in the
/// authority, so it is a direct call here.
///
/// **Honest safe signature.** The export is `unsafe` because a C caller may hand
/// it a released context; this internal accessor is reachable from safe Rust and
/// therefore cannot inherit that obligation. It validates liveness against
/// [`LIVE_CONTEXTS`] before dereferencing and answers the documented failure
/// value (NULL, the same answer an absent slot gives) for an address this crate
/// did not hand out or has already released. For every live context the answer
/// is byte-identical to the authority's; the check only changes the response to
/// input the authority would dereference into undefined behaviour.
#[allow(dead_code)] // unreachable until the stratum that calls it lands
pub(crate) fn lib_ctx_get_data(ctx: *mut c_void, index: c_int) -> *mut c_void {
    let raw = ctx.cast::<OsslLibCtx>();
    // A non-NULL context must be one this crate allocated and has not released.
    // A released or foreign address answers the documented failure value (NULL,
    // the same answer every absent slot gives) instead of dereferencing it.
    if !raw.is_null() && !is_live_context(raw) {
        return ptr::null_mut();
    }
    // SAFETY: `ctx` is NULL or a context this module has registered as live and
    // has not released; NULL resolves to the always-live global default.
    unsafe { OSSL_LIB_CTX_get_data(ctx, index) }
}

/// `OSSL_LIB_CTX *ossl_lib_ctx_get_concrete(OSSL_LIB_CTX *ctx)` — internal.
#[allow(dead_code)] // unreachable until the stratum that calls it lands
pub(crate) fn lib_ctx_get_concrete(ctx: *mut c_void) -> *mut c_void {
    concrete(ctx.cast::<OsslLibCtx>()).cast::<c_void>()
}

/// `int ossl_lib_ctx_is_default(OSSL_LIB_CTX *ctx)` — internal.
#[allow(dead_code)] // unreachable until the stratum that calls it lands
pub(crate) fn lib_ctx_is_default_symbol(ctx: *mut c_void) -> c_int {
    lib_ctx_is_default(ctx.cast::<OsslLibCtx>())
}

/// `int ossl_lib_ctx_is_global_default(OSSL_LIB_CTX *ctx)` — internal. Answers 1
/// when the context resolves to the process-global object, which is *not* the
/// same question as [`lib_ctx_is_default_symbol`]: a thread that installed the
/// global default explicitly has it as its default and it is the global object.
#[allow(dead_code)] // unreachable until the stratum that calls it lands
/// `const char *ossl_lib_ctx_get_descriptor(OSSL_LIB_CTX *libctx)`.
///
/// **Landed with its first caller, which is 7.2.** Nothing in Phase 6 or in `src/evp/` before
/// this needed it, and it is not an answer any court can reach directly — but it *is* reachable
/// through the fetch path, because `inner_evp_generic_fetch` puts it in the data half of an
/// `ERR_raise_data` and a caller reads that back through `ERR_get_error_all`. So the three
/// strings are contract, and they are the authority's spellings exactly:
/// `"Global default library context"`, `"Thread-local default library context"` and
/// `"Non-default library context"`.
///
/// The FIPS arm is not built: `configdata.pm` lists `fips` among the disabled features, so
/// `FIPS_MODULE` is not defined for any translation unit in this profile.
///
/// # Safety
/// `libctx` must be NULL or live.
pub(crate) fn lib_ctx_get_descriptor(libctx: *mut c_void) -> *const c_char {
    if lib_ctx_is_global_default(libctx) != 0 {
        c"Global default library context".as_ptr()
    } else if lib_ctx_is_default_symbol(libctx) != 0 {
        c"Thread-local default library context".as_ptr()
    } else {
        c"Non-default library context".as_ptr()
    }
}

pub(crate) fn lib_ctx_is_global_default(ctx: *mut c_void) -> c_int {
    if concrete(ctx.cast::<OsslLibCtx>()) == process_default() {
        1
    } else {
        0
    }
}

/// The context's own lock, for a context that may be the process-global default.
///
/// # Safety
/// `ctx` must be a live `OsslLibCtx`. When it is libcrypto's global default, the object is a
/// `struct ossl_lib_ctx_st` belonging to the sibling DSO, and **only `lock` is read through this
/// DSO's layout**. That is sound because `lock` is the first member of both — this type asserts
/// `offset_of!(lock) == 0` at compile time, and the authority's `crypto/context.c` also places it
/// first — and because `runtime::dso_shared` admits a foreign context only after its runtime
/// provenance and layout checks have passed. It does **not** establish that the two `#[repr(C)]`
/// layouts are identical: they are not, and every other foreign slot is reached through the
/// sibling's own accessor. Reading the field is the same load libcrypto's `ossl_lib_ctx_*_lock`
/// performs, and `CRYPTO_THREAD_*_lock` take the pthread rwlock, so they do not depend on which
/// DSO allocated it.
unsafe fn ctx_lock(ctx: *mut OsslLibCtx) -> *mut CryptoRwlock {
    // SAFETY: `ctx` is live per this function's contract.
    unsafe { (*ctx).lock }
}

/// `int ossl_lib_ctx_write_lock(OSSL_LIB_CTX *ctx)` — internal. The three lock
/// helpers all answer 0 for a NULL context, which is how the property code
/// reports "no context" rather than "lock failed".
///
/// # Safety
/// `ctx` is NULL (which answers 0) or a live context whose lock was created by
/// `context_init` and is not concurrently released.
#[allow(dead_code)] // unreachable until the stratum that calls it lands
pub(crate) unsafe fn lib_ctx_write_lock(ctx: *mut c_void) -> c_int {
    let ctx = concrete(ctx.cast::<OsslLibCtx>());
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` is live, so its lock was created by `context_init`;
    // `CRYPTO_THREAD_write_lock` answers 0 for a NULL lock.
    unsafe { CRYPTO_THREAD_write_lock(ctx_lock(ctx)) }
}

/// `int ossl_lib_ctx_read_lock(OSSL_LIB_CTX *ctx)` — internal.
///
/// # Safety
/// As [`lib_ctx_write_lock`] for the same context.
#[allow(dead_code)] // unreachable until the stratum that calls it lands
pub(crate) unsafe fn lib_ctx_read_lock(ctx: *mut c_void) -> c_int {
    let ctx = concrete(ctx.cast::<OsslLibCtx>());
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: as `lib_ctx_write_lock`.
    unsafe { CRYPTO_THREAD_read_lock(ctx_lock(ctx)) }
}

/// `int ossl_lib_ctx_unlock(OSSL_LIB_CTX *ctx)` — internal.
///
/// # Safety
/// `ctx` is NULL or a live context whose lock this thread currently holds; the
/// release must match the helper that acquired it.
#[allow(dead_code)] // unreachable until the stratum that calls it lands
pub(crate) unsafe fn lib_ctx_unlock(ctx: *mut c_void) -> c_int {
    let ctx = concrete(ctx.cast::<OsslLibCtx>());
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: as `lib_ctx_write_lock`.
    unsafe { CRYPTO_THREAD_unlock(ctx_lock(ctx)) }
}

/// `void ossl_lib_ctx_default_deinit(void)` — internal, called by
/// `OPENSSL_cleanup` at process exit.
///
/// Releases the global default and the thread-local key. It is idempotent: the
/// authority returns immediately when the initialiser never ran, and
/// `OPENSSL_cleanup` can be called more than once by a program that also lets
/// `atexit` run.
#[allow(dead_code)] // unreachable until `OPENSSL_cleanup` calls it
pub(crate) fn lib_ctx_default_deinit() {
    if !DEFAULT_CONTEXT_INITED.swap(false, Ordering::AcqRel) {
        return;
    }
    context_deinit(global_default());
    // SAFETY: the key was created by the once whose success the flag recorded,
    // and the flag has just been cleared, so this runs at most once.
    unsafe {
        CRYPTO_THREAD_cleanup_local(
            DEFAULT_CONTEXT_THREAD_LOCAL
                .as_ptr()
                .cast::<CryptoThreadLocal>(),
        )
    };
}

/// `void ossl_release_default_drbg_ctx(void)` — internal. The authority's caller
/// is `ossl_rand_cleanup_int`, which this crate drives from its own RAND cleanup;
/// a slot release belongs with the slot.
///
/// The slot was filled by `context_init` when Phase 9 landed the RAND global, so
/// this must release it before clearing the pointer — a bare NULL store would
/// leak the DRBG and its owned DRBGs. The authority's order is free-then-clear.
pub(crate) fn release_default_drbg_ctx() {
    // SAFETY: the global default object exists for the life of the process; its
    // `drbg` field is NULL or the live RAND global `context_init` stored there,
    // owned by this slot until this release nulls it. `context_deinit` later sees
    // NULL and skips its own release, so the object is freed exactly once.
    unsafe {
        let drbg = (*global_default()).drbg;
        if !drbg.is_null() {
            crate::rand::rand_lib::ossl_rand_ctx_free(drbg);
            (*global_default()).drbg = ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `COMP_METHODS` slot answers the *address of the field*, so it is
    /// non-NULL for a context nothing has ever filled. This is the one arm whose
    /// answer this stratum can be held to today, and it is also the arm most
    /// likely to be "simplified" into returning the field's value — which would
    /// answer NULL for every context and silently break a caller that only tests
    /// the pointer.
    #[test]
    fn comp_methods_slot_is_an_interior_address() {
        let ctx = OSSL_LIB_CTX_new();
        assert!(!ctx.is_null());
        // SAFETY: `ctx` was just created and has not been released.
        let slot = unsafe { OSSL_LIB_CTX_get_data(ctx, 21) };
        assert!(!slot.is_null());
        assert_ne!(slot, ctx);
        // SAFETY: as above.
        assert_eq!(slot, unsafe { OSSL_LIB_CTX_get_data(ctx, 21) });
        let other = OSSL_LIB_CTX_new();
        // SAFETY: both contexts are live.
        assert_ne!(slot, unsafe { OSSL_LIB_CTX_get_data(other, 21) });
        // SAFETY: both are non-default contexts and have not been released.
        unsafe {
            OSSL_LIB_CTX_free(other);
            OSSL_LIB_CTX_free(ctx);
        }
    }

    /// The dead indices and the out-of-range ones answer NULL. The distinction
    /// that matters is that a *dead* index is dead in the authority as well, so
    /// this test pins the boundary rather than the slots still owed.
    #[test]
    fn the_index_table_boundary() {
        let ctx = OSSL_LIB_CTX_new();
        assert!(!ctx.is_null());
        for dead in [-1, 7, 8, 9, 13, 23, 24, 255] {
            // SAFETY: `ctx` is live.
            let answer = unsafe { OSSL_LIB_CTX_get_data(ctx, dead) };
            assert!(answer.is_null(), "index {dead} must answer NULL");
        }
        // SAFETY: `ctx` is live and is not the default.
        unsafe { OSSL_LIB_CTX_free(ctx) };
    }

    /// `conf_diagnostics` is per-context state, and a NULL context reads the
    /// default's value rather than a third one.
    #[test]
    fn conf_diagnostics_is_per_context() {
        let a = OSSL_LIB_CTX_new();
        let b = OSSL_LIB_CTX_new();
        assert!(!a.is_null() && !b.is_null());
        // SAFETY: both contexts are live; the NULL calls resolve to the default.
        unsafe {
            OSSL_LIB_CTX_set_conf_diagnostics(a, 7);
            assert_eq!(OSSL_LIB_CTX_get_conf_diagnostics(a), 7);
            assert_eq!(OSSL_LIB_CTX_get_conf_diagnostics(b), 0);
            OSSL_LIB_CTX_set_conf_diagnostics(a, -3);
            assert_eq!(OSSL_LIB_CTX_get_conf_diagnostics(a), -3);
            OSSL_LIB_CTX_set_conf_diagnostics(a, 0);
            OSSL_LIB_CTX_free(b);
            OSSL_LIB_CTX_free(a);
        }
    }

    /// The global default is one object, and freeing it is a no-op.
    #[test]
    fn the_global_default_is_stable_and_not_released() {
        let gd = OSSL_LIB_CTX_get0_global_default();
        assert!(!gd.is_null());
        assert_eq!(gd, OSSL_LIB_CTX_get0_global_default());
        assert_eq!(lib_ctx_is_global_default(gd), 1);
        // SAFETY: the global default is live; freeing it is the no-op under test.
        unsafe { OSSL_LIB_CTX_free(gd) };
        assert_eq!(gd, OSSL_LIB_CTX_get0_global_default());
    }

    // --- child-context teardown: the parent's deregister callback -------------------
    //
    // `OSSL_LIB_CTX_free` of a child must run the parent's `deregister_child_cb`
    // exactly once, as `ossl_provider_deinit_child` does in the authority
    // (`crypto/provider_core.c`). The deinit resolves slot 18 through
    // `lib_ctx_get_data`, so a context retired from the liveness registry before
    // that lookup makes it answer NULL and the callback never fires. This test is
    // the negative control's partner: with the registry retired before teardown it
    // fails (0 != 1), with the authority's ordering it passes.

    use core::sync::atomic::AtomicUsize;

    use crate::context::dispatch::{OsslDispatch, OSSL_DISPATCH_END};
    use crate::provider::child::{
        ChildFreeFn, ChildGet0DispatchFn, ChildGet0ProviderCtxFn, ChildNameFn, ChildUpRefFn,
        CoreGetLibCtxFn, CreateChildCbFn, DeregisterChildCbFn, GlobalPropsCbFn, RegisterChildCbFn,
        RemoveChildCbFn,
    };

    // The dispatch ids `ossl_provider_init_as_child` reads, from
    // `include/openssl/core_dispatch.h`; `provider::child`'s copies are private.
    const FUNC_CORE_GET_LIBCTX: c_int = 4;
    const FUNC_REGISTER_CHILD_CB: c_int = 105;
    const FUNC_DEREGISTER_CHILD_CB: c_int = 106;
    const FUNC_PROVIDER_NAME: c_int = 107;
    const FUNC_GET0_PROVIDER_CTX: c_int = 108;
    const FUNC_GET0_DISPATCH: c_int = 109;
    const FUNC_UP_REF: c_int = 110;
    const FUNC_FREE: c_int = 111;

    static REGISTER_CALLS: AtomicUsize = AtomicUsize::new(0);
    static DEREGISTER_CALLS: AtomicUsize = AtomicUsize::new(0);

    /// # Safety
    /// Called by `ossl_provider_init_as_child` through the core dispatch table. `_handle` is the
    /// dispatch handle supplied by that caller and `_cbdata` its opaque data; both are accepted
    /// without dereference here, so any C-valid values (including NULL) are allowed. The three
    /// optional callbacks are only read by the init, not by this body.
    unsafe extern "C" fn parent_register_child_cb(
        _handle: *const c_void,
        _create: Option<CreateChildCbFn>,
        _remove: Option<RemoveChildCbFn>,
        _props: Option<GlobalPropsCbFn>,
        _cbdata: *mut c_void,
    ) -> c_int {
        REGISTER_CALLS.fetch_add(1, Ordering::SeqCst);
        1
    }

    /// # Safety
    /// Called by the init through the core dispatch table with the handle it registered; this
    /// body does not dereference `_handle`, so any C-valid value (including NULL) is allowed.
    unsafe extern "C" fn parent_deregister_child_cb(_handle: *const c_void) {
        DEREGISTER_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    // The other seven upcalls the init requires; only stored, never invoked here.
    /// # Safety
    /// Stored in the dispatch table; this body dereferences neither `_handle` nor anything it
    /// reaches, so any C-valid handle (including NULL) is accepted. It answers NULL.
    unsafe extern "C" fn parent_get_libctx(_handle: *const c_void) -> *mut c_void {
        ptr::null_mut()
    }
    /// # Safety
    /// Stored in the dispatch table; `_prov` is the provider handle and is not dereferenced.
    /// The answer is a static NUL-terminated literal, valid for the process lifetime.
    unsafe extern "C" fn child_name(_prov: *const c_void) -> *const c_char {
        c"child".as_ptr()
    }
    /// # Safety
    /// Stored in the dispatch table; `_prov` is the provider handle and is not dereferenced.
    /// It answers NULL.
    unsafe extern "C" fn child_get0_provider_ctx(_prov: *const c_void) -> *mut c_void {
        ptr::null_mut()
    }
    /// # Safety
    /// Stored in the dispatch table; `_prov` is the provider handle and is not dereferenced.
    /// It answers NULL.
    unsafe extern "C" fn child_get0_dispatch(_prov: *const c_void) -> *const OsslDispatch {
        ptr::null()
    }
    /// # Safety
    /// Stored in the dispatch table; `_prov` is the provider handle and is not dereferenced.
    /// It answers success unconditionally.
    unsafe extern "C" fn child_up_ref(_prov: *const c_void, _activate: c_int) -> c_int {
        1
    }
    /// # Safety
    /// Stored in the dispatch table; `_prov` is the provider handle and is not dereferenced.
    /// It answers success unconditionally.
    unsafe extern "C" fn child_free(_prov: *const c_void, _deactivate: c_int) -> c_int {
        1
    }

    static CHILD_DISPATCH: [OsslDispatch; 9] = [
        OsslDispatch {
            function_id: FUNC_CORE_GET_LIBCTX,
            function: parent_get_libctx as CoreGetLibCtxFn as *mut c_void,
        },
        OsslDispatch {
            function_id: FUNC_REGISTER_CHILD_CB,
            function: parent_register_child_cb as RegisterChildCbFn as *mut c_void,
        },
        OsslDispatch {
            function_id: FUNC_DEREGISTER_CHILD_CB,
            function: parent_deregister_child_cb as DeregisterChildCbFn as *mut c_void,
        },
        OsslDispatch {
            function_id: FUNC_PROVIDER_NAME,
            function: child_name as ChildNameFn as *mut c_void,
        },
        OsslDispatch {
            function_id: FUNC_GET0_PROVIDER_CTX,
            function: child_get0_provider_ctx as ChildGet0ProviderCtxFn as *mut c_void,
        },
        OsslDispatch {
            function_id: FUNC_GET0_DISPATCH,
            function: child_get0_dispatch as ChildGet0DispatchFn as *mut c_void,
        },
        OsslDispatch {
            function_id: FUNC_UP_REF,
            function: child_up_ref as ChildUpRefFn as *mut c_void,
        },
        OsslDispatch {
            function_id: FUNC_FREE,
            function: child_free as ChildFreeFn as *mut c_void,
        },
        OsslDispatch {
            function_id: OSSL_DISPATCH_END,
            function: ptr::null_mut(),
        },
    ];

    /// Freeing a child context runs the parent's `deregister_child_cb` exactly once. The
    /// callback is reached through `lib_ctx_get_data(ctx, 18)` inside
    /// `ossl_provider_deinit_child`; if the liveness registry entry is retired before that
    /// lookup (the pre-fix ordering), the slot answers NULL and the count is zero.
    #[test]
    fn freeing_a_child_context_runs_the_parent_deregister_cb_once() {
        REGISTER_CALLS.store(0, Ordering::SeqCst);
        DEREGISTER_CALLS.store(0, Ordering::SeqCst);

        let handle = 0x1234usize as *const c_void;
        // SAFETY: `CHILD_DISPATCH` is a terminated table carrying the ids the child
        // initialiser reads, with every required upcall present; `handle` is an opaque
        // token the callbacks only store.
        let child = unsafe { OSSL_LIB_CTX_new_child(handle, CHILD_DISPATCH.as_ptr()) };
        assert!(!child.is_null(), "child context construction must succeed");
        assert_eq!(
            REGISTER_CALLS.load(Ordering::SeqCst),
            1,
            "the parent's register_child_cb runs once at init"
        );

        // SAFETY: `child` was just created, is not the default, and has not been released.
        unsafe { OSSL_LIB_CTX_free(child) };
        assert_eq!(
            DEREGISTER_CALLS.load(Ordering::SeqCst),
            1,
            "freeing a child must run the parent's deregister_child_cb exactly once"
        );
    }
}

// OB-3 obligation (b): execute every shared `CtxDestroy` body on an all-zero block.
#[cfg(test)]
crate::runtime::bio::zero_state::zero_state_sweep!(OsslLibCtx => zero_state_sweep_ossl_lib_ctx);

#[cfg(test)]
mod unsafe_contract_controls {
    /// Qualifier control: the three context lock helpers dereference the caller's
    /// context, so they must not be callable from safe Rust with an unchecked
    /// pointer. A type-level "is an unsafe fn" assertion is not expressible on
    /// stable Rust, so the declarations are pinned in the production source text,
    /// which is read from disk and truncated at the first `#[cfg(test)]` module.
    /// This test's own assertion text is therefore never searched, and each needle
    /// is assembled from fragments, so only removing an `unsafe` qualifier can make
    /// it fail.
    #[test]
    #[allow(clippy::expect_used)]
    fn the_context_lock_helpers_are_unsafe_fns() {
        let path = crate::test_support::manifest_path("src/context/mod.rs");
        let src = std::fs::read_to_string(path).expect("production source must be readable");
        let prod = src
            .split_once("\n#[cfg(test)]")
            .map_or(src.as_str(), |(prod, _)| prod);
        for needle in [
            concat!("pub(crate) unsafe fn ", "lib_ctx_write_lock("),
            concat!("pub(crate) unsafe fn ", "lib_ctx_read_lock("),
            concat!("pub(crate) unsafe fn ", "lib_ctx_unlock("),
        ] {
            assert!(prod.contains(needle), "missing {needle}");
        }
    }
}
