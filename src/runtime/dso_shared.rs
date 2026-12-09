//! Cross-DSO shared runtime state — the link-shape repair `RT-CROSS-DSO-STATE` measures.
//!
//! The admitted authority ships one `libcrypto.so.3` and a `libssl.so.3` that imports its
//! `ERR_*` and `conf_ssl_*` owners through `DT_NEEDED`, so both DSOs observe **one** error
//! queue and **one** `ssl_conf` store. The Phase-2 distribution shell links the crate archive
//! `--whole-archive` into both DSOs, so each carries its own copy of those globals: an error
//! raised through libssl lands in libssl's queue, unreadable through libcrypto's exported
//! `ERR_peek_error`, and a `system_default` set `CONF_modules_load_file` stores through
//! libcrypto is invisible to libssl's `SSL_CTX_config`. That is the divergence 17.3 measured.
//!
//! This module restores the authority's binding **without** un-whole-archiving the crate: the
//! runtime resolves libcrypto's *exported* owners of the shared state at first use and routes
//! through them. libssl's own copies are hidden from the dynamic symbol table by its version
//! script (`local: *`), so `dlsym(RTLD_DEFAULT, ...)` finds libcrypto's definition from either
//! DSO — in libcrypto that is the local definition, in libssl it is the imported one, which is
//! exactly the authority's own binding. A static link has no such symbol and falls back to the
//! local implementation, where there is only one copy anyway.
//!
//! **The bridge is admitted, not assumed.** `dlsym(RTLD_DEFAULT, …)` answers with whatever the
//! global scope binds to the name, which under `LD_PRELOAD`, an allocator shim, or an embedding
//! application is not necessarily the intended artifact. Each answer is therefore accepted only
//! when the already-loaded sibling `libcrypto.so.3` — found once by `dlopen(RTLD_NOLOAD)`, which
//! never loads anything — exports the same address under that name; an interposed or local
//! definition is treated exactly like an absent one, and the verdict is cached with the symbol.
//! The first time a foreign default context is read, the sibling's own
//! `OSSL_LIB_CTX_get_data(ctx, 21)` must additionally answer this DSO's `COMP_METHODS` offset,
//! which witnesses that both artifacts were built from one layout. Either failure **poisons**
//! the bridge permanently: every helper then answers "no shared owner" and the caller runs its
//! local body, which is memory-safe in every link shape. The only layout fact read through a
//! foreign object is `lock` at offset 0, asserted at compile time in `crate::context`; the full
//! `#[repr(C)]` layouts are deliberately **not** claimed identical (they are not).
//!
//! The state itself, its layout and every operation on it are unchanged: this is a
//! resolution-path repair, not a behavioural one. No symbol is added to either ABI — the
//! accessors reused here (`ERR_get_state`, `conf_ssl_name_find`, `conf_ssl_get`,
//! `conf_ssl_get_cmd`) are the authority's own libcrypto exports.
//!
//! The shared error ring owns heap buffers, so the same boundary applies to the allocator:
//! each DSO links its own copy of the `CRYPTO_*` function table, while a slot written through
//! one copy may be released by the other (the ring itself is shared). `crypto_malloc`,
//! `crypto_realloc` and `crypto_free` therefore route through libcrypto's exported entry
//! points, which are the table an application's `CRYPTO_set_mem_functions` hook modifies.
//! Without that, a hook-installed allocator allocated an `err_file` string in one DSO and
//! `ERR_clear_error` released it through the other, an invalid free.
//!
//! That routing is **not** special to the error ring. `runtime::mem`'s fundamental
//! allocate/realloc/release funnels (`malloc_request`, `realloc_request`, `dealloc`) call
//! [`shared_crypto_malloc`]/[`shared_crypto_realloc`]/[`shared_crypto_free`], which answer the
//! process-global definition only when it is *not* this DSO's own entry point. So every object,
//! string and aligned allocation in either DSO uses the one table `CRYPTO_set_mem_functions`
//! installs, and a block allocated in one copy is released by the same functions in the other
//! — the authority's single-table behaviour, without un-whole-archiving the crate. The identity
//! check is what keeps libcrypto's own funnel local instead of calling itself.
//!
//! The same principle covers the init/`stopped` state. `OPENSSL_init_crypto` below is called by
//! libssl's exported init entry points — `OPENSSL_init_ssl` (`ssl/ssl_init.rs`) and
//! `ERR_load_SSL_strings` (`ssl/ssl_err_legacy.rs`) — **and by libssl's own exported
//! `OPENSSL_init_crypto` body** (`runtime::init::local_init_crypto` is the same-object
//! fallback), which is the copy its 33 internal GOT-slot callers reach. So after libcrypto's
//! `OPENSSL_cleanup` every such caller observes the shared `stopped` flag and refuses instead
//! of consulting (and resurrecting through) this DSO's private copy. `OPENSSL_cleanup` below
//! does the same for the terminal state, so a libssl-side cleanup caller runs the one global
//! teardown rather than a private copy.
//!
//! It covers the default library context too, and with it the two state families the allocator
//! and `stopped` repairs left behind. The authority has one `static OSSL_LIB_CTX
//! default_context_int`, and every provider store, method store and DRBG hangs off its slots, so
//! `lib_ctx_get_data(NULL, ...)` in libssl must reach that object rather than a private static of
//! its own. [`shared_default_lib_ctx`] and [`shared_lib_ctx_get_data`] resolve libcrypto's
//! exported `OSSL_LIB_CTX_get0_global_default` and `OSSL_LIB_CTX_get_data`. That one seam is the
//! owner of **both** remaining families — slot 5 (`OSSL_LIB_CTX_DRBG_INDEX`, the `RAND_GLOBAL`
//! that owns the primary DRBG and its seed) and slot 1 (`OSSL_LIB_CTX_PROVIDER_STORE_INDEX`, the
//! provider registry) — so `RAND_*`, `OSSL_PROVIDER_*` and `EVP_*_fetch` all route through it
//! instead of carrying a check each.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU8, Ordering};

use crate::dso_leaf::SslConfCmdHandle;
use crate::runtime::conf::conf_ssl::SslConfCmd;
use crate::runtime::conf::init_settings::OpenSslInitSettings;
use crate::runtime::err::ErrState;

/// `Dl_info` from `<dlfcn.h>` (glibc/musl layout).
#[repr(C)]
struct DlInfo {
    dli_fname: *const c_char,
    dli_fbase: *mut c_void,
    dli_sname: *const c_char,
    dli_saddr: *mut c_void,
}

extern "C" {
    /// `void *dlsym(void *handle, const char *symbol)`, with `RTLD_DEFAULT` (a null handle)
    /// selecting the search of the global scope.
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    /// `void *dlopen(const char *filename, int flags)`. `RTLD_NOLOAD` obtains the already-loaded
    /// sibling's handle without loading anything; a plain `RTLD_LAZY` call is the last-resort
    /// fallback whose answer is never treated as authoritative (see [`shared_definition`]).
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    /// `int dladdr(const void *addr, Dl_info *info)` — which loaded object contains `addr`.
    fn dladdr(addr: *const c_void, info: *mut DlInfo) -> c_int;
}

/// `RTLD_DEFAULT` — the null handle that makes `dlsym` walk the global symbol scope.
const RTLD_DEFAULT: *mut c_void = ptr::null_mut();
/// `RTLD_LAZY` — the binding mode `dlopen` requires even when `RTLD_NOLOAD` forbids loading.
const RTLD_LAZY: c_int = 1;
/// `RTLD_NOLOAD` (glibc, `_GNU_SOURCE`) — answer the existing handle for the object or null;
/// never load it. This is what keeps the provenance check free of side effects.
const RTLD_NOLOAD: c_int = 0x4;

/// The SONAME this DSO declares in its `DT_NEEDED` for the crypto half of the bridge.
const LIBCRYPTO_SONAME: &core::ffi::CStr = c"libcrypto.so.3";

// ---------------------------------------------------------------------------
// Provenance: is the resolved name really the sibling artifact's definition?
// ---------------------------------------------------------------------------
//
// `dlsym(RTLD_DEFAULT, name)` answers whatever the global scope binds first, which under
// `LD_PRELOAD`, a shim, or an embedding application may not be the intended `libcrypto.so.3`.
// The sibling's *own* handle, obtained by SONAME with `RTLD_NOLOAD`, answers its own definition,
// so that answer identifies the artifact without trusting the caller-controlled global scope.
// The lookup is obtained once and the verdict cached; nothing here runs on the allocation path.

/// The sibling handle has not been looked up yet.
const SIBLING_UNRESOLVED: u8 = 0;
/// A thread is inside `dlopen` for the sibling; a concurrent lookup must not recurse.
const SIBLING_RESOLVING: u8 = 1;
/// An object with the sibling's SONAME was already loaded, so `RTLD_NOLOAD` returned it without
/// loading anything. Its own definitions are authoritative: the global scope — and any interposer
/// in it — cannot change which object that handle names.
const SIBLING_LOADED: u8 = 2;
/// The object was obtained by a plain `dlopen` because `RTLD_NOLOAD` found nothing. It may be a
/// genuine sibling where `RTLD_NOLOAD` is unavailable, or a foreign host `libcrypto.so.3` when the
/// crate is used standalone; its answers are admitted only when the global scope agrees.
const SIBLING_ON_DEMAND: u8 = 3;
/// No object with that SONAME could be obtained (a static link, or a single-DSO build).
const SIBLING_ABSENT: u8 = 4;

static LIBCRYPTO_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static LIBCRYPTO_HANDLE_STATE: AtomicU8 = AtomicU8::new(SIBLING_UNRESOLVED);

/// The `dlopen` handle of the already-loaded sibling `libcrypto.so.3`, or null.
///
/// Resolved once and never closed: the handle is a reference the cached function pointers
/// depend on, and closing it would re-open the unload hazard this bridge otherwise has to
/// assume away.
fn libcrypto_handle() -> *mut c_void {
    loop {
        match LIBCRYPTO_HANDLE_STATE.load(Ordering::Acquire) {
            SIBLING_LOADED | SIBLING_ON_DEMAND => {
                return LIBCRYPTO_HANDLE.load(Ordering::Acquire);
            }
            SIBLING_ABSENT => return ptr::null_mut(),
            SIBLING_UNRESOLVED => {
                if LIBCRYPTO_HANDLE_STATE
                    .compare_exchange(
                        SIBLING_UNRESOLVED,
                        SIBLING_RESOLVING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    // Prefer an object already in the process: `RTLD_NOLOAD` never loads one,
                    // and the global scope (an `LD_PRELOAD` shim included) cannot change which
                    // object the returned handle names. This is the authoritative path.
                    // SAFETY: `LIBCRYPTO_SONAME` is a NUL-terminated static string and the
                    // flags only ask for an existing handle, never a load.
                    let loaded =
                        unsafe { dlopen(LIBCRYPTO_SONAME.as_ptr(), RTLD_LAZY | RTLD_NOLOAD) };
                    let (handle, next) = if loaded.is_null() {
                        // Nothing with that SONAME is loaded. A plain `dlopen` is the only way to
                        // obtain a handle where `RTLD_NOLOAD` is unavailable, but what it returns
                        // is not authoritative — it may be a foreign host libcrypto — so each
                        // answer must still agree with the global scope.
                        // SAFETY: as above; `RTLD_LAZY` alone may load a new object.
                        let on_demand = unsafe { dlopen(LIBCRYPTO_SONAME.as_ptr(), RTLD_LAZY) };
                        if on_demand.is_null() {
                            (ptr::null_mut(), SIBLING_ABSENT)
                        } else {
                            (on_demand, SIBLING_ON_DEMAND)
                        }
                    } else {
                        (loaded, SIBLING_LOADED)
                    };
                    LIBCRYPTO_HANDLE.store(handle, Ordering::Release);
                    LIBCRYPTO_HANDLE_STATE.store(next, Ordering::Release);
                    return handle;
                }
            }
            _ => return ptr::null_mut(),
        }
    }
}

/// The provenance decision for one symbol, factored out of the `dlsym` calls so it can be
/// unit-tested without an interposer.
///
/// `authoritative` is true when the handle came from `RTLD_NOLOAD` (an object already in the
/// process); `local_definition` is true when the symbol is this DSO's own definition rather than
/// a sibling's; `sibling` is `dlsym(sibling_handle, name)`; `global` is `dlsym(RTLD_DEFAULT,
/// name)`. A null sibling, or this DSO's own definition, always means local routing. An
/// authoritative sibling wins even when the global scope names a different (interposed) symbol;
/// an on-demand sibling is admitted only when the global scope names the same definition, which a
/// standalone build's unlisted host `libcrypto.so.3` cannot satisfy.
fn shared_definition(
    authoritative: bool,
    local_definition: bool,
    sibling: *mut c_void,
    global: *mut c_void,
) -> *mut c_void {
    if sibling.is_null() || local_definition {
        return ptr::null_mut();
    }
    if authoritative || sibling == global {
        sibling
    } else {
        ptr::null_mut()
    }
}

/// True when `symbol` is defined in the same loaded object as this DSO.
///
/// This is compared by `dladdr`'s containing object, never by the address of an exported symbol:
/// under `LD_PRELOAD` a reference to this DSO's own `CRYPTO_malloc` is resolved through the GOT
/// to the interposer, so address identity would misclassify the object's own definition as a
/// sibling and route the allocator back into itself. The anchor is a private function of this
/// DSO, which no `CRYPTO_*` interposer can name.
fn is_this_object(symbol: *mut c_void) -> bool {
    if symbol.is_null() {
        return false;
    }
    let mut theirs = DlInfo {
        dli_fname: ptr::null(),
        dli_fbase: ptr::null_mut(),
        dli_sname: ptr::null(),
        dli_saddr: ptr::null_mut(),
    };
    let mut ours = DlInfo {
        dli_fname: ptr::null(),
        dli_fbase: ptr::null_mut(),
        dli_sname: ptr::null(),
        dli_saddr: ptr::null_mut(),
    };
    let anchor = is_this_object as *const () as *const c_void;
    // SAFETY: `dladdr` only consults the load map for the address and writes the out-parameter
    // when it returns non-zero; both addresses are live code in this process.
    let found_theirs = unsafe { dladdr(symbol.cast_const(), &mut theirs) };
    // SAFETY: as above.
    let found_ours = unsafe { dladdr(anchor, &mut ours) };
    found_theirs != 0 && found_ours != 0 && theirs.dli_fbase == ours.dli_fbase
}

/// True when the resolved handle came from `RTLD_NOLOAD`, so its own definitions are
/// authoritative and the global scope cannot redirect them.
fn sibling_is_authoritative() -> bool {
    LIBCRYPTO_HANDLE_STATE.load(Ordering::Acquire) == SIBLING_LOADED
}

/// The sibling's own definition of `name`, or null when there is no genuine sibling (absent, this
/// DSO's own definition, an on-demand handle whose answer the global scope does not confirm).
fn resolve_shared_symbol(name: &core::ffi::CStr, local: *mut c_void) -> *mut c_void {
    let handle = libcrypto_handle();
    if handle.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: `handle` is a live `dlopen` handle and `name` is NUL-terminated.
    let sibling = unsafe { dlsym(handle, name.as_ptr()) };
    // Same-object detection is the interposition-proof test; the address identity is retained as
    // a fallback for a toolchain that materialises `local` directly.
    let local_definition = is_this_object(sibling) || sibling == local;
    let authoritative = sibling_is_authoritative();
    // The global answer is consulted only for a non-authoritative, non-local handle; an
    // authoritative handle must not consult it at all, because that is the interposer's scope.
    let global = if authoritative || local_definition {
        ptr::null_mut()
    } else {
        // SAFETY: `name` is NUL-terminated.
        unsafe { dlsym(RTLD_DEFAULT, name.as_ptr()) }
    };
    shared_definition(authoritative, local_definition, sibling, global)
}

// ---------------------------------------------------------------------------
// Layout skew: does the sibling's slot registry agree with this DSO's layout?
// ---------------------------------------------------------------------------
//
// The only field read through a foreign object is `lock` at offset 0 (asserted at compile time
// in `crate::context`). That is enough for `ctx_lock`, but it does not witness the *rest* of the
// layout, so a sibling built from a different crate revision would pass the offset-0 test and
// still be wrong. `OSSL_LIB_CTX_get_data(ctx, 21)` answers the *address* of the `COMP_METHODS`
// field in both implementations, so comparing it with `ctx + COMP_METHODS_OFFSET` is a direct,
// cheap witness. It is evaluated once, at the first shared-default lookup.

/// The layout witness has not been evaluated.
const LAYOUT_UNCHECKED: u8 = 0;
/// A thread is evaluating it; another caller must not block on the foreign call.
const LAYOUT_CHECKING: u8 = 1;
/// The sibling's layout agrees with this DSO's.
const LAYOUT_TRUSTED: u8 = 2;
/// The sibling is not the expected artifact, or its layout disagrees. The bridge is refused.
const LAYOUT_POISONED: u8 = 3;

static BRIDGE_LAYOUT: AtomicU8 = AtomicU8::new(LAYOUT_UNCHECKED);

/// `OSSL_LIB_CTX_COMP_METHODS` — index 21, whose arm answers the field's address.
const COMP_METHODS_INDEX: c_int = 21;

/// True once a mismatch has permanently refused the bridge.
fn bridge_poisoned() -> bool {
    BRIDGE_LAYOUT.load(Ordering::Acquire) == LAYOUT_POISONED
}

/// Verify, once, that the foreign default context has its `COMP_METHODS` slot where this DSO's
/// layout says it does.
///
/// `ctx` is the live global default returned by the sibling's
/// `OSSL_LIB_CTX_get0_global_default`; `f` below is the *sibling's* own `OSSL_LIB_CTX_get_data`,
/// obtained from its handle (not the global scope) so an interposed accessor cannot answer for
/// it. A missing accessor, a mismatched answer, or losing the race to evaluate it all fail
/// closed: the caller gets `false` and runs its local body. A mismatch is stored permanently as
/// `LAYOUT_POISONED`, which [`foreign_symbol`] then honours for every symbol.
fn verify_foreign_layout(ctx: *mut c_void) -> bool {
    match BRIDGE_LAYOUT.load(Ordering::Acquire) {
        LAYOUT_TRUSTED => return true,
        LAYOUT_POISONED => return false,
        _ => {}
    }
    if BRIDGE_LAYOUT
        .compare_exchange(
            LAYOUT_UNCHECKED,
            LAYOUT_CHECKING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        // Another thread is inside the check, or it already finished. Treat an in-flight check
        // as "no shared owner" for this call rather than blocking on a foreign call.
        return BRIDGE_LAYOUT.load(Ordering::Acquire) == LAYOUT_TRUSTED;
    }
    let handle = libcrypto_handle();
    // Only an authoritative (`RTLD_NOLOAD`) handle is the genuine sibling. An on-demand handle may
    // be a foreign host libcrypto, and calling it with this DSO's `ctx` would read a foreign
    // object through a layout that is not ours, so it is treated as absent here.
    // SAFETY: when non-null, `handle` is a live `dlopen` handle and the name is NUL-terminated.
    let get_data = if handle.is_null() || !sibling_is_authoritative() {
        ptr::null_mut()
    } else {
        // SAFETY: `handle` is a live `dlopen` handle and the name is NUL-terminated.
        unsafe { dlsym(handle, c"OSSL_LIB_CTX_get_data".as_ptr()) }
    };
    let trusted = !get_data.is_null() && {
        // SAFETY: `get_data` is the sibling libcrypto's `OSSL_LIB_CTX_get_data`, whose prototype
        // produced this `*mut c_void` through `dlsym`; `ctx` is the live foreign global default
        // that the sibling's `OSSL_LIB_CTX_get0_global_default` returned; index 21 is
        // `COMP_METHODS`, whose arm answers the field's address in both implementations.
        let f: LibCtxGetDataFn = unsafe { core::mem::transmute(get_data) };
        // SAFETY: `f` is the sibling's `OSSL_LIB_CTX_get_data`, `ctx` is the live global default
        // it belongs to, and 21 is a valid slot index in both implementations.
        let slot = unsafe { f(ctx, COMP_METHODS_INDEX) };
        // In both implementations the answer is `ctx + offsetof(comp_methods)`. `wrapping_add`
        // preserves provenance and cannot panic; the comparison is of addresses only.
        slot == ctx
            .cast::<u8>()
            .wrapping_add(crate::context::COMP_METHODS_OFFSET)
            .cast::<c_void>()
    };
    BRIDGE_LAYOUT.store(
        if trusted {
            LAYOUT_TRUSTED
        } else {
            LAYOUT_POISONED
        },
        Ordering::Release,
    );
    trusted
}

/// The resolution state of one cached symbol.
const UNRESOLVED: u8 = 0;
/// A thread is inside `dlsym` for this symbol; another lookup would be re-entrant.
const RESOLVING: u8 = 1;
/// The symbol resolved to `value`.
const PRESENT: u8 = 2;
/// The symbol is absent from the global scope; the local implementation is the only one.
const ABSENT: u8 = 3;

/// A lazily resolved `dlsym(RTLD_DEFAULT, name)` result.
///
/// The cache exists so the lookup runs once. `RESOLVING` is a re-entrancy guard: `dlsym` is
/// allowed to run code (an IFUNC resolver, for instance), and that code must not recurse into
/// an unbounded lookup. A caller that arrives while another is resolving sees the guard and
/// falls back to the local implementation. That is memory-safe in every link shape (a static
/// link has one copy; in a DSO the local copy is this object's own live implementation). The
/// residual is functional, not unsound: a first call that races a resolution may reach this
/// DSO's own `ERR_STATE`/`ssl_conf` store instead of libcrypto's. The lookup is performed
/// once, so only that first-call window is affected.
struct LazySymbol {
    state: AtomicU8,
    value: AtomicPtr<c_void>,
}

impl LazySymbol {
    const fn new() -> Self {
        LazySymbol {
            state: AtomicU8::new(UNRESOLVED),
            value: AtomicPtr::new(ptr::null_mut()),
        }
    }

    /// The sibling's own definition of `name`, or null when it is absent, is being resolved by a
    /// re-entrant caller, or is **not the sibling artifact's own definition**.
    ///
    /// The last case is the provenance gate: an interposed symbol, an unconfirmed on-demand
    /// handle, or this DSO's own copy is treated exactly like an absent symbol so the caller runs
    /// its local body. With an authoritative `RTLD_NOLOAD` handle the definition comes from the
    /// sibling itself, so a shim in the global scope cannot flip it. The verdict is computed once,
    /// with the resolution, and cached in `state`/`value`; the hot path is the same two atomic
    /// loads as before.
    fn resolve(&self, name: &core::ffi::CStr) -> *mut c_void {
        loop {
            match self.state.load(Ordering::Acquire) {
                PRESENT => return self.value.load(Ordering::Acquire),
                ABSENT => return ptr::null_mut(),
                UNRESOLVED => {
                    if self
                        .state
                        .compare_exchange(
                            UNRESOLVED,
                            RESOLVING,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        // Provenance: use the sibling handle's own definition. An authoritative
                        // (`RTLD_NOLOAD`) handle is not redirected by an interposer in the
                        // global scope; an on-demand handle must still agree with that scope.
                        // Anything else (absent, interposed, local) fails closed to ABSENT.
                        let p = resolve_shared_symbol(name, ptr::null_mut());
                        if p.is_null() {
                            self.state.store(ABSENT, Ordering::Release);
                            return ptr::null_mut();
                        }
                        self.value.store(p, Ordering::Release);
                        self.state.store(PRESENT, Ordering::Release);
                        return p;
                    }
                }
                _ => return ptr::null_mut(),
            }
        }
    }
}

/// `ERR_STATE *(*)(void)` — the signature of the authority's `ERR_get_state`.
type ErrGetStateFn = extern "C" fn() -> *mut ErrState;
/// `int (*)(const char *, size_t *)` — `conf_ssl_name_find`.
type NameFindFn = unsafe extern "C" fn(*const c_char, *mut usize) -> c_int;
/// `const SSL_CONF_CMD *(*)(size_t, const char **, size_t *)` — `conf_ssl_get`.
type GetFn = unsafe extern "C" fn(usize, *mut *const c_char, *mut usize) -> *const SslConfCmd;
/// `void (*)(const SSL_CONF_CMD *, size_t, char **, char **)` — `conf_ssl_get_cmd`.
type GetCmdFn = unsafe extern "C" fn(*const SslConfCmd, usize, *mut *mut c_char, *mut *mut c_char);
/// `int (*)(uint64_t, const OPENSSL_INIT_SETTINGS *)` — `OPENSSL_init_crypto`.
type InitCryptoFn = extern "C" fn(u64, *const OpenSslInitSettings) -> c_int;
/// `void (*)(void)` — `OPENSSL_cleanup`.
type CleanupFn = extern "C" fn();
/// `OSSL_LIB_CTX *(*)(void)` — the authority's `OSSL_LIB_CTX_get0_global_default`.
type LibCtxGet0GlobalDefaultFn = extern "C" fn() -> *mut c_void;
/// `void *(*)(OSSL_LIB_CTX *, int)` — the authority's `OSSL_LIB_CTX_get_data`.
type LibCtxGetDataFn = unsafe extern "C" fn(*mut c_void, c_int) -> *mut c_void;
/// `int (*)(OSSL_LIB_CTX *)` — `OSSL_LIB_CTX_get_conf_diagnostics`.
type LibCtxGetConfDiagnosticsFn = unsafe extern "C" fn(*mut c_void) -> c_int;
/// `void (*)(OSSL_LIB_CTX *, int)` — `OSSL_LIB_CTX_set_conf_diagnostics`.
type LibCtxSetConfDiagnosticsFn = unsafe extern "C" fn(*mut c_void, c_int);

/// `void *(*)(size_t, const char *, int)` — the authority's `CRYPTO_malloc`.
type MallocFn = unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void;
/// `void *(*)(void *, size_t, const char *, int)` — the authority's `CRYPTO_realloc`.
type ReallocFn = unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) -> *mut c_void;
/// `void (*)(void *, const char *, int)` — the authority's `CRYPTO_free`.
type FreeFn = unsafe extern "C" fn(*mut c_void, *const c_char, c_int);

static ERR_GET_STATE: LazySymbol = LazySymbol::new();
static CONF_SSL_NAME_FIND: LazySymbol = LazySymbol::new();
static CONF_SSL_GET: LazySymbol = LazySymbol::new();
static CONF_SSL_GET_CMD: LazySymbol = LazySymbol::new();
static OPENSSL_INIT_CRYPTO: LazySymbol = LazySymbol::new();
static OPENSSL_CLEANUP: LazySymbol = LazySymbol::new();
static OSSL_LIB_CTX_GET0_GLOBAL_DEFAULT: LazySymbol = LazySymbol::new();
static OSSL_LIB_CTX_GET_DATA: LazySymbol = LazySymbol::new();
static OSSL_LIB_CTX_GET_CONF_DIAG: LazySymbol = LazySymbol::new();
static OSSL_LIB_CTX_SET_CONF_DIAG: LazySymbol = LazySymbol::new();
static OBJ_CREATE: LazySymbol = LazySymbol::new();
static OBJ_TXT2NID: LazySymbol = LazySymbol::new();
static OBJ_TXT2OBJ: LazySymbol = LazySymbol::new();
static OBJ_SN2NID: LazySymbol = LazySymbol::new();
static OBJ_LN2NID: LazySymbol = LazySymbol::new();
static OBJ_NID2OBJ: LazySymbol = LazySymbol::new();
static OBJ_OBJ2NID: LazySymbol = LazySymbol::new();
static OBJ_NID2SN: LazySymbol = LazySymbol::new();
static OBJ_NID2LN: LazySymbol = LazySymbol::new();
static OBJ_NEW_NID: LazySymbol = LazySymbol::new();
static OBJ_ADD_OBJECT: LazySymbol = LazySymbol::new();

/// The process's shared `ERR_STATE` for this thread.
///
/// Resolves libcrypto's exported `ERR_get_state` so both DSOs reach **one** per-thread queue;
/// when there is no such symbol (a static link) it calls the local accessor instead.
///
/// The ring is shared only when the allocator triple resolved to the sibling table. A slot
/// buffer in the ring can be allocated by one DSO and released by the other (`ERR_clear_error`
/// in the other copy), so sharing the ring across DSOs is sound only if a *single* allocator
/// table governs both. When [`allocator`] resolved to the local table — no trusted sibling, or
/// an interposed/differing `CRYPTO_*` triple — keeping the ring local is what prevents one DSO
/// from releasing a block the other allocated with a different table. This is a deliberate,
/// recorded deviation from the authority's unconditional sharing (§17), taken only when sharing
/// would itself be unsound.
pub(crate) fn err_state_ptr() -> *mut ErrState {
    if !allocator().is_shared() {
        return crate::runtime::err::ERR_get_state();
    }
    let p = ERR_GET_STATE.resolve(c"ERR_get_state");
    if p.is_null() {
        crate::runtime::err::ERR_get_state()
    } else {
        // SAFETY: the symbol is the authority's `ERR_get_state`, whose prototype produced a
        // `*mut c_void` through `dlsym`; reinterpreting it as its own function pointer is the
        // only reading of that answer.
        let f: ErrGetStateFn = unsafe { core::mem::transmute(p) };
        f()
    }
}

// ---------------------------------------------------------------------------
// The `OPENSSL_init_crypto` boundary
// ---------------------------------------------------------------------------
//
// Both libssl init entry points — `OPENSSL_init_ssl` (`ssl/ssl_init.rs`) and
// `ERR_load_SSL_strings` (`ssl/ssl_err_legacy.rs`) — and the exported
// `OPENSSL_init_crypto` body itself (which libssl's 33 internal GOT-slot callers
// reach) come here, so after libcrypto's `OPENSSL_cleanup` every one of those
// callers observes the same `stopped` flag and refuses instead of consulting (and
// resurrecting through) this DSO's private copy. The raw `dlsym`/fallback is the
// private `init_crypto_impl`, whose local fallback is `local_init_crypto` (not the
// exported wrapper, to avoid re-entering this resolver). The same-object guard in
// `resolve_shared_symbol` is what keeps libcrypto's own copy local. `openssl_cleanup`
// closes the matching terminal-state split.

/// `int OPENSSL_init_crypto(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings)`,
/// routed through libcrypto's exported owner.
///
/// This is the one init/`stopped` state both DSOs observe. libssl's `OPENSSL_init_ssl`
/// (`ssl/ssl_init.rs`) calls it, so after libcrypto's `OPENSSL_cleanup` it sees the same
/// `stopped` flag the authority's import sees and refuses, instead of consulting this DSO's
/// private copy. It also reaches the crypto string table that `ERR_reason_error_string` reads
/// through libcrypto. `SSL_CTX_new_ex` (`ssl_lib.c:4005`) and
/// `CRYPTO_set_mem_functions`'s async arm were the first callers.
///
/// A caller that passes a null settings object should use
/// [`openssl_init_crypto_default`], which states that total case in a safe signature.
///
/// # Safety
/// The obligation is entirely about `settings`; `opts` is a plain value.
///
/// * `settings == NULL`: **no precondition.** The initialiser reads no caller memory and its
///   `RUN_ONCE`/`stopped` state handles ordering and concurrency, so the call is total and safe
///   from any thread at any time.
/// * `settings != NULL`: `settings` must be a live, properly aligned
///   `OPENSSL_INIT_SETTINGS` satisfying
///   [`crate::runtime::init::OPENSSL_init_crypto`]'s settings contract — its `filename` and
///   `appname` fields each NULL or NUL-terminated C strings that stay live until this call
///   returns, and the object itself not moved, freed, or concurrently written for the duration —
///   **and** the call must happen before any other thread uses the library, as the authority
///   requires of a non-NULL-settings initialisation. The pointer is forwarded unchanged;
///   ownership is not taken and the object is not released here.
pub(crate) unsafe fn openssl_init_crypto(opts: u64, settings: *const OpenSslInitSettings) -> c_int {
    // SAFETY: `settings` is forwarded per this function's contract.
    unsafe { init_crypto_impl(opts, settings) }
}

/// `openssl_init_crypto(opts, NULL)` as a **safe** operation.
///
/// A null settings object is the authority's "default settings" and is the
/// precondition-free case of [`openssl_init_crypto`]: no caller memory is read, and the
/// initialiser's own `RUN_ONCE`/`stopped` state handles ordering and concurrency. This is the
/// boundary `ERR_load_SSL_strings` (`ssl/ssl_err_legacy.rs`) uses, so that its null-settings
/// call is expressed by a safe signature instead of an `unsafe` block justified only by a null
/// literal.
pub(crate) fn openssl_init_crypto_default(opts: u64) -> c_int {
    // SAFETY: `settings` is null, which is the total (precondition-free) case of
    // `openssl_init_crypto`; no caller memory is read and no ordering obligation is imposed.
    unsafe { init_crypto_impl(opts, ptr::null()) }
}

/// `int openssl_rs_init_crypto(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings)` —
/// the internal-ABI accessor for [`openssl_init_crypto`].
///
/// The SSL artifact calls this rather than naming `runtime::dso_shared`, whose
/// sibling-handle state and gated `conf`/`err` reach stay in libcrypto. The
/// settings type is `init_leaf`'s, so the signature is leaf-clean.
///
/// # Safety
/// Exactly [`openssl_init_crypto`]'s contract: `settings` is NULL or a live
/// settings object valid for the call, and a non-NULL call precedes any other
/// thread's use of the library.
#[no_mangle]
pub(crate) unsafe extern "C" fn openssl_rs_init_crypto(
    opts: u64,
    settings: *const OpenSslInitSettings,
) -> c_int {
    // SAFETY: forwarded per this accessor's contract.
    unsafe { openssl_init_crypto(opts, settings) }
}

/// `int openssl_rs_init_crypto_default(uint64_t opts)` — the null-settings case
/// of [`openssl_init_crypto`], which carries no caller obligation.
#[no_mangle]
pub(crate) extern "C" fn openssl_rs_init_crypto_default(opts: u64) -> c_int {
    openssl_init_crypto_default(opts)
}

/// Resolve libcrypto's exported `OPENSSL_init_crypto` and call it, or call this DSO's local
/// owner when no sibling exports it. The one raw mechanism both entries above share.
///
/// # Safety
/// `settings` must be null or satisfy the settings contract of [`openssl_init_crypto`]; the
/// pointer is forwarded unchanged.
unsafe fn init_crypto_impl(opts: u64, settings: *const OpenSslInitSettings) -> c_int {
    let p = OPENSSL_INIT_CRYPTO.resolve(c"OPENSSL_init_crypto");
    if p.is_null() {
        // SAFETY: forwarded per this function's contract.
        unsafe { crate::runtime::init::local_init_crypto(opts, settings) }
    } else {
        // Populate *this* DSO's registration tables (the legacy cipher/digest names) before
        // forwarding the stateful init to the sibling. The sibling runs the same adders in its
        // own registry, so without this a DSO that routes init -- libssl -- keeps an empty local
        // `OBJ_NAME` MD table, and its verify path's local `EVP_get_digestbyname` returns NULL
        // (the 0.0.63 `X509_V_ERR_CA_MD_TOO_WEAK` regression). Registration sets no init state,
        // so this DSO's private `BASE_INITED`/`OPTSDONE`/`STOPPED` stay untouched and a
        // post-cleanup call still returns the sibling's terminal 0.
        crate::runtime::init::local_registration(opts);
        // SAFETY: the symbol is the authority's `OPENSSL_init_crypto`; `opts` is a plain value
        // and `settings` is forwarded per this function's contract.
        let f: InitCryptoFn = unsafe { core::mem::transmute(p) };
        f(opts, settings)
    }
}

/// `void OPENSSL_cleanup(void)`, routed through libcrypto's exported owner.
///
/// This keeps the terminal state one object too. In the authority the LOCAL `OPENSSL_cleanup`
/// bodies of libssl have no callers, but making this structural rather than a measured
/// accident means that if a libssl-side caller ever reaches the local copy it runs libcrypto's
/// single terminal cleanup (whose `BASE_INITED` gate and `STOPPED` swap admit it exactly
/// once) instead of cleaning a private copy. In libcrypto's own copy and in a standalone build
/// the same-object guard answers null, so [`crate::runtime::init::local_openssl_cleanup`] runs:
/// exactly one cleanup path, and no way to release global state twice.
pub(crate) fn openssl_cleanup() {
    let p = OPENSSL_CLEANUP.resolve(c"OPENSSL_cleanup");
    if p.is_null() {
        crate::runtime::init::local_openssl_cleanup();
    } else {
        // SAFETY: the symbol is libcrypto's exported `OPENSSL_cleanup`, confirmed by the
        // provenance gate; recovering the `extern "C"` function pointer from the `dlsym`
        // answer is the authority's own cast. The function takes no arguments.
        let f: CleanupFn = unsafe { core::mem::transmute(p) };
        f()
    }
}

// ---------------------------------------------------------------------------
// The process-global default library context and its slot registry
// ---------------------------------------------------------------------------
//
// The DRBG state family and the provider-registry family are not two independent owners: both
// hang off slots of the default `OSSL_LIB_CTX`. Slot 5 (`OSSL_LIB_CTX_DRBG_INDEX`) is the
// `RAND_GLOBAL` that owns the primary DRBG and its seed; slot 1 is the provider store that every
// `OSSL_PROVIDER_load` writes and every `EVP_*_fetch` reads through. Forwarding the default
// context identity and its slot accessor therefore governs `RAND_bytes`/`RAND_priv_bytes`/
// `RAND_status`/`RAND_add`/`RAND_seed`/`RAND_poll`/`RAND_get0_primary`/`_public`/`_private` and the
// provider entry points from one seam, rather than a copy of the same check in each.

/// The process-global default `OSSL_LIB_CTX`, or NULL when this DSO owns it.
///
/// `local` is `crate::context::OSSL_LIB_CTX_get0_global_default`'s address. When `dlsym` answers
/// that same address — libcrypto's own copy, or a static link that exported it — this DSO owns the
/// default and the caller must run its local body. In the other DSO the answer is libcrypto's
/// global default object, which is the one context both DSOs must observe.
///
/// A foreign context is returned only after [`verify_foreign_layout`] has confirmed that the
/// sibling's slot registry places `COMP_METHODS` at this DSO's offset. A mismatch, or an
/// unverifiable sibling, poisons the bridge and this answers NULL, so the caller falls back to
/// this DSO's own default rather than reading a foreign object through a layout it cannot prove.
pub(crate) fn shared_default_lib_ctx(local: *mut c_void) -> *mut c_void {
    let p = foreign_symbol(
        &OSSL_LIB_CTX_GET0_GLOBAL_DEFAULT,
        c"OSSL_LIB_CTX_get0_global_default",
        local,
    );
    if p.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: the symbol is the authority's `OSSL_LIB_CTX_get0_global_default`, whose prototype
    // produced this `*mut c_void` through `dlsym`; reinterpreting it as its own function pointer
    // is the only reading of that answer. The function takes no arguments.
    let f: LibCtxGet0GlobalDefaultFn = unsafe { core::mem::transmute(p) };
    let ctx = f();
    if ctx.is_null() {
        return ptr::null_mut();
    }
    if !verify_foreign_layout(ctx) {
        return ptr::null_mut();
    }
    ctx
}

/// libcrypto's `OSSL_LIB_CTX_get_data`, routed for the shared default context.
///
/// `local` is `crate::context::OSSL_LIB_CTX_get_data`'s address. The caller only reaches this
/// after [`shared_default_lib_ctx`] answered `ctx`, so the same library exported the slot
/// accessor; an absent symbol is therefore treated as the absent slot rather than as a reason to
/// dereference a foreign object.
///
/// # Safety
/// `ctx` must be the live process-global default [`shared_default_lib_ctx`] returned, and `index`
/// is forwarded unchanged to the resolved function, under that function's own contract.
pub(crate) unsafe fn shared_lib_ctx_get_data(
    ctx: *mut c_void,
    index: c_int,
    local: *mut c_void,
) -> *mut c_void {
    let p = foreign_symbol(&OSSL_LIB_CTX_GET_DATA, c"OSSL_LIB_CTX_get_data", local);
    if p.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: the symbol is the authority's `OSSL_LIB_CTX_get_data`; as `shared_default_lib_ctx`.
    let f: LibCtxGetDataFn = unsafe { core::mem::transmute(p) };
    // SAFETY: `ctx` is the live shared default and `index` is forwarded per this function's
    // contract.
    unsafe { f(ctx, index) }
}

/// libcrypto's `OSSL_LIB_CTX_get_conf_diagnostics` for the shared default context.
///
/// `local` is `crate::context::OSSL_LIB_CTX_get_conf_diagnostics`'s address. An absent symbol is
/// treated as the authority's zero, which is also the absent-field answer.
///
/// # Safety
/// `ctx` must be the live process-global default [`shared_default_lib_ctx`] returned.
pub(crate) unsafe fn shared_lib_ctx_get_conf_diagnostics(
    ctx: *mut c_void,
    local: *mut c_void,
) -> c_int {
    let p = foreign_symbol(
        &OSSL_LIB_CTX_GET_CONF_DIAG,
        c"OSSL_LIB_CTX_get_conf_diagnostics",
        local,
    );
    if p.is_null() {
        return 0;
    }
    // SAFETY: the symbol is the authority's `OSSL_LIB_CTX_get_conf_diagnostics`; the
    // reinterpretation is the only reading of that answer.
    let f: LibCtxGetConfDiagnosticsFn = unsafe { core::mem::transmute(p) };
    // SAFETY: `ctx` is the live shared default per this function's contract.
    unsafe { f(ctx) }
}

/// libcrypto's `OSSL_LIB_CTX_set_conf_diagnostics` for the shared default context.
///
/// As [`shared_lib_ctx_get_conf_diagnostics`]; an absent symbol does nothing, because the context
/// is foreign and writing it through this DSO's layout is not permitted.
///
/// # Safety
/// `ctx` must be the live process-global default [`shared_default_lib_ctx`] returned.
pub(crate) unsafe fn shared_lib_ctx_set_conf_diagnostics(
    ctx: *mut c_void,
    value: c_int,
    local: *mut c_void,
) {
    let p = foreign_symbol(
        &OSSL_LIB_CTX_SET_CONF_DIAG,
        c"OSSL_LIB_CTX_set_conf_diagnostics",
        local,
    );
    if p.is_null() {
        return;
    }
    // SAFETY: the symbol is the authority's `OSSL_LIB_CTX_set_conf_diagnostics`; as above.
    let f: LibCtxSetConfDiagnosticsFn = unsafe { core::mem::transmute(p) };
    // SAFETY: `ctx` is the live shared default per this function's contract and `value` is a plain
    // scalar.
    unsafe { f(ctx, value) }
}

/// `int conf_ssl_name_find(const char *name, size_t *idx)`, shared across DSOs.
///
/// # Safety
/// Exactly the resolved function's contract: `name` is NULL or NUL-terminated and `idx` is
/// writable when a match is possible.
pub(crate) unsafe fn conf_ssl_name_find(name: *const c_char, idx: *mut usize) -> c_int {
    let p = CONF_SSL_NAME_FIND.resolve(c"conf_ssl_name_find");
    if p.is_null() {
        // SAFETY: forwarded per the caller's contract.
        unsafe { crate::runtime::conf::conf_ssl::conf_ssl_name_find(name, idx) }
    } else {
        // SAFETY: the symbol is the authority's `conf_ssl_name_find`.
        let f: NameFindFn = unsafe { core::mem::transmute(p) };
        // SAFETY: forwarded per the caller's contract.
        unsafe { f(name, idx) }
    }
}

/// `const SSL_CONF_CMD *conf_ssl_get(size_t idx, const char **name, size_t *cnt)`, shared.
///
/// # Safety
/// Exactly the resolved function's contract: `idx` is in range for the live store, and both
/// out-parameters are writable.
pub(crate) unsafe fn conf_ssl_get(
    idx: usize,
    name: *mut *const c_char,
    cnt: *mut usize,
) -> *const SslConfCmd {
    let p = CONF_SSL_GET.resolve(c"conf_ssl_get");
    if p.is_null() {
        // SAFETY: forwarded per the caller's contract.
        unsafe { crate::runtime::conf::conf_ssl::conf_ssl_get(idx, name, cnt) }
    } else {
        // SAFETY: the symbol is the authority's `conf_ssl_get`.
        let f: GetFn = unsafe { core::mem::transmute(p) };
        // SAFETY: forwarded per the caller's contract.
        unsafe { f(idx, name, cnt) }
    }
}

/// `void conf_ssl_get_cmd(const SSL_CONF_CMD *cmd, size_t idx, char **cmdstr, char **arg)`, shared.
///
/// # Safety
/// Exactly the resolved function's contract: `cmd` points at a set whose count exceeds `idx`,
/// and both out-parameters are writable.
pub(crate) unsafe fn conf_ssl_get_cmd(
    cmd: *const SslConfCmd,
    idx: usize,
    cmdstr: *mut *mut c_char,
    arg: *mut *mut c_char,
) {
    let p = CONF_SSL_GET_CMD.resolve(c"conf_ssl_get_cmd");
    if p.is_null() {
        // SAFETY: forwarded per the caller's contract.
        unsafe { crate::runtime::conf::conf_ssl::conf_ssl_get_cmd(cmd, idx, cmdstr, arg) }
    } else {
        // SAFETY: the symbol is the authority's `conf_ssl_get_cmd`.
        let f: GetCmdFn = unsafe { core::mem::transmute(p) };
        // SAFETY: forwarded per the caller's contract.
        unsafe { f(cmd, idx, cmdstr, arg) }
    }
}

/// `int openssl_rs_conf_ssl_name_find(const char *name, size_t *idx)` — the
/// internal-ABI accessor for [`conf_ssl_name_find`].
///
/// # Safety
/// Exactly [`conf_ssl_name_find`]'s contract: `name` is NULL or NUL-terminated
/// and `idx` is writable when a match is possible.
#[no_mangle]
pub(crate) unsafe extern "C" fn openssl_rs_conf_ssl_name_find(
    name: *const c_char,
    idx: *mut usize,
) -> c_int {
    // SAFETY: forwarded per this accessor's contract.
    unsafe { conf_ssl_name_find(name, idx) }
}

/// `const openssl_rs_ssl_conf_cmd *openssl_rs_conf_ssl_get(size_t idx,
/// const char **name, size_t *cnt)` — the internal-ABI accessor for
/// [`conf_ssl_get`].
///
/// The answer is an opaque [`SslConfCmdHandle`]: the SSL artifact never
/// dereferences a stored command and hands it straight to
/// [`openssl_rs_conf_ssl_get_cmd`].
///
/// # Safety
/// Exactly [`conf_ssl_get`]'s contract: `idx` is in range for the live store,
/// and both out-parameters are writable.
#[no_mangle]
pub(crate) unsafe extern "C" fn openssl_rs_conf_ssl_get(
    idx: usize,
    name: *mut *const c_char,
    cnt: *mut usize,
) -> *const SslConfCmdHandle {
    // SAFETY: forwarded per this accessor's contract; the pointer-to-pointer
    // cast asserts no pointee layout.
    unsafe { conf_ssl_get(idx, name, cnt) }.cast::<SslConfCmdHandle>()
}

/// `void openssl_rs_conf_ssl_get_cmd(const openssl_rs_ssl_conf_cmd *cmd,
/// size_t idx, char **cmdstr, char **arg)` — the internal-ABI accessor for
/// [`conf_ssl_get_cmd`].
///
/// # Safety
/// Exactly [`conf_ssl_get_cmd`]'s contract: `cmd` points at a set whose count
/// exceeds `idx`, and both out-parameters are writable.
#[no_mangle]
pub(crate) unsafe extern "C" fn openssl_rs_conf_ssl_get_cmd(
    cmd: *const SslConfCmdHandle,
    idx: usize,
    cmdstr: *mut *mut c_char,
    arg: *mut *mut c_char,
) {
    // SAFETY: forwarded per this accessor's contract; the pointer cast asserts no
    // pointee layout.
    unsafe { conf_ssl_get_cmd(cmd.cast::<SslConfCmd>(), idx, cmdstr, arg) }
}

/// The process-global definition of `name`, or NULL when it is absent **or is this DSO's own
/// definition**.
///
/// `local` is the address of this crate's own entry point for that symbol. When `dlsym` answers
/// that same address — libcrypto's own copy, or a static link that exported it — the caller must
/// run its local body, because calling the "shared" symbol would be a call to itself. In the
/// other DSO the answer is the foreign (libcrypto) definition, which is exactly what the
/// authority's import binds to.
///
/// The answer is admitted only when it is the sibling artifact's own definition (established once
/// per symbol by [`LazySymbol::resolve`]) and the bridge has not been poisoned by a layout
/// mismatch ([`verify_foreign_layout`]). Otherwise this returns null, which every caller reads as
/// "no shared owner" and serves locally.
///
/// This gate applies to the bridges that **read a foreign object through this DSO's layout**
/// (the library context and its slots, `conf_ssl_*`). The allocator triple below deliberately
/// does **not** consult it: `CRYPTO_malloc`/`CRYPTO_realloc`/`CRYPTO_free` read no foreign
/// object, so layout skew must not change allocator routing.
fn foreign_symbol(sym: &LazySymbol, name: &core::ffi::CStr, local: *mut c_void) -> *mut c_void {
    if bridge_poisoned() {
        return ptr::null_mut();
    }
    let p = sym.resolve(name);
    if p.is_null() || p == local {
        ptr::null_mut()
    } else {
        p
    }
}

// [allocator-seam-begin]
// ---------------------------------------------------------------------------
// The process-global allocator seam
// ---------------------------------------------------------------------------
//
// The error ring outlives a single DSO's code path: a slot buffer can be written by libssl
// and released by libcrypto's `ERR_clear_error` (or the reverse). Allocating through *this*
// DSO's private `CRYPTO_malloc` and releasing through the other copy is only sound while both
// copies are the default libc pair; an application that installs `CRYPTO_set_mem_functions`
// gives libcrypto a different allocator, and the cross-copy release becomes an invalid free.
// These wrappers make both halves name libcrypto's exported entry points, which is exactly the
// table `CRYPTO_set_mem_functions` writes. In libcrypto the resolution finds this DSO's own
// definition, so the wrapper is a pass-through there; a static link has no sibling and falls
// back to the local implementation, where there is one copy and no boundary.
//
// The decision is taken **once, as a unit, and never revisited** ([`AllocatorRouting`]). It is
// not keyed on the layout witness: the allocator functions have a fixed C signature and read no
// foreign object, so a *layout* witness failure has no business changing which table allocates
// and frees. Were it otherwise, a block allocated while the bridge was trusted could be released
// by a local table after a late layout rejection, recreating the very allocator mismatch these
// wrappers exist to remove. The triple is also **all-or-nothing**: a partially resolvable triple
// (one member interposed or absent) resolves to *none*, because a block allocated by one table
// and freed by another is an invalid free.

/// One allocator routing decision for the whole `malloc`/`realloc`/`free` triple.
///
/// In [`Allocator::LOCAL`] `malloc` is null and the local `mem::CRYPTO_*` bodies run. In the
/// shared decision all three point at the sibling artifact's own definitions.
#[derive(Clone, Copy)]
struct Allocator {
    malloc: *mut c_void,
    realloc: *mut c_void,
    free: *mut c_void,
}

impl Allocator {
    const LOCAL: Allocator = Allocator {
        malloc: ptr::null_mut(),
        realloc: ptr::null_mut(),
        free: ptr::null_mut(),
    };

    fn is_shared(&self) -> bool {
        !self.malloc.is_null()
    }

    /// Decide the triple as a unit: **all or nothing**. One missing member means the table is
    /// not knowable for the whole operation set, so it resolves to none rather than to some.
    fn from_parts(malloc: *mut c_void, realloc: *mut c_void, free: *mut c_void) -> Allocator {
        if malloc.is_null() || realloc.is_null() || free.is_null() {
            Allocator::LOCAL
        } else {
            Allocator {
                malloc,
                realloc,
                free,
            }
        }
    }
}

/// Allocator routing states. Monotone: `UNRESOLVED -> RESOLVING -> {SHARED, LOCAL}`, and the
/// final state never changes for the process lifetime.
const ALLOC_UNRESOLVED: u8 = 0;
const ALLOC_RESOLVING: u8 = 1;
const ALLOC_SHARED: u8 = 2;
const ALLOC_LOCAL: u8 = 3;

/// A one-time, all-or-nothing, monotone decision for an allocator triple.
struct AllocatorRouting {
    state: AtomicU8,
    malloc: AtomicPtr<c_void>,
    realloc: AtomicPtr<c_void>,
    free: AtomicPtr<c_void>,
}

impl AllocatorRouting {
    const fn new() -> Self {
        AllocatorRouting {
            state: AtomicU8::new(ALLOC_UNRESOLVED),
            malloc: AtomicPtr::new(ptr::null_mut()),
            realloc: AtomicPtr::new(ptr::null_mut()),
            free: AtomicPtr::new(ptr::null_mut()),
        }
    }

    fn read_final(&self) -> Allocator {
        match self.state.load(Ordering::Acquire) {
            ALLOC_SHARED => Allocator {
                malloc: self.malloc.load(Ordering::Acquire),
                realloc: self.realloc.load(Ordering::Acquire),
                free: self.free.load(Ordering::Acquire),
            },
            _ => Allocator::LOCAL,
        }
    }

    /// Publish the one decision. Only the thread that won `UNRESOLVED -> RESOLVING` reaches
    /// here, so it is the sole writer of the final state.
    fn publish(&self, decided: Allocator) -> Allocator {
        if decided.is_shared() {
            self.malloc.store(decided.malloc, Ordering::Release);
            self.realloc.store(decided.realloc, Ordering::Release);
            self.free.store(decided.free, Ordering::Release);
        }
        let target = if decided.is_shared() {
            ALLOC_SHARED
        } else {
            ALLOC_LOCAL
        };
        if self
            .state
            .compare_exchange(ALLOC_RESOLVING, target, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            decided
        } else {
            // A reentrant allocation on this thread already forced LOCAL; honour the published
            // decision rather than overwrite it.
            self.read_final()
        }
    }

    /// The routing decision, resolving it on first use.
    ///
    /// `resolve` runs **at most once per instance**, guarded by the `UNRESOLVED -> RESOLVING`
    /// CAS. A concurrent caller that arrives mid-resolution waits for the outcome instead of
    /// falling back to a different table for one call: a block allocated locally and freed
    /// through the shared table (or the reverse) is an invalid free. The resolving thread never
    /// waits on any other, so the wait terminates. A *reentrant* allocation on the resolving
    /// thread cannot wait on itself; it forces the monotone LOCAL decision so the nested block
    /// and every later one agree.
    fn get(&self, resolve: impl FnOnce() -> Allocator) -> Allocator {
        loop {
            match self.state.load(Ordering::Acquire) {
                ALLOC_SHARED | ALLOC_LOCAL => return self.read_final(),
                ALLOC_UNRESOLVED => {
                    if self
                        .state
                        .compare_exchange(
                            ALLOC_UNRESOLVED,
                            ALLOC_RESOLVING,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        // If `resolve` unwinds, force the monotone LOCAL decision so no caller
                        // waits forever on a resolution that will never finish. After a
                        // successful publish the state is already final, so this is a no-op.
                        let guard = ResolveGuard { state: &self.state };
                        let decided = {
                            let _ = ALLOC_RESOLVING_TLS.try_with(|c| c.set(true));
                            let d = resolve();
                            let _ = ALLOC_RESOLVING_TLS.try_with(|c| c.set(false));
                            d
                        };
                        let decision = self.publish(decided);
                        drop(guard);
                        return decision;
                    }
                    // Lost the race: fall through and re-read the state.
                }
                _ => {
                    if ALLOC_RESOLVING_TLS.try_with(|c| c.get()).unwrap_or(false) {
                        // Reentrant on the resolving thread: cannot wait on self.
                        self.state.store(ALLOC_LOCAL, Ordering::Release);
                        return Allocator::LOCAL;
                    }
                    core::hint::spin_loop();
                }
            }
        }
    }
}

/// Forces the monotone LOCAL decision if allocator resolution unwinds.
struct ResolveGuard<'a> {
    state: &'a AtomicU8,
}

impl Drop for ResolveGuard<'_> {
    fn drop(&mut self) {
        let _ = self.state.compare_exchange(
            ALLOC_RESOLVING,
            ALLOC_LOCAL,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

std::thread_local! {
    /// True while *this* thread is inside allocator resolution.
    static ALLOC_RESOLVING_TLS: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// The process-wide allocator routing decision.
static ALLOC_ROUTING: AllocatorRouting = AllocatorRouting::new();

/// The sibling artifact's own definition of `name`, or null when it is absent, is this DSO's own
/// definition, or is not the sibling's definition.
fn sibling_allocator(name: &core::ffi::CStr, local: *mut c_void) -> *mut c_void {
    resolve_shared_symbol(name, local)
}

/// Resolve the allocator triple from the sibling artifact, all-or-nothing.
fn resolve_allocator() -> Allocator {
    Allocator::from_parts(
        sibling_allocator(
            c"CRYPTO_malloc",
            crate::runtime::mem::CRYPTO_malloc as *const () as *mut c_void,
        ),
        sibling_allocator(
            c"CRYPTO_realloc",
            crate::runtime::mem::CRYPTO_realloc as *const () as *mut c_void,
        ),
        sibling_allocator(
            c"CRYPTO_free",
            crate::runtime::mem::CRYPTO_free as *const () as *mut c_void,
        ),
    )
}

/// The one allocator routing decision for this process.
fn allocator() -> Allocator {
    ALLOC_ROUTING.get(resolve_allocator)
}

/// `CRYPTO_malloc`, routed through the sibling's table when the shared allocator triple was
/// chosen and this DSO's own `CRYPTO_malloc` otherwise.
///
/// # Safety
/// `file` is NULL or a NUL-terminated C string valid for the call.
pub(crate) unsafe fn crypto_malloc(num: usize, file: *const c_char, line: c_int) -> *mut c_void {
    note_malloc();
    #[cfg(test)]
    {
        seam_probe::note_in_borrow();
        if seam_probe::take_failure() {
            return ptr::null_mut();
        }
    }
    let a = allocator();
    if a.is_shared() {
        // SAFETY: `a.malloc` is the sibling's own `CRYPTO_malloc`, recovered from the `dlsym`
        // answer of the same prototype; `num`/`file`/`line` are forwarded per the caller's
        // contract.
        let f: MallocFn = unsafe { core::mem::transmute(a.malloc) };
        // SAFETY: forwarded per the caller's contract.
        unsafe { f(num, file, line) }
    } else {
        // SAFETY: forwarded per the caller's contract.
        unsafe { crate::runtime::mem::CRYPTO_malloc(num, file, line) }
    }
}

/// `CRYPTO_realloc`, routed through the sibling's table when the shared allocator triple was
/// chosen and this DSO's own `CRYPTO_realloc` otherwise.
///
/// # Safety
/// `addr` is NULL or a live block from the same seam, and `file` is NULL or NUL-terminated.
pub(crate) unsafe fn crypto_realloc(
    addr: *mut c_void,
    num: usize,
    file: *const c_char,
    line: c_int,
) -> *mut c_void {
    #[cfg(test)]
    seam_probe::note_in_borrow();
    let a = allocator();
    if a.is_shared() {
        // SAFETY: `a.realloc` is the sibling's own `CRYPTO_realloc`, recovered from the `dlsym`
        // answer of the same prototype; `addr`/`num`/`file`/`line` are forwarded per the
        // caller's contract.
        let f: ReallocFn = unsafe { core::mem::transmute(a.realloc) };
        // SAFETY: forwarded per the caller's contract.
        unsafe { f(addr, num, file, line) }
    } else {
        // SAFETY: forwarded per the caller's contract.
        unsafe { crate::runtime::mem::CRYPTO_realloc(addr, num, file, line) }
    }
}

/// `CRYPTO_free`, routed through the sibling's table when the shared allocator triple was chosen
/// and this DSO's own `CRYPTO_free` otherwise.
///
/// # Safety
/// `ptr` is NULL or a live block from the same seam; `file` is NULL or NUL-terminated.
pub(crate) unsafe fn crypto_free(ptr: *mut c_void, file: *const c_char, line: c_int) {
    note_free(ptr);
    #[cfg(test)]
    seam_probe::note_in_borrow();
    let a = allocator();
    if a.is_shared() {
        // SAFETY: `a.free` is the sibling's own `CRYPTO_free`, recovered from the `dlsym` answer
        // of the same prototype; `ptr`/`file`/`line` are forwarded per the caller's contract.
        let f: FreeFn = unsafe { core::mem::transmute(a.free) };
        // SAFETY: forwarded per the caller's contract.
        unsafe { f(ptr, file, line) }
    } else {
        // SAFETY: forwarded per the caller's contract.
        unsafe { crate::runtime::mem::CRYPTO_free(ptr, file, line) }
    }
}

/// The shared `CRYPTO_malloc` decision, or NULL when this DSO's copy is the local one.
///
/// `local` is `crate::runtime::mem::CRYPTO_malloc`'s address. `runtime::mem` routes its
/// fundamental allocation funnel through this so one `CRYPTO_set_mem_functions` table governs
/// both DSOs; see `malloc_request` in that module. The answer is the *same* triple decision as
/// [`crypto_malloc`], so an allocation and its release can never name different tables.
pub(crate) fn shared_crypto_malloc(local: *mut c_void) -> *mut c_void {
    let a = allocator();
    if a.is_shared() && a.malloc != local {
        a.malloc
    } else {
        ptr::null_mut()
    }
}

/// The shared `CRYPTO_realloc` decision, or NULL when this DSO's copy is the local one.
///
/// As [`shared_crypto_malloc`]; `local` is `crate::runtime::mem::CRYPTO_realloc`'s address.
pub(crate) fn shared_crypto_realloc(local: *mut c_void) -> *mut c_void {
    let a = allocator();
    if a.is_shared() && a.realloc != local {
        a.realloc
    } else {
        ptr::null_mut()
    }
}

/// The shared `CRYPTO_free` decision, or NULL when this DSO's copy is the local one.
///
/// As [`shared_crypto_malloc`]; `local` is `crate::runtime::mem::CRYPTO_free`'s address.
pub(crate) fn shared_crypto_free(local: *mut c_void) -> *mut c_void {
    let a = allocator();
    if a.is_shared() && a.free != local {
        a.free
    } else {
        ptr::null_mut()
    }
}
// [allocator-seam-end]

// ---------------------------------------------------------------------------
// The OBJ/NID registry boundary
// ---------------------------------------------------------------------------
//
// The object/NID database is a writable global the authority keeps in libcrypto and libssl
// imports. The Phase-2 pair whole-archives the crate into both DSOs, so libssl carries its own
// `OBJ_DB`/`NEXT_NID`: an OID registered through libcrypto's exported `OBJ_create` is invisible
// to libssl's local `OBJ_txt2nid`, which returns `NID_undef` (forensics/rt-split/OBJ-WITNESS.md).
// `ERR_*` has a bridge for exactly this shape; the OBJ entries below give it the same one.
//
// The gate is the allocator decision, exactly as `err_state_ptr` uses: the registry allocates
// (`OBJ_create`'s insert, `OBJ_txt2obj`'s dynamic object), so routing it across DSOs is sound
// only when one allocator table governs both. When `allocator().is_shared()` is false — a
// standalone/static link, or an interposed/differing `CRYPTO_*` triple — every helper answers
// null and the caller runs its local body. `LazySymbol::resolve` supplies provenance and the
// same-object guard (`is_this_object`): libcrypto's own copy resolves to itself and stays local,
// so there is no recursion and no second registration.

/// The sibling's exported `name` for the OBJ bridge, or null when sharing is inactive, the
/// resolve is this DSO's own definition, or the bridge fails closed.
fn shared_obj(sym: &LazySymbol, name: &core::ffi::CStr, local: *mut c_void) -> *mut c_void {
    if !allocator().is_shared() {
        return ptr::null_mut();
    }
    let p = sym.resolve(name);
    if p.is_null() || p == local {
        ptr::null_mut()
    } else {
        p
    }
}

/// libcrypto's exported `OBJ_create`, or null when this DSO owns the definition.
pub(crate) fn shared_obj_create(local: *mut c_void) -> *mut c_void {
    shared_obj(&OBJ_CREATE, c"OBJ_create", local)
}

/// libcrypto's exported `OBJ_txt2nid`, or null when this DSO owns the definition.
pub(crate) fn shared_obj_txt2nid(local: *mut c_void) -> *mut c_void {
    shared_obj(&OBJ_TXT2NID, c"OBJ_txt2nid", local)
}

/// libcrypto's exported `OBJ_txt2obj`, or null when this DSO owns the definition.
pub(crate) fn shared_obj_txt2obj(local: *mut c_void) -> *mut c_void {
    shared_obj(&OBJ_TXT2OBJ, c"OBJ_txt2obj", local)
}

/// libcrypto's exported `OBJ_sn2nid`, or null when this DSO owns the definition.
pub(crate) fn shared_obj_sn2nid(local: *mut c_void) -> *mut c_void {
    shared_obj(&OBJ_SN2NID, c"OBJ_sn2nid", local)
}

/// libcrypto's exported `OBJ_ln2nid`, or null when this DSO owns the definition.
pub(crate) fn shared_obj_ln2nid(local: *mut c_void) -> *mut c_void {
    shared_obj(&OBJ_LN2NID, c"OBJ_ln2nid", local)
}

/// libcrypto's exported `OBJ_nid2obj`, or null when this DSO owns the definition.
pub(crate) fn shared_obj_nid2obj(local: *mut c_void) -> *mut c_void {
    shared_obj(&OBJ_NID2OBJ, c"OBJ_nid2obj", local)
}

/// libcrypto's exported `OBJ_obj2nid`, or null when this DSO owns the definition.
pub(crate) fn shared_obj_obj2nid(local: *mut c_void) -> *mut c_void {
    shared_obj(&OBJ_OBJ2NID, c"OBJ_obj2nid", local)
}

/// libcrypto's exported `OBJ_nid2sn`, or null when this DSO owns the definition.
pub(crate) fn shared_obj_nid2sn(local: *mut c_void) -> *mut c_void {
    shared_obj(&OBJ_NID2SN, c"OBJ_nid2sn", local)
}

/// libcrypto's exported `OBJ_nid2ln`, or null when this DSO owns the definition.
pub(crate) fn shared_obj_nid2ln(local: *mut c_void) -> *mut c_void {
    shared_obj(&OBJ_NID2LN, c"OBJ_nid2ln", local)
}

/// libcrypto's exported `OBJ_new_nid`, or null when this DSO owns the definition.
pub(crate) fn shared_obj_new_nid(local: *mut c_void) -> *mut c_void {
    shared_obj(&OBJ_NEW_NID, c"OBJ_new_nid", local)
}

/// libcrypto's exported `OBJ_add_object`, or null when this DSO owns the definition.
pub(crate) fn shared_obj_add_object(local: *mut c_void) -> *mut c_void {
    shared_obj(&OBJ_ADD_OBJECT, c"OBJ_add_object", local)
}

// ---------------------------------------------------------------------------
// The per-thread key and thread-event register bridge
// ---------------------------------------------------------------------------
//
// `threads_common` keeps each thread's registry under a process-global pthread key, and
// `thread_events` keeps each thread's handler list plus the process-global register the same
// way. Both are statics in this crate, so the whole-archive pair gives each DSO a **different**
// key and register (`RT-RNG-DRBG-SPLIT`, `RT-THREAD-EVENT-SPLIT`). The authority has one
// libcrypto and libssl imports it, so there is one key and one register.
//
// The four accessors below are project-internal exports (`forensics/tools/internal_exports.py`,
// not authority symbols): libssl resolves libcrypto's copy, calls it, and therefore reads and
// writes the same per-thread slot and the same register. libcrypto's resolve answers its own
// definition, and the same-object guard keeps that local, so there is no recursion. The gate is
// `allocator().is_shared()`, exactly as the error-queue and OBJ bridges; a standalone or
// interposed build answers `None` and the caller runs its local body. This is the same shape
// the error queue already uses, applied to the state that has no authority-exported accessor.

type ThreadGetLocalExFn = unsafe extern "C" fn(c_int, *mut c_void) -> *mut c_void;
type ThreadSetLocalExFn = unsafe extern "C" fn(c_int, *mut c_void, *mut c_void) -> c_int;
type ThreadEventAccessorFn = extern "C" fn() -> *mut c_void;

static THREAD_GET_LOCAL_EX: LazySymbol = LazySymbol::new();
static THREAD_SET_LOCAL_EX: LazySymbol = LazySymbol::new();
static THREAD_EVENT_KEY: LazySymbol = LazySymbol::new();
static THREAD_EVENT_REGISTER: LazySymbol = LazySymbol::new();

/// The sibling's declared `name`, or `None` when sharing is inactive or the resolve is this
/// DSO's own definition (the same-object guard).
fn shared_thread_symbol(
    sym: &LazySymbol,
    name: &core::ffi::CStr,
    local: *mut c_void,
) -> Option<*mut c_void> {
    if !allocator().is_shared() {
        return None;
    }
    let p = sym.resolve(name);
    if p.is_null() || p == local {
        None
    } else {
        Some(p)
    }
}

/// libcrypto's `openssl_rs_thread_local_get_ex`, or `None` when this DSO owns the definition.
pub(crate) fn shared_thread_local_get_ex(
    id: c_int,
    ctx: *mut c_void,
    local: *mut c_void,
) -> Option<*mut c_void> {
    let p = shared_thread_symbol(
        &THREAD_GET_LOCAL_EX,
        c"openssl_rs_thread_local_get_ex",
        local,
    )?;
    // SAFETY: `p` is the sibling's definition of this project-internal function, whose
    // prototype `ThreadGetLocalExFn` restates exactly; `ctx` is NULL, the sentinel, or live
    // per the caller's contract, which is the same contract the authority's function has.
    let f: ThreadGetLocalExFn = unsafe { core::mem::transmute(p) };
    // SAFETY: as above.
    Some(unsafe { f(id, ctx) })
}

/// libcrypto's `openssl_rs_thread_local_set_ex`, or `None` when this DSO owns the definition.
pub(crate) fn shared_thread_local_set_ex(
    id: c_int,
    ctx: *mut c_void,
    data: *mut c_void,
    local: *mut c_void,
) -> Option<c_int> {
    let p = shared_thread_symbol(
        &THREAD_SET_LOCAL_EX,
        c"openssl_rs_thread_local_set_ex",
        local,
    )?;
    // SAFETY: as `shared_thread_local_get_ex`; `data` is borrowed and the caller owns it.
    let f: ThreadSetLocalExFn = unsafe { core::mem::transmute(p) };
    // SAFETY: as above.
    Some(unsafe { f(id, ctx, data) })
}

/// libcrypto's thread-event key accessor, after ensuring libcrypto's key exists.
pub(crate) fn shared_thread_event_key(local: *mut c_void) -> Option<*mut c_void> {
    let p = shared_thread_symbol(&THREAD_EVENT_KEY, c"openssl_rs_thread_event_key", local)?;
    // SAFETY: `p` is the sibling's no-argument accessor for its own key; the prototype is
    // restated exactly and the call has no arguments that could be invalid.
    let f: ThreadEventAccessorFn = unsafe { core::mem::transmute(p) };
    Some(f())
}

/// libcrypto's thread-event register accessor, after ensuring libcrypto's register exists.
pub(crate) fn shared_thread_event_register(local: *mut c_void) -> Option<*mut c_void> {
    let p = shared_thread_symbol(
        &THREAD_EVENT_REGISTER,
        c"openssl_rs_thread_event_register",
        local,
    )?;
    // SAFETY: as `shared_thread_event_key`.
    let f: ThreadEventAccessorFn = unsafe { core::mem::transmute(p) };
    Some(f())
}

// Test-only observation of the seam the error ring uses, for the regression test that the
// slot buffers are allocated **and** released through these wrappers (the property that made
// an installed allocator invalid-free before). Thread-local so concurrent tests cannot
// perturb each other.
#[cfg(test)]
fn note_malloc() {
    seam_probe::malloc();
}

/// Test-only: arm `n` refusals of the process-global allocator. The next `crypto_malloc` calls
/// answer NULL without raising, which lets a test drive the ERR failure path deterministically.
#[cfg(test)]
pub(crate) fn arm_malloc_failure(n: usize) {
    seam_probe::arm_failure(n);
}

/// Test-only: consume the number of seam calls made while this DSO held the `&mut ErrState`.
#[cfg(test)]
pub(crate) fn take_in_borrow_probe() -> usize {
    seam_probe::take_in_borrow()
}
#[cfg(not(test))]
fn note_malloc() {}

#[cfg(test)]
fn note_free(ptr: *mut c_void) {
    seam_probe::free(ptr);
}
#[cfg(not(test))]
fn note_free(_ptr: *mut c_void) {}

/// Test-only: record the release of one specific block, by address identity.
///
/// Used by the thread-exit regression test for the error ring: the buffer's address is
/// read from the live `ERR_STATE` inside the thread, and the test then asserts that this
/// exact block was handed to `CRYPTO_free`. Recording one address (rather than counting
/// releases) keeps the observation immune to unrelated allocations, including those made
/// concurrently by other tests.
#[cfg(test)]
pub(crate) fn arm_free_observation(addr: usize) {
    seam_probe::arm_free_observation(addr);
}

/// Test-only: report whether the armed address has been released since it was armed, and
/// disarm. A missing observation is a failure, never an inferred pass.
#[cfg(test)]
pub(crate) fn take_free_observation() -> bool {
    seam_probe::take_free_observation()
}

/// Test-only: consume and return `(mallocs, frees)` observed on the process-global seam by
/// this thread since the previous call.
#[cfg(test)]
pub(crate) fn take_seam_probe() -> (usize, usize) {
    seam_probe::take()
}

// Kept last: it is a test module, and the lint forbids ordinary items after one.
#[cfg(test)]
mod seam_probe {
    use core::cell::Cell;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    thread_local! {
        static MALLOCS: Cell<usize> = const { Cell::new(0) };
        static FREES: Cell<usize> = const { Cell::new(0) };
        static FAIL_MALLOCS: Cell<usize> = const { Cell::new(0) };
        static IN_BORROW: Cell<usize> = const { Cell::new(0) };
    }

    /// The one block whose release a probe is observing, or 0 when disarmed.
    static OBSERVED_ADDR: AtomicUsize = AtomicUsize::new(0);
    /// Whether `OBSERVED_ADDR` has been seen in a release since it was armed.
    static OBSERVED_SEEN: AtomicBool = AtomicBool::new(false);

    pub(super) fn arm_failure(n: usize) {
        let _ = FAIL_MALLOCS.try_with(|c| c.set(n));
    }

    /// Consume one armed refusal, answering true when this allocation must fail.
    pub(super) fn take_failure() -> bool {
        FAIL_MALLOCS
            .try_with(|c| {
                let n = c.get();
                if n == 0 {
                    false
                } else {
                    c.set(n - 1);
                    true
                }
            })
            .unwrap_or(false)
    }

    /// Record a seam call made while this DSO holds the `&mut ErrState`.
    pub(super) fn note_in_borrow() {
        if crate::runtime::err::state_borrowed() {
            let _ = IN_BORROW.try_with(|c| c.set(c.get() + 1));
        }
    }

    pub(super) fn take_in_borrow() -> usize {
        IN_BORROW.try_with(|c| c.replace(0)).unwrap_or(0)
    }

    pub(super) fn malloc() {
        let _ = MALLOCS.try_with(|n| n.set(n.get() + 1));
    }

    pub(super) fn free(ptr: *mut c_void) {
        let addr = ptr as usize;
        // Identity, not a count: a concurrent test's unrelated release cannot satisfy this.
        if addr != 0
            && OBSERVED_ADDR.load(Ordering::SeqCst) == addr
            && !OBSERVED_SEEN.swap(true, Ordering::SeqCst)
        {
            OBSERVED_ADDR.store(0, Ordering::SeqCst);
        }
        let _ = FREES.try_with(|n| n.set(n.get() + 1));
    }

    pub(super) fn arm_free_observation(addr: usize) {
        OBSERVED_SEEN.store(false, Ordering::SeqCst);
        OBSERVED_ADDR.store(addr, Ordering::SeqCst);
    }

    pub(super) fn take_free_observation() -> bool {
        let seen = OBSERVED_SEEN.swap(false, Ordering::SeqCst);
        OBSERVED_ADDR.store(0, Ordering::SeqCst);
        seen
    }

    pub(super) fn take() -> (usize, usize) {
        MALLOCS
            .try_with(|m| {
                FREES
                    .try_with(|f| (m.replace(0), f.replace(0)))
                    .unwrap_or((0, 0))
            })
            .unwrap_or((0, 0))
    }
}

#[cfg(test)]
mod provenance_tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    /// The library-test binary links this crate statically: no authoritative `libcrypto.so.3` is
    /// loaded, so the provenance gate must fail closed and every routing helper must answer "no
    /// shared owner" (NULL), which callers read as "run my local body". This pins the safe
    /// failure direction: a missing or unexpected artifact can never make the bridge return an
    /// unverified pointer. A plain `dlopen` fallback may obtain a non-authoritative handle for a
    /// host `libcrypto.so.3`; it is admitted only when the global scope confirms it, which it does
    /// not here, so routing still stays local.
    #[test]
    fn the_bridge_is_inert_without_a_sibling_libcrypto() {
        assert!(
            !sibling_is_authoritative(),
            "the test binary must not have an authoritative libcrypto.so.3"
        );
        let local = crate::runtime::mem::CRYPTO_malloc as *const () as *mut c_void;
        assert!(shared_crypto_malloc(local).is_null());
        assert!(
            !allocator().is_shared(),
            "a static test binary must route allocations locally"
        );
        assert!(
            !bridge_poisoned(),
            "an absent sibling is local-body, not a poison"
        );
    }

    /// The resolver prefers an authoritative (`RTLD_NOLOAD`) sibling answer even when the global
    /// scope names a different symbol: that is exactly the `LD_PRELOAD` case, where the shim is
    /// what `dlsym(RTLD_DEFAULT, …)` returns. A null handle (or a null symbol) must always fall
    /// back to local routing. No interposer is needed; the decision is a pure function of the
    /// three addresses.
    #[test]
    fn the_sibling_handle_path_is_preferred_over_the_global_scope() {
        let sibling = 0x10_usize as *mut c_void;
        let interposed = 0x20_usize as *mut c_void;
        // Authoritative: the sibling's own answer wins even though the global scope disagrees.
        assert_eq!(shared_definition(true, false, sibling, interposed), sibling);
        // On-demand: admitted only when the global scope names the same definition.
        assert_eq!(shared_definition(false, false, sibling, sibling), sibling);
        assert!(shared_definition(false, false, sibling, interposed).is_null());
        // No handle / no symbol / this DSO's own definition: local routing.
        assert!(shared_definition(true, false, ptr::null_mut(), interposed).is_null());
        assert!(shared_definition(false, false, ptr::null_mut(), ptr::null_mut()).is_null());
        assert!(shared_definition(true, true, sibling, interposed).is_null());
    }

    /// A triple is usable only as a whole. If any one of `malloc`/`realloc`/`free` fails to
    /// resolve to the sibling (an interposer, a differing revision, an absent symbol), the
    /// decision must be *none*, never the resolvable subset — a block allocated by one table and
    /// released by another is an invalid free.
    #[test]
    fn a_partially_resolvable_triple_resolves_to_none() {
        let m = 0x10_usize as *mut c_void;
        let r = 0x20_usize as *mut c_void;
        let f = 0x30_usize as *mut c_void;
        assert!(
            Allocator::from_parts(m, r, f).is_shared(),
            "a complete triple is shared"
        );
        assert!(
            !Allocator::from_parts(m, r, ptr::null_mut()).is_shared(),
            "missing free resolves to none"
        );
        assert!(
            !Allocator::from_parts(m, ptr::null_mut(), f).is_shared(),
            "missing realloc resolves to none"
        );
        assert!(
            !Allocator::from_parts(ptr::null_mut(), r, f).is_shared(),
            "missing malloc resolves to none"
        );
        assert!(
            !Allocator::from_parts(ptr::null_mut(), ptr::null_mut(), ptr::null_mut()).is_shared()
        );
    }

    /// The decision is taken at most once and never changes afterwards, even if a later
    /// resolution attempt would answer differently.
    #[test]
    fn the_decision_is_taken_once_and_is_monotone() {
        let routing = AllocatorRouting::new();
        let resolutions = AtomicUsize::new(0);
        let decide = |to: Allocator| {
            let resolutions = &resolutions;
            move || {
                resolutions.fetch_add(1, Ordering::SeqCst);
                to
            }
        };
        let shared = Allocator {
            malloc: 0x10_usize as *mut c_void,
            realloc: 0x20_usize as *mut c_void,
            free: 0x30_usize as *mut c_void,
        };
        let first = routing.get(decide(shared));
        assert!(first.is_shared());
        // These latter attempts must never run: the decision is already final.
        assert!(routing.get(decide(Allocator::LOCAL)).is_shared());
        assert!(routing.get(decide(Allocator::LOCAL)).is_shared());
        assert_eq!(
            resolutions.load(Ordering::SeqCst),
            1,
            "resolution must run at most once"
        );
    }

    /// Under concurrent first use, exactly one thread resolves the triple and every thread sees
    /// the same decision — there is no window in which one caller allocates locally while
    /// another allocates through the shared table.
    #[test]
    fn concurrent_first_use_resolves_once() {
        let routing = AllocatorRouting::new();
        let resolutions = AtomicUsize::new(0);
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for _ in 0..8 {
                handles.push(s.spawn(|| {
                    let got = routing.get(|| {
                        resolutions.fetch_add(1, Ordering::SeqCst);
                        Allocator {
                            malloc: 0x10_usize as *mut c_void,
                            realloc: 0x20_usize as *mut c_void,
                            free: 0x30_usize as *mut c_void,
                        }
                    });
                    assert!(got.is_shared());
                }));
            }
            for handle in handles {
                assert!(handle.join().is_ok(), "a resolver thread must not panic");
            }
        });
        assert_eq!(
            resolutions.load(Ordering::SeqCst),
            1,
            "contended first use must resolve exactly once"
        );
    }

    /// Structural guard: the allocator seam must not read the layout witness. If it ever did, a
    /// late layout rejection could move a live block onto a table that never allocated it — the
    /// defect this seam exists to prevent. This inspects the production source at compile time,
    /// so it fails if any of the gate names reappear between the seam markers.
    #[test]
    fn allocator_seam_does_not_read_layout_state() {
        const SRC: &str = include_str!("dso_shared.rs");
        let begin = SRC.find("[allocator-seam-begin]");
        assert!(begin.is_some(), "seam begin marker");
        let begin = begin.unwrap_or(0);
        let end = SRC.find("[allocator-seam-end]");
        assert!(end.is_some(), "seam end marker");
        let end = end.unwrap_or(0);
        assert!(begin < end, "the seam markers are ordered");
        let seam = &SRC[begin..end];
        assert!(
            !seam.contains("BRIDGE_LAYOUT"),
            "the allocator seam must not read the layout witness"
        );
        assert!(
            !seam.contains("bridge_poisoned"),
            "the allocator seam must not consult poisoning"
        );
        assert!(
            !seam.contains("verify_foreign_layout"),
            "the allocator seam must not re-check layout"
        );
    }
}
