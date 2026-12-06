//! Phase 4 — BIO, the I/O abstraction.
//!
//! `BIO` is OpenSSL's universal I/O object: every read, write, buffer, filter,
//! socket, file and memory buffer in the library is one. It is deliberately built
//! before the object database's consumers, the key parsers and the protocol
//! state machines, because all of them are *expressed* in BIOs.
//!
//! ## What this module is, and what it is not
//!
//! This is the core object model and the dispatch layer: the [`Bio`] structure,
//! the method table ([`BioMethod`]), reference counting, chain management,
//! callbacks, flags, retry state, `ex_data`, and the read/write/ctrl entry points
//! that route through a method. The concrete methods live in the sibling modules
//! (`bss_mem`, `bss_file`, `bf_buff`, …).
//!
//! ## Opacity
//!
//! `BIO` and `BIO_METHOD` are opaque in the installed headers — `bio.h` carries
//! only `typedef struct bio_st BIO;` and `typedef struct bio_method_st
//! BIO_METHOD;`. Their layout is therefore *not* ABI, and this module takes
//! advantage of that: the reference count is a real atomic, the slots are
//! ordinary Rust fields, and the chain is raw pointers because the C API hands
//! them out. What *is* ABI is every function's signature, every constant, and
//! every observable behaviour, and those are reproduced exactly.
//!
//! ## Why the behaviours are measured
//!
//! BIO has an unusually large amount of "what happens if this call is made now?"
//! contract: `BIO_read` on an empty memory BIO, `BIO_write` to a full pair,
//! `BIO_ctrl` on a method with no ctrl, `BIO_free` invoking the free callback,
//! `BIO_push`/`BIO_pop` rewiring `next`/`prev`, `BIO_copy_next_retry`, and the
//! `num_read`/`num_write` counters. None of that is derivable from the header, so
//! `courts/phase4/rt_bio*_probe.c` measure it differentially and the
//! `RT-BIO*` courts compare the two executions. Where the authority *faults*
//! (`BIO_free(BIO_new(BIO_s_core()))`) the probe records a
//! `NOT_MEASURED_AUTHORITY_FAULTS` marker and the safer behaviour is recorded in
//! `docs/SECURITY_DIVERGENCE_POLICY.md` rather than reproduced.
//!
//! ## No panic may cross the boundary
//!
//! Every exported function wraps its body in [`guard_ffi`], so a defect returns
//! the documented failure value instead of unwinding into C
//! (`docs/UNSAFE.md` §3). The `// SAFETY:` comments on each `unsafe` block state
//! the invariant the caller must hold; they are not decoration
//! (`docs/UNSAFE.md` §4).

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use crate::ffi::guard_ffi;
use crate::runtime::ex_data::{
    CRYPTO_free_ex_data, CRYPTO_get_ex_data, CRYPTO_new_ex_data, CRYPTO_set_ex_data, CryptoExData,
    CRYPTO_EX_INDEX_BIO,
};
use crate::runtime::mem::{CRYPTO_free, CRYPTO_zalloc};

// `Bio`, its vtable (`BioMethod`) and the vtable's callback/entry types are defined in
// `evp_leaf` so the exported ABI can name `BIO *`; this module keeps their `impl` blocks.
pub use crate::evp_leaf::{
    Bio, BioCallbackCtrlFn, BioCallbackExFn, BioCallbackFn, BioCreateFn, BioCtrlFn, BioDestroyFn,
    BioGetsFn, BioInfoCb, BioMethod, BioMsg, BioPutsFn, BioReadExFn, BioReadFn, BioRecvmmsgFn,
    BioSendmmsgFn, BioWriteExFn, BioWriteFn,
};

pub mod addr;
pub mod addr_info;
pub mod bf_buff;
pub mod bf_lbuf;
pub mod bf_nbio;
pub mod bf_null;
pub mod bf_prefix;
pub mod bf_readbuff;
pub mod bio_cb;
pub mod bio_sock2;
pub mod bss_acpt;
pub mod bss_bio;
pub mod bss_conn;
pub mod bss_dgram;
pub mod bss_dgram_pair;
pub mod bss_fd;
pub mod bss_file;
pub mod bss_log;
pub mod bss_mem;
pub mod bss_null;
pub mod bss_sock;
pub mod comp;
pub mod core_bio;
pub mod dump;
pub mod iolib;
pub mod legacy_host;
pub mod method;
pub(crate) use crate::bio_owned_leaf as owned;

pub mod print;
pub mod print_engine;
pub mod retry;
pub(crate) use crate::bio_sys_leaf as sys;
/// Executable zero-state sweep for the shared `CtxDestroy` impls (test-only).
#[cfg(test)]
pub(crate) mod zero_state;

// ---------------------------------------------------------------------------
// Constants, from the installed `bio.h`
// ---------------------------------------------------------------------------

pub use crate::bio_leaf::*;
// ---------------------------------------------------------------------------
// The public opaque types
// ---------------------------------------------------------------------------

/// The C `BIO_MMSG_CB_ARGS` structure (`bio.h`).
#[repr(C)]
pub struct BioMmsgCbArgs {
    /// Array of messages.
    pub msg: *mut BioMsg,
    /// Stride between messages.
    pub stride: usize,
    /// Number of messages.
    pub num_msg: usize,
    /// Operation flags.
    pub flags: u64,
    /// Out-parameter: messages processed.
    pub msgs_processed: *mut usize,
}

// `BioPollValue` and `BioPollDescriptor` are defined in the shared `evp_leaf` so
// the exported `BIO_get_rpoll_descriptor`/`BIO_get_wpoll_descriptor` declarations
// in `crypto_abi` can name them; the layout is unchanged.
pub use crate::evp_leaf::{BioPollDescriptor, BioPollValue};

impl BioMethod {
    /// An all-zero method table with the given type and name.
    pub const fn new(type_: c_int, name: *const c_char) -> Self {
        Self {
            type_,
            name,
            bwrite: None,
            bwrite_old: None,
            bread: None,
            bread_old: None,
            bputs: None,
            bgets: None,
            ctrl: None,
            create: None,
            destroy: None,
            callback_ctrl: None,
            sendmmsg: None,
            recvmmsg: None,
        }
    }
}

impl Bio {
    /// The method table, or `None` when the BIO has no method.
    ///
    /// # Safety
    /// `self.method`, when non-NULL, points at a live [`BioMethod`].
    #[inline]
    pub unsafe fn method(&self) -> Option<&'static BioMethod> {
        // SAFETY: the caller guarantees `method` is either NULL or a live table,
        // and built-in tables are `'static`.
        unsafe { self.method.as_ref() }
    }
}

// ---------------------------------------------------------------------------
// Creation and destruction
// ---------------------------------------------------------------------------

/// `__FILE__` for the BIO block's `CRYPTO_*` calls, matching the authority's
/// `crypto/bio/bio_lib.c` coordinate (the path the pinned 3.6.4 build records).
const BIO_LIB_FILE: &core::ffi::CStr = c"../../src/openssl-3.6.4/crypto/bio/bio_lib.c";
/// `OPENSSL_zalloc(sizeof(*bio))` — `bio_lib.c:83`.
const BIO_LIB_ALLOC_LINE: c_int = 83;
/// The `err:` label's `OPENSSL_free(bio)` — `bio_lib.c:110`.
const BIO_LIB_ERR_FREE_LINE: c_int = 110;
/// `BIO_free`'s `OPENSSL_free(a)` — `bio_lib.c:147`.
const BIO_LIB_FREE_LINE: c_int = 147;

/// `BIO *BIO_new_ex(OSSL_LIB_CTX *libctx, const BIO_METHOD *method)`
///
/// Allocates a BIO, installs `method`, sets the reference count to 1 and
/// `shutdown` to 1, initialises `ex_data`, records `libctx`, and calls the
/// method's `create`. `libctx` is the context the BIO belongs to, which a core BIO
/// reads to find its dispatch table; a NULL value means the default context.
///
/// # Safety
/// `method` must be NULL or point at a live [`BioMethod`] whose function
/// pointers remain callable for as long as any BIO created from it exists. A
/// table built by `BIO_meth_new` must therefore not be `BIO_meth_free`d while a
/// BIO references it; the built-in tables are `'static`. `libctx` must be NULL or
/// a live library context.
#[no_mangle]
pub unsafe extern "C" fn BIO_new_ex(libctx: *mut c_void, method: *const BioMethod) -> *mut Bio {
    guard_ffi(ptr::null_mut(), || {
        if method.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: `CRYPTO_zalloc` answers NULL or a fresh, zeroed, writable
        // block of exactly `size_of::<Bio>()` bytes; the `file` coordinate is a
        // static C string valid for the call. The authority allocates the BIO
        // itself with `OPENSSL_zalloc`, so the block must come from the
        // `CRYPTO_*` seam rather than the Rust global allocator: a caller that
        // installed `CRYPTO_set_mem_functions` observes this allocation, its
        // size and its release at the authority's own coordinates. `Bio` is
        // opaque, so the layout is ours, but the seam is not. `size_of::<Bio>()`
        // is the same 128 bytes as the authority's `sizeof(*bio)` on the
        // supported 64-bit target.
        let bio = unsafe {
            CRYPTO_zalloc(
                core::mem::size_of::<Bio>(),
                BIO_LIB_FILE.as_ptr(),
                BIO_LIB_ALLOC_LINE,
            )
        }
        .cast::<Bio>();
        if bio.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: `bio` is a fresh, zeroed block of exactly `size_of::<Bio>()`
        // bytes from the crate's allocator seam. `ptr::write` initialises the
        // whole value before any reference to it is formed. `Bio` has no Rust
        // destructor (its teardown is the method `destroy` + `ex_data` path in
        // `BIO_free`), so every exit below releases the block with `CRYPTO_free`.
        unsafe {
            ptr::write(
                bio,
                Bio {
                    method,
                    libctx,
                    callback_ex: None,
                    callback: None,
                    cb_arg: ptr::null_mut(),
                    init: 0,
                    shutdown: 1,
                    flags: 0,
                    retry_reason: 0,
                    num: 0,
                    ptr: ptr::null_mut(),
                    next_bio: ptr::null_mut(),
                    prev_bio: ptr::null_mut(),
                    references: AtomicI32::new(1),
                    num_read: 0,
                    num_write: 0,
                    ex_data: CryptoExData {
                        ctx: ptr::null_mut(),
                        sk: ptr::null_mut(),
                    },
                },
            );
        }
        // SAFETY: `bio` is a live object; `CRYPTO_new_ex_data` only stores through
        // the `ex_data` pointer it is given and may invoke registered callbacks.
        let ex_ok = unsafe {
            CRYPTO_new_ex_data(
                CRYPTO_EX_INDEX_BIO,
                bio.cast::<c_void>(),
                core::ptr::addr_of_mut!((*bio).ex_data),
            )
        };
        if ex_ok == 0 {
            // The authority's `err` label frees the block without an `ex_data`
            // teardown on this path.
            // SAFETY: `bio` is this call's own block and no reference to it is
            // retained; `CRYPTO_free` is its single release.
            unsafe { CRYPTO_free(bio.cast(), BIO_LIB_FILE.as_ptr(), BIO_LIB_ERR_FREE_LINE) };
            return ptr::null_mut();
        }
        // SAFETY: the method pointer is live, so `create` (if any) is callable
        // with a BIO that is fully initialised.
        let created = match unsafe { method.as_ref() } {
            Some(m) => match m.create {
                // SAFETY: `bio` is a live, initialised BIO; the method contract
                // is that `create` may read and write it but not free it.
                Some(create) => unsafe { create(bio) },
                // A method with no `create` is initialised by the core; the
                // authority sets `init = 1` here, which is what makes
                // `BIO_read` on such a BIO skip the `BIO_R_UNINITIALIZED` path.
                None => {
                    // SAFETY: `bio` is live and uniquely owned by this call.
                    unsafe { (*bio).init = 1 };
                    1
                }
            },
            None => 0,
        };
        if created == 0 {
            // The authority reports a `create` failure as an initialisation
            // failure before tearing the partial object down.
            // SAFETY: the site is a compile-time constant.
            unsafe { crate::runtime::err::raise_site(&crate::runtime::err::err_sites::BIO_LIB_99) };
            // SAFETY: `bio` was initialised by `CRYPTO_new_ex_data` above and is
            // about to be released, so its slots must be torn down. Partial
            // method state belongs to the method's own `create` failure path;
            // the core never runs `destroy` on it (the authority does not
            // either).
            unsafe {
                CRYPTO_free_ex_data(
                    CRYPTO_EX_INDEX_BIO,
                    bio.cast::<c_void>(),
                    core::ptr::addr_of_mut!((*bio).ex_data),
                );
            }
            // SAFETY: `bio` is this call's own block and no reference to it is
            // retained; `CRYPTO_free` is its single release.
            unsafe { CRYPTO_free(bio.cast(), BIO_LIB_FILE.as_ptr(), BIO_LIB_ERR_FREE_LINE) };
            return ptr::null_mut();
        }
        bio
    })
}

/// `BIO *BIO_new(const BIO_METHOD *type)`
///
/// `BIO_new` is `BIO_new_ex(NULL, type)`.
///
/// # Safety
/// `method` must be NULL or point at a live [`BioMethod`] whose function
/// pointers remain callable for as long as the returned BIO exists; the table's
/// `create` is invoked on the fresh object during this call.
#[no_mangle]
pub unsafe extern "C" fn BIO_new(method: *const BioMethod) -> *mut Bio {
    guard_ffi(ptr::null_mut(), || {
        // SAFETY: forwarded; `BIO_new_ex` checks `method` for NULL.
        unsafe { BIO_new_ex(ptr::null_mut(), method) }
    })
}

/// `int BIO_up_ref(BIO *a)`
///
/// Increments the reference count. Returns 1 on success and 0 for a NULL BIO,
/// which is the authority's behaviour (it does not raise).
///
/// # Safety
/// `bio` must be NULL or point at a live, initialised BIO for which the caller
/// holds an outstanding reference. On success the caller gains one more
/// reference, which must later be released with `BIO_free`.
#[no_mangle]
pub unsafe extern "C" fn BIO_up_ref(bio: *mut Bio) -> c_int {
    guard_ffi(0, || {
        if bio.is_null() {
            return 0;
        }
        // SAFETY: `bio` is non-NULL and live; `references` is an atomic owned by
        // this object. This call acts for the caller's outstanding reference and acquires
        // exactly one new reference for the caller.
        unsafe { crate::runtime::refcount::up_ref(&(*bio).references) }
    })
}

/// `int BIO_free(BIO *a)`
///
/// Drops one reference. When it reaches zero the free callback (if any) runs,
/// `ex_data` is torn down, the method's `destroy` runs, and the object is
/// released. A failing (`<= 0`) free callback suppresses destruction and returns
/// 0, which is the authority's contract for using the callback as a veto.
///
/// The reference is consumed **before** the callback runs: the last release moves
/// the count to the destroying sentinel, and the authority likewise decrements
/// before invoking `BIO_CB_FREE` (`bio_lib.c:126-138`). A veto therefore does not
/// leave ownership unchanged. The count is already retired, so a retry observes
/// `Retired`, returns 1 without running the teardown, and does not restore the
/// caller's reference; the block is leaked by the veto in both implementations.
///
/// # Safety
/// `bio` must be NULL or a live BIO for which the caller owns exactly one
/// reference to release. This call consumes that reference even when a free-callback
/// veto makes it answer 0; after a veto the object cannot be released by retrying.
/// When the count reaches zero the method's `destroy` and the `ex_data` teardown
/// run and the object is freed, so `bio` must not be used again.
///
/// The BIO's method table must stay valid until the last reference is released:
/// `destroy` is dispatched through it. A method table released before its BIOs
/// is caller UB that this function cannot detect.
#[no_mangle]
pub unsafe extern "C" fn BIO_free(bio: *mut Bio) -> c_int {
    guard_ffi(0, || {
        if bio.is_null() {
            return 0;
        }
        // The shared gate claims the last reference with the destroying sentinel. The
        // method's `destroy`, the BIO free callback and `CRYPTO_free_ex_data` can all
        // re-enter `BIO_free`; the sentinel makes that a defined no-op instead of a second
        // teardown of the same block.
        //
        // No `&mut Bio` is held across those calls: both callbacks are
        // application-controlled reentrancy edges, and a re-entrant access through
        // the same raw pointer would invalidate a long-lived exclusive borrow
        // (AGENTS.md §21.3). Each field is re-read through `bio` instead.
        // SAFETY: `bio` is live and this frame owns the caller's one reference, which it
        // releases here; on `Last` it is the unique destructor runner and must not use the
        // object after the teardown below.
        match unsafe { crate::runtime::refcount::down_ref(&(*bio).references) } {
            crate::runtime::refcount::DownRef::Last => {}
            crate::runtime::refcount::DownRef::Remaining => return 1,
            // A zero/negative/destroying count: the authority's `fetch_sub` arm also answers
            // 1 without releasing anything.
            crate::runtime::refcount::DownRef::Retired => return 1,
        }
        // SAFETY: `bio` is live; the callback slots are read through the raw
        // pointer, before the callback can re-enter.
        if unsafe { (*bio).callback_ex.is_some() || (*bio).callback.is_some() } {
            // SAFETY: the callback was installed by the caller for this BIO class
            // and is invoked with the documented argument shape.
            let ret = unsafe {
                iolib::bio_call_callback(bio, BIO_CB_FREE, ptr::null(), 0, 0, 0, 1, ptr::null_mut())
            };
            if ret <= 0 {
                return 0;
            }
        }
        // SAFETY: `method` is either NULL or a live table; `destroy` is called on
        // a still-allocated BIO, per the method contract. The authority destroys
        // the method data *before* tearing down `ex_data`.
        if let Some(m) = unsafe { (*bio).method.as_ref() } {
            if let Some(destroy) = m.destroy {
                // SAFETY: as above; the method may clear `ptr` but must not free
                // the BIO itself.
                unsafe { destroy(bio) };
            }
        }
        // SAFETY: the object is being destroyed exactly once, so tearing down its
        // ex_data is correct and occurs before the memory is released.
        unsafe {
            CRYPTO_free_ex_data(
                CRYPTO_EX_INDEX_BIO,
                bio.cast::<c_void>(),
                core::ptr::addr_of_mut!((*bio).ex_data),
            );
        }
        // SAFETY: the reference count reached zero, so the caller's pointer is
        // the only one. The block came from `CRYPTO_zalloc` in `BIO_new_ex`
        // (`Bio` has no Rust destructor), so its single release is `CRYPTO_free`
        // at the authority's `bio_lib.c:147` coordinate.
        unsafe { CRYPTO_free(bio.cast(), BIO_LIB_FILE.as_ptr(), BIO_LIB_FREE_LINE) };
        1
    })
}

/// `void BIO_vfree(BIO *a)`
///
/// # Safety
/// As for [`BIO_free`]: `bio` must be NULL or a live BIO with one caller-owned
/// reference, and must not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn BIO_vfree(bio: *mut Bio) {
    guard_ffi((), || {
        // SAFETY: forwarded; `BIO_free` accepts NULL.
        let _ = unsafe { BIO_free(bio) };
    })
}

/// `void BIO_free_all(BIO *a)`
///
/// Walks the chain, releasing one reference on each element. If an element's
/// reference count is above one the walk **stops**: the authority treats a shared
/// BIO as evidence that the rest of the chain belongs to someone else, which is
/// why this is not simply "BIO_free each".
///
/// # Safety
/// `bio` must be NULL or the head of a live BIO chain on which the caller owns a
/// reference per element it expects to free. Every non-NULL `next_bio` link the
/// walk follows must be a live BIO: the walk reads the link before it can test
/// anything, so a dangling (non-NULL) link is caller UB, not something this
/// function can detect. NULL ends the walk. An element whose count is above one
/// is shared, so the walk releases that element and stops without touching the
/// remainder.
///
/// The free callback and `destroy` of an element must not release or unlink the
/// remaining chain: the walk re-reads each link only after the previous element
/// has been released, so a callback that frees the tail turns the next iteration
/// into a use-after-free.
#[no_mangle]
pub unsafe extern "C" fn BIO_free_all(bio: *mut Bio) {
    guard_ffi((), || {
        let mut current = bio;
        while !current.is_null() {
            // SAFETY: `current` is a live BIO in the chain.
            let refs = unsafe { &*current }.references.load(Ordering::Acquire);
            // SAFETY: `current` is non-NULL and live.
            let next = unsafe { (*current).next_bio };
            // SAFETY: the reference count is at least one, so this releases it
            // when it is the last one.
            let _ = unsafe { BIO_free(current) };
            if refs > 1 {
                break;
            }
            current = next;
        }
    })
}

// ---------------------------------------------------------------------------
// Accessors: data, init, shutdown, flags, retry
// ---------------------------------------------------------------------------

/// `void BIO_set_data(BIO *a, void *ptr)`
///
/// # Safety
/// `bio` must be NULL or a live BIO. `val` is stored verbatim as the method's
/// private data; its ownership and lifetime are the method's contract and are
/// not checked here.
#[no_mangle]
pub unsafe extern "C" fn BIO_set_data(bio: *mut Bio, val: *mut c_void) {
    guard_ffi((), || {
        // SAFETY: `bio` is NULL or a live BIO; the exclusive borrow lasts only for
        // the store below.
        if let Some(b) = unsafe { bio.as_mut() } {
            b.ptr = val;
        }
    })
}

/// `void *BIO_get_data(BIO *a)`
///
/// # Safety
/// `bio` must be NULL or a live BIO. The returned pointer is the stored method
/// data and carries no lifetime guarantee from this call.
#[no_mangle]
pub unsafe extern "C" fn BIO_get_data(bio: *mut Bio) -> *mut c_void {
    // SAFETY: `bio` is NULL or a live BIO; the shared borrow is confined to this
    // expression.
    guard_ffi(ptr::null_mut(), || match unsafe { bio.as_ref() } {
        Some(b) => b.ptr,
        None => ptr::null_mut(),
    })
}

/// `void BIO_set_init(BIO *a, int init)`
///
/// # Safety
/// `bio` must be NULL or a live BIO.
#[no_mangle]
pub unsafe extern "C" fn BIO_set_init(bio: *mut Bio, init: c_int) {
    guard_ffi((), || {
        // SAFETY: `bio` is NULL or a live BIO; the exclusive borrow lasts only for
        // the store below.
        if let Some(b) = unsafe { bio.as_mut() } {
            b.init = init;
        }
    })
}

/// `int BIO_get_init(BIO *a)`
///
/// # Safety
/// `bio` must be NULL or a live BIO.
#[no_mangle]
pub unsafe extern "C" fn BIO_get_init(bio: *mut Bio) -> c_int {
    // SAFETY: `bio` is NULL or a live BIO; the shared borrow is confined to this
    // expression.
    guard_ffi(0, || match unsafe { bio.as_ref() } {
        Some(b) => b.init,
        None => 0,
    })
}

/// `void BIO_set_shutdown(BIO *a, int shut)`
///
/// # Safety
/// `bio` must be NULL or a live BIO.
#[no_mangle]
pub unsafe extern "C" fn BIO_set_shutdown(bio: *mut Bio, shut: c_int) {
    guard_ffi((), || {
        // SAFETY: `bio` is NULL or a live BIO; the exclusive borrow lasts only for
        // the store below.
        if let Some(b) = unsafe { bio.as_mut() } {
            b.shutdown = shut;
        }
    })
}

/// `int BIO_get_shutdown(BIO *a)`
///
/// # Safety
/// `bio` must be NULL or a live BIO.
#[no_mangle]
pub unsafe extern "C" fn BIO_get_shutdown(bio: *mut Bio) -> c_int {
    // SAFETY: `bio` is NULL or a live BIO; the shared borrow is confined to this
    // expression.
    guard_ffi(0, || match unsafe { bio.as_ref() } {
        Some(b) => b.shutdown,
        None => 0,
    })
}

/// `void BIO_set_flags(BIO *b, int flags)`
///
/// # Safety
/// `bio` must be NULL or a live BIO.
#[no_mangle]
pub unsafe extern "C" fn BIO_set_flags(bio: *mut Bio, flags: c_int) {
    guard_ffi((), || {
        // SAFETY: `bio` is NULL or a live BIO; the exclusive borrow lasts only for
        // the read-modify-write below.
        if let Some(b) = unsafe { bio.as_mut() } {
            b.flags |= flags;
        }
    })
}

/// `int BIO_test_flags(const BIO *b, int flags)`
///
/// # Safety
/// `bio` must be NULL or a live BIO.
#[no_mangle]
pub unsafe extern "C" fn BIO_test_flags(bio: *const Bio, flags: c_int) -> c_int {
    // SAFETY: `bio` is NULL or a live BIO; the shared borrow is confined to this
    // expression.
    guard_ffi(0, || match unsafe { bio.as_ref() } {
        Some(b) => b.flags & flags,
        None => 0,
    })
}

/// `void BIO_clear_flags(BIO *b, int flags)`
///
/// # Safety
/// `bio` must be NULL or a live BIO.
#[no_mangle]
pub unsafe extern "C" fn BIO_clear_flags(bio: *mut Bio, flags: c_int) {
    guard_ffi((), || {
        // SAFETY: `bio` is NULL or a live BIO; the exclusive borrow lasts only for
        // the read-modify-write below.
        if let Some(b) = unsafe { bio.as_mut() } {
            b.flags &= !flags;
        }
    })
}

/// `int BIO_get_retry_reason(BIO *bio)`
///
/// # Safety
/// `bio` must be NULL or a live BIO.
#[no_mangle]
pub unsafe extern "C" fn BIO_get_retry_reason(bio: *mut Bio) -> c_int {
    // SAFETY: `bio` is NULL or a live BIO; the shared borrow is confined to this
    // expression.
    guard_ffi(0, || match unsafe { bio.as_ref() } {
        Some(b) => b.retry_reason,
        None => 0,
    })
}

/// `void BIO_set_retry_reason(BIO *bio, int reason)`
///
/// # Safety
/// `bio` must be NULL or a live BIO.
#[no_mangle]
pub unsafe extern "C" fn BIO_set_retry_reason(bio: *mut Bio, reason: c_int) {
    guard_ffi((), || {
        // SAFETY: `bio` is NULL or a live BIO; the exclusive borrow lasts only for
        // the store below.
        if let Some(b) = unsafe { bio.as_mut() } {
            b.retry_reason = reason;
        }
    })
}

/// `BIO *BIO_get_retry_BIO(BIO *bio, int *reason)`
///
/// Walks while each BIO reports `BIO_should_retry`, and returns the **last** one
/// that did, reporting its retry reason. `last` starts as `bio`, so a chain whose
/// head does not want a retry returns the head rather than NULL.
///
/// # Safety
/// `bio` must be NULL or the head of a live BIO chain; `reason` must be NULL or
/// point at a writable `int`.
#[no_mangle]
pub unsafe extern "C" fn BIO_get_retry_BIO(bio: *mut Bio, reason: *mut c_int) -> *mut Bio {
    guard_ffi(ptr::null_mut(), || {
        let mut b = bio;
        let mut last = bio;
        loop {
            if b.is_null() {
                break;
            }
            // SAFETY: `b` is a live BIO in the chain.
            let should_retry = unsafe { (*b).flags } & BIO_FLAGS_SHOULD_RETRY != 0;
            if !should_retry {
                break;
            }
            last = b;
            // SAFETY: `b` is live.
            b = unsafe { (*b).next_bio };
            if b.is_null() {
                break;
            }
        }
        if !reason.is_null() {
            // SAFETY: `reason` is non-NULL (checked above) and writable per the C
            // prototype, so both stores below are in bounds.
            if !last.is_null() {
                // SAFETY: `last` is non-NULL here, so it points at a live BIO in
                // the chain and its `retry_reason` may be read.
                unsafe { *reason = (*last).retry_reason };
            } else {
                // SAFETY: `reason` is still the checked non-NULL out-parameter.
                unsafe { *reason = 0 };
            }
        }
        last
    })
}

/// `void BIO_copy_next_retry(BIO *b)`
///
/// Copies the retry flags and reason from the next BIO in the chain, which is
/// how a filter propagates a source/sink's retry state upward. `b` must have a
/// next BIO; the authority dereferences it unconditionally, so a NULL `next_bio`
/// is a caller defect. This implementation returns without raising rather than
/// faulting, which is recorded as a safety divergence.
///
/// # Safety
/// `bio` must be NULL or a live BIO. When it has a `next_bio`, that link must
/// point at another live BIO in the same chain.
#[no_mangle]
pub unsafe extern "C" fn BIO_copy_next_retry(bio: *mut Bio) {
    guard_ffi((), || {
        // SAFETY: `bio` is NULL or a live BIO; the exclusive borrow is confined to
        // this closure.
        let Some(b) = (unsafe { bio.as_mut() }) else {
            return;
        };
        if b.next_bio.is_null() {
            return;
        }
        // SAFETY: `next_bio` is non-NULL and live.
        let next = unsafe { &*b.next_bio };
        b.flags |= next.flags & (BIO_FLAGS_RWS | BIO_FLAGS_SHOULD_RETRY);
        b.retry_reason = next.retry_reason;
    })
}

// ---------------------------------------------------------------------------
// Chain management
// ---------------------------------------------------------------------------

/// `BIO *BIO_push(BIO *b, BIO *append)`
///
/// Appends `append` after `b` and returns the head of the resulting chain.
/// A NULL `b` makes `append` the head.
///
/// # Safety
/// `bio` and `append` must each be NULL or a live BIO, or the head of a live
/// chain (for `append`, ownership of that chain is transferred into the
/// result). The links must stay acyclic and `append` must not already be part of
/// `bio`'s chain.
#[no_mangle]
pub unsafe extern "C" fn BIO_push(bio: *mut Bio, append: *mut Bio) -> *mut Bio {
    guard_ffi(ptr::null_mut(), || {
        if bio.is_null() {
            return append;
        }
        // SAFETY: `bio` is non-NULL; walk to the tail of its chain.
        let mut tail = bio;
        // SAFETY: `tail` starts as the non-NULL `bio` and only advances to a
        // `next_bio` link the condition proved non-NULL, so every read of
        // `(*tail).next_bio` is of a live BIO in the chain.
        while !unsafe { (*tail).next_bio }.is_null() {
            // SAFETY: `tail` is a live BIO whose `next_bio` is non-NULL, so it
            // points at the next live element of the chain.
            tail = unsafe { (*tail).next_bio };
        }
        if !append.is_null() {
            // SAFETY: `tail` and `append` are both live, distinct objects.
            unsafe {
                (*tail).next_bio = append;
                (*append).prev_bio = tail;
            }
        }
        // The head is told the chain grew, with the old tail as the argument;
        // filters use this to acquire state before the first transfer.
        // SAFETY: `bio` is non-NULL and live.
        unsafe { BIO_ctrl(bio, BIO_CTRL_PUSH, 0, tail.cast()) };
        bio
    })
}

/// `BIO *BIO_pop(BIO *b)`
///
/// Removes `b` from its chain and returns the element that followed it. `b` is
/// told it is being removed, both directions of the link are repaired, and `b`'s
/// own links are cleared — including when it was the tail, in which case the
/// return value is NULL but the control still runs.
///
/// # Safety
/// `bio` must be NULL or a live BIO in a chain whose `next_bio`/`prev_bio` links,
/// when non-NULL, each point at a live BIO.
#[no_mangle]
pub unsafe extern "C" fn BIO_pop(bio: *mut Bio) -> *mut Bio {
    guard_ffi(ptr::null_mut(), || {
        // SAFETY: `bio` is NULL or a live BIO; the exclusive borrow is confined to
        // this closure.
        let Some(b) = (unsafe { bio.as_mut() }) else {
            return ptr::null_mut();
        };
        let ret = b.next_bio;
        // SAFETY: `bio` is live; the control may inspect its neighbours.
        unsafe { BIO_ctrl(bio, BIO_CTRL_POP, 0, bio.cast()) };
        if !b.prev_bio.is_null() {
            // SAFETY: `prev_bio` is a live BIO in the same chain.
            unsafe { (*b.prev_bio).next_bio = b.next_bio };
        }
        if !b.next_bio.is_null() {
            // SAFETY: `next_bio` is a live BIO in the same chain.
            unsafe { (*b.next_bio).prev_bio = b.prev_bio };
        }
        b.next_bio = ptr::null_mut();
        b.prev_bio = ptr::null_mut();
        ret
    })
}

/// `BIO *BIO_next(BIO *b)`
///
/// # Safety
/// `bio` must be NULL or a live BIO. The returned pointer is its `next_bio`
/// link and is NULL when the BIO is the tail of its chain.
#[no_mangle]
pub unsafe extern "C" fn BIO_next(bio: *mut Bio) -> *mut Bio {
    // SAFETY: `bio` is NULL or a live BIO; the shared borrow is confined to this
    // expression.
    guard_ffi(ptr::null_mut(), || match unsafe { bio.as_ref() } {
        Some(b) => b.next_bio,
        None => ptr::null_mut(),
    })
}

/// `void BIO_set_next(BIO *b, BIO *next)`
///
/// Replaces only the forward link, leaving `next`'s backward link alone. That is
/// the authority's behaviour and is why this is not `BIO_push`.
///
/// # Safety
/// `bio` and `next` must each be NULL or a live BIO, and the caller must ensure
/// the resulting chain remains acyclic and that `next` is not already linked
/// elsewhere.
#[no_mangle]
pub unsafe extern "C" fn BIO_set_next(bio: *mut Bio, next: *mut Bio) {
    guard_ffi((), || {
        // SAFETY: `bio` is NULL or a live BIO; the exclusive borrow lasts only for
        // the store below.
        if let Some(b) = unsafe { bio.as_mut() } {
            b.next_bio = next;
        }
    })
}

/// `BIO *BIO_find_type(BIO *b, int bio_type)`
///
/// `mask` is `bio_type & 0xFF`. When the mask is zero the search matches on any
/// shared class bit (`method_type & bio_type`); otherwise it requires an exact
/// equality of the whole type word. A NULL BIO raises
/// `ERR_R_PASSED_NULL_PARAMETER` rather than returning quietly.
///
/// # Safety
/// `bio` must be NULL or the head of a live BIO chain; every `next_bio` link
/// followed must point at a live BIO.
#[no_mangle]
pub unsafe extern "C" fn BIO_find_type(bio: *mut Bio, bio_type: c_int) -> *mut Bio {
    guard_ffi(ptr::null_mut(), || {
        if bio.is_null() {
            // SAFETY: the site is a compile-time constant.
            unsafe {
                crate::runtime::err::raise_site(&crate::runtime::err::err_sites::BIO_LIB_813)
            };
            return ptr::null_mut();
        }
        let mask = bio_type & BIO_TYPE_MASK;
        let mut current = bio;
        while !current.is_null() {
            // SAFETY: `current` is a live BIO in the chain.
            let b = unsafe { &*current };
            // SAFETY: `b.method` is NULL or a live table.
            if let Some(m) = unsafe { b.method.as_ref() } {
                let mt = m.type_;
                if mask == 0 {
                    if mt & bio_type != 0 {
                        return current;
                    }
                } else if mt == bio_type {
                    return current;
                }
            }
            current = b.next_bio;
        }
        ptr::null_mut()
    })
}

/// `BIO *BIO_dup_chain(BIO *in)`
///
/// Deep-copies a chain. Each element is created from the same method, then the
/// directly-observable fields (`callback`, `callback_ex`, `cb_arg`, `init`,
/// `shutdown`, `flags`, `num`) are copied, the source is asked to duplicate its
/// own state through `BIO_CTRL_DUP` with the *new* object as the argument, and
/// finally `ex_data` is duplicated through the `CRYPTO_EX_INDEX_BIO` dup
/// callbacks. Any failure releases the partial copy and returns NULL.
///
/// # Safety
/// `bio` must be NULL or the head of a live BIO chain whose elements each carry a
/// valid `method`; the `next` links followed must point at live BIOs.
#[no_mangle]
pub unsafe extern "C" fn BIO_dup_chain(bio: *mut Bio) -> *mut Bio {
    guard_ffi(ptr::null_mut(), || {
        let mut head: *mut Bio = ptr::null_mut();
        let mut eoc: *mut Bio = ptr::null_mut();
        let mut current = bio;
        while !current.is_null() {
            // SAFETY: `current` is a live BIO in the source chain.
            let src = unsafe { &*current };
            // SAFETY: `BIO_new` allocates a fresh object and calls `create`.
            let new_bio = unsafe { BIO_new(src.method) };
            if new_bio.is_null() {
                if !head.is_null() {
                    // SAFETY: `head` heads the partial copy.
                    unsafe { BIO_free_all(head) };
                }
                return ptr::null_mut();
            }
            // SAFETY: `new_bio` is a fresh, live BIO whose fields are writable.
            let dst = unsafe { &mut *new_bio };
            dst.callback = src.callback;
            dst.callback_ex = src.callback_ex;
            dst.cb_arg = src.cb_arg;
            dst.init = src.init;
            dst.shutdown = src.shutdown;
            dst.flags = src.flags;
            dst.num = src.num;
            // `BIO_dup_state(b, (char *)new_bio)` is `BIO_ctrl(b, BIO_CTRL_DUP,
            // 0, new_bio)`; it runs *before* the object is linked.
            // SAFETY: `current` is live and `new_bio` is a live parg.
            if unsafe { BIO_ctrl(current, BIO_CTRL_DUP, 0, new_bio.cast()) } <= 0 {
                // SAFETY: `new_bio` is not yet reachable from `head`.
                let _ = unsafe { BIO_free(new_bio) };
                if !head.is_null() {
                    // SAFETY: `head` heads the partial copy.
                    unsafe { BIO_free_all(head) };
                }
                return ptr::null_mut();
            }
            // SAFETY: `dst`'s ex_data is live; the source's is live.
            let dup_ok = unsafe {
                crate::runtime::ex_data::CRYPTO_dup_ex_data(
                    CRYPTO_EX_INDEX_BIO,
                    &mut dst.ex_data,
                    &src.ex_data,
                )
            };
            if dup_ok == 0 {
                // SAFETY: `new_bio` is not yet reachable from `head`.
                let _ = unsafe { BIO_free(new_bio) };
                if !head.is_null() {
                    // SAFETY: `head` heads the partial copy.
                    unsafe { BIO_free_all(head) };
                }
                return ptr::null_mut();
            }
            if head.is_null() {
                head = new_bio;
                eoc = new_bio;
            } else {
                // SAFETY: `eoc` is the current tail of the copy and `new_bio` is
                // a fresh, unlinked object.
                unsafe { BIO_push(eoc, new_bio) };
                eoc = new_bio;
            }
            current = src.next_bio;
        }
        head
    })
}

// ---------------------------------------------------------------------------
// ex_data
// ---------------------------------------------------------------------------

/// Convenience alias so the `BIO_set_ex_data` body reads like the header.
type ExData = CryptoExData;

/// `int BIO_set_ex_data(BIO *bio, int idx, void *data)`
///
/// # Safety
/// `bio` must be NULL or a live BIO. `data` is stored in the BIO's ex_data slot
/// and its ownership follows the registered ex_data free callback.
#[no_mangle]
pub unsafe extern "C" fn BIO_set_ex_data(bio: *mut Bio, idx: c_int, data: *mut c_void) -> c_int {
    guard_ffi(0, || {
        // SAFETY: `bio` is NULL or a live BIO; the exclusive borrow lasts only for
        // this ex_data update.
        let Some(b) = (unsafe { bio.as_mut() }) else {
            return 0;
        };
        let ad: *mut ExData = &mut b.ex_data;
        // SAFETY: `ad` points at the BIO's own ex_data, which is live.
        unsafe { CRYPTO_set_ex_data(ad, idx, data) }
    })
}

/// `void *BIO_get_ex_data(const BIO *bio, int idx)`
///
/// # Safety
/// `bio` must be NULL or a live BIO; the returned pointer is the stored ex_data
/// and carries no lifetime guarantee.
#[no_mangle]
pub unsafe extern "C" fn BIO_get_ex_data(bio: *const Bio, idx: c_int) -> *mut c_void {
    guard_ffi(ptr::null_mut(), || {
        // SAFETY: `bio` is NULL or a live BIO; the shared borrow lasts only for
        // this ex_data read.
        let Some(b) = (unsafe { bio.as_ref() }) else {
            return ptr::null_mut();
        };
        let ad: *const ExData = &b.ex_data;
        // SAFETY: `ad` points at the BIO's own ex_data, which is live.
        unsafe { CRYPTO_get_ex_data(ad, idx) }
    })
}

// ---------------------------------------------------------------------------
// Counters, method identity, callback plumbing
// ---------------------------------------------------------------------------

/// `uint64_t BIO_number_read(BIO *bio)`
///
/// # Safety
/// `bio` must be NULL or a live BIO.
#[no_mangle]
pub unsafe extern "C" fn BIO_number_read(bio: *mut Bio) -> u64 {
    // SAFETY: `bio` is NULL or a live BIO; the shared borrow is confined to this
    // expression.
    guard_ffi(0, || match unsafe { bio.as_ref() } {
        Some(b) => b.num_read,
        None => 0,
    })
}

/// `uint64_t BIO_number_written(BIO *bio)`
///
/// # Safety
/// `bio` must be NULL or a live BIO.
#[no_mangle]
pub unsafe extern "C" fn BIO_number_written(bio: *mut Bio) -> u64 {
    // SAFETY: `bio` is NULL or a live BIO; the shared borrow is confined to this
    // expression.
    guard_ffi(0, || match unsafe { bio.as_ref() } {
        Some(b) => b.num_write,
        None => 0,
    })
}

/// `const char *BIO_method_name(const BIO *b)`
///
/// # Safety
/// `bio` must be NULL or a live BIO whose `method` pointer, when non-NULL, points
/// at a live table with a valid `name`.
#[no_mangle]
pub unsafe extern "C" fn BIO_method_name(bio: *const Bio) -> *const c_char {
    guard_ffi(ptr::null(), || {
        // SAFETY: `bio` is NULL or a live BIO; the shared borrow is confined to
        // this expression.
        let Some(b) = (unsafe { bio.as_ref() }) else {
            return ptr::null();
        };
        // SAFETY: `b.method` is NULL or a live table whose `name` is static.
        unsafe { b.method.as_ref() }.map_or(ptr::null(), |m| m.name)
    })
}

/// `int BIO_method_type(const BIO *b)`
///
/// # Safety
/// `bio` must be NULL or a live BIO whose `method` pointer, when non-NULL, points
/// at a live table.
#[no_mangle]
pub unsafe extern "C" fn BIO_method_type(bio: *const Bio) -> c_int {
    guard_ffi(0, || {
        // SAFETY: `bio` is NULL or a live BIO; the shared borrow is confined to
        // this expression.
        let Some(b) = (unsafe { bio.as_ref() }) else {
            return 0;
        };
        // SAFETY: `b.method` is NULL or a live table.
        unsafe { b.method.as_ref() }.map_or(BIO_TYPE_NONE, |m| m.type_)
    })
}

/// `BIO_callback_fn_ex BIO_get_callback_ex(const BIO *b)`
///
/// # Safety
/// `bio` must be NULL or a live BIO. The returned function pointer, when
/// non-NULL, was installed by the caller via `BIO_set_callback_ex`.
#[no_mangle]
pub unsafe extern "C" fn BIO_get_callback_ex(bio: *const Bio) -> Option<BioCallbackExFn> {
    // SAFETY: `bio` is NULL or a live BIO; the shared borrow is confined to this
    // expression.
    guard_ffi(None, || unsafe { bio.as_ref() }.and_then(|b| b.callback_ex))
}

/// `void BIO_set_callback_ex(BIO *b, BIO_callback_fn_ex callback)`
///
/// # Safety
/// `bio` must be NULL or a live BIO; `callback`, when non-NULL, must be a valid
/// function pointer callable with the documented `BIO_callback_fn_ex` signature.
#[no_mangle]
pub unsafe extern "C" fn BIO_set_callback_ex(bio: *mut Bio, callback: Option<BioCallbackExFn>) {
    guard_ffi((), || {
        // SAFETY: `bio` is NULL or a live BIO; the exclusive borrow lasts only for
        // the store below.
        if let Some(b) = unsafe { bio.as_mut() } {
            b.callback_ex = callback;
        }
    })
}

/// `BIO_callback_fn BIO_get_callback(const BIO *b)`
///
/// # Safety
/// `bio` must be NULL or a live BIO. The returned function pointer, when
/// non-NULL, was installed by the caller via `BIO_set_callback`.
#[no_mangle]
pub unsafe extern "C" fn BIO_get_callback(bio: *const Bio) -> Option<BioCallbackFn> {
    // SAFETY: `bio` is NULL or a live BIO; the shared borrow is confined to this
    // expression.
    guard_ffi(None, || unsafe { bio.as_ref() }.and_then(|b| b.callback))
}

/// `void BIO_set_callback(BIO *b, BIO_callback_fn callback)`
///
/// # Safety
/// `bio` must be NULL or a live BIO; `callback`, when non-NULL, must be a valid
/// function pointer callable with the deprecated `BIO_callback_fn` signature.
#[no_mangle]
pub unsafe extern "C" fn BIO_set_callback(bio: *mut Bio, callback: Option<BioCallbackFn>) {
    guard_ffi((), || {
        // SAFETY: `bio` is NULL or a live BIO; the exclusive borrow lasts only for
        // the store below.
        if let Some(b) = unsafe { bio.as_mut() } {
            b.callback = callback;
        }
    })
}

/// `char *BIO_get_callback_arg(const BIO *b)`
///
/// # Safety
/// `bio` must be NULL or a live BIO. The returned pointer is the stored callback
/// argument and carries no lifetime guarantee.
#[no_mangle]
pub unsafe extern "C" fn BIO_get_callback_arg(bio: *const Bio) -> *mut c_char {
    // SAFETY: `bio` is NULL or a live BIO; the shared borrow is confined to this
    // expression.
    guard_ffi(ptr::null_mut(), || match unsafe { bio.as_ref() } {
        Some(b) => b.cb_arg,
        None => ptr::null_mut(),
    })
}

/// `void BIO_set_callback_arg(BIO *b, char *arg)`
///
/// # Safety
/// `bio` must be NULL or a live BIO. `arg` is stored verbatim as the callback
/// argument; its lifetime is the caller's responsibility.
#[no_mangle]
pub unsafe extern "C" fn BIO_set_callback_arg(bio: *mut Bio, arg: *mut c_char) {
    guard_ffi((), || {
        // SAFETY: `bio` is NULL or a live BIO; the exclusive borrow lasts only for
        // the store below.
        if let Some(b) = unsafe { bio.as_mut() } {
            b.cb_arg = arg;
        }
    })
}

/// `int BIO_get_new_index(void)`
///
/// Hands out custom method types starting at `BIO_TYPE_START + 1`. Values above
/// `BIO_TYPE_MASK` are exhausted, so the function then returns -1 rather than
/// wrapping into the reserved range.
#[no_mangle]
pub extern "C" fn BIO_get_new_index() -> c_int {
    guard_ffi(-1, || {
        static NEXT: AtomicI32 = AtomicI32::new(BIO_TYPE_START);
        let v = NEXT.fetch_add(1, Ordering::AcqRel) + 1;
        if v > BIO_TYPE_MASK {
            -1
        } else {
            v
        }
    })
}

// The `BIO_ctrl` family and the read/write/gets/puts entry points live in
// `iolib.rs`; the method-table API lives in `method.rs`; the opaque address value
// type lives in `addr.rs`. All are re-exported from this module so a reader sees
// one entry point.
pub use addr::{
    BIO_ADDR_clear, BIO_ADDR_copy, BIO_ADDR_dup, BIO_ADDR_family, BIO_ADDR_free,
    BIO_ADDR_hostname_string, BIO_ADDR_new, BIO_ADDR_path_string, BIO_ADDR_rawaddress,
    BIO_ADDR_rawmake, BIO_ADDR_rawport, BIO_ADDR_service_string,
};
pub use addr_info::{
    BIO_ADDRINFO_address, BIO_ADDRINFO_family, BIO_ADDRINFO_free, BIO_ADDRINFO_next,
    BIO_ADDRINFO_protocol, BIO_ADDRINFO_socktype, BIO_lookup, BIO_lookup_ex, BIO_parse_hostserv,
};
pub use bf_buff::BIO_f_buffer;
pub use bf_lbuf::BIO_f_linebuffer;
pub use bf_nbio::BIO_f_nbio_test;
pub use bf_prefix::BIO_f_prefix;
pub use bf_readbuff::BIO_f_readbuffer;
pub use bio_cb::{BIO_debug_callback, BIO_debug_callback_ex};
pub use bio_sock2::{
    BIO_accept, BIO_accept_ex, BIO_bind, BIO_connect, BIO_get_accept_socket, BIO_listen,
    BIO_set_tcp_ndelay, BIO_sock_info, BIO_socket,
};
pub use bss_acpt::{BIO_new_accept, BIO_s_accept};
pub use bss_bio::{BIO_new_bio_pair, BIO_s_bio};
pub use bss_conn::{BIO_new_connect, BIO_s_connect};
pub use bss_dgram::{BIO_new_dgram, BIO_s_datagram};
pub use bss_dgram_pair::{BIO_new_bio_dgram_pair, BIO_s_dgram_mem, BIO_s_dgram_pair};
pub use bss_fd::{BIO_new_fd, BIO_s_fd};
pub use bss_file::{BIO_new_file, BIO_new_fp, BIO_s_file};
pub use bss_log::BIO_s_log;
pub use comp::{BIO_f_brotli, BIO_f_zlib, BIO_f_zstd};
pub use dump::{
    BIO_dump, BIO_dump_cb, BIO_dump_fp, BIO_dump_indent, BIO_dump_indent_cb, BIO_dump_indent_fp,
    BIO_hex_string,
};
pub use iolib::{
    BIO_callback_ctrl, BIO_ctrl, BIO_ctrl_get_read_request, BIO_ctrl_get_write_guarantee,
    BIO_ctrl_pending, BIO_ctrl_reset_read_request, BIO_ctrl_wpending, BIO_get_line, BIO_gets,
    BIO_int_ctrl, BIO_nread, BIO_nread0, BIO_nwrite, BIO_nwrite0, BIO_ptr_ctrl, BIO_puts, BIO_read,
    BIO_read_ex, BIO_recvmmsg, BIO_sendmmsg, BIO_write, BIO_write_ex,
};
pub use legacy_host::{BIO_get_host_ip, BIO_get_port, BIO_gethostbyname};
pub use method::{
    BIO_meth_free, BIO_meth_get_callback_ctrl, BIO_meth_get_create, BIO_meth_get_ctrl,
    BIO_meth_get_gets, BIO_meth_get_puts, BIO_meth_get_read, BIO_meth_get_read_ex,
    BIO_meth_get_recvmmsg, BIO_meth_get_sendmmsg, BIO_meth_get_write, BIO_meth_get_write_ex,
    BIO_meth_new, BIO_meth_set_callback_ctrl, BIO_meth_set_create, BIO_meth_set_ctrl,
    BIO_meth_set_gets, BIO_meth_set_puts, BIO_meth_set_read, BIO_meth_set_read_ex,
    BIO_meth_set_recvmmsg, BIO_meth_set_sendmmsg, BIO_meth_set_write, BIO_meth_set_write_ex,
};
pub use print::BIO_indent;
pub use retry::{BIO_dgram_non_fatal_error, BIO_fd_non_fatal_error, BIO_fd_should_retry};

/// BIO constructor/destructor ownership controls.
#[cfg(test)]
mod free_veto_tests {
    use super::*;
    use crate::runtime::refcount::REF_DESTROYING;
    use core::ffi::c_long;
    use core::sync::atomic::Ordering;

    const VETO_NAME: &[u8] = b"veto test\0";
    const FAIL_NAME: &[u8] = b"fail-create test\0";
    const REENTRANT_NAME: &[u8] = b"reentrant destroy test\0";

    static VETO_CALLS: AtomicI32 = AtomicI32::new(0);
    static FAIL_CREATE_CALLS: AtomicI32 = AtomicI32::new(0);
    static FAIL_DESTROY_CALLS: AtomicI32 = AtomicI32::new(0);
    static REENTRANT_DESTROY_CALLS: AtomicI32 = AtomicI32::new(0);
    static REENTRANT_FREE_RET: AtomicI32 = AtomicI32::new(-1);

    /// A method with no `create` and no `destroy`, so the test can install a free
    /// callback on the freshly constructed BIO itself.
    static VETO_METHOD: BioMethod = BioMethod {
        type_: 0,
        name: VETO_NAME.as_ptr().cast(),
        bwrite: None,
        bwrite_old: None,
        bread: None,
        bread_old: None,
        bputs: None,
        bgets: None,
        ctrl: None,
        create: None,
        destroy: None,
        callback_ctrl: None,
        sendmmsg: None,
        recvmmsg: None,
    };

    unsafe extern "C" fn veto_free(
        _bio: *mut Bio,
        oper: c_int,
        _argp: *const c_char,
        _argi: c_int,
        _argl: c_long,
        _inret: c_long,
    ) -> c_long {
        if oper == BIO_CB_FREE {
            VETO_CALLS.fetch_add(1, Ordering::SeqCst);
        }
        0
    }

    /// A method whose `create` fails. `BIO_new_ex` must release the block and the
    /// `ex_data` it registered, and must **not** run `destroy` on the partial
    /// object (AGENTS.md §2).
    unsafe extern "C" fn fail_create(_bio: *mut Bio) -> c_int {
        FAIL_CREATE_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    unsafe extern "C" fn fail_destroy(_bio: *mut Bio) -> c_int {
        FAIL_DESTROY_CALLS.fetch_add(1, Ordering::SeqCst);
        1
    }

    static FAIL_METHOD: BioMethod = BioMethod {
        type_: 0,
        name: FAIL_NAME.as_ptr().cast(),
        bwrite: None,
        bwrite_old: None,
        bread: None,
        bread_old: None,
        bputs: None,
        bgets: None,
        ctrl: None,
        create: Some(fail_create),
        destroy: Some(fail_destroy),
        callback_ctrl: None,
        sendmmsg: None,
        recvmmsg: None,
    };

    /// Re-enters `BIO_free` from the method's `destroy` (an application-controlled
    /// teardown edge). The destroying sentinel must make that a defined no-op.
    unsafe extern "C" fn reentrant_destroy(b: *mut Bio) -> c_int {
        REENTRANT_DESTROY_CALLS.fetch_add(1, Ordering::SeqCst);
        // SAFETY: `b` is the live BIO whose `destroy` the core is running, and
        // re-entering `BIO_free` is exactly the double-release control.
        let ret = unsafe { BIO_free(b) };
        REENTRANT_FREE_RET.store(ret, Ordering::SeqCst);
        1
    }

    static REENTRANT_METHOD: BioMethod = BioMethod {
        type_: 0,
        name: REENTRANT_NAME.as_ptr().cast(),
        bwrite: None,
        bwrite_old: None,
        bread: None,
        bread_old: None,
        bputs: None,
        bgets: None,
        ctrl: None,
        create: None,
        destroy: Some(reentrant_destroy),
        callback_ctrl: None,
        sendmmsg: None,
        recvmmsg: None,
    };

    /// `BIO_free` decrements before the callback (`bio_lib.c:126-138`), so a `<= 0`
    /// veto returns 0 with the caller's reference already consumed. A retry sees the
    /// retired count and is a defined no-op; it must not run the callback or free twice.
    #[test]
    fn veto_consumes_the_reference_and_a_retry_is_a_noop() {
        VETO_CALLS.store(0, Ordering::SeqCst);
        // SAFETY: `VETO_METHOD` is a static table and `BIO_new` allocates the BIO
        // through the constructor path under test.
        let bio = unsafe { BIO_new(&VETO_METHOD) };
        assert!(!bio.is_null());
        // SAFETY: `bio` is live and uniquely owned by this test; the callback slot
        // is part of the public BIO surface.
        unsafe { (*bio).callback = Some(veto_free) };

        // SAFETY: `bio` carries the caller's one reference; the veto leaves it
        // allocated, so the test can reclaim it below.
        unsafe {
            assert_eq!(BIO_free(bio), 0, "the veto reports failure");
            assert_eq!(VETO_CALLS.load(Ordering::SeqCst), 1);
            assert_eq!(
                (*bio).references.load(Ordering::Relaxed),
                REF_DESTROYING,
                "the reference was consumed before the callback"
            );
            assert_eq!(BIO_free(bio), 1, "a retry observes Retired: a no-op");
            assert_eq!(
                VETO_CALLS.load(Ordering::SeqCst),
                1,
                "the veto callback does not run a second time"
            );
            // The veto leaked the block in both implementations; this test owns its
            // only allocation and reclaims it through the same seam `BIO_free` uses.
            CRYPTO_free(bio.cast(), ptr::null(), 0);
        }
    }

    /// A failed `create` releases the block and the `ex_data`, and the core never
    /// exposes a partially constructed BIO to `destroy` or to the caller.
    #[test]
    fn a_failed_create_runs_no_destructor_and_returns_null() {
        FAIL_CREATE_CALLS.store(0, Ordering::SeqCst);
        FAIL_DESTROY_CALLS.store(0, Ordering::SeqCst);
        // SAFETY: `FAIL_METHOD` is a static table; `BIO_new` allocates and runs
        // `create`, which is the path under test.
        let bio = unsafe { BIO_new(&FAIL_METHOD) };
        assert!(bio.is_null(), "a failed create yields no BIO");
        assert_eq!(FAIL_CREATE_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(
            FAIL_DESTROY_CALLS.load(Ordering::SeqCst),
            0,
            "the half-built BIO is never run through the full destructor"
        );
        // Free-after-failed-init control: the caller has no object to release.
        // SAFETY: `BIO_free` accepts NULL.
        assert_eq!(unsafe { BIO_free(ptr::null_mut()) }, 0);
    }

    /// Double-release control: re-entering `BIO_free` from `destroy` observes the
    /// destroying sentinel, so the destructor body runs once.
    #[test]
    fn a_reentrant_free_during_destroy_is_retired() {
        REENTRANT_DESTROY_CALLS.store(0, Ordering::SeqCst);
        REENTRANT_FREE_RET.store(-1, Ordering::SeqCst);
        // SAFETY: `REENTRANT_METHOD` is a static table and `BIO_new` allocates.
        let bio = unsafe { BIO_new(&REENTRANT_METHOD) };
        assert!(!bio.is_null());
        // SAFETY: `bio` is live and this test owns its single reference; the
        // destroy callback re-enters but does not retain the pointer.
        assert_eq!(unsafe { BIO_free(bio) }, 1);
        assert_eq!(REENTRANT_DESTROY_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(
            REENTRANT_FREE_RET.load(Ordering::SeqCst),
            1,
            "the re-entrant release is Retired: it must not tear down twice"
        );
    }
}

/// Allocator-refusal controls for the BIO block and the memory BIO's context.
///
/// These use the crate's established process-global injector (`crate::ssl::adv_alloc`),
/// so each is `#[ignore]`d in the routine suite and runs alone in its own process via
/// `scripts/adv-probe.sh`.
#[cfg(test)]
mod ownership_adv_probe {
    use super::*;
    use crate::runtime::bio::bss_mem::BioBufMem;
    use crate::runtime::buffer::BufMem;
    use crate::ssl::adv_alloc;

    /// The BIO block itself is allocated through `CRYPTO_zalloc`; a refusal must
    /// answer NULL without running a destructor or releasing anything twice.
    #[ignore = "process-global allocator probe; run via scripts/adv-probe.sh"]
    #[test]
    fn refused_bio_block_alloc_returns_null() {
        let _g = crate::test_support::lock_global_state();
        adv_alloc::require_installed();
        adv_alloc::assert_instrument_live();

        adv_alloc::reset();
        adv_alloc::arm_any(core::mem::size_of::<Bio>());
        // SAFETY: `BIO_s_mem` answers a static table and `BIO_new` tolerates an
        // allocator refusal; the probe holds the global lock and runs alone.
        let bio = unsafe { BIO_new(bss_mem::BIO_s_mem()) };
        adv_alloc::disarm_any();
        assert!(bio.is_null(), "a refused BIO block must yield NULL");
        adv_alloc::assert_no_double_free();
    }

    /// A refused `BioBufMem` leaves `mem_init` with nothing to release of its own;
    /// `BIO_new_ex` must release the BIO block and its `ex_data` exactly once and
    /// must not run the method's `destroy`.
    #[ignore = "process-global allocator probe; run via scripts/adv-probe.sh"]
    #[test]
    fn refused_mem_context_alloc_releases_the_partial_bio() {
        let _g = crate::test_support::lock_global_state();
        adv_alloc::require_installed();
        adv_alloc::assert_instrument_live();

        adv_alloc::reset();
        adv_alloc::arm_any(core::mem::size_of::<BioBufMem>());
        // SAFETY: as in `refused_bio_block_alloc_returns_null`.
        let bio = unsafe { BIO_new(bss_mem::BIO_s_mem()) };
        adv_alloc::disarm_any();
        assert!(bio.is_null(), "a refused method context must yield NULL");
        adv_alloc::assert_no_double_free();
    }

    /// A refused `BUF_MEM` header takes `mem_init`'s second failure tail: the
    /// owned context is dropped with `readp` still NULL (it must release the block
    /// alone) and the BIO block follows once.
    #[ignore = "process-global allocator probe; run via scripts/adv-probe.sh"]
    #[test]
    fn refused_buf_mem_alloc_releases_the_partial_bio() {
        let _g = crate::test_support::lock_global_state();
        adv_alloc::require_installed();
        adv_alloc::assert_instrument_live();

        adv_alloc::reset();
        adv_alloc::arm_any(core::mem::size_of::<BufMem>());
        // SAFETY: as in `refused_bio_block_alloc_returns_null`.
        let bio = unsafe { BIO_new(bss_mem::BIO_s_mem()) };
        adv_alloc::disarm_any();
        assert!(bio.is_null(), "a refused BUF_MEM must yield NULL");
        adv_alloc::assert_no_double_free();
    }

    /// Positive control for the same instrument: a memory BIO's create/free cycle
    /// releases every block once (no double release on the read-cursor/header pair).
    #[ignore = "process-global allocator probe; run via scripts/adv-probe.sh"]
    #[test]
    fn mem_bio_create_and_free_releases_each_block_once() {
        let _g = crate::test_support::lock_global_state();
        adv_alloc::require_installed();
        adv_alloc::assert_instrument_live();

        adv_alloc::reset();
        // SAFETY: `BIO_s_mem` is a static table and this probe runs alone with the
        // global lock held.
        let bio = unsafe { BIO_new(bss_mem::BIO_s_mem()) };
        assert!(!bio.is_null());
        // SAFETY: `bio` carries this probe's single reference.
        assert_eq!(unsafe { BIO_free(bio) }, 1);
        adv_alloc::assert_no_double_free();
    }
}
