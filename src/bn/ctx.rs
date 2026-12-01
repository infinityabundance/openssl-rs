//! Phase 5 — `BN_CTX`, the temporary pool, and the `BN_GENCB` callback object.
//!
//! Both types are opaque to callers of the authority, so the representation is
//! ours. What is reproduced is the *discipline*, because that is what callers
//! depend on:
//!
//! * `BN_CTX_get` hands out a cleared object and reuses pool slots rather than
//!   allocating, which is the whole reason the type exists.
//! * `BN_CTX_start`/`BN_CTX_end` bracket a stack of borrows, and `BN_CTX_end`
//!   returns every temporary taken since the matching `start`. Nesting works, and
//!   an unbalanced `end` restores the innermost mark rather than corrupting the
//!   pool.
//! * `BN_GENCB` carries a callback and its argument, and `BN_GENCB_call` invokes it
//!   with the two operation words the authority passes.
//!
//! ## Ownership classification (this batch)
//!
//! Both types are **deliberately Rust-owned internal representations**, not unconverted allocator-seam
//! sites. Their storage is a Rust `Box` (the pool and marks are `Vec`s), and the objects are opaque
//! to the authority's callers; the standing census classifies this file as fully Rust-owned and it is
//! retained rather than forced into a `CRYPTO_*` owner. The consequence is stated rather than hidden:
//! an installed `CRYPTO_set_mem_functions` hook does not observe these two objects' allocations or
//! releases. That decision and its consequence are recorded here so the boundary is explicit.

use core::ffi::{c_int, c_void};

use crate::bn::bignum::{BN_free, BN_new, BigNum, BN_FLG_CONSTTIME};
use crate::ffi::guard_ffi;

/// The authority's `BN_CTX`.
#[repr(C)]
pub struct BnCtx {
    /// Objects owned by the context and reused across borrow depths.
    pool: Vec<*mut BigNum>,
    /// How many pool slots are currently lent out.
    ///
    /// While a frame is *poisoned* — its `BN_CTX_start` could not grow `marks` —
    /// this field instead carries the number of such frames in its high bits and
    /// the frozen real borrow count in its low bits; see [`BnCtx::poison_shift`].
    /// The two ranges cannot collide, because a real borrow count is always
    /// `<= pool.len() < 2^shift` and a poisoned value carries a non-zero count at
    /// or above `2^shift`. The poison lives here rather than in a new field so
    /// that `BnCtx` keeps its pre-F2 size and `#[repr(C)]` layout.
    used: usize,
    /// `used` at each live `BN_CTX_start`, innermost last.
    marks: Vec<usize>,
    /// A `BIGNUM` reserved for Montgomery state, which the authority keeps in the
    /// context rather than in the pool.
    mont: *mut BigNum,
    /// The library context the authority's `struct bignum_ctx` carries (`bn_ctx.c:77`),
    /// stored by `BN_CTX_new_ex` and read back by
    /// [`ossl_bn_get_libctx`].
    ///
    /// It is *stored and read*, which is the half D-`OBL-BN-CTX-LIBCTX-SELECTION` did
    /// not have: the remaining half of that obligation is using it to select a provider
    /// for the context's operations, which is Phase 6's.
    libctx: *mut c_void,
}

/// Read a `*mut BnCtx` as a mutable reference.
///
/// # Safety
///
/// `p` must be null or point to a live, uniquely-owned `BnCtx`.
pub(crate) unsafe fn as_mut_ctx<'a>(p: *mut BnCtx) -> Option<&'a mut BnCtx> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's contract is exactly that a non-null `p` is live and
        // uniquely owned.
        Some(unsafe { &mut *p })
    }
}

impl BnCtx {
    /// The bit position separating the frozen real borrow count (low bits) from
    /// the poisoned-frame count (high bits) in [`BnCtx::used`].
    ///
    /// A real `used` is always `<= pool.len()`, and by construction
    /// `pool.len() < 2^shift`; a poisoned value therefore has a non-zero count at
    /// or above `2^shift`. `pool.len()` cannot change during a poisoning episode:
    /// [`BN_CTX_get`] refuses every temporary and nothing else grows the pool. The
    /// split is consequently stable for the whole episode, so each poisoned value
    /// decodes exactly as it was written.
    fn poison_shift(&self) -> u32 {
        // `pool` is a `Vec<*mut BigNum>`, so `len() <= isize::MAX / size_of::<*mut BigNum>()`,
        // which is below `2^(usize::BITS - 3)` on every target. `shift` is thus a
        // defined shift amount for `usize` and is at least 0 (for an empty pool).
        let shift = usize::BITS - self.pool.len().leading_zeros();
        debug_assert!(shift < usize::BITS);
        shift
    }

    /// Whether `used` encodes a frame whose `BN_CTX_start` could not record a
    /// mark, rather than a real borrow count.
    fn is_poisoned(&self) -> bool {
        // A real borrow count is `<= pool.len() < 2^shift`, so its high bits are
        // zero; a poisoned frame count is at least one.
        self.used >> self.poison_shift() != 0
    }

    /// The real borrow count carried in the low bits of a poisoned `used`, or the
    /// real count itself when the frame is clean.
    fn real_used(&self) -> usize {
        match self.poison_shift() {
            0 => 0,
            shift => self.used & ((1usize << shift) - 1),
        }
    }

    /// Record one more frame whose mark could not be pushed, preserving the real
    /// borrow count. A clean `used` has a zero count above the split, so this is
    /// also how the first refused frame enters the poisoned state.
    fn poison_frame(&mut self) {
        let shift = self.poison_shift();
        let real = self.real_used();
        let count = self.used >> shift;
        // Clamp the count to the count field's maximum (`usize::MAX >> shift`)
        // rather than adding to the word and letting the shift below discard the
        // carry. Saturating at the *word* maximum is not enough: at `shift > 0` a
        // count one past the field's maximum would shift out of the word and
        // `used` would fall back to `real` alone — a clean state, so a later
        // `BN_CTX_get` would hand out a temporary instead of refusing. Clamping
        // keeps `is_poisoned` true at the boundary, so an overflow fails *closed*.
        //
        // The cost is that the field maximum and any larger depth encode alike: a
        // frame that is refused more than `field_max` times in one episode loses
        // that distinction, never the poison. The reachability of `field_max` is
        // argued separately in `evidence/frc/BNCTX-POISON-MODEL.md` §4; the
        // failure direction no longer depends on that argument.
        let field_max = usize::MAX >> shift;
        let next = if count >= field_max {
            field_max
        } else {
            count + 1
        };
        self.used = (next << shift) | real;
    }

    /// Absorb one `BN_CTX_end` for a poisoned frame, restoring the frozen real
    /// borrow count when the last poisoned frame unwinds.
    fn unpoison_frame(&mut self) {
        let shift = self.poison_shift();
        let real = self.real_used();
        let count = self.used >> shift;
        if count <= 1 {
            // The last poisoned frame: resume the enclosing frame's real count.
            self.used = real;
        } else {
            self.used = ((count - 1) << shift) | real;
        }
    }
}

/// `BN_CTX_POOL_SIZE` — `crypto/bn/bn_ctx.c:26`: the number of `BIGNUM`s the
/// authority's `BN_CTX_new` puts in the first `BN_POOL_ITEM`. The authority
/// allocates the item, not the slots one at a time, so a context's first pool
/// growth is one allocation; here the pool is a slot *vector* whose per-`get`
/// `push` would otherwise reallocate at 1, 2, 4, 8 slots. Reserving the same
/// number of slots at construction reproduces the authority's one-allocation
/// first growth. The reservation is capacity only: which slots exist, when an
/// object is created, and every value the context hands out are unchanged.
const BN_CTX_POOL_SIZE: usize = 16;

/// A fresh context carrying `libctx`, the way the authority's `BN_CTX_new_ex` does.
fn new_ctx(libctx: *mut c_void) -> *mut BnCtx {
    let mut ctx = BnCtx {
        pool: Vec::new(),
        used: 0,
        marks: Vec::new(),
        mont: core::ptr::null_mut(),
        libctx,
    };
    // Fallible, through the same seam as every other BN allocation: a context
    // that cannot reserve its pool is reported as a failed `BN_CTX_new`, never as
    // an abort. Only the slot vector is reserved: the mark stack's depth is the
    // caller's nesting and there is no authority constant for it, so it keeps its
    // ordinary growth.
    if !crate::bn::alloc::try_reserve(&mut ctx.pool, BN_CTX_POOL_SIZE) {
        return core::ptr::null_mut();
    }
    crate::bn::alloc::try_boxed(ctx).unwrap_or(core::ptr::null_mut())
}

/// `OSSL_LIB_CTX *ossl_bn_get_libctx(BN_CTX *ctx)` — `crypto/bn/bn_ctx.c:243`, declared
/// in `include/crypto/bn.h`.
///
/// A null context answers null, which is the authority's own first line. It is what lets
/// `bnrand` hand the context's library context to `RAND_bytes_ex`.
///
/// # Safety
///
/// `ctx` must be null or a live `BN_CTX` this library allocated.
#[allow(dead_code)] // the landing caller is `bnrand` (`src/bn/rand.rs`)
pub(crate) unsafe fn ossl_bn_get_libctx(ctx: *mut BnCtx) -> *mut c_void {
    if ctx.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: the caller's contract is that a non-null `ctx` is live.
    unsafe { (*ctx).libctx }
}

/// `BN_CTX *BN_CTX_new(void)`
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_new() -> *mut BnCtx {
    guard_ffi(core::ptr::null_mut(), || new_ctx(core::ptr::null_mut()))
}

/// `BN_CTX *BN_CTX_new_ex(OSSL_LIB_CTX *libctx)`
///
/// The authority stores `libctx` in the context (`bn_ctx.c:131`) and reads it back with
/// `ossl_bn_get_libctx`, which is what `bnrand` passes to `RAND_bytes_ex`. That is
/// reproduced here. The *selection* half of the obligation -- using the context to pick
/// a provider for the context's operations -- belongs to Phase 6 and is recorded as
/// `OBL-BN-CTX-LIBCTX-SELECTION` rather than claimed as parity.
///
/// The signature is the authority's: **one** parameter. An earlier version of this
/// declaration carried a second `propq` argument the authority does not have, and the
/// prototype court caught it (`forensics/atlas/prototype-court.json`, D65) -- an extra
/// unused parameter is harmless at the call site on this ABI, which is exactly why
/// only a prototype comparison finds it.
///
/// # Safety
///
/// `libctx` must be null or a live `OSSL_LIB_CTX`, and must outlive the returned
/// context the way it does in the authority.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_new_ex(libctx: *mut c_void) -> *mut BnCtx {
    guard_ffi(core::ptr::null_mut(), || new_ctx(libctx))
}

/// `BN_CTX *BN_CTX_secure_new(void)`
///
/// The authority allocates this context's temporaries from the secure heap;
/// `CRYPTO_secure_malloc` exists in Phase 3, but routing each temporary through it
/// is part of the allocator-integration obligation
/// (`OBL-BN-ALLOCATOR`), so this returns a context with the same behaviour and the
/// difference is recorded rather than hidden.
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_secure_new() -> *mut BnCtx {
    guard_ffi(core::ptr::null_mut(), || new_ctx(core::ptr::null_mut()))
}

/// `BN_CTX *BN_CTX_secure_new_ex(OSSL_LIB_CTX *libctx)`
///
/// As `BN_CTX_new_ex`, and with the same one-parameter signature the authority
/// declares rather than the two-parameter one an earlier version carried.
///
/// # Safety
///
/// As `BN_CTX_new_ex`.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_secure_new_ex(libctx: *mut c_void) -> *mut BnCtx {
    guard_ffi(core::ptr::null_mut(), || new_ctx(libctx))
}

/// `void BN_CTX_free(BN_CTX *c)`
///
/// A null pointer is a no-op.
///
/// # Safety
///
/// `c` must be null or a context this library allocated and has not freed.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_free(c: *mut BnCtx) {
    guard_ffi((), || {
        if c.is_null() {
            return;
        }
        // SAFETY: by this function's `# Safety` section `c` came from
        // `Box::into_raw` here and is not yet freed; the only read of the pointer.
        let ctx = unsafe { Box::from_raw(c) };
        for p in ctx.pool.iter() {
            // SAFETY: every pool entry was produced by `BN_new` and has not been
            // freed, so dropping it here is exactly what is owed.
            unsafe { BN_free(*p) };
        }
        if !ctx.mont.is_null() {
            // SAFETY: as above — the Montgomery slot is a `BN_new` object.
            unsafe { BN_free(ctx.mont) };
        }
    });
}

/// `void BN_CTX_start(BN_CTX *ctx)`
///
/// # Safety
///
/// `ctx` must be null or a live, uniquely-owned context.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_start(ctx: *mut BnCtx) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        if let Some(c) = unsafe { as_mut_ctx(ctx) } {
            let poisoned = c.is_poisoned();
            // Fallible: the authority's `BN_STACK_push` allocates here too. A
            // refusal poisons this frame rather than aborting; the helper has
            // already raised `ERR_R_MALLOC_FAILURE`.
            if !crate::runtime::alloc::try_reserve(&mut c.marks, 1) {
                c.poison_frame();
                return;
            }
            // The recorded mark is always the *real* borrow count, never the
            // poisoned encoding, exactly as the authority pushes its `used` even
            // when `err_stack` is already non-zero.
            let mark = if poisoned { c.real_used() } else { c.used };
            c.marks.push(mark);
        }
    });
}

/// `void BN_CTX_end(BN_CTX *ctx)`
///
/// Gives every temporary taken since the matching `BN_CTX_start` back to the pool.
///
/// # Safety
///
/// As `BN_CTX_start`.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_end(ctx: *mut BnCtx) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        if let Some(c) = unsafe { as_mut_ctx(ctx) } {
            if c.is_poisoned() {
                // The matching `BN_CTX_start` could not record a mark; the
                // frame's borrows were refused, so there is nothing to rewind.
                c.unpoison_frame();
            } else if let Some(mark) = c.marks.pop() {
                c.used = mark;
            }
        }
    });
}

/// `BIGNUM *BN_CTX_get(BN_CTX *ctx)`
///
/// Hands out a **cleared** temporary, reusing a pool slot when one is free, which is
/// what the authority does and what callers rely on.
///
/// # Safety
///
/// As `BN_CTX_start`.
#[no_mangle]
pub unsafe extern "C" fn BN_CTX_get(ctx: *mut BnCtx) -> *mut BigNum {
    guard_ffi(core::ptr::null_mut(), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let c = match unsafe { as_mut_ctx(ctx) } {
            Some(c) => c,
            None => return core::ptr::null_mut(),
        };
        // A frame whose `BN_CTX_start` could not record a mark must not borrow a
        // temporary: its matching `BN_CTX_end` has nothing to rewind to. The
        // poisoned state is carried in `used` itself, so a clean context — whose
        // real borrow count is always `<= pool.len() < 2^shift` — can never be
        // mistaken for a poisoned one, and a legitimate frame cannot forge it.
        if c.is_poisoned() {
            return core::ptr::null_mut();
        }
        let p = if c.used < c.pool.len() {
            c.pool[c.used]
        } else {
            // SAFETY: `BN_new` allocates without touching any caller pointer.
            let fresh = unsafe { BN_new() };
            if fresh.is_null() {
                return core::ptr::null_mut();
            }
            // The pool slot and the object are separate allocations: the `Vec`
            // growth must be fallible too, or a pool that cannot grow would abort
            // after the object was already created.
            if !crate::bn::alloc::try_reserve(&mut c.pool, 1) {
                // SAFETY: `fresh` is this call's own object and not yet in the pool.
                unsafe { crate::bn::bignum::BN_free(fresh) };
                return core::ptr::null_mut();
            }
            c.pool.push(fresh);
            fresh
        };
        c.used += 1;
        // SAFETY: `p` is a live object this context owns.
        unsafe {
            crate::bn::bignum::BN_clear(p);
            // `bn_ctx.c:237` also clears the consttime bit a previous frame may have
            // leaked onto a reused pool slot.
            (*p).flags &= !BN_FLG_CONSTTIME;
        }
        p
    })
}

/// The authority's `BN_GENCB`: a callback for the prime-generation loops.
///
/// Opaque in the installed headers, so this layout is ours, but the *discriminator*
/// is the authority's and is observable. `struct bn_gencb_st` carries a `ver` word
/// -- 0 for a freshly allocated object, 1 after `BN_GENCB_set_old`, 2 after
/// `BN_GENCB_set` -- and `BN_GENCB_call` branches on it rather than on which
/// function pointer happens to be set. That distinction is the whole of
/// `gencb.call_without_callback`: a *fresh* object answers `0`, while an object whose
/// old-style registration carried a NULL callback answers `1`, and a candidate that
/// models only "is a callback present" cannot tell those apart.
#[repr(C)]
pub struct BnGencb {
    /// `ver`: 0 unset, 1 old-style, 2 new-style.
    ver: core::ffi::c_uint,
    /// The modern callback, `int (*)(int event, int n, BN_GENCB *cb)` (the union's
    /// `cb_2`, live when `ver == 2`).
    cb: Option<unsafe extern "C" fn(c_int, c_int, *mut BnGencb) -> c_int>,
    /// The deprecated callback, `void (*)(int event, int n, void *arg)` (the
    /// union's `cb_1`, live when `ver == 1`).
    cb_old: Option<unsafe extern "C" fn(c_int, c_int, *mut c_void)>,
    /// The caller's argument.
    arg: *mut c_void,
}

/// Read a `*mut BnGencb` as a mutable reference.
///
/// # Safety
///
/// `p` must be null or point to a live, uniquely-owned `BnGencb`.
pub(crate) unsafe fn as_mut_gencb<'a>(p: *mut BnGencb) -> Option<&'a mut BnGencb> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's contract is exactly that a non-null `p` is live and
        // uniquely owned.
        Some(unsafe { &mut *p })
    }
}

/// `BN_GENCB *BN_GENCB_new(void)`
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_GENCB_new() -> *mut BnGencb {
    guard_ffi(core::ptr::null_mut(), || {
        Box::into_raw(Box::new(BnGencb {
            ver: 0,
            cb: None,
            cb_old: None,
            arg: core::ptr::null_mut(),
        }))
    })
}

/// `void BN_GENCB_free(BN_GENCB *cb)`
///
/// # Safety
///
/// `cb` must be null or an object this library allocated and has not freed.
#[no_mangle]
pub unsafe extern "C" fn BN_GENCB_free(cb: *mut BnGencb) {
    guard_ffi((), || {
        if cb.is_null() {
            return;
        }
        // SAFETY: by this function's `# Safety` section `cb` came from
        // `Box::into_raw` here and is not yet freed.
        drop(unsafe { Box::from_raw(cb) });
    });
}

/// `void BN_GENCB_set(BN_GENCB *gencb, int (*cb)(int, int, BN_GENCB *), void *arg)`
///
/// # Safety
///
/// `gencb` must be null or a live, uniquely-owned `BnGencb`; `arg` is the caller's
/// and is only ever handed back to `callback`.
#[no_mangle]
pub unsafe extern "C" fn BN_GENCB_set(
    gencb: *mut BnGencb,
    callback: Option<unsafe extern "C" fn(c_int, c_int, *mut BnGencb) -> c_int>,
    arg: *mut c_void,
) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        if let Some(c) = unsafe { as_mut_gencb(gencb) } {
            c.ver = 2;
            c.cb = callback;
            c.cb_old = None;
            c.arg = arg;
        }
    });
}

/// `void BN_GENCB_set_old(BN_GENCB *gencb, void (*cb)(int, int, void *), void *arg)`
///
/// # Safety
///
/// As `BN_GENCB_set`.
#[no_mangle]
pub unsafe extern "C" fn BN_GENCB_set_old(
    gencb: *mut BnGencb,
    callback: Option<unsafe extern "C" fn(c_int, c_int, *mut c_void)>,
    arg: *mut c_void,
) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        if let Some(c) = unsafe { as_mut_gencb(gencb) } {
            c.ver = 1;
            c.cb = None;
            c.cb_old = callback;
            c.arg = arg;
        }
    });
}

/// `int BN_GENCB_call(BN_GENCB *cb, int a, int b)`
///
/// The answer is the authority's own branch on `ver`, not a convenience:
///
/// * NULL `cb` answers `1` -- "no callback means continue".
/// * `ver == 1` (old-style) answers `1`, whether or not a callback is installed;
///   the callback returns void and is invoked for its side effect only.
/// * `ver == 2` (new-style) answers whatever the callback returns.
/// * anything else -- a freshly allocated object, whose `ver` is `0` -- answers
///   `0`. That is what stops a generation loop rather than continuing it.
///
/// # Safety
///
/// `cb` must be null or a live `BnGencb`, and the callback it carries must be safe
/// to call with the arguments this function passes.
#[no_mangle]
pub unsafe extern "C" fn BN_GENCB_call(cb: *mut BnGencb, a: c_int, b: c_int) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let c = match unsafe { as_ref_gencb(cb) } {
            Some(c) => c,
            None => return 1,
        };
        match c.ver {
            1 => {
                if let Some(f) = c.cb_old {
                    // The deprecated callback returns void; the authority ignores
                    // its result and answers 1.
                    // SAFETY: the caller guarantees the stored callback is safe to
                    // call with these arguments.
                    unsafe { f(a, b, c.arg) };
                }
                1
            }
            2 => match c.cb {
                // SAFETY: as above, with the modern signature.
                Some(f) => unsafe { f(a, b, cb) },
                // The authority calls `cb->cb.cb_2` with no NULL check, so a
                // `BN_GENCB_set(cb, NULL, arg)` makes `BN_GENCB_call` call through
                // a null pointer. Recorded as a safety divergence and not
                // reproduced (docs/SECURITY_DIVERGENCE_POLICY.md); `0` is the
                // answer for "no callback was recognised".
                None => 0,
            },
            // `ver == 0`: freshly allocated, no callback registered at all.
            _ => 0,
        }
    })
}

/// `void *BN_GENCB_get_arg(BN_GENCB *cb)`
///
/// # Safety
///
/// `cb` must be null or a live `BnGencb`.
#[no_mangle]
pub unsafe extern "C" fn BN_GENCB_get_arg(cb: *mut BnGencb) -> *mut c_void {
    guard_ffi(core::ptr::null_mut(), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref_gencb(cb) } {
            Some(c) => c.arg,
            None => core::ptr::null_mut(),
        }
    })
}

/// Read a `*const BnGencb` as a shared reference.
///
/// # Safety
///
/// `p` must be null or point to a live `BnGencb`.
unsafe fn as_ref_gencb<'a>(p: *const BnGencb) -> Option<&'a BnGencb> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's contract is exactly that a non-null `p` is live.
        Some(unsafe { &*p })
    }
}

/// `void BN_set_params(int m, int e, int i, int f)` — a deprecated tuning knob the
/// authority ignores entirely. It returns **void**, which the atlas's declaration
/// for it settles; an earlier version of this function returned `int` and would
/// have been wrong at every call site.
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_set_params(_m: c_int, _e: c_int, _i: c_int, _f: c_int) {
    guard_ffi((), || {});
}

/// `int BN_get_params(int i)` — as `BN_set_params`; the authority answers `0`.
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_get_params(_i: c_int) -> c_int {
    guard_ffi(0, || 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bn::bignum::{BN_get_flags, BN_set_flags};

    /// `BN_CTX_start`'s mark-stack growth is fallible: a refusal poisons the frame
    /// (so `BN_CTX_get` refuses a temporary) instead of aborting the process.
    /// Mutation: replace `try_reserve(&mut c.marks, 1)` with `c.marks.push(...)`;
    /// the narrow recording below then sees no allocation and its assertion fails.
    #[test]
    fn a_refused_mark_stack_growth_fails_the_frame() {
        use crate::runtime::alloc::test_fail;

        // SAFETY: each context is live for the calls made on it, and every
        // start/end pair below is balanced.
        unsafe {
            // A fresh context's mark stack has zero capacity, so this recording
            // sees exactly the growth `BN_CTX_start` performs and nothing else.
            let discover = BN_CTX_new();
            assert!(!discover.is_null());
            let sites = test_fail::sites_reached(|| {
                BN_CTX_start(discover);
                true
            });
            BN_CTX_free(discover);
            assert_eq!(
                sites.len(),
                1,
                "BN_CTX_start's mark growth must go through the fallible allocator"
            );

            // Fail that exact allocation: the frame is poisoned and the temporary
            // is refused, and the refusal is already reported by the helper.
            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());
            crate::runtime::err::ERR_clear_error();
            let guard = test_fail::fail_at_site(sites[0]);
            BN_CTX_start(ctx);
            let a = BN_CTX_get(ctx);
            BN_CTX_end(ctx);
            drop(guard);
            assert!(a.is_null(), "an unmarked frame must refuse a temporary");
            assert_eq!(
                crate::runtime::err::ERR_peek_error(),
                (15u64 << 23) | (786688u64 & 0x7f_ffff)
            );
            crate::runtime::err::ERR_clear_error();
            BN_CTX_free(ctx);
        }
    }

    /// `BnCtx` keeps exactly its five pre-F2 fields. The F2 poison is encoded in
    /// the existing `used` counter, not in a new one, so no `#[repr(C)]` body grew.
    /// Mutation: reintroduce an `unmarked_frames: usize` field; the size below
    /// grows by one word and the assertion fails.
    #[test]
    fn bn_ctx_keeps_its_pre_f2_layout() {
        // A `Vec<T>` is three words for every `T`, and a pointer is one, so this is
        // the pre-F2 field set with no padding: pool + used + marks + mont + libctx.
        let expected = 2 * core::mem::size_of::<Vec<usize>>()
            + core::mem::size_of::<usize>()
            + 2 * core::mem::size_of::<*mut c_void>();
        assert_eq!(
            core::mem::size_of::<BnCtx>(),
            expected,
            "BnCtx must keep its pre-F2 size (no poison field)"
        );
    }

    /// The poison a refused `BN_CTX_start` writes lives in the existing `used`
    /// counter, above the real borrow count. Two properties must hold: it is
    /// scoped to the frame that failed (it cannot leak into a later frame), and a
    /// legitimate frame can never forge it (a real count is always `<= pool.len()`,
    /// strictly below the poison range).
    ///
    /// Mutation (leak): make `BN_CTX_end` ignore `is_poisoned()` and always pop a
    /// mark, and make `BN_CTX_get` ignore it. A refused frame then rewinds an
    /// outer mark, so the nested legitimate frame below fails
    /// `!outer.is_null()`/`!inner.is_null()`, and the second `BN_CTX_get` after one
    /// end stops being refused.
    ///
    /// Mutation (forge): choose `poison_shift` one bit too small so the poison
    /// range begins at `pool.len()` rather than above it. A legitimate frame at
    /// `used == pool.len() == 16` is then misread as poisoned and one of the 32
    /// temporaries is wrongly refused.
    #[test]
    fn a_refused_frame_is_scoped_and_cannot_be_forged() {
        use crate::runtime::alloc::test_fail;

        // SAFETY: each context is live for the calls made on it, and every
        // start/end pair below is balanced.
        unsafe {
            let discover = BN_CTX_new();
            assert!(!discover.is_null());
            let sites = test_fail::sites_reached(|| {
                BN_CTX_start(discover);
                true
            });
            BN_CTX_free(discover);
            let site = sites[0];

            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());

            // Two nested starts both fail the mark growth. The state must count
            // two separate poisoned frames, not one: each end unwinds one, and
            // until both are gone `BN_CTX_get` keeps refusing.
            let guard = test_fail::fail_at_site(site);
            BN_CTX_start(ctx); // refused frame #1
            BN_CTX_start(ctx); // refused frame #2
            assert!(
                BN_CTX_get(ctx).is_null(),
                "a poisoned frame must refuse temporaries"
            );
            BN_CTX_end(ctx); // unwinds #2; #1 is still poisoned
            assert!(
                BN_CTX_get(ctx).is_null(),
                "one end must not clear two poisoned frames"
            );
            BN_CTX_end(ctx); // unwinds #1
            drop(guard);

            // The poison is gone and must not leak: a nested legitimate
            // start/get/end hands out distinct temporaries again.
            BN_CTX_start(ctx);
            let outer = BN_CTX_get(ctx);
            assert!(
                !outer.is_null(),
                "a later legitimate frame must not inherit the poison"
            );
            BN_CTX_start(ctx);
            let inner = BN_CTX_get(ctx);
            assert!(
                !inner.is_null(),
                "a nested legitimate frame must get a slot"
            );
            assert_ne!(inner, outer, "nested frames must not share a temporary");
            BN_CTX_end(ctx);
            BN_CTX_end(ctx);

            // A legitimate frame cannot forge the poison. Take temporaries past
            // power-of-two pool lengths (16, 32): if `used == pool.len()` were ever
            // mistaken for a poisoned value, one of these would be refused.
            BN_CTX_start(ctx);
            for _ in 0..32 {
                assert!(
                    !BN_CTX_get(ctx).is_null(),
                    "a legitimate frame must never look poisoned"
                );
            }
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
        }
    }

    #[test]
    fn ctx_get_clears_a_leaked_consttime_flag() {
        // SAFETY: every pointer is a live object this test owns for the duration of
        // the calls, and every start/end pair is balanced.
        unsafe {
            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());
            BN_CTX_start(ctx);
            let first = BN_CTX_get(ctx);
            assert!(!first.is_null());
            BN_set_flags(first, BN_FLG_CONSTTIME);
            BN_CTX_end(ctx);

            BN_CTX_start(ctx);
            let reused = BN_CTX_get(ctx);
            assert_eq!(reused, first);
            assert_eq!(BN_get_flags(reused, BN_FLG_CONSTTIME), 0);
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
        }
    }
}

/// A bounded transition-system model of the poison encoded in `BnCtx::used`.
///
/// The implementation's state is `(used, pool.len())` plus the `marks` stack;
/// the poisoned depth is derived as `used >> poison_shift(pool_len)`. This module
/// states the same encoding arithmetic at an explicit word width, so it can be
/// (a) executed at the implementation's 64 bits and refined against the real
/// `BnCtx`, and (b) enumerated exhaustively at a reduced width where the whole
/// state space, including the count-field boundary, is small enough to check.
///
/// What this establishes is stated in `evidence/frc/BNCTX-POISON-MODEL.md`: it is
/// bounded, source-level evidence about the encoding, not a proof about the
/// shipped binary and not a `SAFETY_DISCHARGED` claim.
#[cfg(test)]
mod poison_model {
    use super::*;
    use crate::bn::bignum::BigNum;
    use core::ptr::NonNull;
    use std::collections::HashSet;

    /// The implementation's word width on this target.
    const IMPL_BITS: u32 = usize::BITS;
    /// The width used for exhaustive enumeration. Small enough that the whole
    /// `(used, pool_len, depth)` space, including the count-field boundary, is
    /// enumerable, and wide enough to contain every structural case.
    const REDUCED_BITS: u32 = 8;

    /// One mutation hook. `Variant::IMPLEMENTATION` is the code as written;
    /// every other value is a deliberately broken model used to show that the
    /// checker is not vacuous.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Variant {
        /// Added to the implementation's shift (0 is the implementation).
        shift_delta: i8,
        /// Reproduce the pre-repair word saturation: saturate at the word
        /// maximum and let the left shift discard the carry out of the count
        /// field, which drops a full count back to the real range (fail-open).
        /// The implementation clamps the count field instead (fail-closed).
        word_saturating: bool,
        /// Allow a pool growth while a frame is poisoned (mutant only).
        grow_while_poisoned: bool,
        /// Make `end` pop a mark while poisoned instead of unwinding the count
        /// (mutant only).
        end_pops_mark: bool,
        /// Make `get` ignore the poisoned state (mutant only).
        get_ignores_poison: bool,
    }

    impl Variant {
        const IMPLEMENTATION: Variant = Variant {
            shift_delta: 0,
            word_saturating: false,
            grow_while_poisoned: false,
            end_pops_mark: false,
            get_ignores_poison: false,
        };
    }

    /// The encoding arithmetic at one word width.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Model {
        bits: u32,
        variant: Variant,
    }

    /// A state of the transition system. `poisoned_depth` is not stored: it is
    /// `used >> shift` when `is_poisoned`, and zero otherwise.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    struct State {
        used: u128,
        pool_len: u128,
        marks: Vec<u128>,
    }

    /// The one API call a transition represents. `StartOk`/`StartFail` are the
    /// two allocation outcomes of `BN_CTX_start`; `GetReuse`/`GetGrow` are the
    /// two pool outcomes of `BN_CTX_get`; `GrowWhilePoisoned` is a mutant-only
    /// transition used to show that growth during poisoning breaks the encoding.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        StartOk,
        StartFail,
        GetReuse,
        GetGrow,
        End,
        GrowWhilePoisoned,
    }

    /// Finite exploration bounds. A transition that would leave them is not
    /// explored; the bounds are reported in the evidence document.
    #[derive(Clone, Copy, Debug)]
    struct Bounds {
        max_pool: u128,
        max_used: u128,
        max_marks: usize,
        max_depth: usize,
    }

    impl Bounds {
        fn small() -> Bounds {
            Bounds {
                max_pool: 4,
                max_used: 8,
                max_marks: 4,
                max_depth: 3,
            }
        }
    }

    #[derive(Default, Debug)]
    struct Stats {
        states: usize,
        edges: usize,
        arithmetic: usize,
    }

    impl Model {
        /// `bit_length(pool_len)`, which is the value of
        /// `usize::BITS - pool_len.leading_zeros()` at any width for a value
        /// that fits, and zero for an empty pool.
        fn base_shift(pool_len: u128) -> u32 {
            if pool_len == 0 {
                0
            } else {
                u128::BITS - pool_len.leading_zeros()
            }
        }

        fn mask(&self) -> u128 {
            (1u128 << self.bits) - 1
        }

        fn shift(&self, pool_len: u128) -> u32 {
            let base = Self::base_shift(pool_len) as i32;
            let shifted = base + i32::from(self.variant.shift_delta);
            if shifted <= 0 {
                0
            } else if shifted as u32 >= self.bits {
                self.bits
            } else {
                shifted as u32
            }
        }

        /// The largest representable poisoned-frame count.
        fn field_max(&self, pool_len: u128) -> u128 {
            self.mask() >> self.shift(pool_len)
        }

        fn is_poisoned(&self, used: u128, pool_len: u128) -> bool {
            used >> self.shift(pool_len) != 0
        }

        fn real_used(&self, used: u128, pool_len: u128) -> u128 {
            match self.shift(pool_len) {
                0 => 0,
                shift => used & ((1u128 << shift) - 1),
            }
        }

        /// The canonical encoding of `(real, depth)` at this pool length.
        fn encode(&self, real: u128, depth: u128, pool_len: u128) -> u128 {
            let shift = self.shift(pool_len);
            ((depth << shift) | real) & self.mask()
        }

        /// `BnCtx::poison_frame`, reproduced bit for bit. The implementation
        /// clamps the count to `field_max` and stays poisoned; the
        /// `word_saturating` mutant instead saturates the word and lets the
        /// left shift discard the carry, which is the fail-open behaviour the
        /// clamp removes.
        fn poison(&self, used: u128, pool_len: u128) -> u128 {
            let shift = self.shift(pool_len);
            let real = self.real_used(used, pool_len);
            let count = used >> shift;
            let next = if self.variant.word_saturating {
                if count == self.mask() {
                    count
                } else {
                    count + 1
                }
            } else {
                let cap = self.field_max(pool_len);
                if count >= cap {
                    cap
                } else {
                    count + 1
                }
            };
            (((next << shift) & self.mask()) | real) & self.mask()
        }

        /// `BnCtx::unpoison_frame`, reproduced bit for bit.
        fn unpoison(&self, used: u128, pool_len: u128) -> u128 {
            let shift = self.shift(pool_len);
            let real = self.real_used(used, pool_len);
            let count = used >> shift;
            if count <= 1 {
                real
            } else {
                (((count - 1) << shift) & self.mask()) | real
            }
        }

        fn depth(&self, state: &State) -> u128 {
            if self.is_poisoned(state.used, state.pool_len) {
                state.used >> self.shift(state.pool_len)
            } else {
                0
            }
        }

        /// Apply one API call. `None` means the call leaves the state unchanged
        /// (a refusal or a no-op) or would leave the exploration bounds.
        fn apply(&self, state: &State, step: Step, bounds: &Bounds) -> Option<State> {
            let poisoned = self.is_poisoned(state.used, state.pool_len);
            match step {
                Step::StartOk => {
                    if state.marks.len() >= bounds.max_marks {
                        return None;
                    }
                    let mark = if poisoned {
                        self.real_used(state.used, state.pool_len)
                    } else {
                        state.used
                    };
                    let mut next = state.clone();
                    next.marks.push(mark);
                    Some(next)
                }
                Step::StartFail => {
                    if poisoned && self.depth(state) >= bounds.max_depth as u128 {
                        return None;
                    }
                    Some(State {
                        used: self.poison(state.used, state.pool_len),
                        ..state.clone()
                    })
                }
                Step::GetReuse | Step::GetGrow => {
                    if poisoned && !self.variant.get_ignores_poison {
                        return None;
                    }
                    let ok = match step {
                        Step::GetReuse => state.used < state.pool_len,
                        _ => state.used >= state.pool_len,
                    };
                    if !ok {
                        return None;
                    }
                    let pool_len = if step == Step::GetGrow {
                        state.pool_len + 1
                    } else {
                        state.pool_len
                    };
                    let used = state.used + 1;
                    if pool_len > bounds.max_pool || used > bounds.max_used {
                        return None;
                    }
                    Some(State {
                        used,
                        pool_len,
                        marks: state.marks.clone(),
                    })
                }
                Step::End => {
                    if poisoned {
                        if self.variant.end_pops_mark {
                            if let Some(mark) = state.marks.last().copied() {
                                let mut next = state.clone();
                                next.marks.pop();
                                next.used = mark;
                                return Some(next);
                            }
                        }
                        Some(State {
                            used: self.unpoison(state.used, state.pool_len),
                            ..state.clone()
                        })
                    } else {
                        let mut next = state.clone();
                        next.used = next.marks.pop()?;
                        Some(next)
                    }
                }
                Step::GrowWhilePoisoned => {
                    if !poisoned || !self.variant.grow_while_poisoned {
                        return None;
                    }
                    if state.pool_len + 1 > bounds.max_pool {
                        return None;
                    }
                    Some(State {
                        pool_len: state.pool_len + 1,
                        ..state.clone()
                    })
                }
            }
        }
    }

    /// Every invariant a reachable state must satisfy.
    fn check_state(model: &Model, state: &State) -> Result<(), String> {
        if state.used > model.mask() {
            return Err(format!("used {} exceeds the word", state.used));
        }
        if state.pool_len > model.mask() {
            return Err(format!("pool_len {} exceeds the word", state.pool_len));
        }
        let shift = model.shift(state.pool_len);
        if model.is_poisoned(state.used, state.pool_len) {
            let real = model.real_used(state.used, state.pool_len);
            let depth = state.used >> shift;
            if depth == 0 {
                return Err("a poisoned state carries depth zero".into());
            }
            if depth > model.field_max(state.pool_len) {
                return Err(format!(
                    "poisoned depth {depth} exceeds the count field {} at pool {}",
                    model.field_max(state.pool_len),
                    state.pool_len
                ));
            }
            if real > state.pool_len {
                return Err(format!(
                    "frozen borrow count {real} exceeds pool {}",
                    state.pool_len
                ));
            }
            if state.used != model.encode(real, depth, state.pool_len) {
                return Err(format!(
                    "poisoned used {} is not the canonical encoding",
                    state.used
                ));
            }
        } else {
            if state.used > state.pool_len {
                return Err(format!(
                    "clean borrow count {} exceeds pool {}",
                    state.used, state.pool_len
                ));
            }
            if shift < model.bits && state.used >= (1u128 << shift) {
                return Err(format!(
                    "clean used {} reaches the poison range at pool {}",
                    state.used, state.pool_len
                ));
            }
        }
        // The mark stack is the authority's record of where each frame began:
        // it is non-decreasing, and no mark can exceed the live borrow count
        // (the frozen count while poisoned, `used` while clean).
        if let Some(last) = state.marks.last() {
            if state.marks.windows(2).any(|pair| pair[0] > pair[1]) {
                return Err("the mark stack is not non-decreasing".into());
            }
            let top_allowed = if model.is_poisoned(state.used, state.pool_len) {
                model.real_used(state.used, state.pool_len)
            } else {
                state.used
            };
            if *last > top_allowed {
                return Err(format!(
                    "mark {last} exceeds the live borrow count {top_allowed}"
                ));
            }
        }
        Ok(())
    }

    /// One explored transition: the state before and after, and the call.
    type Edge = (State, State, Step);

    /// Breadth-first exploration of the reachable state graph under `bounds`.
    fn reachable(model: &Model, bounds: &Bounds) -> Result<(Vec<Edge>, usize), String> {
        let mut initials = Vec::new();
        for pool_len in 0..=bounds.max_pool {
            initials.push(State {
                used: 0,
                pool_len,
                marks: Vec::new(),
            });
            for used in 1..=pool_len {
                // An outer frame opened at zero and has taken `used` temporaries.
                initials.push(State {
                    used,
                    pool_len,
                    marks: vec![0],
                });
            }
        }
        let steps = [
            Step::StartOk,
            Step::StartFail,
            Step::GetReuse,
            Step::GetGrow,
            Step::End,
            Step::GrowWhilePoisoned,
        ];
        let mut seen: HashSet<State> = HashSet::new();
        let mut frontier = Vec::new();
        for state in initials {
            if seen.insert(state.clone()) {
                frontier.push(state);
            }
        }
        let mut edges = Vec::new();
        while let Some(state) = frontier.pop() {
            for step in steps {
                if let Some(next) = model.apply(&state, step, bounds) {
                    edges.push((state.clone(), next.clone(), step));
                    if seen.insert(next.clone()) {
                        frontier.push(next);
                    }
                }
            }
            if seen.len() > 200_000 {
                return Err("the exploration bound was exceeded; the check is truncated".into());
            }
        }
        Ok((edges, seen.len()))
    }

    /// The encode/decode bijection, the nested-failure transitions, recovery,
    /// the no-growth-while-poisoned invariant, the saturation boundary, and the
    /// reachable state graph. Any one failing is returned as an error.
    fn check_transition_system(
        model: &Model,
        pools: &[u128],
        bounds: &Bounds,
    ) -> Result<Stats, String> {
        let mut stats = Stats::default();

        // 1. Encode/decode round trip, and clean/poison disjointness.
        for &pool in pools {
            if pool > model.mask() {
                return Err(format!("pool {pool} exceeds the word"));
            }
            let impl_shift = Model::base_shift(pool);
            let impl_field = model.mask() >> impl_shift;
            let depth_limit = if model.bits <= REDUCED_BITS {
                impl_field
            } else {
                core::cmp::min(impl_field, 64)
            };

            for used in 0..=pool {
                if model.is_poisoned(used, pool) {
                    return Err(format!(
                        "clean used {used} decodes as poisoned at pool {pool}"
                    ));
                }
                if model.real_used(used, pool) != used {
                    return Err(format!("clean used {used} loses its value at pool {pool}"));
                }
                if model.encode(used, 0, pool) != used {
                    return Err(format!("depth-0 encoding of {used} is not itself"));
                }
                stats.arithmetic += 1;
            }

            for depth in 1..=depth_limit {
                for real in 0..=pool {
                    let encoded = model.encode(real, depth, pool);
                    if !model.is_poisoned(encoded, pool) {
                        return Err(format!(
                            "poisoned (real {real}, depth {depth}) at pool {pool} decodes clean"
                        ));
                    }
                    if model.real_used(encoded, pool) != real {
                        return Err(format!(
                            "poisoned (real {real}, depth {depth}) at pool {pool} decodes real {}",
                            model.real_used(encoded, pool)
                        ));
                    }
                    if (encoded >> model.shift(pool)) != depth {
                        return Err(format!(
                            "poisoned (real {real}, depth {depth}) at pool {pool} loses its depth"
                        ));
                    }
                    if encoded <= pool {
                        return Err(format!(
                            "poisoned encoding {encoded} collides with the clean range 0..={pool}"
                        ));
                    }
                    stats.arithmetic += 1;
                }
            }

            // 2. One refused start then one end restores the exact borrow count.
            if impl_field > 0 {
                for used in 0..=pool {
                    let poisoned = model.poison(used, pool);
                    if poisoned != model.encode(used, 1, pool) {
                        return Err(format!(
                            "poison({used}) at pool {pool} is not encode({used}, 1)"
                        ));
                    }
                    if model.unpoison(poisoned, pool) != used {
                        return Err(format!("unpoison does not restore {used} at pool {pool}"));
                    }
                    stats.arithmetic += 1;
                }
            }
        }

        // 3. Nested failure: start refused, get refused, start again, one end
        // unwinds exactly one level, and the outer marks are not consumed.
        for pool in 0..=bounds.max_pool {
            for used in 0..=pool {
                for outer in [Vec::new(), vec![0u128]] {
                    let outer_marks = outer.clone();
                    let start = State {
                        used,
                        pool_len: pool,
                        marks: outer,
                    };
                    let first = model
                        .apply(&start, Step::StartFail, bounds)
                        .ok_or_else(|| format!("start-fail refused at pool {pool}"))?;
                    if !model.is_poisoned(first.used, pool) {
                        return Err("a refused start did not poison the frame".into());
                    }
                    if model.apply(&first, Step::GetReuse, bounds).is_some()
                        || model.apply(&first, Step::GetGrow, bounds).is_some()
                    {
                        return Err("a poisoned frame handed out a temporary".into());
                    }
                    let second = model
                        .apply(&first, Step::StartFail, bounds)
                        .ok_or_else(|| format!("second start-fail refused at pool {pool}"))?;
                    let one_end = model
                        .apply(&second, Step::End, bounds)
                        .ok_or_else(|| format!("end refused at pool {pool}"))?;
                    if model.depth(&one_end) != 1 {
                        return Err(format!(
                            "one end unwound {} levels instead of one",
                            model.depth(&second) - model.depth(&one_end)
                        ));
                    }
                    if model.real_used(one_end.used, pool) != used {
                        return Err("one end changed the frozen borrow count".into());
                    }
                    let two_ends = model
                        .apply(&one_end, Step::End, bounds)
                        .ok_or_else(|| format!("second end refused at pool {pool}"))?;
                    if model.is_poisoned(two_ends.used, pool) || two_ends.used != used {
                        return Err(format!(
                            "recovery restored {} instead of {used}",
                            two_ends.used
                        ));
                    }
                    if two_ends.marks != outer_marks {
                        return Err("poisoning added or consumed an outer mark".into());
                    }
                }
            }
        }

        // 4. Arithmetic recovery for every depth, at every clean borrow count.
        for pool in 0..=bounds.max_pool {
            for used in 0..=pool {
                for depth in 1..=bounds.max_depth as u128 {
                    if depth > model.field_max(pool) {
                        continue;
                    }
                    let mut encoded = used;
                    for level in 1..=depth {
                        encoded = model.poison(encoded, pool);
                        if encoded != model.encode(used, level, pool) {
                            return Err(format!(
                                "poison step {level} at pool {pool} diverged from encode"
                            ));
                        }
                        if model.real_used(encoded, pool) != used {
                            return Err("poisoning moved the frozen borrow count".into());
                        }
                    }
                    for level in (1..=depth).rev() {
                        encoded = model.unpoison(encoded, pool);
                        let expected = if level == 1 {
                            used
                        } else {
                            model.encode(used, level - 1, pool)
                        };
                        if encoded != expected {
                            return Err(format!(
                                "unpoison step {level} at pool {pool} gave {encoded}, expected {expected}"
                            ));
                        }
                    }
                    if model.is_poisoned(encoded, pool) || encoded != used {
                        return Err("recovery did not restore the borrow count".into());
                    }
                }
            }
        }

        // 5. Saturation. The count field is `bits - shift` bits wide. The
        // implementation clamps the count to `field_max` before shifting, so a
        // full count stays poisoned. A word-saturating count one past the
        // field's maximum is discarded by the left shift and drops to the real
        // range — the fail-open state the repair removes, which the
        // `word_saturating` mutation reproduces.
        if model.bits == REDUCED_BITS || model.bits == IMPL_BITS {
            let boundary_pool: u128 = if model.bits == REDUCED_BITS {
                1u128 << (REDUCED_BITS - 2)
            } else {
                1u128 << 62
            };
            let shift = model.shift(boundary_pool);
            let field = model.field_max(boundary_pool);
            if field != 1 {
                return Err(format!(
                    "expected a one-bit count field at the boundary, got {field}"
                ));
            }
            let full = model.encode(0, field, boundary_pool);
            let clamped = model.poison(full, boundary_pool);
            if !model.is_poisoned(clamped, boundary_pool) {
                return Err(format!(
                    "the count field at shift {shift} dropped to a clean state at its boundary"
                ));
            }
            if clamped != full {
                return Err(format!(
                    "the count field at shift {shift} did not clamp at its maximum"
                ));
            }
            // A multi-bit field at a small shift: drive the count to its maximum
            // and check the clamp keeps both the poison and the canonical
            // encoding. The real arithmetic is driven with the same shape by
            // `a_full_count_field_stays_poisoned_and_refuses_a_temporary`.
            let small_pool: u128 = 4;
            let small_shift = model.shift(small_pool);
            let small_field = model.field_max(small_pool);
            if small_field >= 2 {
                let at_max = model.encode(1, small_field, small_pool);
                let clamped = model.poison(at_max, small_pool);
                if !model.is_poisoned(clamped, small_pool)
                    || model.real_used(clamped, small_pool) != 1
                    || clamped != at_max
                {
                    return Err(format!(
                        "a full count field at shift {small_shift} did not stay poisoned and canonical"
                    ));
                }
                stats.arithmetic += 1;
            }
            let full_zero = model.encode(0, model.mask(), 0);
            if !model.is_poisoned(full_zero, 0) || model.poison(full_zero, 0) != full_zero {
                return Err("the shift-zero field did not saturate at the word maximum".into());
            }
            stats.arithmetic += 2;
        }

        // 6. The reachable state graph and its edge invariants.
        let (edges, states) = reachable(model, bounds)?;
        stats.states = states;
        stats.edges = edges.len();
        for (from, to, step) in &edges {
            check_state(model, from)?;
            check_state(model, to)?;
            let from_poisoned = model.is_poisoned(from.used, from.pool_len);
            if from_poisoned && to.pool_len != from.pool_len {
                return Err(format!(
                    "the pool grew from {} to {} while poisoned ({step:?})",
                    from.pool_len, to.pool_len
                ));
            }
            if matches!(step, Step::GetReuse | Step::GetGrow) && from_poisoned {
                return Err("a get transition was taken from a poisoned state".into());
            }
            match step {
                Step::StartFail => {
                    // A refused start adds one level, until the count field is
                    // full; beyond that it clamps and the depth is unchanged.
                    let from_depth = model.depth(from);
                    let expected = core::cmp::min(from_depth + 1, model.field_max(from.pool_len));
                    if model.depth(to) != expected {
                        return Err(format!(
                            "start-fail at depth {from_depth} gave depth {} instead of {expected}",
                            model.depth(to)
                        ));
                    }
                }
                Step::End if from_poisoned => {
                    if model.depth(to) + 1 != model.depth(from) {
                        return Err("end did not remove exactly one poisoned level".into());
                    }
                    if model.real_used(to.used, from.pool_len)
                        != model.real_used(from.used, from.pool_len)
                    {
                        return Err("end moved the frozen borrow count".into());
                    }
                }
                Step::End if to.used > from.used => {
                    return Err("a clean end increased the borrow count".into());
                }
                _ => {}
            }
        }

        Ok(stats)
    }

    /// A context carrying dummy non-null pool pointers. The arithmetic under
    /// test never dereferences a pool slot; only `BN_CTX_get` would, and it is
    /// only called on contexts built by `BN_CTX_new` below.
    fn dummy_ctx(pool_len: usize, used: usize) -> BnCtx {
        let mut pool = Vec::with_capacity(pool_len);
        for _ in 0..pool_len {
            pool.push(NonNull::<BigNum>::dangling().as_ptr());
        }
        BnCtx {
            pool,
            used,
            marks: Vec::new(),
            mont: core::ptr::null_mut(),
            libctx: core::ptr::null_mut(),
        }
    }

    /// The poisoned depth of a live context, for the tests that drive the public
    /// API.
    ///
    /// # Safety
    ///
    /// `ctx` must be live for the duration of the call.
    unsafe fn live_depth(ctx: *mut BnCtx) -> usize {
        // SAFETY: the caller's contract is that `ctx` is live.
        let c = unsafe { &*ctx };
        if c.is_poisoned() {
            c.used >> c.poison_shift()
        } else {
            0
        }
    }

    #[test]
    fn the_poison_arithmetic_refines_the_model_at_64_bits() {
        let model = Model {
            bits: IMPL_BITS,
            variant: Variant::IMPLEMENTATION,
        };
        for pool_len in 0..=16usize {
            for used in 0..=pool_len {
                let mut ctx = dummy_ctx(pool_len, used);
                assert_eq!(
                    ctx.poison_shift(),
                    Model::base_shift(pool_len as u128),
                    "the model's shift must be the implementation's"
                );
                assert_eq!(
                    ctx.is_poisoned(),
                    model.is_poisoned(used as u128, pool_len as u128)
                );
                for depth in 1..=16u128 {
                    ctx.poison_frame();
                    let expected = model.encode(used as u128, depth, pool_len as u128);
                    assert_eq!(
                        ctx.used as u128, expected,
                        "poison frame {depth} at pool {pool_len}, used {used}"
                    );
                    assert!(ctx.is_poisoned());
                    assert_eq!(ctx.real_used(), used);
                }
                for depth in (1..=16u128).rev() {
                    ctx.unpoison_frame();
                    let expected = if depth == 1 {
                        used as u128
                    } else {
                        model.encode(used as u128, depth - 1, pool_len as u128)
                    };
                    assert_eq!(ctx.used as u128, expected, "unpoison at depth {depth}");
                }
                assert!(!ctx.is_poisoned());
                assert_eq!(ctx.used, used);
            }
        }
    }

    /// Drive the real count field to its maximum at a small shift and check the
    /// clamp keeps the frame poisoned, so `BN_CTX_get` still refuses.
    ///
    /// The poisoned state is forged directly into `used`, which the public API
    /// cannot do: a real episode costs one refused `BN_CTX_start` per level, so
    /// reaching `usize::MAX >> shift` would need an unrealistic number of failed
    /// allocations. `dummy_ctx` is test-only and its pool slots are dangling;
    /// `BN_CTX_get` returns before dereferencing any of them because the frame is
    /// poisoned. This checks the arithmetic at the boundary, not a reachable API
    /// state — the reachability bound is §4 of
    /// `evidence/frc/BNCTX-POISON-MODEL.md`.
    #[test]
    fn a_full_count_field_stays_poisoned_and_refuses_a_temporary() {
        // `pool_len = 4` gives `shift = 3`, so the count occupies every bit above
        // the low three: a maximum no realistic sequence of refused frames can
        // reach, and exactly the field a naive word saturation would truncate.
        let pool_len = 4usize;
        let shift = Model::base_shift(pool_len as u128);
        assert_eq!(shift, 3, "the case is meant to have a small shift");
        let field_max = usize::MAX >> shift;
        let real = 2usize;
        let used = (field_max << shift) | real;
        assert_eq!(
            used >> shift,
            field_max,
            "the forged count is at its maximum"
        );
        assert_eq!(
            used & ((1usize << shift) - 1),
            real,
            "the real count is in the low bits"
        );

        let mut ctx = Box::new(dummy_ctx(pool_len, used));
        assert!(ctx.is_poisoned(), "a full count field is still poisoned");
        // SAFETY: `ctx` is live and uniquely owned for the call. It is poisoned,
        // so `BN_CTX_get` returns null before reading any dangling pool slot.
        let first = unsafe { BN_CTX_get(&mut *ctx as *mut BnCtx) };
        assert!(
            first.is_null(),
            "a full count field must still refuse a temporary"
        );

        let before = ctx.used;
        ctx.poison_frame();
        assert_eq!(ctx.used, before, "the clamp must not move the encoding");
        assert_eq!(
            ctx.used >> shift,
            field_max,
            "the count stays at its maximum"
        );
        assert!(ctx.is_poisoned(), "the clamp must fail closed, not open");
        assert_eq!(
            ctx.real_used(),
            real,
            "the frozen borrow count is preserved"
        );
        // SAFETY: as above — still live, uniquely owned, and still poisoned.
        let clamped = unsafe { BN_CTX_get(&mut *ctx as *mut BnCtx) };
        assert!(
            clamped.is_null(),
            "a clamped frame must still refuse a temporary"
        );

        ctx.unpoison_frame();
        assert_eq!(
            ctx.used >> shift,
            field_max - 1,
            "one end removes one level"
        );
        assert_eq!(ctx.real_used(), real, "unwinding preserves the real count");
        assert!(
            ctx.is_poisoned(),
            "still poisoned until the last level unwinds"
        );
        // SAFETY: as above — still live, uniquely owned, and still poisoned.
        let remaining = unsafe { BN_CTX_get(&mut *ctx as *mut BnCtx) };
        assert!(
            remaining.is_null(),
            "the remaining levels must still refuse a temporary"
        );
    }

    #[test]
    fn a_poisoned_context_refuses_a_temporary_and_cannot_grow_the_pool() {
        use crate::runtime::alloc::test_fail;

        // SAFETY: every context is live for the calls made on it, every
        // start/end pair below is balanced, and the site-discovering context is
        // freed before the subject is created.
        unsafe {
            let discover = BN_CTX_new();
            assert!(!discover.is_null());
            let sites = test_fail::sites_reached(|| {
                BN_CTX_start(discover);
                true
            });
            BN_CTX_free(discover);
            assert_eq!(
                sites.len(),
                1,
                "the mark growth must be one allocation site"
            );

            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());
            let guard = test_fail::fail_at_site(sites[0]);
            BN_CTX_start(ctx); // refused: the frame is poisoned
            let pool_len = (*ctx).pool.len();
            let used = (*ctx).used;
            assert!(BN_CTX_get(ctx).is_null(), "a poisoned frame must refuse");
            assert_eq!(
                (*ctx).pool.len(),
                pool_len,
                "a refusal must not grow the pool"
            );
            assert_eq!((*ctx).used, used, "a refusal must not move the encoding");
            BN_CTX_end(ctx);
            drop(guard);
            assert_eq!(live_depth(ctx), 0, "the poison must be scoped to the frame");
            BN_CTX_free(ctx);
        }
    }

    #[test]
    fn a_refused_start_inside_a_frame_unwinds_exactly_one_level() {
        use crate::runtime::alloc::test_fail;

        // SAFETY: every context is live for the calls made on it and every
        // start/end pair is balanced.
        unsafe {
            let discover = BN_CTX_new();
            assert!(!discover.is_null());
            let sites = test_fail::sites_reached(|| {
                BN_CTX_start(discover);
                true
            });
            BN_CTX_free(discover);

            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());
            let guard = test_fail::fail_at_site(sites[0]);
            BN_CTX_start(ctx); // refused frame #1
            assert!(BN_CTX_get(ctx).is_null());
            BN_CTX_start(ctx); // refused frame #2
            assert_eq!(live_depth(ctx), 2, "two refused starts are two levels");
            BN_CTX_end(ctx);
            assert_eq!(live_depth(ctx), 1, "one end unwinds one level, not two");
            assert!(BN_CTX_get(ctx).is_null(), "the outer poison still refuses");
            BN_CTX_end(ctx);
            assert_eq!(live_depth(ctx), 0);
            drop(guard);

            BN_CTX_start(ctx);
            let p = BN_CTX_get(ctx);
            assert!(!p.is_null(), "a later frame must not inherit the poison");
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
        }
    }

    #[test]
    fn recovery_restores_a_nonzero_borrow_count_and_outer_marks() {
        use crate::runtime::alloc::test_fail;

        // SAFETY: every context is live for the calls made on it and every
        // start/end pair is balanced.
        unsafe {
            let discover = BN_CTX_new();
            assert!(!discover.is_null());
            let sites = test_fail::sites_reached(|| {
                BN_CTX_start(discover);
                true
            });
            BN_CTX_free(discover);

            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());
            // Fill the mark stack to its capacity, taking one temporary per
            // frame, so the next `BN_CTX_start` must allocate and can be made
            // to fail. The loop reads the real stack, not an assumed capacity.
            let mut frames = 0usize;
            loop {
                if (*ctx).marks.len() == (*ctx).marks.capacity() && (*ctx).marks.capacity() > 0 {
                    break;
                }
                BN_CTX_start(ctx);
                assert!(!BN_CTX_get(ctx).is_null());
                frames += 1;
                assert!(frames <= 64, "the mark stack did not fill");
            }
            let used_before = (*ctx).used;
            let pool_before = (*ctx).pool.len();
            assert!(used_before > 0, "the recovery case must have live borrows");

            let guard = test_fail::fail_at_site(sites[0]);
            BN_CTX_start(ctx); // poisoned on top of the live frames
            assert!((*ctx).is_poisoned());
            assert!(BN_CTX_get(ctx).is_null());
            assert_eq!((*ctx).pool.len(), pool_before, "no growth while poisoned");
            BN_CTX_end(ctx);
            assert_eq!(
                (*ctx).used,
                used_before,
                "recovery must restore used exactly"
            );
            assert!(!(*ctx).is_poisoned());
            drop(guard);

            while !(*ctx).marks.is_empty() {
                BN_CTX_end(ctx);
            }
            assert_eq!(
                (*ctx).used,
                0,
                "unwinding every outer frame returns the pool"
            );
            BN_CTX_free(ctx);
        }
    }

    #[test]
    fn the_poison_transition_system_is_checked_exhaustively_at_a_reduced_width(
    ) -> Result<(), String> {
        let model = Model {
            bits: REDUCED_BITS,
            variant: Variant::IMPLEMENTATION,
        };
        let pools: Vec<u128> = (0..=(1u128 << REDUCED_BITS) - 1).collect();
        let stats = check_transition_system(&model, &pools, &Bounds::small())?;
        eprintln!("poison model, reduced width: {stats:?}");
        assert!(
            stats.arithmetic > 50_000,
            "the reduced-width enumeration is unexpectedly small: {stats:?}"
        );
        assert!(
            stats.states > 100,
            "the reachable state graph is unexpectedly small: {stats:?}"
        );
        Ok(())
    }

    #[test]
    fn the_poison_transition_system_is_checked_over_a_bounded_grid_at_64_bits() -> Result<(), String>
    {
        let model = Model {
            bits: IMPL_BITS,
            variant: Variant::IMPLEMENTATION,
        };
        let pools: Vec<u128> = (0..=63).collect();
        let stats = check_transition_system(&model, &pools, &Bounds::small())?;
        eprintln!("poison model, 64-bit grid: {stats:?}");
        assert!(
            stats.arithmetic > 100_000,
            "the 64-bit grid enumeration is unexpectedly small: {stats:?}"
        );
        assert!(
            stats.states > 100,
            "the reachable state graph is unexpectedly small"
        );
        Ok(())
    }

    #[test]
    fn each_mutation_of_the_transition_system_is_caught() -> Result<(), String> {
        let small8: Vec<u128> = (0..=255).collect();
        let small64: Vec<u128> = (0..=63).collect();
        let cases: Vec<(&str, u32, Vec<u128>, Variant)> = vec![
            (
                "shift-down-by-one",
                IMPL_BITS,
                small64.clone(),
                Variant {
                    shift_delta: -1,
                    ..Variant::IMPLEMENTATION
                },
            ),
            (
                "shift-up-by-one",
                REDUCED_BITS,
                small8.clone(),
                Variant {
                    shift_delta: 1,
                    ..Variant::IMPLEMENTATION
                },
            ),
            (
                "word-saturating-count",
                REDUCED_BITS,
                small8.clone(),
                Variant {
                    word_saturating: true,
                    ..Variant::IMPLEMENTATION
                },
            ),
            (
                "growth-while-poisoned",
                REDUCED_BITS,
                small8.clone(),
                Variant {
                    grow_while_poisoned: true,
                    ..Variant::IMPLEMENTATION
                },
            ),
            (
                "end-pops-a-mark-while-poisoned",
                REDUCED_BITS,
                small8.clone(),
                Variant {
                    end_pops_mark: true,
                    ..Variant::IMPLEMENTATION
                },
            ),
            (
                "get-ignores-the-poison",
                REDUCED_BITS,
                small8,
                Variant {
                    get_ignores_poison: true,
                    ..Variant::IMPLEMENTATION
                },
            ),
        ];
        for (name, bits, pools, variant) in cases {
            let model = Model { bits, variant };
            let result = check_transition_system(&model, &pools, &Bounds::small());
            if result.is_ok() {
                return Err(format!("mutation {name} was not caught"));
            }
            if let Err(reason) = result {
                eprintln!("mutation {name}: caught: {reason}");
            }
        }
        Ok(())
    }
}
