//! Phase 5 — the `BN_*` random family of `crypto/bn/bn_rand.c`.
//!
//! ## Landed in D314
//!
//! Every public entry point below reaches `RAND_bytes_ex` / `RAND_priv_bytes_ex`, which
//! landed in D313 as `crate::rand::rand_lib`, and `ossl_bn_get_libctx`
//! (`crypto/bn/bn_ctx.c:243`), which landed with them in `crate::bn::ctx`. The module
//! compiles unchanged from the transcription: not one call was watered down to make it
//! link, because a version that stubbed the RNG would be a different observable
//! contract rather than a smaller one.
//!
//! ## Callees, all present
//!
//! * `crate::rand::rand_lib::RAND_bytes_ex` / `RAND_priv_bytes_ex` — the authority's
//!   signatures, from `include/openssl/rand.h`:
//!   `int RAND_bytes_ex(OSSL_LIB_CTX *libctx, unsigned char *buf, size_t num,
//!   unsigned int strength)` and the `_priv_` twin.
//! * `crate::bn::ctx::ossl_bn_get_libctx` — an internal declared in
//!   `include/crypto/bn.h:126`. It reads the `libctx` field `BN_CTX_new_ex` stores,
//!   which is the field that function used to accept and discard; the half of
//!   `OBL-BN-CTX-LIBCTX-SELECTION` that remains is *using* the context to select a
//!   provider, which is Phase 6's.
//!
//! Every other callee — `BN_zero_ex`, `BN_bin2bn`, `BN_num_bits`, `BN_is_zero`,
//! `BN_is_bit_set`, `BN_cmp`, `BN_sub`, `BN_set_flags`, `CRYPTO_malloc`
//! and `CRYPTO_clear_free` — was already in the crate with the authority's
//! signature. (`BN_set_flags` is used only by the out-of-scope tail, below.)
//!
//! ## Scope: lines 19–239, and what is deliberately left
//!
//! The authority file is 412 lines. Transcribed here are the public random family
//! and its two static helpers, `crypto/bn/bn_rand.c:19-239`: the `BNRAND_FLAG`
//! enum, `bnrand`, `BN_rand_ex`/`BN_rand`/`BN_bntest_rand`,
//! `BN_priv_rand_ex`/`BN_priv_rand`, `bnrand_range`, the four `_range` entry points
//! and the two deprecated `BN_pseudo_*` forwards.
//!
//! The file continues past line 239 with `ossl_bn_priv_rand_range_fixed_top`
//! (`:241-283`), `ossl_bn_gen_dsa_nonce_fixed_top` (`:293-395`) and
//! `BN_generate_dsa_nonce` (`:397-412`). **D314 deferred the first two and D333 landed them,
//! because their first caller arrived**: they are `crypto/dsa/dsa_ossl.c`'s nonce draws, and
//! without them the `DSA` method table's own `dsa_do_sign`/`dsa_sign_setup` members have no
//! body — which would have left the whole `crypto/dsa/` object layer with no table to read.
//! What D314 recorded about them is still true and is why they are ports rather than
//! transcriptions: the first needs `ossl_bn_mask_bits_fixed_top` and the fixed-top
//! representation in `bn_lib.c`, and the second is the same plus the EVP digest front and
//! `SHA512`, which Phase 6/7 landed. Both sites say which half is written and which is named.
//! **`BN_generate_dsa_nonce` landed with D418.** It is an *export* of `bn.h` and its whole body is
//! the second function above plus `bn_correct_top`, so until Phase 9 activated it was the one
//! name in `crypto/bn/bn_rand.c` that belonged to this file and was withheld: writing it earlier
//! would have moved another stratum's ledger for the sake of one line, which is the boundary
//! D327's rule draws. The three error sites it had already arranged (`BN_RAND_332`, `_338`,
//! `_385`) are its own `BN_R_PRIVATE_KEY_TOO_LARGE`, `BN_R_NO_SUITABLE_DIGEST` and
//! `ERR_R_INTERNAL_ERROR`, so they are now reachable through it rather than generated-and-unused.
//!
//! ## Macro spellings, checked rather than assumed
//!
//! The brief expected `BN_priv_rand` to be a macro in the header. On this authority
//! it is not: every name in the family is a real function in
//! `include/openssl/bn.h:216-232`, and `grep -n "BN_priv_rand" include/openssl/bn.h`
//! answers a prototype rather than a `#define`. The two names this file does meet
//! that the header spells as macros are handled the way the crate already handles
//! its kind:
//!
//! * `BN_zero`, which the authority's `bnrand`/`bnrand_range` call, is
//!   `#define BN_zero(a) BN_zero_ex(a)` (`bn.h:201`), so it is transcribed as the
//!   function behind it, `BN_zero_ex` — exactly as `src/bn/bignum.rs` documents.
//! * `BN_num_bytes` is `((BN_num_bits(a) + 7) / 8)`; this file does not use it.
//!
//! `BN_pseudo_rand` and `BN_pseudo_rand_range` are functions behind
//! `#ifndef OPENSSL_NO_DEPRECATED_3_0`, and this profile defines no
//! `OPENSSL_NO_DEPRECATED_*` (D172), so both are compiled by the authority and both
//! are transcribed.
//!
//! SPDX-License-Identifier: Apache-2.0

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]

use core::ffi::{c_int, c_uchar, c_uint, c_void};

use crate::bn::arith::{BN_cmp, BN_sub, BN_ucmp};
use crate::bn::bignum::{
    as_ref, BN_bin2bn, BN_is_bit_set, BN_is_zero, BN_num_bits, BN_set_flags, BN_zero_ex, BigNum,
    BN_FLG_CONSTTIME,
};
use crate::bn::ctx::BnCtx;
use crate::crypto_abi::OPENSSL_cleanse;
use crate::crypto_abi::{CRYPTO_clear_free, CRYPTO_malloc};
use crate::ffi::guard_ffi;
use crate::rand::rand_lib::{RAND_bytes_ex, RAND_priv_bytes_ex};
use crate::runtime::err::err_sites::{
    BN_RAND_140, BN_RAND_145, BN_RAND_180, BN_RAND_193, BN_RAND_248, BN_RAND_253, BN_RAND_271,
    BN_RAND_332, BN_RAND_338, BN_RAND_385, BN_RAND_98,
};
use crate::runtime::err::raise_site;

/// The authority translation unit, for the `CRYPTO_malloc`/`CRYPTO_clear_free`
/// records `bnrand` makes.
const FILE: &core::ffi::CStr = c"crypto/bn/bn_rand.c";
/// The authority passes `__LINE__`, inert under `OPENSSL_NO_CRYPTO_MDEBUG`.
const LINE: c_int = 0;

/// `BN_RAND_TOP_ANY` — `include/openssl/bn.h:80`.
pub(crate) const BN_RAND_TOP_ANY: c_int = -1;
/// `BN_RAND_TOP_ONE` — `include/openssl/bn.h:81`.
///
/// Nothing in this file reads it; `bn_prime.c:563`, `bn_x931p.c:178` and
/// `bn_x931p.c:234` do, all three transcribed in `crate::bn::primes`.
pub(crate) const BN_RAND_TOP_ONE: c_int = 0;
/// `BN_RAND_TOP_TWO` — `include/openssl/bn.h:82`.
///
/// Nothing in this file reads it; `bn_prime.c:496` and `bn_x931p.c:178` do, both
/// transcribed in `crate::bn::primes`.
pub(crate) const BN_RAND_TOP_TWO: c_int = 1;
/// `BN_RAND_BOTTOM_ANY` — `include/openssl/bn.h:85`.
pub(crate) const BN_RAND_BOTTOM_ANY: c_int = 0;
/// `BN_RAND_BOTTOM_ODD` — `include/openssl/bn.h:86`.
///
/// Nothing in this file reads it; `bn_prime.c:496`, `bn_prime.c:563` and
/// `bn_rsa_fips186_4.c:215` do. The first two are transcribed in `crate::bn::primes`;
/// the third is Phase 8's RSA key generation and is not in this crate.
pub(crate) const BN_RAND_BOTTOM_ODD: c_int = 1;

/// The authority's `BNRAND_FLAG` (`crypto/bn/bn_rand.c:19-23`): which RNG a draw
/// comes from, and whether the bug-hunting patterner runs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BnrandFlag {
    /// `NORMAL` — `RAND_bytes_ex`.
    Normal,
    /// `TESTING` — `RAND_priv_bytes_ex` for the fill, then `RAND_bytes_ex` per byte
    /// for the patterner. That asymmetry is the authority's and is kept.
    Testing,
    /// `PRIVATE` — `RAND_priv_bytes_ex`.
    Private,
}

// ---------------------------------------------------------------------------------------------
// Ownership seam
// ---------------------------------------------------------------------------------------------

/// A temporary random buffer owned by the function that allocates it.
///
/// The block stays the `CRYPTO_malloc(bytes, FILE, LINE)` the authority makes, at the authority's
/// own size and site, because a Rust `Box`/`Vec` would hide the allocation and its release from a
/// caller-installed `CRYPTO_set_mem_functions` hook. Only its *ownership* is this type:
/// [`Self::new`] allocates it, `Drop` is the authority's own cleansing
/// `OPENSSL_clear_free(buf, bytes)`, and [`Self::as_mut_slice`] hands the caller a `&mut [u8]`
/// derived from the owner rather than a raw pointer.
struct OwnedBuf {
    ptr: *mut u8,
    len: usize,
}

impl OwnedBuf {
    /// `CRYPTO_malloc(len, FILE, LINE)`, zero-initialised, or `None` when the allocator answers
    /// NULL.
    ///
    /// The authority allocates these draw buffers with `OPENSSL_malloc` and fills them (from the
    /// DRBG, or from the digest loop) before they are read. The owner establishes that initial
    /// state itself — zero is a valid `u8` — so [`Self::as_mut_slice`] can never lend a reference
    /// over uninitialised storage (AGENTS.md §2). The allocation event (same size, `file`, `line`)
    /// is unchanged.
    fn new(len: usize) -> Option<OwnedBuf> {
        // `CRYPTO_malloc` is a safe function: it answers NULL or a fresh, exclusively owned block of
        // `len` bytes.
        let raw = unsafe {
            // SAFETY: `file` is NULL or a NUL-terminated coordinate valid for the call (a static literal/default, or a precondition established by the calling boundary), so `malloc_request`/the installed hook may read it.
            CRYPTO_malloc(len, FILE.as_ptr(), LINE)
        }
        .cast::<u8>();
        if raw.is_null() {
            None
        } else {
            // SAFETY: `raw` is a live block of `len` writable bytes this call exclusively owns,
            // and writing zero through the raw pointer before any typed view exists is defined.
            unsafe { core::ptr::write_bytes(raw, 0u8, len) };
            Some(OwnedBuf { ptr: raw, len })
        }
    }

    /// The owned bytes, as a mutable slice.
    ///
    /// Sound for a safe caller: [`Self::new`] initialises the whole extent before the handle is
    /// returned, so the slice never covers uninitialised storage.
    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` is the live, initialised block this handle owns, `self.len` its
        // length, and `&mut self` proves exclusive access for the returned borrow's lifetime.
        unsafe { core::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    /// The block's writable start, for the calls that take a raw pointer.
    fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }
}

impl Drop for OwnedBuf {
    /// The block's single release, through the authority's own cleansing
    /// `OPENSSL_clear_free(buf, bytes)` at its own file/line.
    fn drop(&mut self) {
        // SAFETY: `self.ptr` is the block this handle owns and has not released; the authority's
        // own cleansing free is the whole release.
        unsafe { CRYPTO_clear_free(self.ptr.cast(), self.len, FILE.as_ptr(), LINE) };
    }
}

/// `static int bnrand(BNRAND_FLAG flag, BIGNUM *rnd, int bits, int top, int bottom,
/// unsigned int strength, BN_CTX *ctx)` — `crypto/bn/bn_rand.c:25-100`.
///
/// The temporary buffer is the authority's `OPENSSL_malloc(bytes)` released with
/// `OPENSSL_clear_free`, so it is allocated and released through this crate's
/// `CRYPTO_malloc`/`CRYPTO_clear_free` and a program that installs memory hooks
/// sees it exactly as it sees the authority's. It is the *only* allocation here:
/// `BN_bin2bn` owns the result.
///
/// `bn_check_top(rnd)` at the authority's `err` label is a `BN_DEBUG`-only
/// assertion, so it is a no-op on this profile and is not written.
///
/// # Safety
///
/// `rnd` must be null or a live, uniquely-owned `BIGNUM`; `ctx` must be null or a
/// live `BN_CTX`.
pub(crate) unsafe fn bnrand(
    flag: BnrandFlag,
    rnd: *mut BigNum,
    bits: c_int,
    top: c_int,
    bottom: c_int,
    strength: c_uint,
    ctx: *mut BnCtx,
) -> c_int {
    if bits == 0 {
        if top != BN_RAND_TOP_ANY || bottom != BN_RAND_BOTTOM_ANY {
            // The authority's `goto toosmall`.
            // SAFETY: a compile-time-constant site.
            unsafe { raise_site(&BN_RAND_98) };
            return 0;
        }
        // SAFETY: `rnd` is null-or-live per this function's `# Safety` section. The
        // authority writes the `BN_zero` macro here; this is its body.
        unsafe { BN_zero_ex(rnd) };
        return 1;
    }
    if bits < 0 || (bits == 1 && top > 0) {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&BN_RAND_98) };
        return 0;
    }

    // `(bits + 7) / 8` in the authority. `bits` is a caller-supplied `int`, so the
    // authority's own addition can overflow; `wrapping_add` gives the same low
    // result for every `bits` a caller can actually allocate and, unlike `+`, cannot
    // panic a debug build.
    let bytes = bits.wrapping_add(7) / 8;
    let bit = (bits - 1) % 8;
    // `mask = 0xff << (bit + 1)` is the authority's `int`, but only its low eight
    // bits survive `buf[0] &= ~mask`, so the complement is taken in a `u8` and the
    // two agree byte for byte.
    let mask: u8 = (0xffu32 << (bit as u32 + 1)) as u8;

    // The authority reads the context's library context here, through
    // `ossl_bn_get_libctx` (`crypto/bn/bn_ctx.c:243`).
    // SAFETY: `ctx` is null-or-live per this function's `# Safety` section.
    let libctx: *mut c_void = unsafe { crate::bn::ctx::ossl_bn_get_libctx(ctx) };

    // SAFETY: `CRYPTO_malloc` needs no caller pointer and answers null on failure.
    let mut buf = match OwnedBuf::new(bytes as usize) {
        Some(buf) => buf,
        None => {
            // The authority's `goto err` with `ret == 0`; the buffer is null, so the
            // clearing free has nothing to release.
            return 0;
        }
    };

    let ret = (|| -> c_int {
        // The owner hands out a `&mut [u8]` for exactly `bytes` bytes; `bytes >= 1` because
        // `bits >= 1`, and the borrow is exclusive for its lifetime.
        let buf = buf.as_mut_slice();

        // `libctx` is the caller's context (null when `ctx` is null, which the RAND
        // front accepts) and `buf` is writable for `buf.len()` bytes per the block above.
        let b = if flag == BnrandFlag::Normal {
            // SAFETY: `libctx` is null or live and `buf` is writable for `buf.len()`
            // bytes; `RAND_bytes_ex` is the landed Phase-9 front.
            unsafe {
                RAND_bytes_ex(
                    libctx,
                    buf.as_mut_ptr().cast::<c_uchar>(),
                    buf.len(),
                    strength,
                )
            }
        } else {
            // SAFETY: as the public arm above; the `_priv_` spelling takes the private
            // secondary DRBG.
            unsafe {
                RAND_priv_bytes_ex(
                    libctx,
                    buf.as_mut_ptr().cast::<c_uchar>(),
                    buf.len(),
                    strength,
                )
            }
        };
        if b <= 0 {
            return 0;
        }

        if flag == BnrandFlag::Testing {
            /*
             * generate patterns that are more likely to trigger BN library bugs
             */
            let mut i = 0usize;
            while i < buf.len() {
                let mut c: u8 = 0;
                // SAFETY: `c` is this frame's own byte and the RAND front writes
                // exactly one byte; `libctx` is as above.
                let r = unsafe {
                    RAND_bytes_ex(libctx, (&mut c as *mut u8).cast::<c_uchar>(), 1, strength)
                };
                if r <= 0 {
                    return 0;
                }
                if c >= 128 && i > 0 {
                    buf[i] = buf[i - 1];
                } else if c < 42 {
                    buf[i] = 0;
                } else if c < 84 {
                    buf[i] = 255;
                }
                i += 1;
            }
        }

        if top >= 0 {
            if top != 0 {
                if bit == 0 {
                    // `bits == 1 && top > 0` was refused above, so an odd-byte
                    // `bits` with a set `top` here has `bits >= 9` and `buf[1]`
                    // exists. Zeroing `buf[0]` first is the authority's assignment.
                    buf[0] = 1;
                    buf[1] |= 0x80;
                } else {
                    buf[0] |= 3u8 << ((bit - 1) as u32);
                }
            } else {
                buf[0] |= 1u8 << (bit as u32);
            }
        }
        buf[0] &= !mask;
        if bottom != 0 {
            /* set bottom bit if requested */
            buf[buf.len() - 1] |= 1;
        }
        // SAFETY: `buf` is readable for `bytes` bytes and `rnd` is null-or-live; a
        // null `rnd` makes `BN_bin2bn` allocate and answer non-null, which is the
        // authority's behaviour too.
        if unsafe { BN_bin2bn(buf.as_ptr(), bytes, rnd) }.is_null() {
            return 0;
        }
        1
    })();

    // `OPENSSL_clear_free(buf, bytes)` is the owner's own `Drop`, run here as the frame unwinds.
    ret
}

/// `int BN_rand_ex(BIGNUM *rnd, int bits, int top, int bottom,
/// unsigned int strength, BN_CTX *ctx)` — `crypto/bn/bn_rand.c:102-106`.
///
/// # Safety
///
/// As [`bnrand`].
#[no_mangle]
pub unsafe extern "C" fn BN_rand_ex(
    rnd: *mut BigNum,
    bits: c_int,
    top: c_int,
    bottom: c_int,
    strength: c_uint,
    ctx: *mut BnCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: the caller's contract is this function's `# Safety` section.
        unsafe { bnrand(BnrandFlag::Normal, rnd, bits, top, bottom, strength, ctx) }
    })
}

/// `int BN_rand(BIGNUM *rnd, int bits, int top, int bottom)` —
/// `crypto/bn/bn_rand.c:108-111`, behind `#ifndef FIPS_MODULE`.
///
/// # Safety
///
/// As [`bnrand`].
#[no_mangle]
pub unsafe extern "C" fn BN_rand(
    rnd: *mut BigNum,
    bits: c_int,
    top: c_int,
    bottom: c_int,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: as `BN_rand_ex`, with the authority's zero strength and null
        // context.
        unsafe {
            bnrand(
                BnrandFlag::Normal,
                rnd,
                bits,
                top,
                bottom,
                0,
                core::ptr::null_mut(),
            )
        }
    })
}

/// `int BN_bntest_rand(BIGNUM *rnd, int bits, int top, int bottom)` —
/// `crypto/bn/bn_rand.c:113-116`, behind `#ifndef FIPS_MODULE` and declared in
/// `include/openssl/bn.h:583`.
///
/// The test-only generator: it picks a random fill and then biases bytes toward
/// repetition, all-zero and all-one, which is the input distribution that finds
/// carry and normalisation bugs.
///
/// # Safety
///
/// As [`bnrand`].
#[no_mangle]
pub unsafe extern "C" fn BN_bntest_rand(
    rnd: *mut BigNum,
    bits: c_int,
    top: c_int,
    bottom: c_int,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: as `BN_rand`, with the authority's `TESTING` flag.
        unsafe {
            bnrand(
                BnrandFlag::Testing,
                rnd,
                bits,
                top,
                bottom,
                0,
                core::ptr::null_mut(),
            )
        }
    })
}

/// `int BN_priv_rand_ex(BIGNUM *rnd, int bits, int top, int bottom,
/// unsigned int strength, BN_CTX *ctx)` — `crypto/bn/bn_rand.c:119-123`.
///
/// # Safety
///
/// As [`bnrand`].
#[no_mangle]
pub unsafe extern "C" fn BN_priv_rand_ex(
    rnd: *mut BigNum,
    bits: c_int,
    top: c_int,
    bottom: c_int,
    strength: c_uint,
    ctx: *mut BnCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: the caller's contract is this function's `# Safety` section.
        unsafe { bnrand(BnrandFlag::Private, rnd, bits, top, bottom, strength, ctx) }
    })
}

/// `int BN_priv_rand(BIGNUM *rnd, int bits, int top, int bottom)` —
/// `crypto/bn/bn_rand.c:126-129`, behind `#ifndef FIPS_MODULE`.
///
/// The header declares this as a function on this authority
/// (`include/openssl/bn.h:221`), not as the macro the brief expected.
///
/// # Safety
///
/// As [`bnrand`].
#[no_mangle]
pub unsafe extern "C" fn BN_priv_rand(
    rnd: *mut BigNum,
    bits: c_int,
    top: c_int,
    bottom: c_int,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: as `BN_priv_rand_ex`, with the authority's zero strength and null
        // context.
        unsafe {
            bnrand(
                BnrandFlag::Private,
                rnd,
                bits,
                top,
                bottom,
                0,
                core::ptr::null_mut(),
            )
        }
    })
}

/// `static int bnrand_range(BNRAND_FLAG flag, BIGNUM *r, const BIGNUM *range,
/// unsigned int strength, BN_CTX *ctx)` — `crypto/bn/bn_rand.c:133-201`.
///
/// Drawn into `[0, range)`. The two iteration arms are the authority's: when
/// `range` is `100..._2` the draw is taken one bit wide and reduced up to twice, and
/// otherwise the draw is `n` bits wide and rejected. The 100-iteration ceiling and
/// both raise coordinates are kept.
///
/// One deliberate reading difference: the authority dereferences `range->neg`
/// **before** any null test, so a null `range` is a null dereference there. This
/// module follows the crate's `as_ref` convention, under which a null `BIGNUM *`
/// reads as zero, and therefore refuses it with `BN_R_INVALID_RANGE`. That is a
/// graceful extension, not a claim about the authority's crash.
///
/// `bn_check_top(r)` at the authority's return is `BN_DEBUG`-only and is not
/// written.
///
/// # Safety
///
/// `r` must be null or a live, uniquely-owned `BIGNUM`; `range` must be null or
/// live; `ctx` must be null or a live `BN_CTX`.
pub(crate) unsafe fn bnrand_range(
    flag: BnrandFlag,
    r: *mut BigNum,
    range: *const BigNum,
    strength: c_uint,
    ctx: *mut BnCtx,
) -> c_int {
    let mut count = 100;

    if r.is_null() {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&BN_RAND_140) };
        return 0;
    }

    // See the note on null `range` in this function's documentation.
    // SAFETY: `range` is null or live per this function's `# Safety` section.
    let range_neg = match unsafe { as_ref(range) } {
        Some(b) => b.neg,
        None => 0,
    };
    // SAFETY: `range` is null or live, and `as_ref` reads a null object as zero.
    if range_neg != 0 || unsafe { BN_is_zero(range) } != 0 {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&BN_RAND_145) };
        return 0;
    }

    // SAFETY: `range` is null or live; `as_ref` inside reads a null object as zero, so
    // the answer is 0 rather than a read of a null pointer.
    let n = unsafe { BN_num_bits(range) }; /* n > 0 */
    if n == 1 {
        // `range` is one, so the only value in `[0, range)` is zero.
        // SAFETY: `r` is non-null and live, checked above.
        unsafe { BN_zero_ex(r) };
    } else if
    // SAFETY: `range` is null or live; both reads are of the same live object.
    unsafe { BN_is_bit_set(range, n - 2) } == 0
        // SAFETY: as the read above.
        && unsafe { BN_is_bit_set(range, n - 3) } == 0
    {
        /*
         * range = 100..._2, so 3*range (= 11..._2) is exactly one bit longer
         * than range
         */
        loop {
            // SAFETY: `flag` and `strength` are values, `r`/`range`/`ctx` are null or
            // live per this function's `# Safety` section. `n + 1` cannot be reached
            // with `n == c_int::MAX` for a `BIGNUM` this process can hold, and
            // `wrapping_add` keeps a debug build from panicking if it were.
            if unsafe {
                bnrand(
                    flag,
                    r,
                    n.wrapping_add(1),
                    BN_RAND_TOP_ANY,
                    BN_RAND_BOTTOM_ANY,
                    strength,
                    ctx,
                )
            } == 0
            {
                return 0;
            }

            /*
             * If r < 3*range, use r := r MOD range (which is either r, r -
             * range, or r - 2*range). Otherwise, iterate once more. Since
             * 3*range = 11..._2, each iteration succeeds with probability >=
             * .75.
             */
            // SAFETY: `r` and `range` are live per this function's `# Safety` section.
            if unsafe { BN_cmp(r, range) } >= 0 {
                // SAFETY: all three are live and `r` aliases `r`, which `BN_sub`
                // permits.
                if unsafe { BN_sub(r, r.cast_const(), range) } == 0 {
                    return 0;
                }
                // SAFETY: as the comparison above.
                if unsafe { BN_cmp(r, range) } >= 0 {
                    // SAFETY: as the subtraction above.
                    if unsafe { BN_sub(r, r.cast_const(), range) } == 0 {
                        return 0;
                    }
                }
            }

            count -= 1;
            if count == 0 {
                // SAFETY: a compile-time-constant site.
                unsafe { raise_site(&BN_RAND_180) };
                return 0;
            }

            // SAFETY: `r` and `range` are live per this function's `# Safety` section.
            if unsafe { BN_cmp(r, range) } < 0 {
                break;
            }
        }
    } else {
        loop {
            /* range = 11..._2  or  range = 101..._2 */
            // SAFETY: as the first arm's draw.
            if unsafe {
                bnrand(
                    flag,
                    r,
                    n,
                    BN_RAND_TOP_ANY,
                    BN_RAND_BOTTOM_ANY,
                    strength,
                    ctx,
                )
            } == 0
            {
                return 0;
            }

            count -= 1;
            if count == 0 {
                // SAFETY: a compile-time-constant site.
                unsafe { raise_site(&BN_RAND_193) };
                return 0;
            }

            // SAFETY: `r` and `range` are live per this function's `# Safety` section.
            if unsafe { BN_cmp(r, range) } < 0 {
                break;
            }
        }
    }

    1
}

/// `int BN_rand_range_ex(BIGNUM *r, const BIGNUM *range, unsigned int strength,
/// BN_CTX *ctx)` — `crypto/bn/bn_rand.c:203-207`.
///
/// # Safety
///
/// As [`bnrand_range`].
#[no_mangle]
pub unsafe extern "C" fn BN_rand_range_ex(
    r: *mut BigNum,
    range: *const BigNum,
    strength: c_uint,
    ctx: *mut BnCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: the caller's contract is this function's `# Safety` section.
        unsafe { bnrand_range(BnrandFlag::Normal, r, range, strength, ctx) }
    })
}

/// `int BN_rand_range(BIGNUM *rnd, const BIGNUM *range)` —
/// `crypto/bn/bn_rand.c:210-213`, behind `#ifndef FIPS_MODULE`.
///
/// # Safety
///
/// As [`bnrand_range`].
#[no_mangle]
pub unsafe extern "C" fn BN_rand_range(rnd: *mut BigNum, range: *const BigNum) -> c_int {
    guard_ffi(0, || {
        // SAFETY: as `BN_rand_range_ex`, with the authority's zero strength and null
        // context.
        unsafe { bnrand_range(BnrandFlag::Normal, rnd, range, 0, core::ptr::null_mut()) }
    })
}

/// `int BN_priv_rand_range_ex(BIGNUM *r, const BIGNUM *range,
/// unsigned int strength, BN_CTX *ctx)` — `crypto/bn/bn_rand.c:216-220`.
///
/// # Safety
///
/// As [`bnrand_range`].
#[no_mangle]
pub unsafe extern "C" fn BN_priv_rand_range_ex(
    r: *mut BigNum,
    range: *const BigNum,
    strength: c_uint,
    ctx: *mut BnCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: the caller's contract is this function's `# Safety` section.
        unsafe { bnrand_range(BnrandFlag::Private, r, range, strength, ctx) }
    })
}

/// `int BN_priv_rand_range(BIGNUM *rnd, const BIGNUM *range)` —
/// `crypto/bn/bn_rand.c:223-226`, behind `#ifndef FIPS_MODULE`.
///
/// # Safety
///
/// As [`bnrand_range`].
#[no_mangle]
pub unsafe extern "C" fn BN_priv_rand_range(rnd: *mut BigNum, range: *const BigNum) -> c_int {
    guard_ffi(0, || {
        // SAFETY: as `BN_priv_rand_range_ex`, with the authority's zero strength and
        // null context.
        unsafe { bnrand_range(BnrandFlag::Private, rnd, range, 0, core::ptr::null_mut()) }
    })
}

/// `int BN_pseudo_rand(BIGNUM *rnd, int bits, int top, int bottom)` —
/// `crypto/bn/bn_rand.c:229-232`, the deprecated spelling behind
/// `#ifndef OPENSSL_NO_DEPRECATED_3_0`.
///
/// The authority's body is literally `return BN_rand(rnd, bits, top, bottom);`.
///
/// # Safety
///
/// `BN_rand`'s contract is this function's contract.
#[no_mangle]
pub unsafe extern "C" fn BN_pseudo_rand(
    rnd: *mut BigNum,
    bits: c_int,
    top: c_int,
    bottom: c_int,
) -> c_int {
    // SAFETY: `BN_rand`'s contract is this function's contract.
    unsafe { BN_rand(rnd, bits, top, bottom) }
}

/// `int BN_pseudo_rand_range(BIGNUM *r, const BIGNUM *range)` —
/// `crypto/bn/bn_rand.c:234-237`, the deprecated spelling behind
/// `#ifndef OPENSSL_NO_DEPRECATED_3_0`.
///
/// The authority's body is literally `return BN_rand_range(r, range);`.
///
/// # Safety
///
/// `BN_rand_range`'s contract is this function's contract.
#[no_mangle]
pub unsafe extern "C" fn BN_pseudo_rand_range(rnd: *mut BigNum, range: *const BigNum) -> c_int {
    // SAFETY: `BN_rand_range`'s contract is this function's contract.
    unsafe { BN_rand_range(rnd, range) }
}

/// `int ossl_bn_priv_rand_range_fixed_top(BIGNUM *r, const BIGNUM *range,`
/// `unsigned int strength, BN_CTX *ctx)` — `crypto/bn/bn_rand.c:241-283`.
///
/// A private draw in `[0, range)` that carries `BN_FLG_CONSTTIME` and keeps the value at a fixed
/// width, so a caller can use it as a scalar without the width moving with the value. The
/// authority's two callers are `crypto/dsa/dsa_ossl.c`'s `dsa_sign_setup` (the no-digest arm) and
/// `crypto/ec/ecdsa_ossl.c`'s twin.
///
/// **The two statements this port cannot carry are named rather than dropped.** The authority
/// sets `r`'s top to a `BN_BITS2` multiple ("fixed top") and this representation has no top to
/// set; `bn_correct_top` is under `BN_DEBUG`, which this profile does not define; and
/// `ossl_bn_mask_bits_fixed_top` is [`crate::bn::bignum::ossl_bn_mask_bits_fixed_top`], which
/// says the same thing at its own site. Everything else is statement for statement: the two
/// refusals, `BN_zero` for a one-bit range, the flag, the draw, the count and the rejection
/// loop.
///
/// # Safety
///
/// `r` must be null or live and uniquely owned; `range` must be null or live (a null reads as
/// zero and is refused by the range test, which is the crate's `as_ref` convention rather than a
/// claim about the authority's null dereference); `ctx` must be null or live.
pub(crate) unsafe fn ossl_bn_priv_rand_range_fixed_top(
    r: *mut BigNum,
    range: *const BigNum,
    strength: c_uint,
    ctx: *mut BnCtx,
) -> c_int {
    let mut count = 100;

    if r.is_null() {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&BN_RAND_248) };
        return 0;
    }
    // SAFETY: `range` is null or live per this function's `# Safety` section.
    let range_neg = match unsafe { as_ref(range) } {
        Some(b) => b.neg,
        None => 0,
    };
    // SAFETY: `range` is null or live; `as_ref` reads a null object as zero.
    if range_neg != 0 || unsafe { BN_is_zero(range) } != 0 {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&BN_RAND_253) };
        return 0;
    }

    // SAFETY: `range` is null or live.
    let n = unsafe { BN_num_bits(range) }; /* n > 0 */
    if n == 1 {
        // SAFETY: `r` is non-null and live, checked above.
        unsafe { BN_zero_ex(r) };
    } else {
        // SAFETY: `r` is non-null and live, checked above.
        unsafe { BN_set_flags(r, BN_FLG_CONSTTIME) };
        loop {
            // SAFETY: `flag`, `strength` and the two bit settings are values; `r`, `range` and
            // `ctx` are null or live per this function's `# Safety` section.
            if unsafe {
                bnrand(
                    BnrandFlag::Private,
                    r,
                    n.wrapping_add(1),
                    BN_RAND_TOP_ONE,
                    BN_RAND_BOTTOM_ANY,
                    strength,
                    ctx,
                )
            } == 0
            {
                return 0;
            }

            count -= 1;
            if count == 0 {
                // SAFETY: a compile-time-constant site.
                unsafe { raise_site(&BN_RAND_271) };
                return 0;
            }
            // SAFETY: `r` is live and non-null; `n` is its own bit count's upper bound.
            unsafe { crate::bn::bignum::ossl_bn_mask_bits_fixed_top(r, n) };

            // SAFETY: `r` and `range` are live per this function's `# Safety` section.
            if unsafe { BN_ucmp(r, range) } < 0 {
                break;
            }
        }
    }

    1
}

/// The authority's `end:` label of [`ossl_bn_gen_dsa_nonce_fixed_top`]: the context, the fetched
/// digest and the three local buffers are released in that order on **every** exit, which is why
/// that body jumps here rather than repeating the calls at each of its failure arms. The key
/// buffer is no longer part of this helper: it is owned by a [`OwnedBuf`] whose `Drop` releases it.
///
/// # Safety
///
/// `mdctx` and `md` are NULL or live; the three buffers are live locals of the lengths their own
/// call sites pass.
unsafe fn dsa_nonce_end(
    mdctx: *mut crate::evp::digest::EvpMdCtx,
    md: *mut crate::evp::digest::EvpMd,
    digest: &mut [u8],
    random_bytes: &mut [u8],
    private_bytes: &mut [u8],
) {
    use crate::evp::digest::{EVP_MD_CTX_free, EVP_MD_free};

    // SAFETY: the caller guarantees every pointer is NULL or live and every buffer is a local of
    // the stated length.
    unsafe {
        EVP_MD_CTX_free(mdctx);
        EVP_MD_free(md);
        OPENSSL_cleanse(digest.as_mut_ptr().cast(), digest.len());
        OPENSSL_cleanse(random_bytes.as_mut_ptr().cast(), random_bytes.len());
        OPENSSL_cleanse(private_bytes.as_mut_ptr().cast(), private_bytes.len());
    }
}

/// `int ossl_bn_gen_dsa_nonce_fixed_top(BIGNUM *out, const BIGNUM *range, const BIGNUM *priv,`
/// `const unsigned char *message, size_t message_len, BN_CTX *ctx)` —
/// `crypto/bn/bn_rand.c:293-395`.
///
/// The nonce DSA and ECDSA sign with, drawn so that an RNG failure is not fatal while the private
/// key stays secret: each candidate is `SHA512(i || priv_padded || message || random)`, rejected
/// until it is below `range`. SHA-512 is fetched by name from the library context the `BN_CTX`
/// carries, which is the reason the digest front had to exist before this could.
///
/// The fixed-top half is the port [`ossl_bn_priv_rand_range_fixed_top`] describes, and the buffer
/// widths are the authority's: a 64-byte draw per digest, a 96-byte private-key buffer whose
/// size is deliberately independent of the key's own length, and `len(range) + 1` bytes of output
/// whose first byte is pinned to `0xff` so `BN_bin2bn` reads a fixed width.
///
/// # Safety
///
/// `out` must be live and writable; `range` and `priv` must be live; `message` must be readable
/// for `message_len` bytes; `ctx` must be null or live.
pub(crate) unsafe fn ossl_bn_gen_dsa_nonce_fixed_top(
    out: *mut BigNum,
    range: *const BigNum,
    priv_: *const BigNum,
    message: *const c_uchar,
    message_len: usize,
    ctx: *mut BnCtx,
) -> c_int {
    use crate::bn::bignum::{BN_bin2bn, BN_bn2binpad};
    use crate::digest::sha2::SHA512_DIGEST_LENGTH;
    use crate::evp::digest::{
        EVP_DigestFinal_ex, EVP_DigestInit_ex, EVP_DigestUpdate, EVP_MD_CTX_new, EVP_MD_fetch,
        EvpMd, EvpMdCtx,
    };

    // SAFETY: `EVP_MD_CTX_new` takes no pointers.
    let mdctx: *mut EvpMdCtx = EVP_MD_CTX_new();
    /*
     * We use 512 bits of random data per iteration to ensure that we have at least |range| bits
     * of randomness.
     */
    let mut random_bytes = [0u8; 64];
    let mut digest = [0u8; SHA512_DIGEST_LENGTH as usize];
    /* We generate |range|+1 bytes of random output. */
    // `BN_num_bytes(range)` is `(BN_num_bits(range) + 7) / 8`.
    // SAFETY: `range` is live per this function's `# Safety` section.
    let num_k_bytes = (((unsafe { BN_num_bits(range) }) + 7) / 8 + 1) as usize;
    let mut private_bytes = [0u8; 96];
    const MAX_N: c_int = 64; /* Pr(failure to generate) < 2^max_n */
    let mut ret: c_int = 0;
    let mut md: *mut EvpMd = core::ptr::null_mut();
    // SAFETY: `ctx` is null or live; the accessor reads the field `BN_CTX_new_ex` stored.
    let libctx = unsafe { crate::bn::ctx::ossl_bn_get_libctx(ctx) };

    if mdctx.is_null() {
        return 0;
    }

    // The key buffer is owned by the handle, whose `Drop` is the authority's own clearing free on
    // **every** exit below.
    let Some(k_bytes) = OwnedBuf::new(num_k_bytes) else {
        // SAFETY: `mdctx` is this call's own and `md` is still NULL.
        unsafe {
            dsa_nonce_end(
                mdctx,
                md,
                &mut digest,
                &mut random_bytes,
                &mut private_bytes,
            )
        };
        return 0;
    };
    let k_bytes_ptr = k_bytes.as_ptr();
    /* Ensure top byte is set to avoid non-constant time in bin2bn */
    // SAFETY: `k_bytes` owns `num_k_bytes` writable bytes.
    unsafe { *k_bytes_ptr = 0xff };

    /* We copy |priv| into a local buffer to avoid exposing its length. */
    // SAFETY: `priv_` is live and `private_bytes` is a local of exactly this size; the authority
    // refuses a key that does not fit rather than leaking its length.
    if unsafe {
        BN_bn2binpad(
            priv_,
            private_bytes.as_mut_ptr(),
            private_bytes.len() as c_int,
        )
    } < 0
    {
        /*
         * No reasonable DSA or ECDSA key should have a private key this large and we don't
         * handle this case in order to avoid leaking the length of the private key.
         */
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&BN_RAND_332) };
        // SAFETY: the context and the buffer are this call's own; `md` is still NULL.
        unsafe {
            dsa_nonce_end(
                mdctx,
                md,
                &mut digest,
                &mut random_bytes,
                &mut private_bytes,
            )
        };
        return 0;
    }

    // SAFETY: `libctx` is NULL or the context the caller's `BN_CTX` carries; the name is a
    // NUL-terminated literal and the property query is NULL as the authority passes it.
    md = unsafe { EVP_MD_fetch(libctx, c"SHA512".as_ptr(), core::ptr::null()) };
    if md.is_null() {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&BN_RAND_338) };
        // SAFETY: every argument is NULL or this call's own.
        unsafe {
            dsa_nonce_end(
                mdctx,
                md,
                &mut digest,
                &mut random_bytes,
                &mut private_bytes,
            )
        };
        return 0;
    }
    for _n in 0..MAX_N {
        let mut i: u8 = 0;
        let mut done: usize = 1;

        while done < num_k_bytes {
            // SAFETY: `libctx` is NULL or live, `random_bytes` is a local buffer of the length
            // passed, and the strength is the authority's zero.
            if unsafe {
                RAND_priv_bytes_ex(libctx, random_bytes.as_mut_ptr(), random_bytes.len(), 0)
            } <= 0
            {
                // SAFETY: every argument is NULL or this call's own.
                unsafe {
                    dsa_nonce_end(
                        mdctx,
                        md,
                        &mut digest,
                        &mut random_bytes,
                        &mut private_bytes,
                    )
                };
                return 0;
            }

            // SAFETY: `mdctx` and `md` are live, and each buffer's length is the `count` passed.
            let ok = unsafe {
                EVP_DigestInit_ex(mdctx, md, core::ptr::null_mut()) != 0
                    && EVP_DigestUpdate(
                        mdctx,
                        core::ptr::addr_of!(i).cast(),
                        core::mem::size_of::<u8>(),
                    ) != 0
                    && EVP_DigestUpdate(mdctx, private_bytes.as_ptr().cast(), private_bytes.len())
                        != 0
                    && (message.is_null()
                        || EVP_DigestUpdate(mdctx, message.cast(), message_len) != 0)
                    && EVP_DigestUpdate(mdctx, random_bytes.as_ptr().cast(), random_bytes.len())
                        != 0
                    && EVP_DigestFinal_ex(mdctx, digest.as_mut_ptr(), core::ptr::null_mut()) != 0
            };
            if !ok {
                // SAFETY: every argument is NULL or this call's own.
                unsafe {
                    dsa_nonce_end(
                        mdctx,
                        md,
                        &mut digest,
                        &mut random_bytes,
                        &mut private_bytes,
                    )
                };
                return 0;
            }

            let mut todo = num_k_bytes - done;
            if todo > SHA512_DIGEST_LENGTH as usize {
                todo = SHA512_DIGEST_LENGTH as usize;
            }
            // SAFETY: `k_bytes` owns `num_k_bytes` bytes and `done + todo <= num_k_bytes`;
            // `digest` holds `todo <= 64` written bytes.
            unsafe { core::ptr::copy_nonoverlapping(digest.as_ptr(), k_bytes_ptr.add(done), todo) };
            done += todo;
            // The authority's counter is an `unsigned char`, so it wraps for a range large
            // enough to need more than 255 digests; `wrapping_add` keeps that instead of
            // panicking in a debug build.
            i = i.wrapping_add(1);
        }

        // SAFETY: `k_bytes` owns `num_k_bytes` bytes and `out` is live and writable.
        if unsafe { BN_bin2bn(k_bytes_ptr, num_k_bytes as c_int, out) }.is_null() {
            // SAFETY: every argument is NULL or this call's own.
            unsafe {
                dsa_nonce_end(
                    mdctx,
                    md,
                    &mut digest,
                    &mut random_bytes,
                    &mut private_bytes,
                )
            };
            return 0;
        }

        /* Clear out the top bits and rejection filter into range */
        // SAFETY: `out` is live and `range` is live.
        unsafe {
            BN_set_flags(out, BN_FLG_CONSTTIME);
            crate::bn::bignum::ossl_bn_mask_bits_fixed_top(out, BN_num_bits(range));
        }

        // SAFETY: `out` and `range` are live.
        if unsafe { BN_ucmp(out, range) } < 0 {
            ret = 1;
            // The authority's `#ifdef BN_DEBUG` arm calls `bn_correct_top(out)` here ("With
            // BN_DEBUG on a fixed top number cannot be returned"); BN_DEBUG is not defined for
            // this profile, so the non-debug behaviour — the `goto end` this `break` stands for —
            // is kept, exactly as the same arm is kept at `ossl_bn_priv_rand_range_fixed_top`.
            break;
        }
    }
    if ret == 0 {
        /* Failed to generate anything */
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&BN_RAND_385) };
    }

    // SAFETY: every argument is NULL or this call's own.
    unsafe {
        dsa_nonce_end(
            mdctx,
            md,
            &mut digest,
            &mut random_bytes,
            &mut private_bytes,
        )
    };
    // The key buffer's single release, at the authority's own site; the handle drops after
    // `dsa_nonce_end` has released the context and the digest, exactly as the authority frees them
    // in that order.
    drop(k_bytes);
    ret
}

/// The fixed width of the typed nonce candidate: `BN_num_bytes(order) + 1` for
/// P-256's 256-bit order, i.e. the `num_k_bytes`
/// [`ossl_bn_gen_dsa_nonce_fixed_top`] computes from `BN_num_bits(range)`.
const TYPED_NONCE_K_BYTES: usize = 33;

/// A fixed-size stack buffer that wipes itself on drop.
///
/// The buffer is owned by the guard, so the cleanse target cannot outlive the
/// storage it names: `Drop` runs before the guard's own storage is released, on
/// the normal path, an early return and unwind. Owning the buffer (rather than
/// borrowing it through a raw pointer) is what makes the constructor safe.
pub(crate) struct CleanseOnDrop<const N: usize> {
    buf: [u8; N],
}

impl<const N: usize> CleanseOnDrop<N> {
    pub(crate) fn new() -> Self {
        Self { buf: [0u8; N] }
    }

    pub(crate) fn as_array(&self) -> &[u8; N] {
        &self.buf
    }

    pub(crate) fn as_mut_array(&mut self) -> &mut [u8; N] {
        &mut self.buf
    }
}

impl<const N: usize> core::ops::Deref for CleanseOnDrop<N> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf
    }
}

impl<const N: usize> core::ops::DerefMut for CleanseOnDrop<N> {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl<const N: usize> Drop for CleanseOnDrop<N> {
    fn drop(&mut self) {
        // SAFETY: `self.buf` is this guard's own initialised storage and is live
        // for the whole of `drop`.
        unsafe { OPENSSL_cleanse(self.buf.as_mut_ptr().cast(), N) };
        // Test-only: snapshot the just-cleansed bytes while `self.buf` is still
        // live. Inert unless a test arms it, and never compiled into production.
        #[cfg(test)]
        cleanse_observer::record(&self.buf);
    }
}

/// A test-only, thread-local one-shot observer of [`CleanseOnDrop`]'s post-cleanse state.
///
/// Arming the observer snapshots the buffer's bytes **after** `Drop` has cleansed it, while the
/// storage is still live and owned by the guard. A test can therefore prove that a cleanse ran
/// without retaining a pointer to storage whose frame has returned. The observer is inert unless
/// armed and is never compiled into production.
#[cfg(test)]
pub(crate) mod cleanse_observer {
    use core::cell::Cell;

    /// The largest buffer the observer snapshots. The guards under observation here are 32 bytes;
    /// larger buffers are ignored rather than truncated.
    pub(crate) const MAX_SNAPSHOT: usize = 32;

    /// Armed/fired flags together with the post-cleanse bytes.
    #[derive(Clone, Copy)]
    struct State {
        armed: bool,
        fired: bool,
        len: usize,
        bytes: [u8; MAX_SNAPSHOT],
    }

    const IDLE: State = State {
        armed: false,
        fired: false,
        len: 0,
        bytes: [0u8; MAX_SNAPSHOT],
    };

    std::thread_local! {
        static STATE: Cell<State> = const { Cell::new(IDLE) };
    }

    /// Arm the observer for the next [`CleanseOnDrop`] drop on this thread, discarding any
    /// previous snapshot.
    pub(crate) fn arm() {
        STATE.with(|s| {
            s.set(State {
                armed: true,
                ..IDLE
            })
        });
    }

    /// Take the snapshot if the observer fired on this thread; `None` otherwise. Taking resets the
    /// observer so the next drop is not observed without a fresh [`arm`].
    pub(crate) fn take_snapshot() -> Option<(usize, [u8; MAX_SNAPSHOT])> {
        STATE.with(|s| {
            let state = s.get();
            if state.fired {
                s.set(IDLE);
                Some((state.len, state.bytes))
            } else {
                None
            }
        })
    }

    /// Record `bytes` exactly as they stand after a cleanse. Called only from `Drop`, after the
    /// cleanse, so the snapshot reflects the post-cleanse state.
    pub(crate) fn record(bytes: &[u8]) {
        if bytes.len() > MAX_SNAPSHOT {
            return;
        }
        STATE.with(|s| {
            let mut state = s.get();
            if !state.armed {
                return;
            }
            state.armed = false;
            state.fired = true;
            state.len = bytes.len();
            state.bytes[..bytes.len()].copy_from_slice(bytes);
            s.set(state);
        });
    }
}

/// Big-endian `a < b` over equal-width byte strings, with no early exit.
///
/// The authority's `BN_ucmp` is value-dependent; the typed draw keeps the same
/// **decision** but computes the comparison branchlessly so that this conversion
/// does not add a secret-dependent early return. The accept/redraw branch on the
/// result is the authority's own rejection condition.
fn be32_lt(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut borrow: u8 = 0;
    let mut i = 32;
    while i > 0 {
        i -= 1;
        // `overflowing_sub` is a single borrow-setting subtraction and does not
        // carry the debug/release overflow check that a signed subtraction would
        // (that check is itself a conditional on the secret-derived value).
        let (partial, borrow_a) = a[i].overflowing_sub(b[i]);
        let (_, borrow_b) = partial.overflowing_sub(borrow);
        borrow = u8::from(borrow_a) | u8::from(borrow_b);
    }
    borrow != 0
}

/// The typed counterpart of [`ossl_bn_gen_dsa_nonce_fixed_top`] for a 256-bit
/// scalar domain (the P-256 group order).
///
/// `priv_be` is the private scalar's fixed-width serialisation; `range_be` is
/// the order. The candidate bytes are produced by exactly the authority's
/// transcript (`SHA512(i ‖ priv_padded ‖ message ‖ random)`, 64 random bytes per
/// candidate, an output buffer of `BN_num_bytes(range) + 1` bytes with `0xff` in
/// its top byte, at most 64 candidates), and the accepted value is the low 256
/// bits of that buffer — the value `BN_bin2bn` followed by
/// `ossl_bn_mask_bits_fixed_top(out, BN_num_bits(range))` would leave in the
/// authority.
///
/// The only differences from the `BIGNUM` entry are the representation of the
/// inputs and the absence of the `BIGNUM`: `priv_be` is 32 bytes fixed by the
/// admitted scalar's domain, and the candidate is compared as bytes against
/// `range_be`. A candidate `>= range_be` is redrawn, exactly as
/// `BN_ucmp(out, range) < 0` selects there; a zero candidate **is accepted** (as
/// it is there) and the caller's own `k == 0` test redraws it.
///
/// Returns 1 and writes the accepted 32 bytes to `out`, or 0 on every failure
/// path the authority has (an RNG/digest failure, or all 64 candidates at or
/// above the range).
///
/// # Safety
///
/// `message` must be readable for `message_len` bytes when it is non-NULL;
/// `ctx` must be NULL or a live `BN_CTX`.
pub(crate) unsafe fn ossl_bn_gen_dsa_nonce_fixed_top_be32(
    priv_be: &[u8; 32],
    range_be: &[u8; 32],
    message: *const c_uchar,
    message_len: usize,
    ctx: *mut BnCtx,
    out: &mut [u8; 32],
) -> c_int {
    use crate::digest::sha2::SHA512_DIGEST_LENGTH;
    use crate::evp::digest::{
        EVP_DigestFinal_ex, EVP_DigestInit_ex, EVP_DigestUpdate, EVP_MD_CTX_free, EVP_MD_CTX_new,
        EVP_MD_fetch, EVP_MD_free, EvpMd, EvpMdCtx,
    };

    // SAFETY: `EVP_MD_CTX_new` takes no pointers.
    let mdctx: *mut EvpMdCtx = EVP_MD_CTX_new();
    let mut random_bytes = CleanseOnDrop::<64>::new();
    const DIGEST_LEN: usize = SHA512_DIGEST_LENGTH as usize;
    let mut digest = CleanseOnDrop::<DIGEST_LEN>::new();
    // The authority's 96-byte `private_bytes`: `BN_bn2binpad(priv, ..., 96)` for
    // an admitted P-256 scalar writes the same 32 big-endian bytes at the end of
    // the buffer, with 64 leading zeros.
    let mut private_bytes = CleanseOnDrop::<96>::new();
    private_bytes[64..].copy_from_slice(priv_be);
    let mut md: *mut EvpMd = core::ptr::null_mut();
    // SAFETY: `ctx` is null or live; the accessor reads the field `BN_CTX_new_ex` stored.
    let libctx = unsafe { crate::bn::ctx::ossl_bn_get_libctx(ctx) };

    let ret = (|| -> c_int {
        if mdctx.is_null() {
            return 0;
        }
        // SAFETY: `libctx` is NULL or live, the name is NUL-terminated and the
        // property query is NULL as the authority passes it.
        md = unsafe { EVP_MD_fetch(libctx, c"SHA512".as_ptr(), core::ptr::null()) };
        if md.is_null() {
            // SAFETY: a compile-time-constant site.
            unsafe { raise_site(&BN_RAND_338) };
            return 0;
        }
        // The key buffer is owned by the handle, whose `Drop` is the authority's
        // own clearing free. Its width is the fixed 33 bytes the authority
        // derives from a 256-bit range.
        let Some(mut k_bytes) = OwnedBuf::new(TYPED_NONCE_K_BYTES) else {
            return 0;
        };
        // `as_mut_slice` is the owner-derived view; the leading byte is the
        // authority's unconditional `0xff` top byte.
        k_bytes.as_mut_slice()[0] = 0xff;

        for _n in 0..64 {
            let mut i: u8 = 0;
            let mut done: usize = 1;

            while done < TYPED_NONCE_K_BYTES {
                // SAFETY: `libctx` is NULL or live, `random_bytes` is a local of
                // the length passed, and the strength is the authority's zero.
                if unsafe {
                    RAND_priv_bytes_ex(libctx, random_bytes.as_mut_ptr(), random_bytes.len(), 0)
                } <= 0
                {
                    return 0;
                }
                // SAFETY: `mdctx` and `md` are live, and each buffer's length is
                // the `count` passed.
                let ok = unsafe {
                    EVP_DigestInit_ex(mdctx, md, core::ptr::null_mut()) != 0
                        && EVP_DigestUpdate(
                            mdctx,
                            core::ptr::addr_of!(i).cast(),
                            core::mem::size_of::<u8>(),
                        ) != 0
                        && EVP_DigestUpdate(
                            mdctx,
                            private_bytes.as_ptr().cast(),
                            private_bytes.len(),
                        ) != 0
                        && (message.is_null()
                            || EVP_DigestUpdate(mdctx, message.cast(), message_len) != 0)
                        && EVP_DigestUpdate(mdctx, random_bytes.as_ptr().cast(), random_bytes.len())
                            != 0
                        && EVP_DigestFinal_ex(mdctx, digest.as_mut_ptr(), core::ptr::null_mut())
                            != 0
                };
                if !ok {
                    return 0;
                }
                let mut todo = TYPED_NONCE_K_BYTES - done;
                if todo > SHA512_DIGEST_LENGTH as usize {
                    todo = SHA512_DIGEST_LENGTH as usize;
                }
                // The owner-derived view spans the fixed 33 bytes and
                // `done + todo <= 33`; `digest` holds `todo <= 64` written bytes.
                k_bytes.as_mut_slice()[done..done + todo]
                    .copy_from_slice(&digest.as_array()[..todo]);
                done += todo;
                i = i.wrapping_add(1);
            }

            // `ossl_bn_mask_bits_fixed_top(out, BN_num_bits(range))` clears the
            // `0xff` top byte (bit 256) and every bit above it, so the value the
            // authority compares with `BN_ucmp` is `k_bytes[1..33]`.
            let mut candidate = CleanseOnDrop::<32>::new();
            // `k_bytes` owns 33 initialised bytes; `[1..33]` is the masked value.
            candidate.copy_from_slice(&k_bytes.as_mut_slice()[1..TYPED_NONCE_K_BYTES]);
            #[cfg(test)]
            if let Some(forced) = typed_nonce_test_force::take() {
                // Test-only: replace the *value* of this candidate while keeping
                // the RNG/digest work and the loop position unchanged.
                candidate.copy_from_slice(&forced);
            }
            let accepted = be32_lt(candidate.as_array(), range_be);
            if accepted {
                out.copy_from_slice(&candidate);
                // `candidate` wipes itself on this return.
                return 1;
            }
            // `candidate` wipes the rejected value at the end of this iteration.
        }
        /* Failed to generate anything */
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&BN_RAND_385) };
        0
    })();

    // SAFETY: every argument is NULL or this call's own; the buffers are locals.
    unsafe {
        EVP_MD_CTX_free(mdctx);
        EVP_MD_free(md);
    }
    // `digest`, `private_bytes` and `random_bytes` wipe themselves on every
    // exit, including an unwind.
    ret
}

/// The typed counterpart of [`ossl_bn_priv_rand_range_fixed_top`] for a 256-bit
/// range (the P-256 group order).
///
/// For a 256-bit range the authority draws with `bnrand(PRIVATE, r, 257,
/// BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY, ...)`, masks the value to 256 bits and
/// rejects `value >= range`. The masked value is exactly the low 32 bytes of the
/// 33-byte draw. The draw count (100, with the decrement checked **before** the
/// comparison, as in the authority) and the rejection are preserved.
///
/// Returns 1 and writes the accepted 32 bytes to `out`, or 0.
///
/// # Safety
///
/// `ctx` must be NULL or a live `BN_CTX`.
pub(crate) unsafe fn ossl_bn_priv_rand_range_fixed_top_be32(
    range_be: &[u8; 32],
    strength: c_uint,
    ctx: *mut BnCtx,
    out: &mut [u8; 32],
) -> c_int {
    // SAFETY: `ctx` is null or live; the accessor reads the stored field.
    let libctx = unsafe { crate::bn::ctx::ossl_bn_get_libctx(ctx) };
    let mut count = 100;
    loop {
        // `bnrand(Private, r, 257, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY, ...)`
        // allocates and fills a 33-byte buffer. Its high byte carries bit 256 and
        // is cleared by `ossl_bn_mask_bits_fixed_top(r, 256)`, and `TOP_ONE`
        // sets only that discarded bit, so the admitted value is the low 32
        // bytes.
        let Some(mut buf) = OwnedBuf::new(TYPED_NONCE_K_BYTES) else {
            return 0;
        };
        let slice = buf.as_mut_slice();
        // SAFETY: `libctx` is NULL or live, `slice` is writable for 33 bytes and
        // the strength is the caller's.
        if unsafe {
            RAND_priv_bytes_ex(
                libctx,
                slice.as_mut_ptr().cast::<c_uchar>(),
                slice.len(),
                strength,
            )
        } <= 0
        {
            return 0;
        }
        count -= 1;
        if count == 0 {
            // SAFETY: a compile-time-constant site.
            unsafe { raise_site(&BN_RAND_271) };
            return 0;
        }
        // `buf` owns 33 initialised bytes; the low 32 are the masked value, and
        // the fallible conversion needs no pointer arithmetic.
        let candidate: &[u8; 32] = match slice[1..].try_into() {
            Ok(value) => value,
            Err(_) => return 0,
        };
        if be32_lt(candidate, range_be) {
            out.copy_from_slice(candidate);
            return 1;
        }
    }
}

/// Test-only injection of a nonce candidate value.
///
/// The value of the next KDF/range candidate is replaced while its RNG and
/// digest work is still performed, so a test can force a `>= order` candidate
/// (or zero) that is unreachable by chance. Never compiled into production.
#[cfg(test)]
pub(crate) mod typed_nonce_test_force {
    use core::cell::RefCell;

    std::thread_local! {
        static FORCED: RefCell<Vec<[u8; 32]>> = const { RefCell::new(Vec::new()) };
    }

    /// Queue one candidate value for the next draw.
    pub(crate) fn push(bytes: [u8; 32]) {
        FORCED.with(|q| q.borrow_mut().push(bytes));
    }

    /// Take the next forced candidate, if any.
    pub(crate) fn take() -> Option<[u8; 32]> {
        FORCED.with(|q| {
            let mut q = q.borrow_mut();
            if q.is_empty() {
                None
            } else {
                Some(q.remove(0))
            }
        })
    }

    /// Drop every queued candidate.
    pub(crate) fn clear() {
        FORCED.with(|q| q.borrow_mut().clear());
    }
}

/// `int BN_generate_dsa_nonce(BIGNUM *out, const BIGNUM *range, const BIGNUM *priv,`
/// `const unsigned char *message, size_t message_len, BN_CTX *ctx)` —
/// `crypto/bn/bn_rand.c:397-412`, declared in `include/openssl/bn.h:556-558`.
///
/// The public spelling of the draw [`ossl_bn_gen_dsa_nonce_fixed_top`] makes: it is that call
/// followed by `bn_correct_top(out)`, so a fixed-top value — which a caller of the public API
/// cannot be handed — is normalised before it returns. The authority's own comment says this
/// `bn_correct_top` is what makes the public entry point non-constant-time, which is why its
/// internal DSA and ECDSA callers reach the fixed-top function directly.
///
/// `bn_correct_top(out)` is representation-only here: this crate's `BigNum` corrects its top on
/// every store, so a fixed-top value cannot escape in the first place and the call has no
/// statement to transcribe. That is the same reduction `crate::bn::exp::bn_mod_exp_mont_fixed_top`
/// records for its own authority wrapper, and it is stated at
/// [`crate::bn::bignum::ossl_bn_mask_bits_fixed_top`].
///
/// # Safety
///
/// `out` must be live and writable; `range` and `priv` must be live; `message` must be readable
/// for `message_len` bytes; `ctx` must be null or live.
#[no_mangle]
pub unsafe extern "C" fn BN_generate_dsa_nonce(
    out: *mut BigNum,
    range: *const BigNum,
    priv_: *const BigNum,
    message: *const c_uchar,
    message_len: usize,
    ctx: *mut BnCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: the caller's contract is this function's `# Safety` section, which is exactly
        // `ossl_bn_gen_dsa_nonce_fixed_top`'s contract for `out`, `range`, `priv_`, `message`,
        // `message_len` and `ctx`.
        unsafe { ossl_bn_gen_dsa_nonce_fixed_top(out, range, priv_, message, message_len, ctx) }
    })
}

// =============================================================================================
// Tests — the arms that do not draw randomness.
//
// Every test below stops before `bnrand` reaches `RAND_bytes_ex`: a zero-bit request
// with a pinned `top`/`bottom`, a negative or one-bit `top` request, and the range
// validation and `n == 1` pre-draw guards. The drawing arms are the differential
// court's, not this module's, so no expectation here depends on a random byte.
// =============================================================================================

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::bn::bignum::{BN_free, BN_new, BN_set_negative, BN_set_word};
    use crate::runtime::err::{err_sites, ERR_clear_error, ERR_peek_error};

    /// The owning draw buffer is safe to borrow immediately: `new` zero-initialises the block
    /// before any typed view exists, so `as_mut_slice` never covers uninitialised storage.
    #[test]
    fn bn_rand_uninit_owning_buffer_exposes_initialised_bytes() {
        let _guard = crate::test_support::lock_global_state();
        let mut buf = OwnedBuf::new(16).expect("16 bytes must allocate");
        assert_eq!(buf.as_mut_slice(), &[0u8; 16]);
        buf.as_mut_slice()[0] = 0x5A;
        assert_eq!(buf.as_mut_slice()[0], 0x5A);
    }

    /// `be32_lt` is the predicate the typed nonce draw actually calls. The
    /// boundary decisions must match the authority's
    /// `BN_ucmp(candidate, order) < 0` on the six named values.
    ///
    /// The `P256Scalar::admit_be_bytes` test in `ec::ecdsa_ossl` covers a
    /// *different* predicate (the signing-entry admission, which uses `ct_ge`),
    /// so both tests are retained.
    #[test]
    fn be32_lt_is_the_typed_nonce_draws_range_decision() {
        let order_be = crate::ec::p256::order_be_bytes();

        let mut n_minus_1 = order_be;
        let mut i = 32;
        while i > 0 {
            i -= 1;
            if n_minus_1[i] > 0 {
                n_minus_1[i] -= 1;
                break;
            }
            n_minus_1[i] = 0xff;
        }
        let mut n_plus_1 = order_be;
        let mut i = 32;
        while i > 0 {
            i -= 1;
            let (value, carry) = n_plus_1[i].overflowing_add(1);
            n_plus_1[i] = value;
            if !carry {
                break;
            }
        }
        let mut one = [0u8; 32];
        one[31] = 1;

        let cases: [([u8; 32], bool); 6] = [
            ([0u8; 32], true),
            (one, true),
            (n_minus_1, true),
            (order_be, false),
            (n_plus_1, false),
            ([0xffu8; 32], false),
        ];
        for (bytes, expected) in cases {
            assert_eq!(
                be32_lt(&bytes, &order_be),
                expected,
                "be32_lt must match BN_ucmp(value, order) < 0"
            );
        }
    }

    /// The packed code `ERR_peek_error` reports for a recorded site:
    /// `(lib & 0xff) << 23 | (reason & 0x7fffff)`, read from the generated table
    /// rather than typed, so a wrong expectation here cannot disagree with the
    /// coordinates the authority actually uses.
    fn packed(site: &err_sites::ErrSite) -> core::ffi::c_ulong {
        (((site.lib as core::ffi::c_ulong) & 0xff) << 23)
            | ((site.reason as core::ffi::c_ulong) & 0x7f_ffff)
    }

    /// `bits == 0` with `TOP_ANY`/`BOTTOM_ANY` is the one successful `bnrand` arm
    /// that needs no randomness: the authority answers a zero `BIGNUM`.
    #[test]
    fn zero_bits_with_any_top_and_bottom_is_zero() {
        ERR_clear_error();
        // SAFETY: `rnd` is allocated here and live for the test.
        let rnd = unsafe { BN_new() };
        // SAFETY: `rnd` is live.
        unsafe { BN_set_word(rnd, 0xdead) };

        assert_eq!(
            // SAFETY: `rnd` is live and the three values are constants.
            unsafe { BN_rand(rnd, 0, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY) },
            1
        );
        assert_eq!(
            // SAFETY: `rnd` is live.
            unsafe { BN_is_zero(rnd) },
            1,
            "the value was cleared to zero"
        );
        assert_eq!(ERR_peek_error(), 0, "and nothing was raised");

        // SAFETY: `rnd` was allocated by this test.
        unsafe { BN_free(rnd) };
    }

    /// A zero-bit request with a pinned `top` or `bottom` is `toosmall` at the
    /// authority's own coordinate.
    #[test]
    fn zero_bits_with_a_pinned_top_or_bottom_is_too_small() {
        // SAFETY: `rnd` is allocated here and live for the test.
        let rnd = unsafe { BN_new() };
        for (top, bottom) in [
            (BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY),
            (BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ODD),
            (2, BN_RAND_BOTTOM_ANY),
        ] {
            ERR_clear_error();
            assert_eq!(
                // SAFETY: `rnd` is live and `top`/`bottom` are plain values.
                unsafe { BN_rand(rnd, 0, top, bottom) },
                0,
                "top={top} bottom={bottom}"
            );
            assert_eq!(
                ERR_peek_error(),
                packed(&BN_RAND_98),
                "top={top} bottom={bottom}"
            );
        }
        // SAFETY: `rnd` was allocated by this test.
        unsafe { BN_free(rnd) };
    }

    /// A negative bit count, and one bit with any positive `top`, are refused
    /// before the buffer is allocated.
    #[test]
    fn a_negative_or_topped_one_bit_request_is_too_small() {
        // SAFETY: `rnd` is allocated here and live for the test.
        let rnd = unsafe { BN_new() };

        for bits in [-1, c_int::MIN] {
            ERR_clear_error();
            assert_eq!(
                // SAFETY: `rnd` is live and the three values are constants.
                unsafe { BN_rand(rnd, bits, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY) },
                0
            );
            assert_eq!(ERR_peek_error(), packed(&BN_RAND_98), "bits={bits}");
        }

        // `top > 0` with a single bit is the authority's second `toosmall` arm. The
        // values above `BN_RAND_TOP_TWO` are not defined by the header, but the
        // guard is `top > 0`, so they take the same path.
        for top in [BN_RAND_TOP_TWO, 2, c_int::MAX] {
            ERR_clear_error();
            // SAFETY: `rnd` is live and `top` is a plain value.
            assert_eq!(unsafe { BN_rand(rnd, 1, top, BN_RAND_BOTTOM_ANY) }, 0);
            assert_eq!(ERR_peek_error(), packed(&BN_RAND_98), "top={top}");
        }

        // SAFETY: `rnd` was allocated by this test.
        unsafe { BN_free(rnd) };
    }

    /// The two deprecated forwards reach the same guard.
    #[test]
    fn the_pseudo_spellings_share_the_guard() {
        // SAFETY: `rnd` is allocated here and live for the test.
        let rnd = unsafe { BN_new() };

        ERR_clear_error();
        assert_eq!(
            // SAFETY: `rnd` is live and the three values are constants.
            unsafe { BN_pseudo_rand(rnd, -1, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY) },
            0
        );
        assert_eq!(ERR_peek_error(), packed(&BN_RAND_98));

        // SAFETY: `rnd` was allocated by this test.
        unsafe { BN_free(rnd) };
    }

    /// A null output is refused at `bnrand_range`'s first line, before `range` is
    /// read at all.
    #[test]
    fn a_null_output_is_refused_before_the_range_is_read() {
        // SAFETY: `range` is allocated here and live for the test.
        let range = unsafe { BN_new() };
        // SAFETY: `range` is live.
        unsafe { BN_set_word(range, 7) };

        ERR_clear_error();
        // SAFETY: the output is null on purpose and `range` is live.
        assert_eq!(unsafe { BN_rand_range(core::ptr::null_mut(), range) }, 0);
        assert_eq!(ERR_peek_error(), packed(&BN_RAND_140));

        // SAFETY: `range` was allocated by this test.
        unsafe { BN_free(range) };
    }

    /// A zero range, a negative range and a null range are all
    /// `BN_R_INVALID_RANGE`. (The authority's null-range behaviour is a null
    /// dereference; this crate reads a null object as zero, as the module note
    /// says.)
    #[test]
    fn a_zero_negative_or_null_range_is_invalid() {
        // SAFETY: `r` is allocated here and live for the test.
        let r = unsafe { BN_new() };
        // SAFETY: `zero` is allocated here and live for the test.
        let zero = unsafe { BN_new() };
        // SAFETY: `negative` is allocated here and live for the test.
        let negative = unsafe { BN_new() };
        // SAFETY: `negative` is live.
        unsafe {
            BN_set_word(negative, 5);
            BN_set_negative(negative, 1);
        }

        let cases: [*const BigNum; 3] = [zero, negative, core::ptr::null()];
        for range in cases {
            ERR_clear_error();
            // SAFETY: `r` is live and each `range` is a case under test.
            assert_eq!(unsafe { BN_rand_range(r, range) }, 0);
            assert_eq!(ERR_peek_error(), packed(&BN_RAND_145));
        }

        // SAFETY: all three were allocated by this test.
        unsafe {
            BN_free(r);
            BN_free(zero);
            BN_free(negative);
        }
    }

    /// `range == 1` takes the `n == 1` arm, which is a `BN_zero` and no draw. Both
    /// public spellings are checked, since the flag does not change the arm.
    #[test]
    fn a_range_of_one_answers_zero_without_drawing() {
        // SAFETY: `r` is allocated here and live for the test.
        let r = unsafe { BN_new() };
        // SAFETY: `one` is allocated here and live for the test.
        let one = unsafe { BN_new() };
        // SAFETY: `one` is live.
        unsafe { BN_set_word(one, 1) };

        ERR_clear_error();
        // SAFETY: `r` and `one` are live.
        assert_eq!(unsafe { BN_rand_range(r, one) }, 1);
        // SAFETY: `r` is live.
        assert_eq!(unsafe { BN_is_zero(r) }, 1);
        assert_eq!(ERR_peek_error(), 0);

        // SAFETY: `r` is live.
        unsafe { BN_set_word(r, 9) }; // make the next answer observable
                                      // SAFETY: `r` and `one` are live.
        assert_eq!(unsafe { BN_priv_rand_range(r, one) }, 1);
        // SAFETY: `r` is live.
        assert_eq!(
            // SAFETY: `r` is live.
            unsafe { BN_is_zero(r) },
            1,
            "the private spelling takes it too"
        );
        assert_eq!(ERR_peek_error(), 0);

        // SAFETY: both were allocated by this test.
        unsafe {
            BN_free(r);
            BN_free(one);
        }
    }
}
