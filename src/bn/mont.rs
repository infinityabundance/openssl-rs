//! Phase 5 — `BN_MONT_CTX` and the Montgomery arithmetic built on it.
//!
//! `BN_MONT_CTX` is opaque to a consumer: `types.h` forward-declares it and the
//! definition lives in `crypto/bn/bn_local.h`, which is not installed. The
//! representation here is therefore ours, and what is reproduced is the arithmetic
//! the type exists to make fast.
//!
//! ## What is observable, and why the internal form is not a free choice
//!
//! Montgomery conversion is a bijection onto the residues, so `BN_to_montgomery`'s
//! **result** is observable even though the context is opaque: a caller may convert,
//! store the value, and convert back. The authority picks `R = 2^ri` with
//! `ri = ceil(bits(m) / 64) * 64` (`bn_mont.c`, the `MONT_WORD` path this profile
//! compiles), and the two conversions are exactly `a * R mod m` and
//! `a * R^-1 mod m`. A different `R` would be just as correct arithmetically and
//! would disagree with every caller that persisted an intermediate.
//!
//! ## Failure behaviour that is contract
//!
//! * `BN_MONT_CTX_set` on a zero modulus returns 0 and raises nothing.
//! * On a non-zero **even** modulus it returns 0 and raises `BN_R_NO_INVERSE`,
//!   because the authority reaches the failure through `BN_mod_inverse` and that
//!   raise is observable. It is an artefact of the implementation route, and it is
//!   reproduced rather than tidied away.
//! * The exponentiation entry points here require an **odd** modulus and raise
//!   `BN_R_CALLED_WITH_EVEN_MODULUS` at the authority's own coordinate otherwise —
//!   a different answer from `BN_mod_exp`'s, which dispatches to a reciprocal path
//!   when the modulus is even.
//!
//! ## Ownership classification (final classification batch)
//!
//! **Deliberately Rust-owned internal representation; no allocator-seam interior site.**
//! `MontCtx` is opaque to callers and its storage is a Rust [`Box`] over `Vec<Limb>`
//! fields, created in [`new_mont`] and released by [`BN_MONT_CTX_free`]'s `Box::from_raw`.
//! There is no `CRYPTO_zalloc`/`CRYPTO_free` (or other seam allocation) in this file; the
//! only `CRYPTO_THREAD_*` calls are the caller's read/write lock in
//! [`BN_MONT_CTX_set_locked`], not an allocation. The consequence is stated rather than
//! hidden: an installed `CRYPTO_set_mem_functions` hook does not observe these objects'
//! allocations or releases. That is the recorded compatibility residual P1 in
//! `PROGRESS.md` (the Rust representation's byte size differs from the authority's C
//! struct, so allocating it at `size_of::<MontCtx>()` would violate §6's exact-size hook
//! parity); it is retained, not claimed discharged.

use core::ffi::{c_int, c_ulong};
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::bn::arith::{
    mod_exp_core, mod_exp_core_consttime_from_parts_prepared, mod_exp_core_consttime_policy,
    mont_mul_fallible, pad_to, resolve_ladder_width, PreparedMontParams,
};
use crate::bn::bignum::{
    as_mut, as_ref, copy_magnitude_fixed_width, magnitude, parts_fallible, store, store_consttime,
    store_consttime_fixed, store_consttime_fixed_secret, zero_extend_storage, BigNum, FixedWidth,
};
use crate::bn::ctx::BnCtx;
use crate::bn::limbs::{self, Limb};
use crate::bn::secret::SecretBuf;
use crate::ffi::guard_ffi;
use crate::runtime::err::err_reasons::BN_R_INVALID_RANGE;
use crate::runtime::err::err_sites::{
    BN_EXP2_35, BN_EXP_1187, BN_EXP_1195, BN_EXP_327, BN_EXP_622, BN_GCD_532,
};
use crate::runtime::err::{raise_site, raise_with};
use crate::runtime::secret::SecretLimbs;
use crate::runtime::thread::CryptoRwlock;

/// `BN_FLG_CONSTTIME`, as the authority's `bn.h` defines it.
const BN_FLG_CONSTTIME: c_int = 0x04;

/// `ERR_LIB_BN` — `include/openssl/err.h.in`.
const ERR_LIB_BN: c_int = 3;

/// The radix a prepared domain is expressed in. The authority's word-based path
/// (`MONT_WORD`) is radix 2^64, so the value is both the authority's and this
/// implementation's; the observable `BN_to_montgomery` result fixes it.
const MONT_RADIX_BITS: u32 = 64;

/// The reduction kernel a prepared domain was built for.
///
/// PFP-1 has one portable REDC kernel. The identity is still recorded and
/// checked on use so a future backend cannot be paired with parameters from a
/// different one; a mismatch is refused rather than silently reinterpreted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MontBackend {
    /// Schoolbook product plus word-wise REDC ([`crate::bn::arith::mont_mul_fallible`]).
    PortableRedc,
    /// Never constructed in a release build; it exists so the refusal test can
    /// prove a context from another kernel is rejected.
    #[cfg(test)]
    TestMismatch,
}

/// The specialised reduction a prepared domain has been admitted for.
///
/// This is the PFP-11 admission flag, generalised to carry *which* specialised
/// arm the group's exact identity selected. There is one flag and one setter;
/// `None` (a fresh context, a re-prepared modulus, or a group whose identity
/// predicate refused) keeps the generic kernel.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpecialReduction {
    /// No specialised arm: the generic Montgomery reduction serves.
    None,
    /// `p = 2^521 - 1`, the Mersenne word REDC of [`crate::bn::mersenne`].
    Mersenne521,
    /// `p = 2^384 - 2^128 - 2^96 + 2^32 - 1`, the Solinas word REDC of
    /// [`crate::bn::solinas`].
    Solinas384,
}

/// The authority's `BN_MONT_CTX`, and the crate's prepared Montgomery domain.
///
/// The field names follow `crypto/bn/bn_local.h` so the structure stays reviewable
/// against its origin, even though no caller can see it. Every field below the
/// authority's `flags` binds one prepared domain to a single modulus:
///
/// * `n` — the modulus, as secret storage because RSA CRT prepares on the secret
///   primes (T6);
/// * `rr` — `R^2 mod N`;
/// * `one` — `R mod N`, the Montgomery form of one;
/// * `ri` — the radix width, `64 * N.len()`;
/// * `radix_bits` and `backend` — the representation and kernel identity;
/// * `n0` — `-N^-1 mod 2^64`.
///
/// A prepared context is immutable after [`mont_set`]. `Drop` therefore cleanses
/// the modulus, both derived residues and the `n0` word on every exit, including
/// an early return and an unwind in the owning object's lifecycle.
pub struct MontCtx {
    /// `RR` — `R^2 mod N`, which is what makes conversion a single multiply.
    rr: SecretLimbs,
    /// `N` — the modulus.
    n: SecretLimbs,
    /// `R mod N` — the prepared Montgomery form of one.
    one: SecretLimbs,
    /// `Ni` — the authority's word-based path leaves this empty, and so does the crate.
    ni: Vec<Limb>,
    /// `n0` — `-N^-1 mod 2^64`, in the low word.
    n0: [Limb; 2],
    /// `ri` — the bit width of `R`.
    ri: c_int,
    /// `flags` — carried so a copied context reads back the same value.
    flags: c_int,
    /// The radix the residues are expressed in.
    radix_bits: u32,
    /// The reduction kernel the residues were prepared for.
    backend: MontBackend,
    /// Admission for a specialised reduction arm. It is cleared by every
    /// modulus (re)preparation and travels with `BN_MONT_CTX_copy`, and can
    /// only be set by the EC group's exact-identity predicate at the point the
    /// generator and curve are established. A plain enum here has no ABI
    /// consequence: `MontCtx` is an opaque, Rust-owned `Box`, not `#[repr(C)]`,
    /// and no consumer sees its layout.
    special: SpecialReduction,
    /// The modulus' significant bit length, computed once when the domain is
    /// prepared. It is derived from the modulus on the ingestion path (see
    /// [`mont_set_admitted`]), so the RSA CRT operation can compare `p` and
    /// `q` widths without rescanning their contents. It is public geometry for
    /// the validated primes and travels with `BN_MONT_CTX_copy`.
    geometry_bits: usize,
    /// The enclosing object's `dirty_cnt` at the moment this domain was
    /// prepared, or `-1` when it was not prepared through an admitted entry
    /// point. The RSA CRT operation uses it to decide that a cached context
    /// still belongs to the current key material without comparing the secret
    /// modulus contents. It is an ordinary integer and has no ABI consequence.
    built_dirty: c_int,
}

// The cached-context slot is a caller-owned `*mut MontCtx` in the ABI structs
// (`DH`, `DSA`, `RSA`, `RSA_PRIME_INFO`). `BN_MONT_CTX_set_locked` reads and
// publishes it through an `AtomicPtr` view of that same slot. That view is only
// sound when it has exactly the slot's size and alignment; a target where an
// atomic pointer is larger or more aligned must fail to compile rather than
// silently reinterpret the slot.
const _: () =
    assert!(core::mem::size_of::<AtomicPtr<MontCtx>>() == core::mem::size_of::<*mut MontCtx>());
const _: () =
    assert!(core::mem::align_of::<AtomicPtr<MontCtx>>() == core::mem::align_of::<*mut MontCtx>());

/// Volatile-wipe the modulus-derived `n0` word in place.
///
/// `n0` is `-N^-1 mod 2^64`, so on the RSA CRT reach it is derived from a secret
/// prime. It is a scalar in the context rather than a [`SecretBuf`], so the two
/// places that overwrite it — preparation and copy — and the context's own
/// destructor must wipe it explicitly.
fn cleanse_n0(n0: &mut [Limb; 2]) {
    let bytes = core::mem::size_of_val(n0);
    // SAFETY: `n0` is a live, uniquely borrowed array of `bytes` writable bytes;
    // `cleanse` only stores zeros through it.
    unsafe { crate::crypto_abi::cleanse(n0.as_mut_ptr().cast::<u8>(), bytes) };
}

impl Drop for MontCtx {
    fn drop(&mut self) {
        // The `SecretBuf` fields cleanse themselves; `n0` is a scalar field and
        // needs its own wipe. This runs on every release, including one reached
        // through `Box::from_raw` in `BN_MONT_CTX_free`.
        cleanse_n0(&mut self.n0);
    }
}

/// Read a `*mut MontCtx` as a mutable reference.
///
/// # Safety
///
/// `p` must be null or point to a live, uniquely-owned `MontCtx`.
unsafe fn as_mut_mont<'a>(p: *mut MontCtx) -> Option<&'a mut MontCtx> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's contract is exactly that a non-null `p` is live and
        // uniquely owned.
        Some(unsafe { &mut *p })
    }
}

/// Read a `*const MontCtx` as a shared reference.
///
/// # Safety
///
/// `p` must be null or point to a live `MontCtx`.
unsafe fn as_ref_mont<'a>(p: *const MontCtx) -> Option<&'a MontCtx> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's contract is exactly that a non-null `p` is live.
        Some(unsafe { &*p })
    }
}

/// A fresh, unset context.
fn new_mont() -> *mut MontCtx {
    crate::bn::alloc::try_boxed(MontCtx {
        rr: SecretBuf::from_vec(Vec::new()),
        n: SecretBuf::from_vec(Vec::new()),
        one: SecretBuf::from_vec(Vec::new()),
        ni: Vec::new(),
        n0: [0, 0],
        ri: 0,
        flags: 0,
        radix_bits: 0,
        backend: MontBackend::PortableRedc,
        special: SpecialReduction::None,
        geometry_bits: 0,
        built_dirty: -1,
    })
    .unwrap_or(core::ptr::null_mut())
}

/// `-n^-1 mod 2^64`, the word the authority keeps in `n0[0]`.
///
/// Newton's iteration doubles the number of correct low bits each round, so six
/// rounds from a one-bit seed are exact. `n` must be odd; an even modulus is refused
/// before this is reached, which is also when the word does not exist.
fn inverse_word(n: Limb) -> Limb {
    let mut inv: Limb = 1;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(n.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

/// Whether the modulus is zero or even — the pair the Montgomery path refuses.
fn refuses(md: &[Limb]) -> bool {
    md.is_empty() || limbs::is_even(md)
}

/// The Montgomery context for an odd modulus, or `false` when there is none.
///
/// The even case is the caller's to report, because the authority reports it from
/// inside `BN_mod_inverse` rather than here.
///
/// **Ordering of the preparation.** Every check that can refuse on public
/// geometry — the zero/even test, the `c_int` radix range and the doubling of
/// `R`'s bit length — runs before the first secret-bearing allocation, so a
/// refusal costs no secret lifetime. `R`'s width is the modulus' *value* length:
/// the authority derives it from `BN_num_bits`, and a fixed-width modulus stores
/// leading zero limbs that must not enlarge the radix. For a normalised modulus
/// — every secret CRT modulus, which no operation leaves padded — the value
/// length is the stored length, so the scan examines only the already-public
/// "top limb is non-zero" fact and every allocation size is unchanged; only a
/// padded fixed-width modulus, which is public representation geometry produced
/// by the signing path, changes.
///
/// **Adoption at production.** Each value that derives from the modulus is moved
/// into [`SecretBuf`] at the statement that produces it. An ordinary `Vec` never
/// holds a modulus-derived intermediate across a later fallible step, so an
/// allocation failure cannot release one uncleansed.
fn mont_set(mont: &mut MontCtx, m: &[Limb]) -> bool {
    // The modulus' *value* length, not its stored length: a fixed-width modulus
    // carries leading zero limbs (`[n0, n1, 0, 0]`), and the authority derives
    // `R = 2^(64 * ceil(bits(m)/64))` from `BN_num_bits`, which ignores them.
    // For a normalised modulus `significant_len` is exactly `m.len()` (its top
    // limb is non-zero, which is public geometry), so every normalised modulus —
    // including the secret RSA CRT primes — takes the same path and the same
    // allocation sizes as before; only a padded modulus changes.
    let slen = limbs::significant_len(m);
    if slen == 0 || refuses(m) {
        return false;
    }
    mont_set_with_width(mont, &m[..slen], slen)
}

/// [`mont_set`] for a modulus whose public geometry was admitted at ingestion.
///
/// The caller has established, at the key-validation/import boundary, that
/// `m` is normalised at exactly `width` limbs, that its value is greater than
/// one and that it is odd. This entry point therefore performs **no scan over
/// the modulus contents**: the radix width, the refusals and the value length
/// all come from the admitted public terms. That is what lets the RSA CRT path
/// prepare `p` and `q` once at ingestion instead of re-deriving their
/// secret-derived lengths on every private operation.
///
/// A width that does not describe the stored modulus is refused rather than
/// truncated, so the admission is checked against representation geometry the
/// caller can see; a mismatch means the caller's claim was wrong, not that the
/// modulus needs a different width.
fn mont_set_admitted(mont: &mut MontCtx, m: &[Limb], width: usize) -> bool {
    if width == 0 || m.len() != width {
        return false;
    }
    // The caller admitted an odd modulus greater than one; the low limb's
    // parity is the one fact preparation cannot avoid, and it is checked at
    // ingestion (where the value is not under a timing measurement) before
    // this function is reached. Guard the contract in debug builds only, so
    // release code does not branch on the secret low limb here.
    debug_assert!(m[0] & 1 == 1, "admitted Montgomery modulus must be odd");
    debug_assert!(
        width > 1 || m[0] != 1,
        "admitted Montgomery modulus must exceed one"
    );
    mont_set_with_width(mont, m, width)
}

/// The shared preparation body; `m` is already the admitted value width.
fn mont_set_with_width(mont: &mut MontCtx, m: &[Limb], width: usize) -> bool {
    // Public geometry first. `ri = ceil(bits / 64) * 64`; with the value-length
    // view its top limb is non-zero, so the bit length lies in
    // `((width-1)*64, width*64]` and the ceiling is `width`.
    let Some(ri_bits) = width.checked_mul(64) else {
        return false;
    };
    let Ok(ri) = c_int::try_from(ri_bits) else {
        return false;
    };
    let Some(rr_bits) = ri_bits.checked_mul(2) else {
        return false;
    };
    // `RR = R^2 mod m` with `R = 2^ri`. Fixed-pattern doubling from public
    // geometry; the contents of the normalised modulus never select a branch, an
    // index or a loop bound (T6) — the value-length scan above examines only its
    // already-public non-zero top limb. The returned vector is adopted at the
    // call that produces it, so no ordinary `Vec` owns it beyond the producing
    // statement.
    let Some(rr) = limbs::pow2_mod_consttime(rr_bits, m).map(SecretBuf::from_vec) else {
        return false;
    };
    // Test-only: a test cannot hold a pointer to this function's local owner, so a
    // pending request arms the drop probe on `R^2 mod N`, the first secret-derived
    // buffer. A later allocation failure then drops this buffer on the failure
    // path, and the probe reports, from inside `Drop`, that the release cleansed.
    #[cfg(test)]
    if crate::bn::secret::drop_probe::take_request() {
        crate::bn::secret::drop_probe::arm(rr.as_ptr());
    }
    // The modulus is cloned directly into secret storage. `try_clone_slice` would
    // leave an ordinary modulus copy that a later failure releases intact.
    let Some(n) = clone_secret(m) else {
        return false;
    };
    let n0 = inverse_word(m[0]);
    // `R mod m` is one Montgomery multiply from the other prepared values:
    // `R^2 * 1 * R^-1`. The one is a public constant; the result derives from the
    // modulus and is adopted at production, before any further fallible step.
    let Some(mut one_plain) = crate::bn::alloc::try_zeroed(m.len(), 0u64) else {
        return false;
    };
    one_plain[0] = 1;
    let Some(one) = mont_mul_fallible(&rr, &one_plain, m, n0).map(SecretBuf::from_vec) else {
        return false;
    };
    // Commit only after every fallible step has succeeded, so a failure leaves the
    // destination exactly as it was. The replaced `n0` is wiped before the new
    // value overwrites it.
    cleanse_n0(&mut mont.n0);
    mont.n = n;
    mont.ri = ri;
    mont.n0 = [n0, 0];
    mont.ni = Vec::new();
    mont.flags = 0;
    mont.radix_bits = MONT_RADIX_BITS;
    mont.backend = MontBackend::PortableRedc;
    // A new modulus invalidates any prior admission; only the EC group's
    // exact-identity predicate may re-establish it.
    mont.special = SpecialReduction::None;
    // `bit_len_consttime` visits every limb under a mask: it had to read the
    // admitted modulus here anyway, and this records its public value length for
    // the CRT path selection without a later scan. A fresh preparation is not
    // yet admitted against an object's `dirty_cnt`.
    mont.geometry_bits = limbs::bit_len_consttime(m);
    mont.built_dirty = -1;
    mont.rr = rr;
    mont.one = one;
    true
}

/// Copy a limb slice into fresh secret storage, or `None` on allocation failure.
fn clone_secret(v: &[Limb]) -> Option<SecretLimbs> {
    let mut out = SecretBuf::try_zeroed(v.len())?;
    out.copy_from_slice(v);
    Some(out)
}

/// The prepared parameters, borrowed from a validated context.
impl MontCtx {
    fn prepared(&self) -> PreparedMontParams<'_> {
        PreparedMontParams {
            n0: self.n0[0],
            rr: &self.rr[..],
            one: &self.one[..],
        }
    }
}

/// The public value width recorded when `mont` was prepared, or `None` for null.
///
/// # Safety
///
/// `mont` must be null or a live `MontCtx`.
pub(crate) unsafe fn mont_geometry_bits(mont: *const MontCtx) -> Option<usize> {
    // SAFETY: the caller's contract.
    unsafe { as_ref_mont(mont) }.map(|mc| mc.geometry_bits)
}

/// The `dirty_cnt` recorded when `mont` was prepared, or `None` for null.
///
/// # Safety
///
/// `mont` must be null or a live `MontCtx`.
pub(crate) unsafe fn mont_built_dirty(mont: *const MontCtx) -> Option<c_int> {
    // SAFETY: the caller's contract.
    unsafe { as_ref_mont(mont) }.map(|mc| mc.built_dirty)
}

/// Record the specialised reduction `admitted` on the `MontCtx` behind `mont`.
///
/// # Safety
///
/// `mont` must be null or a live, uniquely-owned `MontCtx` — the group's
/// `field_data1`, which the caller's group contract owns.
pub(crate) unsafe fn set_special_reduction(mont: *mut MontCtx, admitted: SpecialReduction) {
    // SAFETY: the caller's contract.
    if let Some(mc) = unsafe { as_mut_mont(mont) } {
        mc.special = admitted;
    }
}

/// The test-only read side of the admission flag.
///
/// # Safety
///
/// `mont` must be null or a live `MontCtx`.
#[cfg(test)]
pub(crate) unsafe fn special_reduction(mont: *const MontCtx) -> SpecialReduction {
    // SAFETY: the caller's contract.
    unsafe { as_ref_mont(mont) }.map_or(SpecialReduction::None, |mc| mc.special)
}

/// Test-only shape read for the fixed-width dispatch predicate.
///
/// Returns `(mersenne_active, solinas_active, n0, is_p384, is_p521)` for the
/// prepared domain, so a guard can distinguish an admission failure from a
/// modulus-identity failure without exposing the fields.
///
/// # Safety
///
/// `mont` must be null or a live `MontCtx`.
#[cfg(test)]
pub(crate) unsafe fn fixed_kernel_shape(
    mont: *const MontCtx,
) -> Option<(bool, bool, Limb, bool, bool)> {
    // SAFETY: the caller's contract.
    let mc = unsafe { as_ref_mont(mont) }?;
    Some((
        mersenne521_active(mc),
        solinas384_active(mc),
        mc.n0[0],
        crate::bn::solinas::is_p384(&mc.n),
        crate::bn::mersenne::is_p521(&mc.n),
    ))
}

/// The test-only P-521 half of the admission read side.
///
/// # Safety
///
/// `mont` must be null or a live `MontCtx`.
#[cfg(test)]
pub(crate) unsafe fn mersenne521_admission(mont: *const MontCtx) -> bool {
    // SAFETY: the caller's contract.
    (unsafe { special_reduction(mont) }) == SpecialReduction::Mersenne521
}

/// The test-only P-384 half of the admission read side.
///
/// # Safety
///
/// `mont` must be null or a live `MontCtx`.
#[cfg(test)]
pub(crate) unsafe fn solinas384_admission(mont: *const MontCtx) -> bool {
    // SAFETY: the caller's contract.
    (unsafe { special_reduction(mont) }) == SpecialReduction::Solinas384
}

/// Whether the prepared domain is admitted **and** still holds exactly the
/// P-521 modulus with `n0 = 1`. The flag is set only by the EC predicate, so
/// this is defence in depth; the modulus compare keeps a stale or mis-set flag
/// from reaching the specialized kernel.
fn mersenne521_active(mc: &MontCtx) -> bool {
    mc.special == SpecialReduction::Mersenne521
        && mc.n0[0] == crate::bn::mersenne::P521_N0
        && crate::bn::mersenne::is_p521(&mc.n)
}

/// Whether the prepared domain is admitted **and** still holds exactly the
/// P-384 modulus with `n0 = 2^32 + 1`. As above, the modulus compare is
/// defence in depth against a stale or mis-set flag.
fn solinas384_active(mc: &MontCtx) -> bool {
    mc.special == SpecialReduction::Solinas384
        && mc.n0[0] == crate::bn::solinas::P384_N0
        && crate::bn::solinas::is_p384(&mc.n)
}

/// Whether `mc` is a prepared domain for exactly `md`.
///
/// The structural half compares public geometry — the modulus' value width,
/// radix, reduction kernel, the declared radix width and the prepared buffers'
/// extents — and can refuse early without reading any modulus limb, because
/// those values are public. The content half compares the whole modulus with a
/// full-width accumulation and a single equality test; there is no per-limb early
/// exit, so the loop's control flow depends only on the public width.
///
/// **Classification of the comparison's control flow.** It reveals only whether
/// two stored copies of the same modulus agree, and on the legitimate path they
/// always agree. The modulus is not being checked against attacker-chosen data:
/// it is the operand already supplied by the caller and the copy this context
/// was prepared from. A disagreement means the caller handed a stale context,
/// which is a correctness fault, not secret information.
fn context_matches(mc: &MontCtx, md: &[Limb]) -> bool {
    // The operand's *value* width. `mont_set` now prepares the domain at the
    // value width, so a padded operand is the same domain as its normalised
    // form; for a normalised operand this is exactly `md.len()`.
    let width = limbs::significant_len(md);
    if width == 0 {
        return false;
    }
    let Some(expected_ri) = width.checked_mul(64) else {
        return false;
    };
    let Ok(expected_ri) = c_int::try_from(expected_ri) else {
        return false;
    };
    // Public structure. A context that was never prepared, was prepared for a
    // different width/radix/backend, or lost a derived buffer is refused here.
    if mc.radix_bits != MONT_RADIX_BITS
        || mc.backend != MontBackend::PortableRedc
        || mc.ri != expected_ri
        || mc.n.len() != width
        || mc.rr.len() != width
        || mc.one.len() != width
    {
        return false;
    }
    // Contents. The loop bound is the caller's stored width and the accumulator is
    // read in full on every call; only the final comparison consults the result.
    // Limbs above the value width read as zero through `get`, so a padded operand
    // compares equal without a value-dependent loop bound or early exit.
    let mut diff = 0u64;
    for (i, &operand) in md.iter().enumerate() {
        let stored = mc.n.get(i).copied().unwrap_or(0);
        diff |= stored ^ operand;
    }
    // `n0` is derived from `md[0]`, so a context whose modulus matches but whose
    // prepared word does not is still inconsistent. `inverse_word` is a fixed
    // six-round iteration with no data-dependent branch.
    diff |= mc.n0[0] ^ inverse_word(md[0]);
    diff == 0
}

/// Refuse a supplied context whose prepared domain does not match the operand.
///
/// The authority does not validate `in_mont`; a stale context silently produces
/// a wrong answer, which programme §11 lists as a refused shortcut. This raise
/// is therefore a recorded correctness/safety divergence with **no authority
/// coordinate**: `raise_with` at line 0 names the authority file the context
/// belongs to and makes the absence of a real site explicit rather than
/// inventing one.
fn refuse_context() {
    // SAFETY: the file pointer is a static NUL-terminated C string.
    unsafe {
        raise_with(
            ERR_LIB_BN,
            BN_R_INVALID_RANGE,
            c"crypto/bn/bn_mont.c".as_ptr(),
            0,
        )
    };
}

/// Montgomery reduction: `(r * R^-1) mod n`, for `0 <= r < n * R`.
///
/// The classic word algorithm — add `m * n` until `R` divides the accumulator, then
/// shift. The result is below `2n`, so one conditional subtraction finishes it, which
/// is exactly what the authority's `bn_from_montgomery_word` does.
///
/// Every loop is bounded by the public limb count `n.len()`, the carry runs over a
/// fixed range, and the final subtraction is a mask select. The CRT moduli reach
/// this through `BN_from_montgomery`/`BN_to_montgomery`, so the accumulation and
/// the reduction must not branch on the modulus' limbs (T6).
fn mont_reduce(r: &[Limb], n: &[Limb], n0: Limb) -> Option<Vec<Limb>> {
    let nl = n.len();
    if nl == 0 {
        return Some(Vec::new());
    }
    // One allocation for the accumulator, sized by the public limb count, and two
    // for the conditional-subtraction scratch; all three are fallible so a caller
    // on a secret path can report the failure rather than abort. The accumulator and
    // the subtraction scratch derive from the operands, which are secret on the RSA
    // CRT reach (`BN_to_montgomery`/`BN_from_montgomery`/`BN_mod_mul_montgomery`),
    // so they are `SecretBuf`s; the returned `out` is moved into the caller's
    // `BIGNUM`, whose release cleanses it.
    let t_len = nl.checked_mul(2)?.checked_add(2)?;
    let mut t = SecretBuf::try_zeroed(t_len)?;
    let take = r.len().min(t_len);
    t[..take].copy_from_slice(&r[..take]);
    for i in 0..nl {
        let m = t[i].wrapping_mul(n0);
        let mut carry: Limb = 0;
        for j in 0..nl {
            // The bound is `(2^64-1)^2 + 2*(2^64-1) = 2^128-1`; `wrapping_*`
            // keeps the profile's overflow check — a conditional jump on the high
            // bits of a modulus-derived product — out of the loop.
            let prod = (m as u128)
                .wrapping_mul(n[j] as u128)
                .wrapping_add(t[i + j] as u128)
                .wrapping_add(carry as u128);
            t[i + j] = prod as Limb;
            carry = (prod >> 64) as Limb;
        }
        // Carry through a fixed range instead of `while carry != 0`: the total
        // value is below `2 * B^(2n)`, so it never leaves `t`.
        let mut c = carry;
        for limb in t[(i + nl)..=(2 * nl)].iter_mut() {
            let (s, overflow) = limb.overflowing_add(c);
            *limb = s;
            c = u64::from(overflow);
        }
    }
    // One masked conditional subtraction; `high` is the limb above the result's
    // `nl` limbs and `borrow` the final borrow of `t[nl..2nl] - n`. Keep the
    // difference when the value is at least `n`: `high != 0` or no borrow.
    let high = t[2 * nl];
    let mut diff = SecretBuf::try_zeroed(nl)?;
    let mut borrow = 0u64;
    for j in 0..nl {
        let (d1, b1) = t[nl + j].overflowing_sub(n[j]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[j] = d2;
        borrow = u64::from(b1) | u64::from(b2);
    }
    let take = high | (borrow ^ 1);
    let mask = 0u64.wrapping_sub(take);
    let mut out = crate::bn::alloc::try_zeroed(nl, 0u64)?;
    for j in 0..nl {
        out[j] = (t[nl + j] & !mask) | (diff[j] & mask);
    }
    Some(out)
}

/// `BN_MONT_CTX *BN_MONT_CTX_new(void)`
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_MONT_CTX_new() -> *mut MontCtx {
    guard_ffi(core::ptr::null_mut(), new_mont)
}

/// `void BN_MONT_CTX_free(BN_MONT_CTX *mont)`
///
/// A null pointer is a no-op.
///
/// # Safety
///
/// `mont` must be null or a pointer returned by `BN_MONT_CTX_new`,
/// `BN_MONT_CTX_copy` or `BN_MONT_CTX_set_locked`, and not already freed.
#[no_mangle]
pub unsafe extern "C" fn BN_MONT_CTX_free(mont: *mut MontCtx) {
    guard_ffi((), || {
        if !mont.is_null() {
            // SAFETY: the caller's contract is exactly that `mont` came from one of
            // those constructors and has not been freed.
            drop(unsafe { Box::from_raw(mont) });
        }
    });
}

/// An operation-local, uniquely-owned Montgomery context.
///
/// The crate's cached contexts are owned by their enclosing ABI object and released
/// by that object's `finish` hook. A caller that must build one for a single
/// operation — because the enclosing object's cache cannot be trusted — needs the
/// same single release on every exit, including an early return. This owner is that
/// release: it holds only a context it published itself through
/// [`prepare_locked`](Self::prepare_locked), and its `Drop` calls the one authority
/// releaser ([`BN_MONT_CTX_free`]).
///
/// The safe interface cannot manufacture a context pointer: the only way to give the
/// owner a value is through the `unsafe` preparation entry, whose contract requires
/// a live modulus. A safe caller therefore cannot make `Drop` release an invalid
/// pointer.
pub(crate) struct OwnedMontCtx {
    ptr: *mut MontCtx,
}

impl OwnedMontCtx {
    /// An owner that holds no context. Its `Drop` is a no-op.
    pub(crate) const fn empty() -> Self {
        Self {
            ptr: core::ptr::null_mut(),
        }
    }

    /// Prepare a new context for `m` through the authority's locked publication
    /// routine and adopt it.
    ///
    /// A slot that already holds a context is returned unchanged, exactly as
    /// [`BN_MONT_CTX_set_locked`] does; an owner built by [`empty`](Self::empty)
    /// therefore always receives a context this call published.
    ///
    /// # Safety
    ///
    /// `m` must be null or a live `BIGNUM` that outlives the call; `ctx` must be null
    /// or a live `BN_CTX`. The returned pointer is live for as long as this owner and
    /// no other owner releases it.
    pub(crate) unsafe fn prepare_locked(
        &mut self,
        m: *const BigNum,
        ctx: *mut BnCtx,
    ) -> *mut MontCtx {
        // SAFETY: the caller's contract; `self.ptr` is null or a context this owner
        // published, and the setter never frees or replaces a published context.
        unsafe { BN_MONT_CTX_set_locked(&mut self.ptr, core::ptr::null_mut(), m, ctx) }
    }

    /// The context this owner holds, or null.
    pub(crate) fn as_ptr(&self) -> *mut MontCtx {
        self.ptr
    }
}

impl Drop for OwnedMontCtx {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: the only writer of `self.ptr` is `prepare_locked`, which takes
            // its value from `BN_MONT_CTX_set_locked`; this is its single release.
            unsafe { BN_MONT_CTX_free(self.ptr) };
        }
    }
}

/// `int BN_MONT_CTX_set(BN_MONT_CTX *mont, const BIGNUM *mod, BN_CTX *ctx)`
///
/// # Safety
///
/// `mont` must be null or a live `BN_MONT_CTX`; `m` must be null or live; `ctx` is
/// unused. The context and the modulus are distinct object types (`MontCtx` and
/// `BigNum`), so aliasing them is not a supported input.
#[no_mangle]
pub unsafe extern "C" fn BN_MONT_CTX_set(
    mont: *mut MontCtx,
    m: *const BigNum,
    _ctx: *mut BnCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: `m` is null-or-live per this function's `# Safety` section.
        let x = unsafe { as_ref(m) };
        // The magnitude is borrowed, not copied into an ordinary `Vec`: the modulus
        // is secret on the RSA CRT reach, and `mont_set` is the single transfer
        // point into protected storage. A plain `parts` clone would be an ordinary
        // temporary that a later failure released uncleansed.
        let md = magnitude(x);
        // SAFETY: `mont` is null-or-live per this function's `# Safety` section.
        let Some(dst) = (unsafe { as_mut_mont(mont) }) else {
            return 0;
        };
        // A zero modulus is refused quietly; an even one through the inverse the
        // authority cannot form, and that raise is observable. Both tests are on
        // the value, so a fixed-width zero (`[0, 0, 0, 0]`) is the same refusal as
        // the empty magnitude rather than reaching the even-modulus raise.
        if limbs::significant_len(md) == 0 {
            return 0;
        }
        if !mont_set(dst, md) {
            // SAFETY: the site is a compile-time constant.
            unsafe { raise_site(&BN_GCD_532) };
            return 0;
        }
        1
    })
}

/// `BN_MONT_CTX *BN_MONT_CTX_copy(BN_MONT_CTX *to, BN_MONT_CTX *from)`
///
/// A copy allocates its own modulus, `R^2`, `R mod N` and `Ni`; an allocation
/// failure returns NULL and leaves `to` unchanged. The authority's copy cannot
/// fail on allocation because it aborts instead; returning the ordinary failure
/// answer is the crate's recorded memory-safety improvement.
///
/// # Safety
///
/// `to` must be null or a live, uniquely-owned `BN_MONT_CTX`; `from` must be null or
/// live. When `to == from` the function returns `to` before forming any borrow, so
/// the `&mut` on `to` and the `&` on `from` below always refer to distinct objects.
#[no_mangle]
pub unsafe extern "C" fn BN_MONT_CTX_copy(to: *mut MontCtx, from: *mut MontCtx) -> *mut MontCtx {
    guard_ffi(core::ptr::null_mut(), || {
        // The authority returns `to` untouched when the two are the same object, and
        // a caller can observe that by identity. This check also makes the borrows
        // below non-overlapping by construction.
        if to == from {
            return to;
        }
        // SAFETY: null-or-live per this function's `# Safety` section.
        let (dst, src) = unsafe { (as_mut_mont(to), as_ref_mont(from)) };
        let (Some(dst), Some(src)) = (dst, src) else {
            return core::ptr::null_mut();
        };
        // Allocate every buffer before assigning any, so a failure leaves `dst`
        // exactly as it was rather than half-copied.
        let Some(rr) = clone_secret(&src.rr) else {
            return core::ptr::null_mut();
        };
        let Some(n) = clone_secret(&src.n) else {
            return core::ptr::null_mut();
        };
        let Some(one) = clone_secret(&src.one) else {
            return core::ptr::null_mut();
        };
        let Some(ni) = crate::bn::alloc::try_clone_slice(&src.ni) else {
            return core::ptr::null_mut();
        };
        dst.rr = rr;
        dst.n = n;
        dst.one = one;
        dst.ni = ni;
        // The replaced word is modulus-derived; wipe it before the copy of `src`'s
        // value overwrites it.
        cleanse_n0(&mut dst.n0);
        dst.n0 = src.n0;
        dst.ri = src.ri;
        dst.flags = src.flags;
        dst.radix_bits = src.radix_bits;
        dst.backend = src.backend;
        // The source's admission travels with the copy: `ossl_ec_GFp_mont_group_copy`
        // copies the curve, generator, order and cofactor first, so an admitted
        // source is an admitted destination and a refused one stays refused.
        dst.special = src.special;
        dst.geometry_bits = src.geometry_bits;
        dst.built_dirty = src.built_dirty;
        to
    })
}

/// `BN_MONT_CTX *BN_MONT_CTX_set_locked(BN_MONT_CTX **pmont, CRYPTO_RWLOCK *lock,`
/// `const BIGNUM *mod, BN_CTX *ctx)`
///
/// The double-checked pattern the authority uses, under the caller's lock: a context
/// that is already there is returned as it is, so a caller that keeps the result in a
/// shared slot pays for the setup once.
///
/// ## Publication and ownership rule
///
/// The slot is read and written through an [`AtomicPtr`] view of the caller's
/// `*mut MontCtx` storage. The fast path is an `Acquire` load; the publication is a
/// `Release` store performed while the write lock is held. A reader that observes a
/// non-null pointer therefore also observes the fully initialised [`MontCtx`] it
/// names, and the null-to-context transition has exactly one writer, so every
/// waiting caller receives the same immutable context.
///
/// This function **never frees or replaces a published context**. The context is
/// owned by the enclosing object (`DH`, `DSA`, `RSA` or `RSA_PRIME_INFO`) and is
/// released once by that object's `finish` hook. The reader's obligation is the
/// same lifetime precondition as the authority's: the enclosing object must outlive
/// every operation that uses the returned pointer and must not be freed or have its
/// method changed concurrently. Those transitions perform non-atomic writes to the
/// slot, which is sound only under that exclusive-access precondition; the atomic
/// publication removes the data race between the fast-path read and the
/// null-to-context store, and does not extend the context's lifetime.
///
/// # Safety
///
/// `pmont` must point to a writable `*mut MontCtx` slot that is suitably aligned and
/// remains valid for the duration of the call and of the returned pointer's use;
/// no non-atomic access to it may run concurrently with this call (`lock` is what
/// excludes them). `lock` must be null or a live `CRYPTO_RWLOCK`; `mod` must be null
/// or live; `ctx` is unused. A null `lock` leaves concurrent initialisation to the
/// caller's own exclusion: the atomic slot access is still race-free, but two
/// callers without exclusion may each create a context.
#[no_mangle]
pub unsafe extern "C" fn BN_MONT_CTX_set_locked(
    pmont: *mut *mut MontCtx,
    lock: *mut CryptoRwlock,
    m: *const BigNum,
    ctx: *mut BnCtx,
) -> *mut MontCtx {
    // SAFETY: the caller's contract, forwarded unchanged.
    unsafe { set_locked_impl(pmont, lock, m, ctx, None) }
}

/// [`BN_MONT_CTX_set_locked`] for a modulus whose public geometry was admitted
/// at ingestion.
///
/// The only difference from the exported entry point is that a freshly built
/// context is prepared by [`mont_set_admitted`], so its radix and refusals come
/// from the caller's admitted `width` instead of a scan of the modulus' secret
/// limbs. That scan happened once at key import/validation; a private operation
/// that finds the context already published pays nothing for it.
///
/// # Safety
///
/// As [`BN_MONT_CTX_set_locked`]; additionally the caller must have established
/// that `m` is a normalised, odd modulus greater than one whose value width is
/// exactly `width` limbs, and that `width > 0`. A width that does not match the
/// modulus' stored length is refused, not repaired.
pub(crate) unsafe fn bn_mont_ctx_set_locked_admitted(
    pmont: *mut *mut MontCtx,
    lock: *mut CryptoRwlock,
    m: *const BigNum,
    ctx: *mut BnCtx,
    width: usize,
    dirty: c_int,
) -> *mut MontCtx {
    // SAFETY: the caller's contract, forwarded unchanged.
    unsafe { set_locked_impl(pmont, lock, m, ctx, Some((width, dirty))) }
}

/// The double-checked publication both public entry points above share.
///
/// # Safety
///
/// As [`BN_MONT_CTX_set_locked`]; `admitted_width` carries that function's extra
/// admission contract when it is `Some`.
unsafe fn set_locked_impl(
    pmont: *mut *mut MontCtx,
    lock: *mut CryptoRwlock,
    m: *const BigNum,
    ctx: *mut BnCtx,
    admitted_width: Option<(usize, c_int)>,
) -> *mut MontCtx {
    guard_ffi(core::ptr::null_mut(), || {
        if pmont.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: the caller guarantees `pmont` is a writable slot of a pointer's
        // size and alignment, and that non-atomic accesses to it are excluded by
        // the lock or by the caller's own exclusive access. The const assertions
        // above make the size/alignment equivalence a compile-time property of the
        // ABI slot, and the slot remains live for the duration of the borrow.
        let slot = unsafe { AtomicPtr::<MontCtx>::from_ptr(pmont) };
        let cached = slot.load(Ordering::Acquire);
        if !cached.is_null() {
            return cached;
        }
        if !lock.is_null() {
            // SAFETY: the caller guarantees `lock` is live; the status the authority
            // ignores is ignored here too.
            unsafe { crate::runtime::thread::CRYPTO_THREAD_write_lock(lock) };
        }
        // Second half of the double check. Holding the write lock makes this the
        // only null-to-context writer, so every waiter observes the same pointer.
        let mut out = slot.load(Ordering::Acquire);
        if out.is_null() {
            // SAFETY: `BN_MONT_CTX_new` takes no pointers; `BN_MONT_CTX_set` and
            // `BN_MONT_CTX_free` have `m`'s and the fresh context's contracts, both
            // of which this function's caller guarantees.
            unsafe {
                let fresh = BN_MONT_CTX_new();
                let set = if fresh.is_null() {
                    false
                } else {
                    match admitted_width {
                        Some((width, dirty)) => {
                            // SAFETY: the caller admitted the geometry; the modulus is
                            // null-or-live per this function's contract.
                            match as_ref(m) {
                                Some(b) => {
                                    // `fresh` is non-null and this call's own object.
                                    let prepared =
                                        mont_set_admitted(&mut *fresh, magnitude(Some(b)), width);
                                    if prepared {
                                        // Recorded before publication, so every reader
                                        // that observes the pointer also observes the tag.
                                        (*fresh).built_dirty = dirty;
                                    }
                                    prepared
                                }
                                None => false,
                            }
                        }
                        None => BN_MONT_CTX_set(fresh, m, ctx) == 1,
                    }
                };
                if set {
                    // Release: the initialised, immutable context is visible to the
                    // acquiring fast path before the pointer naming it.
                    slot.store(fresh, Ordering::Release);
                    out = fresh;
                } else {
                    BN_MONT_CTX_free(fresh);
                }
            }
        }
        if !lock.is_null() {
            // SAFETY: as above.
            unsafe { crate::runtime::thread::CRYPTO_THREAD_unlock(lock) };
        }
        out
    })
}

/// Fixed-width Montgomery conversion for the RSA CRT recombination boundary.
///
/// The counterpart of [`BN_to_montgomery`] for a caller that must not let the
/// result be trimmed before the next operation: the operand is zero-extended to
/// the prepared modulus' limb count and returned at exactly that width, without
/// the `store`/`normalise` step. The intermediate destination is secret-bearing
/// on the RSA CRT reach, so it is held in a [`SecretBuf`].
///
/// # Safety
///
/// `mont` must be null or a live, immutable [`MontCtx`] for the duration of the
/// call; `a` is an ordinary slice that the caller keeps valid and unmutated.
pub(crate) unsafe fn to_montgomery_fixed_width(
    mont: *const MontCtx,
    a: &[Limb],
) -> Option<Vec<Limb>> {
    // SAFETY: the caller guarantees `mont` is null or a live, unmutated context.
    let mc = unsafe { as_ref_mont(mont) }?;
    fixed_mont_mul(mc, a, &mc.rr, mc.n.len())
}

/// [`to_montgomery_fixed_width`] stored back into `r` at the modulus' public
/// limb count, so a converted blinding factor keeps a width-defined
/// representation for its next read.
///
/// # Safety
///
/// `r` is null or a live, uniquely-owned `BIGNUM`; `a` is null or live, and
/// `r` may alias `a` (the shared read ends before the store); `mont` is null or
/// a live, immutable [`MontCtx`].
pub(crate) unsafe fn to_montgomery_fixed_width_store(
    r: *mut BigNum,
    a: *const BigNum,
    mont: *const MontCtx,
) -> bool {
    // The modulus' public limb count, read before any borrow of `a`.
    let width = {
        // SAFETY: `mont` is null-or-live per this function's `# Safety` section.
        let Some(mc) = (unsafe { as_ref_mont(mont) }) else {
            return false;
        };
        mc.n.len()
    };
    let computed = {
        // SAFETY: `a` is null-or-live per this function's `# Safety` section.
        let Some(x) = (unsafe { as_ref(a) }) else {
            return false;
        };
        let ad = magnitude(Some(x));
        // SAFETY: `mont` is live (checked above); the read ends with this block.
        unsafe { to_montgomery_fixed_width(mont, ad) }
    };
    let Some(v) = computed else {
        return false;
    };
    // SAFETY: `r` is null-or-live per this function's `# Safety` section, and the
    // shared read above has ended.
    store_consttime_fixed(unsafe { as_mut(r) }, v, false, width)
}

/// Fixed-width Montgomery multiplication for the RSA CRT recombination boundary.
///
/// As [`BN_mod_mul_montgomery`], but returning the operands' `n`-limb Montgomery
/// product without a trim, so the caller can chain the CRT recombination at a
/// fixed width. Both operands must already be below the modulus.
///
/// # Safety
///
/// `mont` must be null or a live, immutable [`MontCtx`] for the duration of the
/// call; `a` and `b` are ordinary slices the caller keeps valid and unmutated.
pub(crate) unsafe fn mod_mul_montgomery_fixed_width(
    mont: *const MontCtx,
    a: &[Limb],
    b: &[Limb],
) -> Option<Vec<Limb>> {
    // SAFETY: the caller guarantees `mont` is null or a live, unmutated context.
    let mc = unsafe { as_ref_mont(mont) }?;
    fixed_mont_mul(mc, a, b, mc.n.len())
}

/// The shared body of the two fixed-width Montgomery helpers.
///
/// `width` is the caller's declared public modulus limb count. Width-defined
/// storage (exactly `width` limbs, the representation [`store_consttime_fixed`]
/// leaves) is used directly, so no length-dependent copy or branch runs on the
/// RSA non-CRT blinding path. A shorter operand is zero-extended; the callers
/// that legitimately pass a short slice (the EC/SM2 ladder bases and the direct
/// DSA/ECDSA helper inputs) do so at a length that is public geometry, so the
/// extension is not a branch on a secret.
///
/// An operand wider than `width` is refused; that comparison is on the public
/// limb count, never on a limb value.
fn fixed_mont_mul(mc: &MontCtx, a: &[Limb], b: &[Limb], width: usize) -> Option<Vec<Limb>> {
    if width == 0 || a.len() > width || b.len() > width {
        return None;
    }
    if a.len() == width && b.len() == width {
        // Width-defined storage: no copy, and the extent handed to the kernel is
        // the public modulus width.
        return fixed_mont_mul_at_width(mc, &a[..width], &b[..width]);
    }
    // Shorter public-length operands are zero-extended. The padded operands are
    // secret-derived, so they are held in secret storage rather than released
    // intact on the failure path; the copy count is the public width.
    let pa = SecretBuf::from_vec(pad_to(a, width)?);
    let pb = SecretBuf::from_vec(pad_to(b, width)?);
    fixed_mont_mul_at_width(mc, &pa, &pb)
}

/// The `width`-limb product body shared by both [`fixed_mont_mul`] paths.
fn fixed_mont_mul_at_width(mc: &MontCtx, a: &[Limb], b: &[Limb]) -> Option<Vec<Limb>> {
    debug_assert_eq!(a.len(), mc.n.len());
    debug_assert_eq!(b.len(), mc.n.len());
    // Use the same specialised reduction arms as `BN_mod_mul_montgomery` when
    // the prepared domain admits one. The operands are exactly `n` limbs, so
    // each kernel's width precondition holds; without this dispatch an admitted
    // P-384/P-521 domain would silently take the slower generic REDC and the EC
    // ladder's timing delta would come from the kernel change, not the width.
    if mersenne521_active(mc) {
        crate::bn::mersenne::mont_mul_p521_fallible(a, b)
    } else if solinas384_active(mc) {
        crate::bn::solinas::mont_mul_p384_fallible(a, b)
    } else {
        mont_mul_fallible(a, b, &mc.n, mc.n0[0])
    }
}

/// `int BN_to_montgomery(BIGNUM *r, const BIGNUM *a, BN_MONT_CTX *mont, BN_CTX *ctx)`
///
/// # Safety
///
/// `r` must be null or a live `BIGNUM`; `a` must be null or live; `mont` must be
/// null or a live `BN_MONT_CTX`; `ctx` is unused. `r` may alias `a`; the operand is
/// copied before `r` is borrowed. `mont` is a distinct object type and cannot alias
/// either `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_to_montgomery(
    r: *mut BigNum,
    a: *const BigNum,
    mont: *mut MontCtx,
    _ctx: *mut BnCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: `a` is null-or-live per this function's `# Safety` section.
        let x = unsafe { as_ref(a) };
        let Some((ad, _)) = parts_fallible(x) else {
            return 0;
        };
        // SAFETY: `mont` is null-or-live per this function's `# Safety` section.
        let Some(mc) = (unsafe { as_ref_mont(mont) }) else {
            return 0;
        };
        if mc.n.is_empty() {
            return 0;
        }
        // `a * RR`, reduced: the authority reaches this through
        // `BN_mod_mul_montgomery(r, a, &mont->RR, mont, ctx)`. For `a < R` the
        // product is below `m * R`, so REDC's fixed-pattern form applies directly;
        // a wider operand — outside every crate caller — keeps the general
        // reduction. The dispatch is on the public limb count.
        let value = if ad.len() <= mc.n.len() {
            let Some(padded) = pad_to(&ad, mc.n.len()) else {
                return 0;
            };
            let reduced = if mersenne521_active(mc) {
                crate::bn::mersenne::mont_mul_p521_fallible(&padded, &mc.rr)
            } else if solinas384_active(mc) {
                crate::bn::solinas::mont_mul_p384_fallible(&padded, &mc.rr)
            } else {
                mont_mul_fallible(&padded, &mc.rr, &mc.n, mc.n0[0])
            };
            let Some(v) = reduced else {
                return 0;
            };
            v
        } else {
            let Some(prod) = limbs::mul_fallible(&ad, &mc.rr) else {
                return 0;
            };
            match mont_reduce(&prod, &mc.n, mc.n0[0]) {
                Some(v) => v,
                None => return 0,
            }
        };
        // SAFETY: `r` is null-or-live per this function's `# Safety` section.
        c_int::from(store(unsafe { as_mut(r) }, value, false))
    })
}

/// `int BN_from_montgomery(BIGNUM *r, const BIGNUM *a, BN_MONT_CTX *mont,`
/// `BN_CTX *ctx)`
///
/// # Safety
///
/// As `BN_to_montgomery`.
#[no_mangle]
pub unsafe extern "C" fn BN_from_montgomery(
    r: *mut BigNum,
    a: *const BigNum,
    mont: *mut MontCtx,
    _ctx: *mut BnCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: `a` is null-or-live per this function's `# Safety` section.
        let x = unsafe { as_ref(a) };
        let Some((ad, _)) = parts_fallible(x) else {
            return 0;
        };
        // SAFETY: `mont` is null-or-live per this function's `# Safety` section.
        let Some(mc) = (unsafe { as_ref_mont(mont) }) else {
            return 0;
        };
        if mc.n.is_empty() {
            return 0;
        }
        // The specialized REDC is valid for `T < p·R`; a six-limb P-384 input is
        // below `2^384 = R < p·R`. A wider input keeps the general path.
        let reduced = if mersenne521_active(mc) && ad.len() <= crate::bn::mersenne::P521_LIMBS {
            crate::bn::mersenne::mont_reduce_p521_fallible(&ad)
        } else if solinas384_active(mc) && ad.len() <= crate::bn::solinas::P384_LIMBS {
            crate::bn::solinas::mont_reduce_p384_fallible(&ad)
        } else {
            mont_reduce(&ad, &mc.n, mc.n0[0])
        };
        let Some(value) = reduced else {
            return 0;
        };
        // SAFETY: `r` is null-or-live per this function's `# Safety` section.
        c_int::from(store(unsafe { as_mut(r) }, value, false))
    })
}

/// `BN_BLINDING_invert_ex`'s Montgomery unblinding step, written the way the authority
/// writes it: a fixed-top Montgomery product retained at the operands' public width.
///
/// [`BN_mod_mul_montgomery`] computes the same product but stores through [`store`],
/// whose [`limbs::normalise`] pops trailing zero limbs in a `while v.last() == 0`
/// loop. On the RSA blinding path the operand is the secret-derived product
/// `(blinded_result * Ai) mod n`, so that loop is a timing oracle on the unblinded
/// result's top limbs. This entry point keeps the product at the modulus' public
/// limb count (via [`fixed_mont_mul`], whose padded operands are `SecretBuf`s) and
/// stores it through [`store_consttime_fixed`], which has no value-dependent control
/// flow. The value is byte-identical to `BN_mod_mul_montgomery`'s; the representation
/// keeps the public width, as the crate's RSA CRT result already does, rather than
/// trimming to the normalised length (the authority's `bn_correct_top_consttime`).
/// A branchless trim would compute the length from the secret limbs and relocate the
/// leak into the caller's `BN_bn2binpad` length checks, so it is not used here.
///
/// # Safety
///
/// As [`BN_mod_mul_montgomery`], except the operands are residues in `[0, mont->n)`
/// (every blinding caller satisfies this: `n` and `Ai` are reduced). `mont` must be a
/// live, immutable context; `r` may alias `a` or `b`, since both shared reads end
/// before the product is stored.
pub(crate) unsafe fn bn_mod_mul_montgomery_fixed_top(
    r: *mut BigNum,
    a: *const BigNum,
    b: *const BigNum,
    mont: *const MontCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: `a` is null-or-live per this function's `# Safety` section.
        let x = unsafe { as_ref(a) };
        // SAFETY: `b` is null-or-live per this function's `# Safety` section.
        let y = unsafe { as_ref(b) };
        let ad = magnitude(x);
        let bd = magnitude(y);
        // SAFETY: `mont` is null-or-live per this function's `# Safety` section.
        let Some(mc) = (unsafe { as_ref_mont(mont) }) else {
            return 0;
        };
        let width = mc.n.len();
        if width == 0 {
            return 0;
        }
        // The operands are reduced by contract, so REDC's `a * b < m * R` bound holds
        // and the fixed-pattern product serves directly. A wider operand (outside
        // every caller, as in `BN_mod_mul_montgomery`) keeps the general reduction;
        // the dispatch is on the public limb count, never on a value.
        let value = if ad.len() <= width && bd.len() <= width {
            match fixed_mont_mul(mc, ad, bd, width) {
                Some(v) => v,
                None => return 0,
            }
        } else {
            let Some(prod) = limbs::mul_fallible(ad, bd) else {
                return 0;
            };
            match mont_reduce(&prod, &mc.n, mc.n0[0]) {
                Some(v) => v,
                None => return 0,
            }
        };
        // The product is stored at the modulus' public limb count. `store_consttime_fixed`
        // keeps that width (a defined length in the ctgrind model) and masks the sign on a
        // branchless OR-fold of the limbs, so nothing here branches on a limb value. Trimming
        // to the normalised length instead would compute the length from the secret limbs
        // (`normalise_consttime`'s mask/select), moving the leak into the caller's
        // `BN_bn2binpad` length-dependent branches; the crate's RSA path deliberately keeps
        // its result fixed-width for that reason (see `rsa_ossl_mod_exp` / `export_decrypted_fixed`).
        // SAFETY: `r` is null-or-live per this function's `# Safety` section.
        c_int::from(store_consttime_fixed(
            unsafe { as_mut(r) },
            value,
            false,
            width,
        ))
    })
}

/// `int BN_mod_mul_montgomery(BIGNUM *r, const BIGNUM *a, const BIGNUM *b,`
/// `BN_MONT_CTX *mont, BN_CTX *ctx)`
///
/// # Safety
///
/// As `BN_to_montgomery`, with `b` null or live. `r` may alias `a` or `b`; both
/// operands are copied before `r` is borrowed.
#[no_mangle]
pub unsafe extern "C" fn BN_mod_mul_montgomery(
    r: *mut BigNum,
    a: *const BigNum,
    b: *const BigNum,
    mont: *mut MontCtx,
    _ctx: *mut BnCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: `a` is null-or-live per this function's `# Safety` section.
        let x = unsafe { as_ref(a) };
        let Some((ad, _)) = parts_fallible(x) else {
            return 0;
        };
        // SAFETY: `b` is null-or-live per this function's `# Safety` section.
        let y = unsafe { as_ref(b) };
        let Some((bd, _)) = parts_fallible(y) else {
            return 0;
        };
        // SAFETY: `mont` is null-or-live per this function's `# Safety` section.
        let Some(mc) = (unsafe { as_ref_mont(mont) }) else {
            return 0;
        };
        if mc.n.is_empty() {
            return 0;
        }
        // Both operands are below the modulus by this function's contract, so
        // REDC's `a * b < m * R` bound holds and the fixed-pattern product-plus-
        // reduction can serve directly. An operand wider than the modulus is
        // outside every crate caller (blinding, ECDSA and the RSA CRT path all
        // pass reduced values) and keeps the general reduction; the dispatch is
        // on the public limb count, never on a value.
        let value = if ad.len() <= mc.n.len() && bd.len() <= mc.n.len() {
            let Some(pa) = pad_to(&ad, mc.n.len()) else {
                return 0;
            };
            let Some(pb) = pad_to(&bd, mc.n.len()) else {
                return 0;
            };
            let reduced = if mersenne521_active(mc) {
                crate::bn::mersenne::mont_mul_p521_fallible(&pa, &pb)
            } else if solinas384_active(mc) {
                crate::bn::solinas::mont_mul_p384_fallible(&pa, &pb)
            } else {
                mont_mul_fallible(&pa, &pb, &mc.n, mc.n0[0])
            };
            let Some(v) = reduced else {
                return 0;
            };
            v
        } else {
            let Some(prod) = limbs::mul_fallible(&ad, &bd) else {
                return 0;
            };
            match mont_reduce(&prod, &mc.n, mc.n0[0]) {
                Some(v) => v,
                None => return 0,
            }
        };
        // SAFETY: `r` is null-or-live per this function's `# Safety` section.
        c_int::from(store(unsafe { as_mut(r) }, value, false))
    })
}

/// `int BN_get_flags(const BIGNUM *b, int n)` read for `BN_FLG_CONSTTIME`.
///
/// # Safety
///
/// `b` must be null or a live `BIGNUM`.
unsafe fn gets_consttime(b: *const BigNum) -> bool {
    // SAFETY: the caller guarantees `b` is null or live, which is `BN_get_flags`'s
    // own contract.
    unsafe { crate::bn::bignum::BN_get_flags(b, BN_FLG_CONSTTIME) != 0 }
}

/// `int BN_mod_exp_mont(BIGNUM *r, const BIGNUM *a, const BIGNUM *p,`
/// `const BIGNUM *m, BN_CTX *ctx, BN_MONT_CTX *in_mont)`
///
/// A non-NULL `in_mont` is validated against `m` before use. Both the
/// constant-time flag's fixed-width ladder and the public/unspecified-exponent
/// path reuse its prepared `R`, `R^2` and `n0`; a context for any other modulus,
/// width, radix or backend is refused with `BN_R_INVALID_RANGE` instead of
/// producing a wrong answer. The public/unspecified-exponent path sizes its
/// Montgomery ladder from the exponent's whole-limb length (see
/// [`bn_mod_exp_mont_impl_store`]), so a short public exponent performs no
/// per-bit division.
///
/// # Safety
///
/// `r` must be null or a live `BIGNUM`; `a`, `p` and `m` must each be null or live;
/// `ctx` is unused. `r` may alias any of `a`, `p` and `m`; all three are copied
/// before `r` is borrowed. `in_mont` must be null or a live `BN_MONT_CTX`.
#[no_mangle]
pub unsafe extern "C" fn BN_mod_exp_mont(
    r: *mut BigNum,
    a: *const BigNum,
    p: *const BigNum,
    m: *const BigNum,
    _ctx: *mut BnCtx,
    in_mont: *mut MontCtx,
) -> c_int {
    // SAFETY: the caller's contract, forwarded unchanged.
    unsafe { bn_mod_exp_mont_impl(r, a, p, m, in_mont, LadderWidth::Modulus, None, false) }
}

/// `BN_mod_exp_mont` leaving the result at the modulus' public limb count.
///
/// Only `dsa_sign_setup` selects this: its `g^k mod p` dividend is read again at
/// the modulus' public width by `BarrettCtx::reduce_wide_fixed`, whose window
/// read (`x.get(base + j)`) is a slice bound check. A normalised store would
/// make that bound a function of the residue's trimmed length — a value
/// property (T8). The fixed store leaves `r` at `md.len()` limbs with every
/// limb initialised, so the bound is public geometry. The value is unchanged
/// (only leading zero limbs differ), and no other caller's output shape is
/// touched.
///
/// # Safety
///
/// As [`BN_mod_exp_mont`].
pub(crate) unsafe fn bn_mod_exp_mont_fixed_top(
    r: *mut BigNum,
    a: *const BigNum,
    p: *const BigNum,
    m: *const BigNum,
    _ctx: *mut BnCtx,
    in_mont: *mut MontCtx,
) -> c_int {
    // SAFETY: the caller's contract, forwarded unchanged.
    unsafe { bn_mod_exp_mont_impl(r, a, p, m, in_mont, LadderWidth::Modulus, None, true) }
}

/// `BN_mod_exp_mont` for the RSA CRT tail verification: a **public** exponent
/// (`e`) whose base is the CRT result, a function of the private key.
///
/// The authority reaches the same coordinates through `BN_mod_exp_mont`, whose
/// dispatch is flag-driven: with no `BN_FLG_CONSTTIME` operand it takes the
/// variable-time core, and the result-derived base then drives that core's
/// division and multiplication. That is the residue `CT-RSA-CRT` attributes to
/// the tail. This entry point instead always runs the fixed-pattern ladder, and
/// sizes it from the exponent's whole-limb count — the one width that is public
/// on this path (`bn_exp.c:633-637` uses `p->top * BN_BITS2` for the same
/// reason). Selecting [`LadderWidth::PublicExponent`] is a declaration that the
/// exponent's **length** is public, not that the base is; the base may be secret
/// and the ladder never branches on it.
///
/// A secret exponent must not use this entry point, and it is `pub(crate)` so
/// that no C caller can.
///
/// The base is staged at the modulus' public limb count before the ladder runs.
/// That is not cosmetic: the ladder's base reduction compares the base's length
/// with the modulus' (`arith::run_mont_ladder`), and here the base is the CRT
/// result, whose normalised length is secret-derived (T8). Staging it at a
/// public width first means the ladder's length test and its copy are geometry,
/// not a digest of the private key. The staging copy is constant-time
/// (`bignum::copy_magnitude_fixed_width`).
///
/// # Safety
///
/// `r` must be null or a live `BIGNUM`; `a` must be a **live** `BIGNUM` (a null
/// base is refused) that no other reference observes for the duration of the
/// call, because the staging step may reallocate its storage; `p` and `m` must
/// each be null or live; `r` may alias `a`, `p` or `m`; `in_mont` must be null or
/// a live `BN_MONT_CTX`.
pub(crate) unsafe fn bn_mod_exp_mont_public_exponent(
    r: *mut BigNum,
    a: *mut BigNum,
    p: *const BigNum,
    m: *const BigNum,
    in_mont: *mut MontCtx,
) -> c_int {
    // The modulus' limb count is public; the staging needs it before the body
    // reads the operand.
    // SAFETY: `m` is null-or-live per this function's `# Safety` section.
    let z = unsafe { as_ref(m) };
    let width = magnitude(z).len();
    // Stage the base at the modulus' public width. `zero_extend_storage` returns a
    // view over storage it has just zero-initialised across `0..width`, so the copy
    // is a safe fixed-offset read; the view's shared borrow of `a` ends before the
    // body runs, because `r` may alias `a`.
    // SAFETY: `a` is live and unaliased per this function's `# Safety` section;
    // the extension keeps the value and the normalised length, so it is not an
    // observable change to the base.
    let Some(view) = (unsafe { zero_extend_storage(as_mut(a), width) }) else {
        return 0;
    };
    // SAFETY: the caller's contract, forwarded unchanged. The view carries the
    // storage-initialisation guarantee into the body, which copies it before any
    // store to `r` (so `r` may still alias `a`).
    unsafe {
        bn_mod_exp_mont_impl(
            r,
            a,
            p,
            m,
            in_mont,
            LadderWidth::PublicExponent,
            Some(view),
            true,
        )
    }
}

/// `BN_mod_exp_mont` with the constant-time ladder bounded by a **public policy
/// width**, in 64-bit limbs.
///
/// Only the DH method table uses this. `dh->length` (or, when that is unset, the
/// named group's RFC 7919 key length) is the maximum private-key length the
/// group declares, so a conforming exponent is `ceil(length / 64)` limbs wide
/// and the ladder need not run at the modulus width. The bound is public
/// configuration; the result is bit-for-bit the modulus-width ladder's. `0`
/// means "no declared bound" and is exactly [`BN_mod_exp_mont`].
///
/// **A caller-supplied exponent wider than the policy is not refused.** The
/// operand slices are in hand at this entry point, so the resolved ladder width
/// is bound once here (PFP-43): `max(policy, stored_exponent_limbs)` when the
/// exponent fits the modulus, and the stored count when it does not. The
/// exponent's normalised limb count is captured once at ingestion (PFP-39) and
/// passed in as `stored_exponent_limbs`; this entry point does not re-read `p`'s
/// length to choose the width. The value is a declassified length, never the
/// exponent's content; the in-policy path
/// (`stored_exponent_limbs <= policy`) is computationally identical to the former
/// policy ladder.
///
/// **The result storage width is the caller's choice** (`fixed_top`). The DH
/// agreement asks for the modulus' public limb count so it can export its shared
/// secret through [`crate::bn::bignum::to_bytes_fixed`] without a value-dependent
/// length scan; the public-key derivation keeps the authority's normalised
/// result, so the stored key is not a fixed-top `BIGNUM`.
///
/// # Safety
///
/// As [`BN_mod_exp_mont`].
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn bn_mod_exp_mont_policy(
    r: *mut BigNum,
    a: *const BigNum,
    p: *const BigNum,
    m: *const BigNum,
    in_mont: *mut MontCtx,
    policy_limbs: usize,
    stored_exponent_limbs: usize,
    fixed_top: bool,
) -> c_int {
    // SAFETY: forwarded under this function's contract.
    unsafe {
        bn_mod_exp_mont_impl(
            r,
            a,
            p,
            m,
            in_mont,
            LadderWidth::Policy {
                policy_limbs,
                stored_exponent_limbs,
            },
            None,
            fixed_top,
        )
    }
}

/// How [`bn_mod_exp_mont_impl`] fixes the constant-time ladder's length.
///
/// The length is always a **public** limb count; the variants differ only in where
/// that public bound comes from. None reads the exponent's value, and the
/// fixed-pattern kernel is identical in every arm.
pub(crate) enum LadderWidth {
    /// The modulus' limb count — the C entry points' default. The exponent's
    /// normalised length never enters the loop bound, so a secret exponent leaks
    /// nothing through the schedule.
    Modulus,
    /// A public policy width from the key object (the DH method), widened to cover
    /// a stored out-of-policy exponent.
    Policy {
        policy_limbs: usize,
        stored_exponent_limbs: usize,
    },
    /// The exponent's own normalised limb count. Admissible only for an exponent
    /// whose **length is public**.
    ///
    /// The RSA blinding refresh is the only selector: it raises the fresh factor
    /// `A` to the public exponent `e` (`crypto/bn/bn_blind.c:288-294`), so `e`'s
    /// length is not a secret and the fixed-pattern ladder may use it as its
    /// public width instead of the modulus' width. The authority's
    /// `bn_mod_exp_mont_fixed_top` sizes the same ladder from
    /// `p->top * BN_BITS2` — the exponent's **whole-limb** length, kept that way
    /// deliberately so the top bits of the last limb are not revealed
    /// (`crypto/bn/bn_exp.c:633-637`) — which is exactly `pd.len()` limbs here.
    /// For RSA's `e = 65537` that is one limb (64 bits) against the 32-limb
    /// (2048-bit) modulus width this crate otherwise runs, a 32x shorter
    /// schedule.
    ///
    /// The kernel is the same constant-pattern Montgomery ladder as the
    /// [`Modulus`](LadderWidth::Modulus) arm; only the loop bound changes. Every
    /// secret-dependent decision remains a mask over the accumulator, and the
    /// base (the blinding factor) is never branched on. **No constant-time claim
    /// is made about the exponent**: its length is observable by construction
    /// and is public on this path. A secret exponent must not select this arm.
    ///
    /// Selecting this arm **also selects the fixed-pattern ladder**; it does not
    /// require a `BN_FLG_CONSTTIME` operand. Its callers are the RSA blinding
    /// refresh, the SP 800-56B pairwise test's public step, and the RSA CRT tail
    /// verification ([`bn_mod_exp_mont_public_exponent`]), all of which raise a
    /// public exponent to a base that may be secret-derived.
    PublicExponent,
}

/// [`BN_mod_exp_mont`]'s body with an explicit public ladder-width policy.
///
/// The `Policy` arm is consulted only on the constant-time path, exactly as
/// `BN_FLG_CONSTTIME` is. A public or unspecified exponent takes the Montgomery
/// ladder at its own whole-limb width (see [`bn_mod_exp_mont_impl_store`]), so it
/// no longer falls back to the schoolbook `/` variable-time core. Its
/// `stored_exponent_limbs` is the exponent's normalised limb count, captured once
/// by the key object at ingestion (PFP-39), and is used to resolve the ladder width
/// instead of reading `p`'s length per operation.
///
/// `staged_base` is `Some` only from [`bn_mod_exp_mont_public_exponent`], whose
/// base may be secret-derived: the ladder's base reduction branches on
/// `ad.len()`, which is a function of the secret when the base is. The caller
/// stages the base into an owned buffer at the modulus' public limb count,
/// through [`crate::bn::bignum::zero_extend_storage`] and
/// [`crate::bn::bignum::copy_magnitude_fixed_width`], so this function never reads
/// the base's spare storage or its (possibly secret-derived) length. Every other
/// caller passes `None` and the operand through unchanged.
///
/// `fixed_top` stores the result through [`store_consttime_fixed`] at the
/// modulus' public limb count. [`bn_mod_exp_mont_public_exponent`] and
/// [`bn_mod_exp_mont_fixed_top`] ask for it: each caller re-reads the result at
/// that width (the RSA CRT tail congruency, and DSA's `reduce_wide_fixed`
/// dividend), where a trimmed length would itself be a tainted control value.
/// Every other caller keeps the normalised [`store_consttime`] representation.
///
/// # Safety
///
/// As [`BN_mod_exp_mont`]: `r` is null or a live `BIGNUM`; `a`, `p` and `m` are each
/// null or live; `r` may alias any of them; `in_mont` is null or a live
/// `BN_MONT_CTX`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn bn_mod_exp_mont_impl(
    r: *mut BigNum,
    a: *const BigNum,
    p: *const BigNum,
    m: *const BigNum,
    in_mont: *mut MontCtx,
    width: LadderWidth,
    staged_base: Option<FixedWidth<'_>>,
    fixed_top: bool,
) -> c_int {
    // SAFETY: forwarded under this function's contract.
    unsafe { bn_mod_exp_mont_impl_store(r, a, p, m, in_mont, width, staged_base, fixed_top, false) }
}

/// Internal fixed-width entry for the RSA non-CRT exponentiation.
///
/// Identical to [`bn_mod_exp_mont_fixed_top`] except that the result is stored
/// width-defined at creation through [`store_consttime_fixed_secret`], so the
/// blinding inversion reads an operand whose length is public geometry. The
/// value is unchanged; the public [`BN_mod_exp_mont`] output representation is
/// untouched.
///
/// # Safety
///
/// As [`BN_mod_exp_mont`]; additionally the caller expects a fixed-width result.
pub(crate) unsafe fn bn_mod_exp_mont_fixed_top_secret(
    r: *mut BigNum,
    a: *const BigNum,
    p: *const BigNum,
    m: *const BigNum,
    _ctx: *mut BnCtx,
    in_mont: *mut MontCtx,
) -> c_int {
    // SAFETY: forwarded under this function's contract.
    unsafe {
        bn_mod_exp_mont_impl_store(r, a, p, m, in_mont, LadderWidth::Modulus, None, true, true)
    }
}

/// Shared body of the `BN_mod_exp_mont` family, including the fixed-width and
/// secret-store variants.
///
/// # Safety
///
/// As [`BN_mod_exp_mont`]. `r` must be null or a live, writable `BIGNUM`; a null
/// `r` computes the result and discards it. `a`, `p` and `m` must each be null or
/// a live `BIGNUM`, where a null operand reads as zero; a null `m`, or a zero
/// modulus, yields the failure result (`0`) rather than a reference. `r` may
/// alias any of `a`, `p` and `m`: every operand is copied before `r` is borrowed.
/// `in_mont` must be null or a live `BN_MONT_CTX`. It is only borrowed for this
/// call — never retained, mutated or freed — so it needs only to be a valid value
/// of its type; a context that was never prepared, or was prepared for another
/// modulus, width, radix or backend, is refused (returns `0`) rather than read as
/// if prepared, so its `n`, `rr`, `one` limbs and `n0` need not be set up for the
/// call to be sound (a matching prepared context is what makes it succeed).
/// `staged_base`, when `Some`, is a fixed-width view that must stay live for this
/// call; it is copied into an owned temporary before the body runs and is not
/// retained. Every temporary the body allocates is owned and released here.
#[allow(clippy::too_many_arguments)]
unsafe fn bn_mod_exp_mont_impl_store(
    r: *mut BigNum,
    a: *const BigNum,
    p: *const BigNum,
    m: *const BigNum,
    in_mont: *mut MontCtx,
    width: LadderWidth,
    staged_base: Option<FixedWidth<'_>>,
    fixed_top: bool,
    secret_store: bool,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: `a` is null-or-live per this function's `# Safety` section.
        let x = unsafe { as_ref(a) };
        // SAFETY: `p` is null-or-live per this function's `# Safety` section.
        let y = unsafe { as_ref(p) };
        // Secret on the constant-time path. Borrowed, not cloned: the staging
        // copy below is the only transfer and it is public-width.
        let pd = magnitude(y);
        // SAFETY: `m` is null-or-live per this function's `# Safety` section.
        let z = unsafe { as_ref(m) };
        let Some((md, _)) = parts_fallible(z) else {
            return 0;
        };
        if refuses(&md) {
            // SAFETY: the site is a compile-time constant.
            unsafe { raise_site(&BN_EXP_327) };
            return 0;
        }
        let (ad, _) = match staged_base {
            Some(view) => {
                // The modulus' limb count is public geometry, so this buffer's
                // length — and every later branch on it — is public. The copy is
                // a fixed-width constant-time read of the view's initialised
                // storage, so no raw read reaches the base's spare capacity.
                let Some(mut buf) = crate::bn::alloc::try_zeroed(md.len(), 0u64) else {
                    return 0;
                };
                if !copy_magnitude_fixed_width(&mut buf, &view) {
                    return 0;
                }
                // The copy is the view's last use: its shared borrow of `a` ends
                // here, before the body, which may store through `r` aliasing `a`.
                (buf, false)
            }
            None => {
                let Some((ad, neg)) = parts_fallible(x) else {
                    return 0;
                };
                (ad, neg)
            }
        };
        // A supplied context is validated before dispatch. Present-but-stale is
        // refused, never silently ignored: the authority would use it and return
        // a wrong answer.
        //
        // SAFETY: `in_mont` is null-or-live per this function's `# Safety` section.
        let prepared = match unsafe { as_ref_mont(in_mont) } {
            None => None,
            Some(mc) => {
                if !context_matches(mc, &md) {
                    refuse_context();
                    return 0;
                }
                Some(mc.prepared())
            }
        };
        // SAFETY: `a`, `p` and `m` are null-or-live per this function's
        // `# Safety` section, which is `BN_get_flags`'s contract.
        //
        // The authority tests all three operands (`bn_exp.c:331-335`): a marked
        // base is what routes `dsa_sign_setup`'s `k` through the fixed-pattern
        // ladder in `dsa_mod_inverse_fermat`. Omitting `a` left the secret-base
        // Fermat inversion on the variable-time path.
        //
        // `PublicExponent` selects the fixed schedule by itself. That arm already
        // declares the exponent's length public and exists so a caller with an
        // unmarked-but-public exponent can ask for the ladder; requiring the
        // caller to set a flag as well would mean setting it on the *modulus*,
        // whose flag semantics are the modulus-width arm's.
        let consttime = matches!(&width, LadderWidth::PublicExponent)
            || unsafe { gets_consttime(a) || gets_consttime(p) || gets_consttime(m) };
        let result = if consttime {
            // The authority's `BN_mod_exp` dispatches on the same flags. The
            // modulus is odd here (the refusal above), so the Montgomery-form
            // ladder is available. The loop width is always a **public** limb
            // count, but the arms take it from different public sources:
            // * `Modulus` (the C entry points) uses the modulus' limb count and
            //   never reads the exponent's normalised length;
            // * `Policy` (the DH method) uses a declared public bound, widened to
            //   cover the exponent count captured at ingestion (PFP-43, PFP-39),
            //   and only *refuses* an exponent wider than the resolved width;
            // * `PublicExponent` (the RSA blinding refresh, the SP 800-56B
            //   pairwise test's public step and the CRT tail verification) uses the
            //   exponent's own
            //   normalised limb count because that length is public on this path —
            //   the authority's `bn_mod_exp_mont_fixed_top` uses `p->top * BN_BITS2`
            //   for the same reason (`bn_exp.c:633-637`). This is the only arm that
            //   derives the loop width from the exponent, and every selector is a
            //   public exponent. See [`LadderWidth::PublicExponent`] and
            //   [`mod_exp_core_consttime_policy`].
            match width {
                LadderWidth::Policy {
                    policy_limbs,
                    stored_exponent_limbs,
                } => {
                    let width = resolve_ladder_width(policy_limbs, md.len(), stored_exponent_limbs);
                    mod_exp_core_consttime_policy(&ad, pd, &md, width, prepared.as_ref())
                }
                LadderWidth::Modulus => mod_exp_core_consttime_from_parts_prepared(
                    &ad,
                    pd,
                    &md,
                    md.len(),
                    prepared.as_ref(),
                ),
                // The exponent's length is public on this arm (see
                // [`LadderWidth::PublicExponent`]), so it may set the ladder
                // width. `max(1)` keeps a zero exponent's staged buffer non-empty;
                // the policy core handles the degenerate moduli and the
                // out-of-width refusal.
                LadderWidth::PublicExponent => {
                    let width = pd.len().max(1);
                    mod_exp_core_consttime_policy(&ad, pd, &md, width, prepared.as_ref())
                }
            }
        } else {
            // A public or unspecified exponent. This arm previously ran the
            // schoolbook variable-time core, which produces a full wide product
            // and a complete division per exponent bit. Use the same Montgomery
            // ladder the constant-time arm uses, with the loop width taken from
            // the exponent's own whole-limb length rather than the modulus'
            // width. The value is identical (`mod_exp_core` is the oracle); the
            // reduction is Montgomery, so the per-bit division disappears. The
            // fixed-pattern schedule is stricter than the variable-time core it
            // replaces, so no constant-time property is weakened. `max(1)` keeps
            // a zero exponent's staging buffer non-empty; the policy core answers
            // the modulus-1 case and falls back to `mod_exp_core` only for an
            // even modulus, which this entry point has already refused above.
            // A **padded** modulus stores leading zero limbs beyond its value
            // width, while `mont_set` prepares the domain at the value width.
            // `context_matches` admits that pairing, but the ladder's kernels
            // require operands at the modulus' *stored* limb count. Reuse the
            // prepared buffers only when their width is exactly that count (the
            // normalised case, including every RSA path); a padded modulus
            // recomputes the same domain at its stored width instead of handing a
            // short operand to a fixed-width kernel. The constant-time arms above
            // keep the prepared context unchanged.
            let mont_params = prepared
                .as_ref()
                .filter(|p| p.rr.len() == md.len() && p.one.len() == md.len());
            let exp_width = pd.len().max(1);
            mod_exp_core_consttime_policy(&ad, pd, &md, exp_width, mont_params)
        };
        match result {
            Some(v) => {
                // SAFETY: `r` is null-or-live per this function's `# Safety` section.
                let dst = unsafe { as_mut(r) };
                // The consttime path may carry a secret-derived result, so it is
                // stored without a value-dependent trim branch. `fixed_top` keeps
                // the result at the modulus` public limb count (the RSA CRT tail
                // reads it again at that width, and a trimmed length would be a
                // tainted control value there).
                c_int::from(if secret_store {
                    store_consttime_fixed_secret(
                        dst,
                        crate::runtime::secret::SecretBuf::from_vec(v),
                        false,
                        md.len(),
                    )
                } else if fixed_top {
                    store_consttime_fixed(dst, v, false, md.len())
                } else if consttime {
                    store_consttime(dst, v, false, md.len())
                } else {
                    store(dst, v, false)
                })
            }
            None => 0,
        }
    })
}

/// `int BN_mod_exp_mont_consttime(BIGNUM *r, const BIGNUM *a, const BIGNUM *p,`
/// `const BIGNUM *m, BN_CTX *ctx, BN_MONT_CTX *in_mont)`
///
/// The even-modulus refusal is raised at `bn_mod_exp_mont_fixed_top`'s coordinate,
/// which is the function the authority's public entry point forwards to. A non-NULL
/// `in_mont` is validated against `m` and its prepared parameters are reused; a
/// stale context is refused rather than used.
///
/// # Safety
///
/// As `BN_mod_exp_mont`.
#[no_mangle]
pub unsafe extern "C" fn BN_mod_exp_mont_consttime(
    r: *mut BigNum,
    a: *const BigNum,
    p: *const BigNum,
    m: *const BigNum,
    _ctx: *mut BnCtx,
    in_mont: *mut MontCtx,
) -> c_int {
    // SAFETY: the caller's contract, forwarded unchanged.
    unsafe { bn_mod_exp_mont_consttime_stored(r, a, p, m, _ctx, in_mont, false, None) }
}

/// [`BN_mod_exp_mont_consttime`] leaving the result at the modulus' public limb
/// count.
///
/// The EC ladder's fixed-width `ladder_post` inverts a secret field element and
/// then encodes and multiplies by it. With the normalised store the inverse's
/// limb count is a function of its value, and the following operations read that
/// count; this entry point keeps the same arithmetic and the same refusals while
/// publishing through [`store_consttime_fixed`].
///
/// # Safety
///
/// As [`BN_mod_exp_mont_consttime`].
pub(crate) unsafe fn bn_mod_exp_mont_consttime_fixed_top(
    r: *mut BigNum,
    a: *const BigNum,
    p: *const BigNum,
    m: *const BigNum,
    ctx: *mut BnCtx,
    in_mont: *mut MontCtx,
) -> c_int {
    // SAFETY: the caller's contract, forwarded unchanged; `fixed_top` is a
    // representation choice, not a precondition.
    unsafe { bn_mod_exp_mont_consttime_stored(r, a, p, m, ctx, in_mont, true, None) }
}

/// [`BN_mod_exp_mont_consttime`]'s body with a selectable output representation.
///
/// `fixed_top` leaves the result at the modulus' public limb count with every limb
/// initialised ([`store_consttime_fixed`]), so a caller that reads it back at that
/// width can take a [`FixedWidth`] slice by construction instead of re-growing and
/// re-trimming it. Only the RSA CRT pair asks for this; every other caller keeps
/// the normalised [`store_consttime`] representation.
///
/// # Safety
///
/// As `BN_mod_exp_mont`.
#[allow(clippy::too_many_arguments)]
unsafe fn bn_mod_exp_mont_consttime_stored(
    r: *mut BigNum,
    a: *const BigNum,
    p: *const BigNum,
    m: *const BigNum,
    _ctx: *mut BnCtx,
    in_mont: *mut MontCtx,
    fixed_top: bool,
    admitted_width: Option<usize>,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: `a` is null-or-live per this function's `# Safety` section.
        let x = unsafe { as_ref(a) };
        let Some((ad, _)) = parts_fallible(x) else {
            return 0;
        };
        // SAFETY: `p` is null-or-live per this function's `# Safety` section.
        let y = unsafe { as_ref(p) };
        // This entry point is always constant-time, so the exponent is secret.
        // It is borrowed, not cloned; the ladder stages it at the public modulus
        // width, so the only copy's extent is public geometry.
        let pd = magnitude(y);
        // SAFETY: `m` is null-or-live per this function's `# Safety` section.
        let z = unsafe { as_ref(m) };
        let Some((md, _)) = parts_fallible(z) else {
            return 0;
        };
        // The admitted arm is reached only from the RSA CRT pair, whose caller
        // established `md`'s oddness and value width at key ingestion. It skips
        // the zero/even scan, the value-length scan and the whole-modulus context
        // comparison, so no branch or address here depends on the secret modulus.
        if let Some(width) = admitted_width {
            if width == 0 || md.len() != width {
                return 0;
            }
            // SAFETY: `in_mont` is null-or-live per this function's `# Safety`
            // section; the caller also guarantees it is the prepared domain for
            // this exact modulus.
            let Some(mc) = (unsafe { as_ref_mont(in_mont) }) else {
                return 0;
            };
            if mc.n.len() != width {
                return 0;
            }
            let prepared = mc.prepared();
            return match crate::bn::arith::mod_exp_core_consttime_admitted(
                &ad, pd, &md, width, &prepared,
            ) {
                // SAFETY: `r` is null-or-live per this function's `# Safety` section.
                Some(v) => c_int::from(store_consttime_fixed(
                    // SAFETY: as above.
                    unsafe { as_mut(r) },
                    v,
                    false,
                    width,
                )),
                None => 0,
            };
        }
        if refuses(&md) {
            // SAFETY: the site is a compile-time constant.
            unsafe { raise_site(&BN_EXP_622) };
            return 0;
        }
        // Validate the supplied context once, before the ladder. A context for a
        // different modulus, width, radix or backend is an error, not a reason
        // to recompute: silently ignoring it would hide a caller's stale cache.
        //
        // SAFETY: `in_mont` is null-or-live per this function's `# Safety` section.
        let prepared = match unsafe { as_ref_mont(in_mont) } {
            None => None,
            Some(mc) => {
                if !context_matches(mc, &md) {
                    refuse_context();
                    return 0;
                }
                Some(mc.prepared())
            }
        };
        // This entry point's name is the promise: always the fixed-pattern ladder.
        // The modulus is odd (refused above), so Montgomery form exists. The
        // loop width is the modulus' limb count, a public parameter.
        match mod_exp_core_consttime_from_parts_prepared(&ad, pd, &md, md.len(), prepared.as_ref())
        {
            // The result may derive from a secret exponent, so it is stored
            // without a value-dependent trim branch.
            Some(v) => {
                // SAFETY: `r` is null-or-live per this function's `# Safety` section.
                let dst = unsafe { as_mut(r) };
                c_int::from(if fixed_top {
                    store_consttime_fixed(dst, v, false, md.len())
                } else {
                    store_consttime(dst, v, false, md.len())
                })
            }
            None => 0,
        }
    })
}

/// [`BN_mod_exp_mont_consttime_x2`] storing both halves at each modulus' width.
///
/// The RSA CRT pair reads them immediately through [`zero_extend_storage`]'s
/// fixed-width fast path. The exported `_x2` entry point keeps the normalised
/// output contract; this crate-internal variant exists only for that read pattern.
///
/// # Safety
///
/// As [`BN_mod_exp_mont_consttime`].
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn bn_mod_exp_mont_consttime_x2_fixed(
    r1: *mut BigNum,
    a1: *const BigNum,
    p1: *const BigNum,
    m1: *const BigNum,
    mont1: *mut MontCtx,
    r2: *mut BigNum,
    a2: *const BigNum,
    p2: *const BigNum,
    m2: *const BigNum,
    mont2: *mut MontCtx,
    ctx: *mut BnCtx,
    admitted_width: Option<usize>,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: the caller's `BN_mod_exp_mont_consttime` contract covers each
        // half; `fixed_top` is a private representation choice, not a precondition.
        if unsafe {
            bn_mod_exp_mont_consttime_stored(r1, a1, p1, m1, ctx, mont1, true, admitted_width)
        } == 0
        {
            return 0;
        }
        // SAFETY: as above, for the second half.
        unsafe {
            bn_mod_exp_mont_consttime_stored(r2, a2, p2, m2, ctx, mont2, true, admitted_width)
        }
    })
}

/// `int BN_mod_exp_mont_consttime_x2(...)` — two independent exponentiations sharing
/// one context.
///
/// The argument list is the authority's; an ABI signature is not this project's to
/// shorten, which is why the lint is silenced rather than the signature changed.
///
/// # Safety
///
/// Each `BIGNUM` pointer must be null or live, and `r1`/`r2` uniquely owned where
/// they are outputs. The two `BN_MONT_CTX` pointers and the context are unused.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn BN_mod_exp_mont_consttime_x2(
    r1: *mut BigNum,
    a1: *const BigNum,
    p1: *const BigNum,
    m1: *const BigNum,
    mont1: *mut MontCtx,
    r2: *mut BigNum,
    a2: *const BigNum,
    p2: *const BigNum,
    m2: *const BigNum,
    mont2: *mut MontCtx,
    ctx: *mut BnCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: `BN_mod_exp_mont_consttime`'s contract covers the first half.
        if unsafe { BN_mod_exp_mont_consttime(r1, a1, p1, m1, ctx, mont1) } == 0 {
            return 0;
        }
        // SAFETY: as above, for the second half.
        unsafe { BN_mod_exp_mont_consttime(r2, a2, p2, m2, ctx, mont2) }
    })
}

/// `int BN_mod_exp_mont_word(BIGNUM *r, BN_ULONG a, const BIGNUM *p,`
/// `const BIGNUM *m, BN_CTX *ctx, BN_MONT_CTX *in_mont)`
///
/// A constant-time exponent or modulus is refused here — this entry point has no
/// constant-time path — and so is an even modulus, at that function's own
/// coordinates.
///
/// # Safety
///
/// `r` must be null or a live `BIGNUM`; `p` and `m` must each be null or live; `ctx`
/// and `in_mont` are unused. `r` may alias `p` or `m`; both are read before `r` is
/// borrowed.
#[no_mangle]
pub unsafe extern "C" fn BN_mod_exp_mont_word(
    r: *mut BigNum,
    a: c_ulong,
    p: *const BigNum,
    m: *const BigNum,
    _ctx: *mut BnCtx,
    _in_mont: *mut MontCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let (y, z) = unsafe { (as_ref(p), as_ref(m)) };
        let Some((pd, _)) = parts_fallible(y) else {
            return 0;
        };
        let Some((md, _)) = parts_fallible(z) else {
            return 0;
        };
        // SAFETY: the null checks are `BN_get_flags`'s own contract, and the sites
        // are compile-time constants.
        unsafe {
            if gets_consttime(p) || gets_consttime(m) {
                raise_site(&BN_EXP_1187);
                return 0;
            }
            if refuses(&md) {
                raise_site(&BN_EXP_1195);
                return 0;
            }
        }
        let Some(word) = limbs::from_u64_fallible(a) else {
            return 0;
        };
        let Some(base) = limbs::rem_fallible(&word, &md) else {
            return 0;
        };
        match mod_exp_core(&base, &pd, &md) {
            // SAFETY: null-or-live per this function's `# Safety` section.
            Some(v) => c_int::from(store(unsafe { as_mut(r) }, v, false)),
            None => 0,
        }
    })
}

/// `int BN_mod_exp2_mont(BIGNUM *r, const BIGNUM *a1, const BIGNUM *p1,`
/// `const BIGNUM *a2, const BIGNUM *p2, const BIGNUM *m, BN_CTX *ctx,`
/// `BN_MONT_CTX *m_ctx)` — `(a1^p1 * a2^p2) mod m`.
///
/// # Safety
///
/// `r` must be null or a live `BIGNUM`; every input must be null or live; `ctx` and
/// `m_ctx` are unused. `r` may alias any input; all five are read before `r` is
/// borrowed.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn BN_mod_exp2_mont(
    r: *mut BigNum,
    a1: *const BigNum,
    p1: *const BigNum,
    a2: *const BigNum,
    p2: *const BigNum,
    m: *const BigNum,
    _ctx: *mut BnCtx,
    _m_ctx: *mut MontCtx,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let (x, y, z) = unsafe { (as_ref(a1), as_ref(p1), as_ref(m)) };
        let Some((a1d, _)) = parts_fallible(x) else {
            return 0;
        };
        let Some((p1d, _)) = parts_fallible(y) else {
            return 0;
        };
        let Some((md, _)) = parts_fallible(z) else {
            return 0;
        };
        if refuses(&md) {
            // SAFETY: the site is a compile-time constant.
            unsafe { raise_site(&BN_EXP2_35) };
            return 0;
        }
        // SAFETY: null-or-live per this function's `# Safety` section.
        let (u, v) = unsafe { (as_ref(a2), as_ref(p2)) };
        let Some((a2d, _)) = parts_fallible(u) else {
            return 0;
        };
        let Some((p2d, _)) = parts_fallible(v) else {
            return 0;
        };
        let (Some(first), Some(second)) =
            (mod_exp_core(&a1d, &p1d, &md), mod_exp_core(&a2d, &p2d, &md))
        else {
            return 0;
        };
        let Some(prod) = limbs::mul_fallible(&first, &second) else {
            return 0;
        };
        let Some(product) = limbs::rem_fallible(&prod, &md) else {
            return 0;
        };
        // SAFETY: null-or-live per this function's `# Safety` section.
        c_int::from(store(unsafe { as_mut(r) }, product, false))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bn::arith::{BN_mod_exp, BN_ucmp};
    use crate::bn::bignum::{
        new_owned, try_new_owned_fixed_top, BN_copy, BN_free, BN_new, BN_set_flags, BN_set_word,
    };
    use crate::runtime::err::{ERR_clear_error, ERR_peek_error};

    /// A `BIGNUM` holding a machine word.
    fn word(w: c_ulong) -> *mut BigNum {
        // SAFETY: `BN_new` takes no pointers.
        let b = unsafe { BN_new() };
        // SAFETY: `b` is live.
        assert_eq!(unsafe { BN_set_word(b, w) }, 1);
        b
    }

    /// An admitted preparation uses the stated public width instead of scanning
    /// the modulus, records its bit length and `dirty_cnt` tag, and refuses a
    /// width that does not describe the stored modulus.
    #[test]
    fn admitted_preparation_uses_the_stated_width_and_refuses_a_mismatch() {
        // SAFETY: every object here is allocated by this test and live.
        unsafe {
            let m = new_owned(vec![0xffff_ffff_ffff_fffd], 0);
            let mut slot: *mut MontCtx = core::ptr::null_mut();
            // Two limbs is not this modulus' stored width: refused, slot unset.
            assert!(bn_mont_ctx_set_locked_admitted(
                &mut slot,
                core::ptr::null_mut(),
                m,
                core::ptr::null_mut(),
                2,
                7
            )
            .is_null());
            assert!(slot.is_null());
            let ctx = bn_mont_ctx_set_locked_admitted(
                &mut slot,
                core::ptr::null_mut(),
                m,
                core::ptr::null_mut(),
                1,
                7,
            );
            assert!(!ctx.is_null());
            assert_eq!(slot, ctx);
            assert_eq!(mont_geometry_bits(ctx), Some(64));
            assert_eq!(mont_built_dirty(ctx), Some(7));
            BN_MONT_CTX_free(ctx);
            BN_free(m);
        }
    }

    /// Copy an object so an aliased-output case does not destroy the input used by
    /// the distinct-output reference computation.
    fn copy_of(src: *const BigNum) -> *mut BigNum {
        // SAFETY: `BN_new` takes no pointers.
        let dst = unsafe { BN_new() };
        // SAFETY: `dst` is live and `src` is live for the duration of the call.
        assert!(!unsafe { BN_copy(dst, src) }.is_null());
        dst
    }

    /// The deliberately broken comparator the negative control borrows: it answers
    /// the same on defined inputs, but its per-limb early exit reveals the first
    /// differing position. It exists only so a tainted run can show that the
    /// instrument sees such a comparator; the production `context_matches` never
    /// takes that shape.
    fn context_matches_early_exit(mc: &MontCtx, md: &[Limb]) -> bool {
        let width = md.len();
        if width == 0 {
            return false;
        }
        let Some(expected_ri) = width.checked_mul(64) else {
            return false;
        };
        let Ok(expected_ri) = c_int::try_from(expected_ri) else {
            return false;
        };
        if mc.radix_bits != MONT_RADIX_BITS
            || mc.backend != MontBackend::PortableRedc
            || mc.ri != expected_ri
            || mc.n.len() != width
            || mc.rr.len() != width
            || mc.one.len() != width
        {
            return false;
        }
        for (stored, operand) in mc.n.iter().zip(md.iter()) {
            if stored != operand {
                return false;
            }
        }
        mc.n0[0] == inverse_word(md[0])
    }

    /// `VALGRIND_MAKE_MEM_UNDEFINED` as the amd64 client request.
    ///
    /// Same sequence as the helpers in `bn::arith`, `rsa::ossl` and
    /// `ec::ecdsa_ossl`: `valgrind.h`'s preamble and an `xchg rbx, rbx`, which
    /// valgrind replaces during translation. Outside valgrind it is a few harmless
    /// register rotations, so the same test runs in the ordinary suite.
    #[cfg(target_arch = "x86_64")]
    unsafe fn valgrind_make_mem_undefined(addr: *mut u8, len: usize) {
        let args: [usize; 6] = [0x4D43_0001, addr as usize, len, 0, 0, 0];
        let _result: usize;
        // SAFETY: the sequence is the documented valgrind client-request pattern;
        // `args` lives for the duration of the asm and is only read.
        unsafe {
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                in("rax") args.as_ptr(),
                inout("rdx") 0usize => _result,
                out("rdi") _,
                options(nostack),
            );
        }
    }

    /// `VALGRIND_MAKE_MEM_DEFINED`, used to declassify only the authorised
    /// equality decision so the test's own assertion is not a second tainted
    /// branch.
    #[cfg(target_arch = "x86_64")]
    unsafe fn valgrind_make_mem_defined(addr: *mut u8, len: usize) {
        let args: [usize; 6] = [0x4D43_0002, addr as usize, len, 0, 0, 0];
        let _result: usize;
        // SAFETY: as `valgrind_make_mem_undefined`.
        unsafe {
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                in("rax") args.as_ptr(),
                inout("rdx") 0usize => _result,
                out("rdi") _,
                options(nostack),
            );
        }
    }

    /// `context_matches` is exercised directly, with no context insertion or
    /// exponentiation around it: an equal operand is accepted and a one-bit
    /// difference is refused. The broken early-exit comparator answers the same on
    /// these defined inputs, which is why the tainted run below is what
    /// distinguishes the two shapes.
    #[test]
    fn context_matches_compares_the_whole_modulus_and_refuses_a_difference() {
        const NULL: *mut BnCtx = core::ptr::null_mut();
        // SAFETY: every object is created, used and released inside this test.
        unsafe {
            let m = new_owned(vec![0xffff_ffff_ffff_ffc5, 0xffff_ffff_ffff_ffff], 0);
            let mont = BN_MONT_CTX_new();
            assert_eq!(BN_MONT_CTX_set(mont, m, NULL), 1);
            let mc = &*mont;
            let equal = (*m).d.clone();
            assert!(context_matches(mc, &equal));
            let mut unequal = equal.clone();
            unequal[0] ^= 1;
            assert!(!context_matches(mc, &unequal));

            // The negative control is semantically equivalent on defined data; the
            // difference is only its per-limb early exit.
            assert!(context_matches_early_exit(mc, &equal));
            assert!(!context_matches_early_exit(mc, &unequal));

            BN_MONT_CTX_free(mont);
            BN_free(m);
        }
    }

    /// ctgrind case for the declassification boundary in `context_matches`.
    ///
    /// The stored modulus is defined; the operand's limbs are marked undefined.
    /// The production comparison reads the whole width into one accumulation, so
    /// the only tainted decision is the final equality test — the authorised
    /// declassification point. The equal and unequal calls exercise both outcomes
    /// of that decision. `CTGRIND_CONTROL=1` additionally runs the deliberately
    /// broken early-exit comparator on tainted data; memcheck must report its
    /// per-limb branch, which is what shows the instrument can see a comparator of
    /// that shape.
    ///
    /// Gate: `valgrind --tool=memcheck --error-exitcode=99 <test-bin> --exact
    /// bn::mont::tests::ctgrind_context_matches_declassifies_at_the_equality_decision
    /// --test-threads=1 --nocapture`.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctgrind_context_matches_declassifies_at_the_equality_decision() {
        const NULL: *mut BnCtx = core::ptr::null_mut();
        // SAFETY: every object and buffer is this test's own, and each client
        // request only marks the definedness of live storage.
        unsafe {
            let m = new_owned(vec![0xffff_ffff_ffff_ffc5, 0xffff_ffff_ffff_ffff], 0);
            let mont = BN_MONT_CTX_new();
            assert_eq!(BN_MONT_CTX_set(mont, m, NULL), 1);
            let mc = &*mont;

            let mut equal = (*m).d.clone();
            valgrind_make_mem_undefined(equal.as_mut_ptr().cast::<u8>(), equal.len() * 8);
            let mut eq = context_matches(mc, &equal);
            valgrind_make_mem_defined((&mut eq as *mut bool).cast::<u8>(), 1);
            assert!(eq, "equal tainted operands must declassify to true");

            let mut unequal = equal.clone();
            unequal[0] ^= 1;
            let mut ne = context_matches(mc, &unequal);
            valgrind_make_mem_defined((&mut ne as *mut bool).cast::<u8>(), 1);
            assert!(!ne, "a tainted difference must declassify to false");

            if std::env::var_os("CTGRIND_CONTROL").is_some() {
                let mut tainted = (*m).d.clone();
                valgrind_make_mem_undefined(tainted.as_mut_ptr().cast::<u8>(), tainted.len() * 8);
                let mut control = context_matches_early_exit(mc, &tainted);
                valgrind_make_mem_defined((&mut control as *mut bool).cast::<u8>(), 1);
                assert!(control);
            }

            BN_MONT_CTX_free(mont);
            BN_free(m);
        }
    }

    /// Every allocation failure after the first secret-derived buffer exists
    /// releases that buffer cleansed.
    ///
    /// The seam records the allocation sites a successful preparation reaches;
    /// the test then fails each site in turn. `mont_set` arms the drop probe on
    /// `R^2 mod N`, the first secret-derived buffer, when the test requests it; a
    /// later allocation failure drops that buffer and the probe reads its still-live
    /// allocation from inside `Drop`. The assertions are only made for sites that
    /// reached the probe, and at least one must, because sites before `R^2 mod N`
    /// exists have no earlier secret buffer to observe. A return-code-only check
    /// would not see an uncleansed release.
    #[test]
    fn an_allocation_failure_during_preparation_cleanses_the_derived_values() {
        use crate::bn::alloc::test_fail;
        use crate::bn::secret::drop_probe;

        const NULL: *mut BnCtx = core::ptr::null_mut();
        let m = new_owned(vec![0xffff_ffff_ffff_ffc5, 0xffff_ffff_ffff_ffff], 0);

        let sites = test_fail::sites_reached(|| {
            // SAFETY: each object is created, used and released in this closure.
            unsafe {
                let mont = BN_MONT_CTX_new();
                let ok = BN_MONT_CTX_set(mont, m, NULL);
                BN_MONT_CTX_free(mont);
                ok == 1
            }
        });
        assert!(!sites.is_empty(), "the preparation must reach the seam");

        let mut observed = 0usize;
        for site in &sites {
            drop_probe::request();
            let guard = test_fail::fail_at_site(site);
            // SAFETY: each object is created, used and released in this block.
            let result = unsafe {
                let mont = BN_MONT_CTX_new();
                let ok = BN_MONT_CTX_set(mont, m, NULL);
                BN_MONT_CTX_free(mont);
                ok
            };
            drop(guard);
            // A site before the first secret buffer leaves the request pending;
            // clear it so it cannot arm a later, unrelated allocation.
            drop_probe::take_request();
            if let Some(observed_drop) = drop_probe::take() {
                observed += 1;
                assert!(
                    observed_drop.nonzero_before > 0,
                    "the derived buffer must hold live data before the failure"
                );
                assert_eq!(
                    observed_drop.nonzero_bytes, 0,
                    "the derived buffer was released uncleansed at {site}"
                );
                assert_eq!(result, 0, "the injected failure must be reported at {site}");
            }
            // The address may be reused by a later buffer; disarm so its drop
            // cannot be mistaken for this observation.
            drop_probe::arm(core::ptr::null());
        }
        assert!(
            observed > 0,
            "no allocation-failure site exercised the earlier secret buffer"
        );

        ERR_clear_error();
        // SAFETY: `m` is this test's own object.
        unsafe { BN_free(m) };
    }

    /// Concurrent publication, concurrent failure, replacement after publication
    /// and the owner-sequenced release.
    ///
    /// The test runs real threads (no test-only serialisation), so it can detect a
    /// fast-path read that observes a partially published context, a second
    /// context created for the same slot, or a replacement of a published pointer.
    /// It **cannot** detect a concurrent free of the context while a reader holds
    /// it: that is outside the documented lifetime precondition, so the test frees
    /// only after every reader has joined. It also cannot detect a compiler or CPU
    /// reordering that the abstract `Acquire`/`Release` pair permits; it observes
    /// the abstract machine, not arbitrary optimisation.
    #[test]
    fn the_locked_publication_is_atomic_and_publishes_once() {
        use crate::runtime::thread::{CRYPTO_THREAD_lock_free, CRYPTO_THREAD_lock_new};
        use std::sync::atomic::{AtomicPtr, Ordering};
        use std::sync::{Arc, Barrier};

        const THREADS: usize = 4;
        const ROUNDS: usize = 25;

        struct SendLock(*mut CryptoRwlock);
        // SAFETY: the lock is a process-owned synchronisation object; the test
        // shares it only through `Arc` and every use is inside the lock API.
        unsafe impl Send for SendLock {}
        // SAFETY: as above.
        unsafe impl Sync for SendLock {}

        struct SendNum(*mut BigNum);
        // SAFETY: the modulus is read-only after construction, and the test keeps
        // every thread's use on one raw pointer it owns.
        unsafe impl Send for SendNum {}
        // SAFETY: as above.
        unsafe impl Sync for SendNum {}

        const NULL: *mut BnCtx = core::ptr::null_mut();
        // SAFETY: the lock and both moduli are this test's own objects.
        let lock = Arc::new(SendLock(CRYPTO_THREAD_lock_new()));
        assert!(!lock.0.is_null());
        let odd = Arc::new(SendNum(new_owned(
            vec![0xffff_ffff_ffff_ffc5, 0xffff_ffff_ffff_ffff],
            0,
        )));
        let even = Arc::new(SendNum(new_owned(
            vec![0xffff_ffff_ffff_ffc4, 0xffff_ffff_ffff_ffff],
            0,
        )));

        // Phase 1: concurrent initialisation. Every caller must receive the one
        // context published under the lock.
        let slot = Arc::new(AtomicPtr::<MontCtx>::new(core::ptr::null_mut()));
        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::new();
        for _ in 0..THREADS {
            let slot = Arc::clone(&slot);
            let lock = Arc::clone(&lock);
            let odd = Arc::clone(&odd);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let pmont = Arc::as_ptr(&slot).cast_mut().cast::<*mut MontCtx>();
                barrier.wait();
                let mut seen = Vec::with_capacity(ROUNDS);
                for _ in 0..ROUNDS {
                    // SAFETY: the slot is the shared atomic this test owns, the
                    // lock is live, and the modulus is read-only for the run.
                    let got = unsafe {
                        BN_MONT_CTX_set_locked(pmont, lock.0, odd.0, core::ptr::null_mut())
                    };
                    seen.push(got as usize);
                }
                seen
            }));
        }
        let mut published: Option<usize> = None;
        for handle in handles {
            let Ok(seen) = handle.join() else {
                unreachable!("initialisation worker panicked");
            };
            for got in seen {
                match published {
                    None => published = Some(got),
                    Some(first) => assert_eq!(first, got, "publication must be a single context"),
                }
            }
        }
        let Some(published) = published else {
            unreachable!("at least one caller ran");
        };
        assert_ne!(published, 0, "a successful publication must be non-null");
        assert_eq!(slot.load(Ordering::Acquire) as usize, published);

        // Phase 2: concurrent failure. Failure leaves the slot null, and every
        // caller reports null rather than publishing a half-built context.
        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::new();
        let fresh_slot = Arc::new(AtomicPtr::<MontCtx>::new(core::ptr::null_mut()));
        for _ in 0..THREADS {
            let slot = Arc::clone(&fresh_slot);
            let lock = Arc::clone(&lock);
            let even = Arc::clone(&even);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let pmont = Arc::as_ptr(&slot).cast_mut().cast::<*mut MontCtx>();
                barrier.wait();
                for _ in 0..ROUNDS {
                    // SAFETY: as in phase 1; the modulus is even, so preparation
                    // refuses it and the entry point reports null.
                    let got = unsafe {
                        BN_MONT_CTX_set_locked(pmont, lock.0, even.0, core::ptr::null_mut())
                    };
                    assert!(got.is_null(), "an even modulus must not publish a context");
                }
            }));
        }
        for handle in handles {
            assert!(handle.join().is_ok(), "failure worker panicked");
        }
        assert!(fresh_slot.load(Ordering::Acquire).is_null());
        // SAFETY: the error queue is this thread's; the workers' refusals are
        // discarded the same way the authority's callers discard them.
        ERR_clear_error();

        // Phase 3: replacement. A published context is returned unchanged by every
        // concurrent caller and is never freed by this function.
        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::new();
        let keep = published;
        for _ in 0..THREADS {
            let slot = Arc::clone(&slot);
            let lock = Arc::clone(&lock);
            let odd = Arc::clone(&odd);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let pmont = Arc::as_ptr(&slot).cast_mut().cast::<*mut MontCtx>();
                barrier.wait();
                for _ in 0..ROUNDS {
                    // SAFETY: as in phase 1.
                    let got = unsafe {
                        BN_MONT_CTX_set_locked(pmont, lock.0, odd.0, core::ptr::null_mut())
                    };
                    assert_eq!(
                        got as usize, keep,
                        "a published context must not be replaced"
                    );
                }
            }));
        }
        for handle in handles {
            assert!(handle.join().is_ok(), "replacement worker panicked");
        }

        // Phase 4: destruction after every reader has joined, which is the only
        // lifetime the ownership rule permits. A fresh cycle proves the slot can be
        // republished after the owner releases it; the address may differ, so the
        // republished pointer is checked for non-null rather than identity.
        for _ in 0..ROUNDS {
            // SAFETY: no reader remains, and the slot names the context this test
            // owns.
            let cached = slot.load(Ordering::Acquire);
            assert!(!cached.is_null());
            // SAFETY: `cached` was published by this test and is freed exactly once.
            unsafe {
                BN_MONT_CTX_free(cached);
                slot.store(core::ptr::null_mut(), Ordering::Release);
                let again = BN_MONT_CTX_set_locked(
                    Arc::as_ptr(&slot).cast_mut().cast::<*mut MontCtx>(),
                    lock.0,
                    odd.0,
                    NULL,
                );
                assert!(!again.is_null());
            }
        }
        // Release the final cycle's context.
        // SAFETY: as above.
        unsafe {
            BN_MONT_CTX_free(slot.load(Ordering::Acquire));
            slot.store(core::ptr::null_mut(), Ordering::Release);
        }

        // SAFETY: the remaining contexts and the lock are this test's own, and no
        // thread is running.
        unsafe {
            for n in [odd.0, even.0] {
                BN_free(n);
            }
            let lock_ptr = lock.0;
            drop(lock);
            CRYPTO_THREAD_lock_free(lock_ptr);
        }
    }

    /// The M18-D1 regression control for this file: every entry point that writes
    /// `r` while reading `a`/`b`/`p`/`m` accepts `r` aliasing any of them. The
    /// aliased result is compared with the distinct-output computation. Before the
    /// repair, `as_mut(r)` and `as_ref(input)` were formed in one tuple, so these
    /// calls were undefined behaviour.
    #[test]
    fn aliased_outputs_match_the_distinct_form() {
        const NULL: *mut BnCtx = core::ptr::null_mut();
        // SAFETY: `BN_MONT_CTX_new` takes no pointers.
        let mont = unsafe { BN_MONT_CTX_new() };
        let m = word(31);
        let a = word(3);
        let b = word(7);
        let p = word(5);
        // SAFETY: every object is live and the context is unused.
        assert_eq!(unsafe { BN_MONT_CTX_set(mont, m, NULL) }, 1);

        // BN_to_montgomery: r == a.
        // SAFETY: `BN_new` takes no pointers.
        let mont_a = unsafe { BN_new() };
        // SAFETY: every pointer is live.
        assert_eq!(unsafe { BN_to_montgomery(mont_a, a, mont, NULL) }, 1);
        let alias = copy_of(a);
        // SAFETY: every pointer is live and `alias` is both input and output.
        assert_eq!(unsafe { BN_to_montgomery(alias, alias, mont, NULL) }, 1);
        // SAFETY: both are live.
        assert_eq!(unsafe { BN_ucmp(alias, mont_a) }, 0, "to_montgomery alias");

        // BN_from_montgomery: r == a.
        // SAFETY: `BN_new` takes no pointers.
        let back = unsafe { BN_new() };
        // SAFETY: every pointer is live.
        assert_eq!(unsafe { BN_from_montgomery(back, mont_a, mont, NULL) }, 1);
        let alias_back = copy_of(mont_a);
        // SAFETY: every pointer is live and `alias_back` is both input and output.
        assert_eq!(
            // SAFETY: every pointer is live.
            unsafe { BN_from_montgomery(alias_back, alias_back, mont, NULL) },
            1
        );
        assert_eq!(
            // SAFETY: both are live.
            unsafe { BN_ucmp(alias_back, back) },
            0,
            "from_montgomery alias"
        );
        // SAFETY: both are live; the round trip restores the base.
        assert_eq!(unsafe { BN_ucmp(back, a) }, 0, "round trip");

        // BN_mod_mul_montgomery: r == a and r == b.
        // SAFETY: `BN_new` takes no pointers.
        let product = unsafe { BN_new() };
        // SAFETY: every pointer is live.
        assert_eq!(
            // SAFETY: every pointer is live.
            unsafe { BN_mod_mul_montgomery(product, a, b, mont, NULL) },
            1
        );
        for alias_first in [true, false] {
            let x = if alias_first { copy_of(a) } else { copy_of(b) };
            // SAFETY: every pointer is live; the copied operand is also the output.
            assert_eq!(
                // SAFETY: every pointer is live.
                unsafe {
                    if alias_first {
                        BN_mod_mul_montgomery(x, x, b, mont, NULL)
                    } else {
                        BN_mod_mul_montgomery(x, a, x, mont, NULL)
                    }
                },
                1
            );
            assert_eq!(
                // SAFETY: both are live.
                unsafe { BN_ucmp(x, product) },
                0,
                "mod_mul_montgomery alias"
            );
            // SAFETY: `x` was allocated by `copy_of` in this iteration and is not
            // used again.
            unsafe { BN_free(x) };
        }

        // BN_mod_exp_mont: r == a, r == p, and r == m.
        // SAFETY: `BN_new` takes no pointers.
        let power = unsafe { BN_new() };
        // SAFETY: every pointer is live and `in_mont` is unused.
        assert_eq!(
            // SAFETY: every pointer is live and `in_mont` is unused.
            unsafe { BN_mod_exp_mont(power, a, p, m, NULL, core::ptr::null_mut()) },
            1
        );
        // r == a.
        let alias_a = copy_of(a);
        // SAFETY: every pointer is live; `alias_a` is both base and output.
        assert_eq!(
            // SAFETY: every pointer is live and `in_mont` is unused.
            unsafe { BN_mod_exp_mont(alias_a, alias_a, p, m, NULL, core::ptr::null_mut()) },
            1
        );
        // SAFETY: both are live.
        assert_eq!(unsafe { BN_ucmp(alias_a, power) }, 0, "mod_exp_mont r == a");
        // r == p.
        let alias_p = copy_of(p);
        // SAFETY: every pointer is live; `alias_p` is both exponent and output.
        assert_eq!(
            // SAFETY: every pointer is live and `in_mont` is unused.
            unsafe { BN_mod_exp_mont(alias_p, a, alias_p, m, NULL, core::ptr::null_mut()) },
            1
        );
        // SAFETY: both are live.
        assert_eq!(unsafe { BN_ucmp(alias_p, power) }, 0, "mod_exp_mont r == p");
        // r == m.
        let alias_m = copy_of(m);
        // SAFETY: every pointer is live; `alias_m` is both modulus and output.
        assert_eq!(
            // SAFETY: every pointer is live and `in_mont` is unused.
            unsafe { BN_mod_exp_mont(alias_m, a, p, alias_m, NULL, core::ptr::null_mut()) },
            1
        );
        // SAFETY: both are live.
        assert_eq!(unsafe { BN_ucmp(alias_m, power) }, 0, "mod_exp_mont r == m");

        // BN_mod_exp_mont_consttime: r == a.
        let ct = copy_of(a);
        // SAFETY: every pointer is live; `ct` is both input and output.
        assert_eq!(
            // SAFETY: every pointer is live and `in_mont` is unused.
            unsafe { BN_mod_exp_mont_consttime(ct, ct, p, m, NULL, core::ptr::null_mut()) },
            1
        );
        // SAFETY: both are live.
        assert_eq!(unsafe { BN_ucmp(ct, power) }, 0, "consttime alias");

        // BN_mod_exp_mont_word: r == m (the shape was already read-first, and this
        // pins it).
        let word_out = copy_of(m);
        // SAFETY: every pointer is live; `word_out` is both the modulus and output.
        assert_eq!(
            // SAFETY: every pointer is live and `in_mont` is unused.
            unsafe { BN_mod_exp_mont_word(word_out, 3, p, word_out, NULL, core::ptr::null_mut()) },
            1
        );
        // SAFETY: both are live.
        assert_eq!(unsafe { BN_ucmp(word_out, power) }, 0, "mont_word alias");

        // The test owns every object it allocated. Release them all so Miri's
        // leak checker sees a clean process exit; otherwise each `BN_new` and the
        // Montgomery context are reported as test-scope leaks.
        // SAFETY: every pointer below was allocated by `BN_new`/`word`/`copy_of`
        // or `BN_MONT_CTX_new` in this test, is still live, and is not read after
        // release.
        unsafe {
            for obj in [
                mont_a, alias, back, alias_back, product, power, alias_a, alias_p, alias_m, ct,
                word_out, a, b, m, p,
            ] {
                BN_free(obj);
            }
            BN_MONT_CTX_free(mont);
        }
    }

    /// `BN_mod_exp_mont` dispatches on `BN_FLG_CONSTTIME`: the flagged call must
    /// take the fixed-pattern ladder and still answer the same value as the
    /// unflagged call, which keeps the variable-time ladder.
    #[test]
    fn a_consttime_flagged_exponent_agrees_with_the_unflagged_form() {
        let a = word(5);
        let m = word(497);
        let p = word(117);
        // SAFETY: every object is live and owned by this test.
        unsafe {
            let reference = BN_new();
            assert_eq!(
                BN_mod_exp_mont(
                    reference,
                    a,
                    p,
                    m,
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                1
            );
            BN_set_flags(p, BN_FLG_CONSTTIME);
            let flagged = BN_new();
            assert_eq!(
                BN_mod_exp_mont(
                    flagged,
                    a,
                    p,
                    m,
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                1
            );
            assert_eq!(BN_ucmp(flagged, reference), 0, "flagged dispatch");
            BN_free(flagged);
            BN_free(reference);
            BN_free(a);
            BN_free(m);
            BN_free(p);
        }
    }

    /// An exponent wider than the public modulus limb count is refused on the
    /// constant-time path — it is neither widened on its own (secret) length nor
    /// truncated — while the variable-time path keeps answering it.
    #[test]
    fn an_exponent_wider_than_the_public_width_is_refused_not_truncated() {
        // SAFETY: every object here is allocated by this test and live.
        unsafe {
            let a = word(3);
            let m = word(7);
            let p = new_owned(vec![1, 1], 0);
            let ct = BN_new();
            let vt = BN_new();
            assert_eq!(
                BN_mod_exp_mont_consttime(
                    ct,
                    a,
                    p,
                    m,
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                0
            );
            assert_eq!(BN_mod_exp(vt, a, p, m, core::ptr::null_mut()), 1);
            for b in [ct, vt, a, m, p] {
                BN_free(b);
            }
        }
    }

    /// A deterministic pseudo-random limb generator for the sweep.
    fn xorshift(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    /// Moduli whose shapes exercise one limb, an exact limb boundary, a
    /// secret-shaped two-limb prime and full four-limb storage. Every value is
    /// odd and greater than one, which is the Montgomery domain's admission
    /// condition.
    fn adversarial_moduli() -> Vec<Vec<Limb>> {
        vec![
            vec![0xffff_ffff_ffff_fffd],
            vec![0xffff_ffff_ffff_ffff],
            vec![1, 1],
            vec![0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3211],
            vec![0xffff_ffff_ffff_ffff; 4],
        ]
    }

    /// Exponent shapes at a modulus' public width: zero, one, all-ones and a
    /// full-width top bit, followed by a pseudorandom sweep.
    fn adversarial_exponents(width: usize) -> Vec<Vec<Limb>> {
        let mut out = vec![
            vec![0u64; width],
            {
                let mut e = vec![0u64; width];
                e[0] = 1;
                e
            },
            vec![u64::MAX; width],
            {
                let mut e = vec![0u64; width];
                e[width - 1] = 1 << 63;
                e
            },
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ width as u64;
        for _ in 0..4 {
            let mut e: Vec<Limb> = (0..width).map(|_| xorshift(&mut state)).collect();
            e[width - 1] |= 1 << 63;
            out.push(e);
        }
        out
    }

    /// Base shapes: zero, one, two and the widest value the public width admits.
    fn adversarial_bases(width: usize) -> Vec<Vec<Limb>> {
        vec![vec![0u64], vec![1u64], vec![2u64], vec![u64::MAX; width]]
    }

    /// PFP-1's correctness differential: over an adversarial operand population,
    /// a prepared context answers exactly what the unprepared ladder and the
    /// variable-time core answer, for both Montgomery entry points.
    #[test]
    fn a_prepared_domain_matches_the_unprepared_ladder_over_adversarial_operands() {
        const NULL: *mut BnCtx = core::ptr::null_mut();
        let mut cases = 0usize;
        for m_limbs in adversarial_moduli() {
            let width = m_limbs.len();
            // SAFETY: every object is created, used and released inside this test.
            unsafe {
                let m = new_owned(m_limbs.clone(), 0);
                BN_set_flags(m, BN_FLG_CONSTTIME);
                let mont = BN_MONT_CTX_new();
                assert!(!mont.is_null());
                assert_eq!(BN_MONT_CTX_set(mont, m, NULL), 1);
                for e_limbs in adversarial_exponents(width) {
                    let e = new_owned(e_limbs.clone(), 0);
                    for a_limbs in adversarial_bases(width) {
                        let a = new_owned(a_limbs.clone(), 0);
                        let Some(expected_limbs) = mod_exp_core(&a_limbs, &e_limbs, &m_limbs)
                        else {
                            unreachable!("the variable-time oracle answers every case");
                        };
                        let expected = new_owned(expected_limbs, 0);
                        for consttime_only in [false, true] {
                            let unprepared = BN_new();
                            let prepared = BN_new();
                            let ok_unprepared = if consttime_only {
                                BN_mod_exp_mont_consttime(
                                    unprepared,
                                    a,
                                    e,
                                    m,
                                    NULL,
                                    core::ptr::null_mut(),
                                )
                            } else {
                                BN_mod_exp_mont(unprepared, a, e, m, NULL, core::ptr::null_mut())
                            };
                            let ok_prepared = if consttime_only {
                                BN_mod_exp_mont_consttime(prepared, a, e, m, NULL, mont)
                            } else {
                                BN_mod_exp_mont(prepared, a, e, m, NULL, mont)
                            };
                            assert_eq!(ok_unprepared, 1, "unprepared m={m_limbs:?}");
                            assert_eq!(ok_prepared, 1, "prepared m={m_limbs:?}");
                            assert_eq!(BN_ucmp(prepared, unprepared), 0, "prepared vs unprepared");
                            assert_eq!(BN_ucmp(prepared, expected), 0, "prepared vs oracle");
                            cases += 1;
                            BN_free(unprepared);
                            BN_free(prepared);
                        }
                        BN_free(expected);
                        BN_free(a);
                    }
                    BN_free(e);
                }
                BN_MONT_CTX_free(mont);
                BN_free(m);
            }
        }
        assert!(
            cases >= 100,
            "the population must be exercised, got {cases}"
        );
    }

    /// PFP-40: the blinding entry point's exponent-width ladder is the same
    /// function as the modulus-width ladder with a different loop bound. Over
    /// adversarial moduli and public exponents of several widths, both answer
    /// the variable-time oracle exactly. The width is a public exponent length on
    /// this path; the secret base never selects the schedule.
    #[test]
    fn the_public_exponent_ladder_matches_the_modulus_width_ladder() {
        const NULL: *mut BnCtx = core::ptr::null_mut();
        let mut cases = 0usize;
        for m_limbs in adversarial_moduli() {
            let m_width = m_limbs.len();
            // SAFETY: every object is created, used and released inside this test.
            unsafe {
                let m = new_owned(m_limbs.clone(), 0);
                BN_set_flags(m, BN_FLG_CONSTTIME);
                let mont = BN_MONT_CTX_new();
                assert!(!mont.is_null());
                assert_eq!(BN_MONT_CTX_set(mont, m, NULL), 1);
                for e_width in [1usize, 2, m_width] {
                    if e_width > m_width {
                        continue;
                    }
                    for e_limbs in adversarial_exponents(e_width) {
                        let e = new_owned(e_limbs.clone(), 0);
                        for a_limbs in adversarial_bases(m_width) {
                            let a = new_owned(a_limbs.clone(), 0);
                            let Some(expected_limbs) = mod_exp_core(&a_limbs, &e_limbs, &m_limbs)
                            else {
                                unreachable!("the variable-time oracle answers every case");
                            };
                            let expected = new_owned(expected_limbs, 0);
                            let narrow = BN_new();
                            let wide = BN_new();
                            assert_eq!(
                                bn_mod_exp_mont_impl(
                                    narrow,
                                    a,
                                    e,
                                    m,
                                    mont,
                                    LadderWidth::PublicExponent,
                                    None,
                                    false,
                                ),
                                1,
                                "public-exponent ladder m={m_limbs:?} e_width={e_width}"
                            );
                            assert_eq!(BN_mod_exp_mont(wide, a, e, m, NULL, mont), 1);
                            assert_eq!(BN_ucmp(narrow, wide), 0, "narrow vs modulus width");
                            assert_eq!(BN_ucmp(narrow, expected), 0, "narrow vs oracle");
                            cases += 1;
                            BN_free(narrow);
                            BN_free(wide);
                            BN_free(expected);
                            BN_free(a);
                        }
                        BN_free(e);
                    }
                }
                BN_MONT_CTX_free(mont);
                BN_free(m);
            }
        }
        assert!(
            cases >= 100,
            "the population must be exercised, got {cases}"
        );
    }

    /// The RSA CRT tail entry point: a **public** exponent with no
    /// `BN_FLG_CONSTTIME` anywhere still runs the fixed-pattern ladder, at the
    /// exponent's whole-limb width, and answers the variable-time oracle. Plain
    /// `BN_mod_exp_mont` is variable-time in exactly this shape, which is the
    /// residue this entry point removes.
    #[test]
    fn the_public_exponent_entry_runs_the_ladder_without_a_flag() {
        use crate::bn::arith::ladder_probe;

        for m_limbs in adversarial_moduli() {
            // SAFETY: every object is created, used and released inside this test.
            unsafe {
                let m = new_owned(m_limbs.clone(), 0);
                let a = word(3);
                let e = word(65537);
                let r = BN_new();
                ladder_probe::reset();
                assert_eq!(
                    bn_mod_exp_mont_public_exponent(r, a, e, m, core::ptr::null_mut()),
                    1,
                    "public-exponent entry m={m_limbs:?}"
                );
                assert_eq!(
                    ladder_probe::ladder_bits(),
                    vec![64],
                    "a one-limb public exponent is a 64-bit fixed schedule"
                );
                assert_eq!(ladder_probe::vartime_bits(), Vec::<usize>::new());

                let e_limbs = vec![65537u64];
                let a_limbs = vec![3u64];
                let Some(expected_limbs) = mod_exp_core(&a_limbs, &e_limbs, &m_limbs) else {
                    unreachable!("the variable-time oracle answers every case")
                };
                let expected = new_owned(expected_limbs, 0);
                assert_eq!(BN_ucmp(r, expected), 0, "entry vs variable-time oracle");

                BN_free(expected);
                BN_free(r);
                BN_free(a);
                BN_free(e);
                BN_free(m);
            }
        }
    }

    /// The packed code `ERR_peek_error` reports for the local refusal site.
    fn refusal_packed() -> c_ulong {
        ((ERR_LIB_BN as c_ulong) << 23) | (BN_R_INVALID_RANGE as c_ulong & 0x7f_ffff)
    }

    /// A supplied context whose modulus differs — at the same width and at a
    /// different width — is refused, and the refusal is observable on the error
    /// queue rather than a silent recomputation.
    #[test]
    fn a_context_for_another_modulus_is_refused() {
        const NULL: *mut BnCtx = core::ptr::null_mut();
        // SAFETY: every object is created, used and released inside this test.
        unsafe {
            let a = word(3);
            let p = word(5);
            let m = word(0xffff_ffff_ffff_fffd);
            let other_same_width = word(0xffff_ffff_ffff_fffb);
            let other_narrow = word(0xffff_fff9);
            let mont = BN_MONT_CTX_new();
            assert_eq!(BN_MONT_CTX_set(mont, other_same_width, NULL), 1);
            let r = BN_new();

            for wrong in [m, other_narrow] {
                ERR_clear_error();
                assert_eq!(
                    BN_mod_exp_mont_consttime(r, a, p, wrong, NULL, mont),
                    0,
                    "a context for another modulus must be refused"
                );
                assert_eq!(ERR_peek_error(), refusal_packed());
            }

            // `BN_mod_exp_mont` validates a supplied context even when its
            // dispatch would not use Montgomery form.
            ERR_clear_error();
            assert_eq!(BN_mod_exp_mont(r, a, p, m, NULL, mont), 0);
            assert_eq!(ERR_peek_error(), refusal_packed());

            for b in [r, m, a, p, other_same_width, other_narrow] {
                BN_free(b);
            }
            BN_MONT_CTX_free(mont);
        }
    }

    /// A context whose recorded radix or reduction-kernel identity differs is
    /// refused before any modulus limb is read.
    #[test]
    fn a_context_for_another_representation_is_refused() {
        const NULL: *mut BnCtx = core::ptr::null_mut();
        // SAFETY: every object is created, used and released inside this test.
        unsafe {
            let a = word(3);
            let p = word(5);
            let m = word(0xffff_ffff_ffff_fffd);
            let r = BN_new();

            let mont = BN_MONT_CTX_new();
            assert_eq!(BN_MONT_CTX_set(mont, m, NULL), 1);
            (*mont).radix_bits = 32;
            ERR_clear_error();
            assert_eq!(BN_mod_exp_mont_consttime(r, a, p, m, NULL, mont), 0);
            assert_eq!(ERR_peek_error(), refusal_packed());
            BN_MONT_CTX_free(mont);

            let mont = BN_MONT_CTX_new();
            assert_eq!(BN_MONT_CTX_set(mont, m, NULL), 1);
            (*mont).backend = MontBackend::TestMismatch;
            ERR_clear_error();
            assert_eq!(BN_mod_exp_mont_consttime(r, a, p, m, NULL, mont), 0);
            assert_eq!(ERR_peek_error(), refusal_packed());
            BN_MONT_CTX_free(mont);

            // A fresh, never-prepared context is not a prepared domain.
            let unset = BN_MONT_CTX_new();
            ERR_clear_error();
            assert_eq!(BN_mod_exp_mont_consttime(r, a, p, m, NULL, unset), 0);
            assert_eq!(ERR_peek_error(), refusal_packed());
            BN_MONT_CTX_free(unset);

            for b in [r, m, a, p] {
                BN_free(b);
            }
        }
    }

    /// Reuse is load-bearing: the prepared path reaches fewer fallible-allocation
    /// sites than the unprepared path for the same operation (the mutation-control
    /// direction).
    #[test]
    fn a_prepared_domain_removes_the_precomputation_allocations() {
        const NULL: *mut BnCtx = core::ptr::null_mut();
        // SAFETY: every object is created, used and released inside this test.
        unsafe {
            let m = new_owned(vec![0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3211], 0);
            let a = new_owned(vec![0xdead_beef_0bad_f00d, 1], 0);
            let p = new_owned(vec![0x0123_4567_89ab_cdef, 0x7edc_ba98_7654_3211], 0);
            let mont = BN_MONT_CTX_new();
            assert_eq!(BN_MONT_CTX_set(mont, m, NULL), 1);
            let r = BN_new();

            let unprepared = {
                let _count = crate::bn::alloc::test_fail::count_start();
                assert_eq!(
                    BN_mod_exp_mont_consttime(r, a, p, m, NULL, core::ptr::null_mut()),
                    1
                );
                crate::bn::alloc::test_fail::counted()
            };
            let prepared = {
                let _count = crate::bn::alloc::test_fail::count_start();
                assert_eq!(BN_mod_exp_mont_consttime(r, a, p, m, NULL, mont), 1);
                crate::bn::alloc::test_fail::counted()
            };
            assert!(
                prepared < unprepared,
                "reuse must remove allocations: prepared={prepared} unprepared={unprepared}"
            );

            for b in [r, a, p, m] {
                BN_free(b);
            }
            BN_MONT_CTX_free(mont);
        }
    }

    /// The prepared modulus is secret-owned: releasing the context cleanses it,
    /// and a copied context is an independent, equally usable domain.
    #[test]
    fn a_prepared_domain_is_cleansed_on_release_and_survives_a_copy() {
        use crate::bn::secret::drop_probe;
        const NULL: *mut BnCtx = core::ptr::null_mut();
        // SAFETY: every object is created, used and released inside this test.
        unsafe {
            let m = new_owned(vec![0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3211], 0);
            let a = word(3);
            let p = word(5);
            let mont = BN_MONT_CTX_new();
            assert_eq!(BN_MONT_CTX_set(mont, m, NULL), 1);

            let copy = BN_MONT_CTX_new();
            assert_eq!(BN_MONT_CTX_copy(copy, mont), copy);
            let with_copy = BN_new();
            let with_original = BN_new();
            assert_eq!(BN_mod_exp_mont_consttime(with_copy, a, p, m, NULL, copy), 1);
            assert_eq!(
                BN_mod_exp_mont_consttime(with_original, a, p, m, NULL, mont),
                1
            );
            assert_eq!(BN_ucmp(with_copy, with_original), 0);

            // The copy's modulus is a separately allocated, cleansed buffer.
            let ptr = (*copy).n.as_ptr();
            drop_probe::arm(ptr);
            BN_MONT_CTX_free(copy);
            let Some(observed) = drop_probe::take() else {
                unreachable!("the modulus Drop must be observed");
            };
            assert!(
                observed.nonzero_before > 0,
                "the modulus must hold live data"
            );
            assert_eq!(observed.nonzero_bytes, 0, "the modulus must be cleansed");

            for b in [with_copy, with_original, a, p, m] {
                BN_free(b);
            }
            BN_MONT_CTX_free(mont);
        }
    }

    /// PFP-56: each ladder-width arm resolves to a pinned iteration count, so the
    /// classification of a call site cannot drift. `Modulus` stays at the modulus'
    /// limb count even for a one-limb exponent (the conservative default for secret
    /// exponents); `Policy` is the declared policy widened to the ingestion-bound
    /// count; `PublicExponent` is the exponent's own whole-limb length.
    #[test]
    fn ladder_width_arms_resolve_to_pinned_iteration_counts() {
        use crate::bn::arith::ladder_probe;

        // A 32-limb odd modulus (2048 bits) and a one-limb public exponent.
        let mut m_limbs = vec![0u64; 32];
        m_limbs[0] = 1;
        m_limbs[31] = 1u64 << 63;
        // SAFETY: `new_owned`/`BN_new` allocate and copy their arguments; the
        // pointers below are the test's own and are released here.
        unsafe {
            let m = new_owned(m_limbs, 0);
            let a = word(2);
            let e = word(65537);
            // The ladder is selected only for a `BN_FLG_CONSTTIME` operand, exactly
            // as the authority's flag dispatch works; mark the modulus.
            // SAFETY: `m` is live and the flag is a plain value.
            BN_set_flags(m, BN_FLG_CONSTTIME);

            let observe = |width: LadderWidth| {
                ladder_probe::reset();
                let r = BN_new();
                assert_eq!(
                    bn_mod_exp_mont_impl(r, a, e, m, core::ptr::null_mut(), width, None, false),
                    1
                );
                BN_free(r);
                (ladder_probe::ladder_bits(), ladder_probe::vartime_bits())
            };

            assert_eq!(
                observe(LadderWidth::Modulus),
                (vec![2048], vec![]),
                "the C entry points keep the modulus width regardless of exponent length"
            );
            assert_eq!(
                observe(LadderWidth::Policy {
                    policy_limbs: 4,
                    stored_exponent_limbs: 2,
                }),
                (vec![256], vec![]),
                "an in-policy DH key runs the declared policy width"
            );
            assert_eq!(
                observe(LadderWidth::Policy {
                    policy_limbs: 4,
                    stored_exponent_limbs: 38,
                }),
                (vec![2432], vec![]),
                "an out-of-policy key keeps the ingestion-bound width"
            );
            assert_eq!(
                observe(LadderWidth::PublicExponent),
                (vec![64], vec![]),
                "a public one-limb exponent runs one limb, not the modulus"
            );

            BN_free(a);
            BN_free(e);
            BN_free(m);
        }
    }

    /// PFP-56: without a `BN_FLG_CONSTTIME` operand, `BN_mod_exp_mont` routes the
    /// exponent through the Montgomery ladder at the exponent's own whole-limb
    /// width. The schedule is `64 * pd.len()` bits, not the modulus' width, and no
    /// variable-time core is entered, so a short public exponent performs no
    /// per-bit wide division.
    #[test]
    fn an_unflagged_public_exponent_runs_the_exponent_width_ladder() {
        use crate::bn::arith::ladder_probe;

        let mut m_limbs = vec![0u64; 32];
        m_limbs[0] = 1;
        m_limbs[31] = 1u64 << 63;
        // SAFETY: every object is this test's own and live.
        unsafe {
            let m = new_owned(m_limbs, 0);
            let a = word(2);
            let e = word(65537);
            let r = BN_new();
            ladder_probe::reset();
            assert_eq!(
                BN_mod_exp_mont(r, a, e, m, core::ptr::null_mut(), core::ptr::null_mut()),
                1
            );
            assert_eq!(
                ladder_probe::ladder_bits(),
                vec![64],
                "a one-limb exponent is a 64-bit fixed schedule"
            );
            assert_eq!(
                ladder_probe::vartime_bits(),
                Vec::<usize>::new(),
                "the unflagged path is Montgomery, not the division core"
            );
            BN_free(r);
            BN_free(a);
            BN_free(e);
            BN_free(m);
        }
    }

    /// The public/unspecified-exponent dispatch and the `BN_FLG_CONSTTIME`
    /// dispatch must answer the same value for every exponent shape the entry
    /// admits. The public arm runs the Montgomery ladder at the exponent's
    /// whole-limb width; the constant-time arm keeps the modulus-width ladder.
    /// Exponents wider than the modulus' stored limb count are excluded here
    /// because the constant-time arm refuses them under its documented
    /// width-admission rule (a separate behaviour), not because the value
    /// differs. The variable-time `mod_exp_core` is the independent oracle.
    #[test]
    fn the_unflagged_dispatch_matches_the_consttime_ladder_over_exponent_shapes() {
        const NULL: *mut BnCtx = core::ptr::null_mut();
        // Exponents whose stored limb count is one.
        let one_limb: Vec<Vec<Limb>> = vec![
            vec![],
            vec![1],
            vec![3],
            vec![65537],
            // The top bit of the only limb is clear.
            vec![0x7fff_ffff_ffff_ffff],
        ];
        // Exponents spanning several limbs, plus a stored zero top limb.
        let multi_limb: Vec<Vec<Limb>> = vec![
            vec![0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210],
            vec![0xffff_ffff_ffff_fffe, 0xffff_ffff_ffff_ffff],
            vec![5, 0],
        ];
        // (odd modulus, exponents that fit its stored width).
        let matrices: Vec<(Vec<Limb>, Vec<Vec<Limb>>)> = vec![
            (vec![0xffff_ffff_ffff_fffd], one_limb.clone()),
            (
                vec![0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3211],
                one_limb.iter().chain(multi_limb.iter()).cloned().collect(),
            ),
            (
                vec![0xffff_ffff_ffff_ffff; 4],
                one_limb.iter().chain(multi_limb.iter()).cloned().collect(),
            ),
            // `x mod 1` is the degenerate odd modulus.
            (vec![1], one_limb.clone()),
        ];

        let mut cases = 0usize;
        for (m_limbs, exps) in &matrices {
            let width = m_limbs.len();
            let bases: Vec<Vec<Limb>> = vec![vec![0], vec![1], vec![2], vec![u64::MAX; width]];
            // SAFETY: every object is created, used and released inside this test.
            unsafe {
                let m_public = new_owned(m_limbs.clone(), 0);
                let m_consttime = new_owned(m_limbs.clone(), 0);
                BN_set_flags(m_consttime, BN_FLG_CONSTTIME);
                for e_limbs in exps {
                    for a_limbs in &bases {
                        let Some(expected) = mod_exp_core(a_limbs, e_limbs, m_limbs) else {
                            unreachable!("the oracle answers every odd modulus")
                        };
                        let a_public = new_owned(a_limbs.clone(), 0);
                        let a_consttime = new_owned(a_limbs.clone(), 0);
                        let Some(e_public) =
                            try_new_owned_fixed_top(e_limbs.clone(), 0, e_limbs.len())
                        else {
                            unreachable!("the test's exponent allocation")
                        };
                        let Some(e_consttime) =
                            try_new_owned_fixed_top(e_limbs.clone(), 0, e_limbs.len())
                        else {
                            unreachable!("the test's exponent allocation")
                        };
                        let public = BN_new();
                        let consttime = BN_new();
                        let ok_public = BN_mod_exp_mont(
                            public,
                            a_public,
                            e_public,
                            m_public,
                            NULL,
                            core::ptr::null_mut(),
                        );
                        ERR_clear_error();
                        let ok_consttime = BN_mod_exp_mont(
                            consttime,
                            a_consttime,
                            e_consttime,
                            m_consttime,
                            NULL,
                            core::ptr::null_mut(),
                        );
                        ERR_clear_error();
                        assert_eq!(
                            ok_public, ok_consttime,
                            "success m={m_limbs:?} e={e_limbs:?} a={a_limbs:?}"
                        );
                        assert_eq!(
                            ok_public, 1,
                            "the odd modulus must be admitted m={m_limbs:?} e={e_limbs:?}"
                        );
                        assert_eq!(
                            BN_ucmp(public, consttime),
                            0,
                            "public vs consttime m={m_limbs:?} e={e_limbs:?} a={a_limbs:?}"
                        );
                        let oracle = new_owned(expected, 0);
                        assert_eq!(
                            BN_ucmp(public, oracle),
                            0,
                            "public vs oracle m={m_limbs:?} e={e_limbs:?} a={a_limbs:?}"
                        );
                        cases += 1;
                        for p in [
                            public,
                            consttime,
                            oracle,
                            a_public,
                            a_consttime,
                            e_public,
                            e_consttime,
                        ] {
                            BN_free(p);
                        }
                    }
                }
                BN_free(m_public);
                BN_free(m_consttime);
            }
        }
        assert!(
            cases >= 100,
            "the exponent/modulus population must be exercised, got {cases}"
        );
    }

    /// An even modulus has no Montgomery form, and `BN_mod_exp_mont` refuses it
    /// before either dispatch. The public and constant-time shapes must therefore
    /// fail identically, at the same error coordinate, rather than one silently
    /// taking a different core.
    #[test]
    fn an_even_modulus_is_refused_identically_by_both_dispatches() {
        const NULL: *mut BnCtx = core::ptr::null_mut();
        for m_limbs in [
            vec![0xffff_ffff_ffff_fffeu64],
            vec![0, 2],
            vec![0xffff_ffff_ffff_fffe; 4],
        ] {
            // SAFETY: every object is created, used and released inside this test.
            unsafe {
                let m_public = new_owned(m_limbs.clone(), 0);
                let m_consttime = new_owned(m_limbs.clone(), 0);
                BN_set_flags(m_consttime, BN_FLG_CONSTTIME);
                let a_public = new_owned(vec![3], 0);
                let a_consttime = new_owned(vec![3], 0);
                let e_public = new_owned(vec![65537], 0);
                let e_consttime = new_owned(vec![65537], 0);
                let public = BN_new();
                let consttime = BN_new();

                ERR_clear_error();
                let ok_public = BN_mod_exp_mont(
                    public,
                    a_public,
                    e_public,
                    m_public,
                    NULL,
                    core::ptr::null_mut(),
                );
                let err_public = ERR_peek_error();
                ERR_clear_error();
                let ok_consttime = BN_mod_exp_mont(
                    consttime,
                    a_consttime,
                    e_consttime,
                    m_consttime,
                    NULL,
                    core::ptr::null_mut(),
                );
                let err_consttime = ERR_peek_error();
                ERR_clear_error();

                assert_eq!(ok_public, 0, "an even modulus is refused: m={m_limbs:?}");
                assert_eq!(ok_consttime, 0, "an even modulus is refused: m={m_limbs:?}");
                assert_eq!(
                    err_public, err_consttime,
                    "the same refusal coordinate: m={m_limbs:?}"
                );
                assert_ne!(err_public, 0, "the refusal leaves an error: m={m_limbs:?}");

                for p in [
                    public,
                    consttime,
                    a_public,
                    a_consttime,
                    e_public,
                    e_consttime,
                    m_public,
                    m_consttime,
                ] {
                    BN_free(p);
                }
            }
        }
    }
}

// ----------------------------------------------------------------------
// ETP-4: bounded verification of the fixed-width REDC kernels.
//
// This module is compiled only under `cfg(test)`. It exercises the two
// production REDC implementations directly:
//
//   * `mont_mul_fallible` (schoolbook product + REDC; the kernel behind
//     `BN_to_montgomery`, `BN_mod_mul_montgomery`, `BN_MONT_CTX_set` and the
//     constant-time ladder), whose contract is `a, b < m`;
//   * `mont_reduce` (the general reduction behind `BN_from_montgomery` and the
//     wide-operand branches), whose contract is `r < m * R`.
//
// The oracle is an independent path through `limbs::{mul, rem}` — the
// variable-time bignum reference — never REDC itself. Correctness is checked
// as the defining congruence `out * R == input (mod m)` plus the canonical
// bound `out < m`. That is exactly the property REDC must establish; it does
// not assume a particular quotient or intermediate.
//
// Exhaustive domain: every one-limb modulus in `ETP4_EXHAUSTIVE_MODULI` with
// every ordered pair of residues, i.e. the *whole* residue range for those
// moduli. Sampled domain: the boundary moduli at one and two limbs, with the
// declared populations enumerated in the methods below.
// ----------------------------------------------------------------------

#[cfg(test)]
mod etp4_verification {
    use super::*;
    use crate::bn::arith::mont_mul_fallible;
    use crate::bn::limbs;

    /// Deterministic pseudo-random limb source for the sampled populations.
    fn xorshift(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    fn seed_from(limbs: &[Limb]) -> u64 {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for &l in limbs {
            state ^= l;
            state = state.wrapping_mul(0x100_0000_01b3);
        }
        state | 1
    }

    /// A little-endian limb vector padded to `n` limbs.
    fn pad(value: &[Limb], n: usize) -> Vec<Limb> {
        let mut out = vec![0u64; n];
        let take = value.len().min(n);
        out[..take].copy_from_slice(&value[..take]);
        out
    }

    /// `v * R` with `R = B^n`, as a limb vector.
    fn times_r(v: &[Limb], n: usize) -> Vec<Limb> {
        let mut out = vec![0u64; n];
        out.extend_from_slice(v);
        out
    }

    /// The canonical bound plus the defining congruence, for one REDC output.
    fn assert_reduced(out: &[Limb], m: &[Limb], input: &[Limb], context: &str) {
        assert_eq!(
            limbs::cmp(out, m),
            core::cmp::Ordering::Less,
            "{context}: output is not canonical (out={out:?} m={m:?})"
        );
        let lhs = limbs::rem(&times_r(out, m.len()), m);
        let rhs = limbs::rem(input, m);
        assert_eq!(
            limbs::cmp(&lhs, &rhs),
            core::cmp::Ordering::Equal,
            "{context}: out * R != input (mod m); out={out:?} input={input:?} m={m:?}"
        );
    }

    /// One-limb moduli whose *whole* residue square is enumerated.
    const ETP4_EXHAUSTIVE_MODULI: [u64; 16] = [
        3, 5, 7, 9, 11, 13, 15, 17, 31, 33, 63, 65, 127, 129, 255, 257,
    ];

    /// One-limb boundary moduli: top bit set, top bit clear, near-maximum and
    /// mixed patterns, all odd.
    const ETP4_ONE_LIMB_BOUNDARY: [u64; 7] = [
        0x7fff_ffff_ffff_ffff,
        0x8000_0000_0000_0001,
        0x8000_0000_0000_0003,
        0xffff_0000_0000_0001,
        0xffff_ffff_ffff_fffd,
        0x1234_5678_9abc_def1,
        0xffff_ffff_ffff_ffff,
    ];

    /// Two-limb boundary moduli: padded one-limb, limb boundary, top bit clear,
    /// top bit set, near-maximum, mixed and all-ones. All odd.
    fn etp4_two_limb_moduli() -> Vec<Vec<Limb>> {
        // Every modulus is normalised (non-zero top limb), odd and greater than
        // one, which is the representation invariant the bignum reference and the
        // Montgomery domain both require.
        vec![
            vec![1, 1],
            vec![0xffff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff],
            vec![0x8000_0000_0000_0001, 0x8000_0000_0000_0000],
            vec![0xffff_ffff_ffff_fffd, 0xffff_ffff_ffff_ffff],
            vec![0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3211],
            vec![0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
        ]
    }

    /// A one-limb operand population: the declared boundary values followed by
    /// a deterministic pseudo-random sweep reduced into `[0, m)`.
    fn one_limb_population(m: u64) -> Vec<u64> {
        let mut values = vec![0, 1, 2, m - 1, m - 2, m >> 1];
        let mut state = seed_from(&[m]);
        for _ in 0..26 {
            values.push(xorshift(&mut state) % m);
        }
        values
    }

    /// Exhaustive one-limb Montgomery multiplication: every ordered pair of
    /// residues for every modulus in `ETP4_EXHAUSTIVE_MODULI`.
    #[test]
    fn etp4_mont_mul_one_limb_exhaustive() {
        let mut cases = 0usize;
        for &m in &ETP4_EXHAUSTIVE_MODULI {
            assert!(m > 1 && m & 1 == 1, "admission: m must be odd and > 1");
            let n0 = inverse_word(m);
            let modulus = [m];
            for a in 0..m {
                for b in 0..m {
                    let Some(out) = mont_mul_fallible(&[a], &[b], &modulus, n0) else {
                        unreachable!("a one-limb allocation succeeds")
                    };
                    assert_eq!(out.len(), 1, "one-limb result width");
                    assert_reduced(
                        &out,
                        &modulus,
                        &limbs::mul(&[a], &[b]),
                        "mont_mul exhaustive",
                    );
                    // The same congruence over u128, independent of `limbs`.
                    let lhs = ((out[0] as u128) << 64) % (m as u128);
                    let rhs = ((a as u128) * (b as u128)) % (m as u128);
                    assert_eq!(lhs, rhs, "mont_mul exhaustive u128 congruence");
                    cases += 1;
                }
            }
        }
        std::eprintln!("ETP4 mont_mul one-limb exhaustive: cases={cases}");
        assert_eq!(cases, 175_056, "the declared exhaustive domain changed");
    }

    /// Sampled one-limb Montgomery multiplication over the boundary moduli.
    #[test]
    fn etp4_mont_mul_one_limb_boundary() {
        let mut cases = 0usize;
        for &m in &ETP4_ONE_LIMB_BOUNDARY {
            assert!(m & 1 == 1);
            let n0 = inverse_word(m);
            let modulus = [m];
            let values = one_limb_population(m);
            assert_eq!(values.len(), 32);
            for &a in &values {
                for &b in &values {
                    let Some(out) = mont_mul_fallible(&[a], &[b], &modulus, n0) else {
                        unreachable!("a one-limb allocation succeeds")
                    };
                    assert_reduced(&out, &modulus, &limbs::mul(&[a], &[b]), "mont_mul boundary");
                    let lhs = ((out[0] as u128) << 64) % (m as u128);
                    let rhs = ((a as u128) * (b as u128)) % (m as u128);
                    assert_eq!(lhs, rhs);
                    cases += 1;
                }
            }
        }
        std::eprintln!("ETP4 mont_mul one-limb boundary: cases={cases}");
        assert_eq!(cases, 7 * 32 * 32);
    }

    /// One-limb `mont_reduce` population, including non-canonical inputs `m`
    /// and `m + 1`, the top of the admitted range (`m * R - 1`), and operands
    /// spanning the final conditional subtraction.
    fn one_limb_reduce_population(m: u64) -> Vec<Vec<Limb>> {
        let r_minus_1 = u64::MAX;
        let m_times_r_minus_1 = (m as u128) * (1u128 << 64) - 1;
        // `m + 1` is one limb unless the modulus is the largest one-limb value,
        // in which case it is `R` and needs a second limb.
        let m_plus_1 = if m == u64::MAX {
            vec![0, 1]
        } else {
            vec![m + 1]
        };
        let mut values: Vec<Vec<Limb>> = vec![
            vec![0],
            vec![1],
            vec![2],
            vec![m - 1],
            vec![m],
            m_plus_1,
            vec![r_minus_1, 0],
            vec![0, 1],
            vec![1, 1],
            vec![m - 1, 1],
            vec![m_times_r_minus_1 as u64, (m_times_r_minus_1 >> 64) as u64],
        ];
        let mut state = seed_from(&[m, 0x5eed]);
        let highs = [0u64, 1, 2, m - 2, m - 1];
        for &high in &highs {
            let low = xorshift(&mut state);
            values.push(vec![low, high]);
        }
        for _ in 0..15 {
            let low = xorshift(&mut state);
            let high = xorshift(&mut state) % m;
            values.push(vec![low, high]);
        }
        values
    }

    /// Sampled one-limb general reduction over the full admitted input range.
    #[test]
    fn etp4_mont_reduce_one_limb() {
        let mut cases = 0usize;
        let moduli: Vec<u64> = ETP4_EXHAUSTIVE_MODULI
            .iter()
            .chain(ETP4_ONE_LIMB_BOUNDARY.iter())
            .copied()
            .collect();
        for &m in &moduli {
            let n0 = inverse_word(m);
            let modulus = [m];
            for input in one_limb_reduce_population(m) {
                // The declared precondition is `input < m * R`.
                let value = (input.first().copied().unwrap_or(0) as u128)
                    + ((input.get(1).copied().unwrap_or(0) as u128) << 64);
                assert!(value < (m as u128) * (1u128 << 64));
                let Some(out) = mont_reduce(&input, &modulus, n0) else {
                    unreachable!("a one-limb allocation succeeds")
                };
                assert_reduced(&out, &modulus, &input, "mont_reduce one-limb");
                cases += 1;
            }
        }
        std::eprintln!("ETP4 mont_reduce one-limb: cases={cases}");
        assert_eq!(cases, moduli.len() * 31);
    }

    /// Two-limb operand population, every value reduced into `[0, m)`.
    fn two_limb_population(m: &[Limb]) -> Vec<Vec<Limb>> {
        let mut values = vec![
            vec![0, 0],
            vec![1, 0],
            vec![2, 0],
            pad(&limbs::sub(m, &[1]), 2),
            pad(&limbs::sub(m, &[2]), 2),
            pad(&limbs::div_rem_small(m, 2).0, 2),
        ];
        let mut state = seed_from(m);
        for _ in 0..16 {
            let raw = vec![xorshift(&mut state), xorshift(&mut state)];
            let Some(reduced) = limbs::rem_fallible(&raw, m) else {
                unreachable!("a two-limb remainder succeeds")
            };
            values.push(pad(&reduced, 2));
        }
        values
    }

    /// Sampled two-limb Montgomery multiplication.
    #[test]
    fn etp4_mont_mul_two_limb() {
        let mut cases = 0usize;
        for modulus in etp4_two_limb_moduli() {
            assert_eq!(modulus.len(), 2);
            assert!(modulus[0] & 1 == 1, "admission: m must be odd");
            let n0 = inverse_word(modulus[0]);
            let values = two_limb_population(&modulus);
            assert_eq!(values.len(), 22);
            for a in &values {
                for b in &values {
                    assert_eq!(limbs::cmp(a, &modulus), core::cmp::Ordering::Less);
                    assert_eq!(limbs::cmp(b, &modulus), core::cmp::Ordering::Less);
                    let Some(out) = mont_mul_fallible(a, b, &modulus, n0) else {
                        unreachable!("a two-limb allocation succeeds")
                    };
                    let product = limbs::mul(a, b);
                    assert_reduced(&out, &modulus, &product, "mont_mul two-limb");
                    cases += 1;
                }
            }
        }
        std::eprintln!("ETP4 mont_mul two-limb: cases={cases}");
        assert_eq!(cases, 6 * 22 * 22);
    }

    /// Two-limb reduction population over the admitted range `r < m * R`.
    fn two_limb_reduce_population(m: &[Limb]) -> Vec<Vec<Limb>> {
        let m_minus_1 = limbs::sub(m, &[1]);
        let mut values: Vec<Vec<Limb>> = vec![
            vec![0, 0, 0, 0],
            vec![1, 0, 0, 0],
            vec![2, 0, 0, 0],
            pad(&m_minus_1, 4),
            pad(m, 4),
            vec![u64::MAX, u64::MAX, 0, 0],
            vec![0, 0, 1, 0],
            vec![1, 0, 1, 0],
        ];
        // `m * R - 1`
        let mut top = vec![u64::MAX, u64::MAX];
        top.extend_from_slice(&m_minus_1);
        values.push(top);
        let mut state = seed_from(&[m[0], m[1], 0xbeef]);
        for _ in 0..20 {
            let raw_high = vec![xorshift(&mut state), xorshift(&mut state)];
            let Some(high) = limbs::rem_fallible(&raw_high, m) else {
                unreachable!("a two-limb remainder succeeds")
            };
            let mut r = vec![xorshift(&mut state), xorshift(&mut state)];
            r.extend_from_slice(&pad(&high, 2));
            values.push(r);
        }
        values
    }

    /// Sampled two-limb general reduction.
    #[test]
    fn etp4_mont_reduce_two_limb() {
        let mut cases = 0usize;
        for modulus in etp4_two_limb_moduli() {
            let n0 = inverse_word(modulus[0]);
            for input in two_limb_reduce_population(&modulus) {
                assert_eq!(input.len(), 4);
                let Some(out) = mont_reduce(&input, &modulus, n0) else {
                    unreachable!("a two-limb allocation succeeds")
                };
                assert_reduced(&out, &modulus, &input, "mont_reduce two-limb");
                cases += 1;
            }
        }
        std::eprintln!("ETP4 mont_reduce two-limb: cases={cases}");
        assert_eq!(cases, 6 * 29);
    }
}
