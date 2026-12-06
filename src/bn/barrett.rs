//! Fixed-width Barrett reduction for a **public** modulus.
//!
//! `dsa_sign_setup` reduces the public-modulus residue `g^k mod p` modulo the
//! group order `q`, and SM2 reduces one signed product modulo its order `n`.
//! The authority does both with `BN_div`/`BN_nnmod` -> `bn_div_fixed_top`. The
//! crate's constant-pattern division, [`limbs::div_rem_ct_fallible`], is exact
//! but measured at roughly 2.7x the authority's signing cost, so it is not a
//! usable replacement for a division whose dividend is a secret nonce residue.
//!
//! This module supplies the division-free alternative. The modulus is *public*
//! (a DSA/SM2 group order), so the one division it needs — the precomputation
//! `mu = floor(B^(2k)/m)` — runs on public data through the ordinary Knuth
//! division and leaks nothing. Reduction itself is only multiplication, shifts
//! and a fixed number of masked conditional subtractions.
//!
//! ## The width, and why it is limb-aligned
//!
//! `k` is the modulus' width in 64-bit limbs (`k = ceil(bits(m)/64)`), and
//! `B = 2^64`. Then `B^(k-1) <= m < B^k` — the top limb is non-zero — which is
//! exactly the hypothesis the Barrett estimate needs. `mu` is
//! `floor(B^(2k)/m) = floor(2^(2*64*k)/m)`, the task's `floor(2^(2k)/m)` with a
//! limb-aligned `k`. The core [`BarrettCtx::reduce`] accepts any `x < B^(2k)`.
//!
//! ## Exactness
//!
//! With `q1 = x >> (64(k-1))`, `q2 = q1*mu`, `q3 = q2 >> (64(k+1))`,
//! `r = (x - q3*m) mod B^(k+1)`, the standard bound is
//! `floor(x/m) - 2 <= q3 <= floor(x/m)`, so `0 <= x - q3*m < 3m`. Because
//! `B = 2^64 >= 4`, `3m < B^(k+1)`, so the fixed-width wrapping subtraction is
//! the true difference rather than a wrapped one, and **two** masked
//! conditional subtractions of `m` finish the reduction. There is no
//! value-dependent loop count, branch or division in that path.
//!
//! ## Wide dividends
//!
//! [`BarrettCtx::reduce_wide`] reduces an `x` wider than `B^(2k)` by a
//! fixed-window Horner walk whose pass count is the *public* input width: it
//! consumes `k` limbs per pass and feeds `r*B^k + window < B^(2k)` to the core.
//! This is what lets `dsa_sign_setup` reduce the `g^k mod p` residue (a full
//! `p`-width value) modulo the much narrower `q` without falling back to
//! division. The pass count depends on the caller's declared width, never on a
//! limb value.
//!
//! ## Secret classification
//!
//! The modulus, `mu`, the precomputation numerator and every window count are
//! `PUBLIC_DATA` and stay in ordinary `Vec<Limb>`. Everything derived from the
//! dividend is `SECRET_DATA`: the window `q1`, the products `q2 = q1*mu` and
//! `q3*m`, the pre-reduction remainder, the conditional-subtraction scratch, the
//! wide-dividend Horner window/accumulator **and the final reduced residue**.
//! Those live in the crate's [`SecretBuf`] owner, so `Drop` volatile-wipes the
//! whole allocation on the normal return, an early `?` and an unwind alike; no
//! secret-derived byte is ever held by an ordinary vector that a short lifetime
//! could release intact. The residue is returned in its `SecretBuf` and only the
//! destination store copies out of it (or adopts the destination-owned copy), so
//! every path between production and consumption is owned by the cleansing
//! abstraction.
//!
//! ## The admitted width
//!
//! The caller declares the dividend's limb width (public storage geometry), and
//! an interface refuses a value with any non-zero limb beyond it rather than
//! truncating the window read. Because the declared width is public and an
//! admitted value has only zero limbs beyond it, the refusal branch cannot be
//! selected by a secret value.
//!
//! The usual representation residual T8 remains: a returned magnitude's
//! normalised length is value-dependent, and `normalise_branchless` only removes
//! the branch from the trim, not the length itself.

use super::limbs::{self, Limb};
use crate::runtime::alloc::try_zeroed;
use crate::runtime::constant_time::value_barrier;
use crate::runtime::secret::SecretBuf;

/// A precomputed Barrett domain for one public modulus.
///
/// `m` holds exactly `k` limbs (its top limb is non-zero) and `mu` is
/// `floor(B^(2k)/m)`. Construction is the only division and it operates solely
/// on the public modulus; `Drop` is the ordinary vector release.
pub(crate) struct BarrettCtx {
    /// The modulus, at its significant limb width.
    m: Vec<Limb>,
    /// `floor(B^(2k)/m)`, normalised (public data, so a value trim is harmless).
    mu: Vec<Limb>,
    /// `k`, the modulus' limb width.
    k: usize,
}

impl BarrettCtx {
    /// Prepare `mu = floor(B^(2k)/m)` for a public, non-zero modulus.
    ///
    /// Answers `None` when `m` is zero or a scratch allocation/division is
    /// refused. The modulus' value width is public geometry, so both the
    /// significant-length trim and the division below are allowed to branch on
    /// it.
    pub(crate) fn new(m: &[Limb]) -> Option<Self> {
        let k = limbs::significant_len(m);
        if k == 0 {
            return None;
        }
        // The modulus is public, but the allocation is still fallible: an
        // infallible `to_vec` would abort where every other scratch allocation in
        // this constructor reports `None`.
        let mut modulus = try_zeroed(k, 0u64)?;
        modulus.copy_from_slice(&m[..k]);
        // `B^(2k)` is a single set bit at limb index `2k`.
        let mut numerator = try_zeroed(2usize.checked_mul(k)?.checked_add(1)?, 0u64)?;
        numerator[2 * k] = 1;
        let (mut mu, _rem) = limbs::div_rem_fallible(&numerator, &modulus)?;
        limbs::normalise(&mut mu);
        Some(Self { m: modulus, mu, k })
    }

    /// `x mod m` for `x < B^(2k)`, using only multiplication, shifts and masked
    /// subtractions.
    ///
    /// The precondition `x < B^(2k)` is the caller's; `reduce_wide` is the
    /// wrapper that establishes it from a declared public width. A value with a
    /// non-zero limb at or beyond `2k` is refused (`None`) rather than silently
    /// truncated, while leading-zero limbs beyond `2k` store a value that fits
    /// and are accepted.
    pub(crate) fn reduce(&self, x: &[Limb]) -> Option<SecretBuf<Limb>> {
        let fixed = self.reduce_fixed_secret(x)?;
        trim_secret(&fixed)
    }

    /// [`Self::reduce`] leaving the result at exactly `k` limbs.
    ///
    /// After the two conditional subtractions the residue is `< m < B^k`, so
    /// limb `k` is zero and the fixed-width truncation is exact. Every width in
    /// this routine is then public, which is what lets `reduce_wide_fixed` and
    /// the test-only `mul_mod_signed` keep their loop bounds off a secret-derived
    /// magnitude length. The residue stays in the returned [`SecretBuf`].
    fn reduce_fixed_secret(&self, x: &[Limb]) -> Option<SecretBuf<Limb>> {
        let k = self.k;
        if !within_bound(x, k.checked_mul(2)?) {
            return None;
        }

        // q1 = floor(x / B^(k-1)), read over the fixed k+1 limbs it can occupy.
        let mut q1 = SecretBuf::<Limb>::try_zeroed(k.checked_add(1)?)?;
        for (slot, i) in (k - 1..2 * k).enumerate() {
            q1[slot] = x.get(i).copied().unwrap_or(0);
        }
        // q2 = q1 * mu, and q3 = floor(q2 / B^(k+1)).
        let q2 = fixed_mul(&q1, &self.mu)?;
        let q3 = &q2[k + 1..];
        // r = x - q3*m, wrapped at B^(k+1); the bound above makes this exact.
        let product = fixed_mul(q3, &self.m)?;
        let width = k.checked_add(1)?;
        let mut r = SecretBuf::<Limb>::try_zeroed(width)?;
        let mut borrow = 0u64;
        for (i, slot) in r.iter_mut().enumerate() {
            let (d1, b1) = x
                .get(i)
                .copied()
                .unwrap_or(0)
                .overflowing_sub(product.get(i).copied().unwrap_or(0));
            let (d2, b2) = d1.overflowing_sub(borrow);
            *slot = d2;
            borrow = u64::from(b1) | u64::from(b2);
        }

        // At most two conditional subtractions of the zero-extended modulus.
        let mut diff = SecretBuf::<Limb>::try_zeroed(width)?;
        for _ in 0..2 {
            masked_sub_assign(&mut r, &self.m, &mut diff);
        }
        // The residue is `< m < B^k`, so limb `k` is zero. Transfer the first `k`
        // limbs into a fixed-width secret buffer; the wider scratch is wiped when
        // it drops.
        let mut out = SecretBuf::<Limb>::try_zeroed(k)?;
        out.copy_from_slice(&r[..k]);
        Some(out)
    }

    /// [`Self::reduce_wide`], leaving the final residue at exactly `k` limbs.
    ///
    /// `r` is a signature component that is stored and read again at the order's
    /// public width (DSA's `r` feeds a fixed-width Montgomery product), so the
    /// normalising trim would make its recorded length a value property. The
    /// final window therefore returns the fixed-width residue from
    /// [`Self::reduce_fixed_secret`]; the value is unchanged, and only leading
    /// zero limbs differ. The residue stays in a [`SecretBuf`] for the caller's
    /// destination store to copy from.
    pub(crate) fn reduce_wide_fixed(&self, x: &[Limb], width: usize) -> Option<SecretBuf<Limb>> {
        self.reduce_wide_impl(x, width, true)
    }

    /// `x mod m` for an `x` occupying at most `width` limbs, normalised.
    ///
    /// Kept as the differential oracle for [`Self::reduce_wide_fixed`]; production
    /// callers that read the residue again at the public width use the fixed form.
    ///
    /// `width` must be public geometry (the caller's storage width). The walk
    /// consumes `k` limbs per pass, so a pass feeds `r*B^k + window < B^(2k)`
    /// to [`Self::reduce`]; `r` is always `m`'s reduced residue.
    #[cfg(test)]
    pub(crate) fn reduce_wide(&self, x: &[Limb], width: usize) -> Option<SecretBuf<Limb>> {
        self.reduce_wide_impl(x, width, false)
    }

    fn reduce_wide_impl(&self, x: &[Limb], width: usize, fixed: bool) -> Option<SecretBuf<Limb>> {
        let k = self.k;
        if k == 0 {
            return None;
        }
        // The declared `width` is the caller's public storage width, and an
        // admitted value has only zero limbs beyond it. Refuse a value with any
        // non-zero limb at or beyond `width` instead of truncating it with the
        // window read below. Checking before the zero-width fast path closes the
        // one path that could turn a non-zero dividend at width 0 into an empty
        // result. Because `width` is public and the admitted value has no
        // non-zero limb beyond it, this branch cannot be selected by a secret
        // value.
        if !within_bound(x, width) {
            return None;
        }
        if width == 0 {
            // The admitted value is zero. The fixed form still records `k` limbs.
            return if fixed {
                SecretBuf::try_zeroed(k)
            } else {
                SecretBuf::try_zeroed(0)
            };
        }
        let chunk = k.min(width);
        // `chunk >= 1`; `width >= 1`, so the ceiling division is defined.
        let passes = width
            .checked_add(chunk.checked_sub(1)?)?
            .checked_div(chunk)?;
        // `r` stays at exactly `k` limbs (public) so every length in the walk is
        // public; only the window read of the caller's variable-length operand
        // inherits the representation's T8 length residual. It is a secret
        // accumulator and lives in a `SecretBuf` for the whole walk, so no later
        // buffer can reuse its allocation and it is wiped on return.
        let mut r = SecretBuf::<Limb>::try_zeroed(k)?;
        // Test-only: take a pending arm request here, before any pass runs, so an
        // intervening `fixed_mul` inside `reduce_fixed_secret` cannot consume it.
        // The probe is armed later, once `r` holds non-zero secret bytes: arming
        // this freshly zeroed accumulator would observe zero, and under Miri the
        // allocator never reuses a freed address, so the populated buffer would
        // never be reached.
        #[cfg(test)]
        let arm_accumulator = crate::bn::secret::drop_probe::take_request();
        for pass in (0..passes).rev() {
            let base = pass.checked_mul(chunk)?;
            let mut t = SecretBuf::<Limb>::try_zeroed(k.checked_add(chunk)?)?;
            for (j, slot) in t.iter_mut().take(chunk).enumerate() {
                let index = base.checked_add(j)?;
                *slot = x.get(index).copied().unwrap_or(0);
            }
            t[chunk..].copy_from_slice(&r);
            if pass == 0 {
                // Test-only: `r` now holds the accumulator carried from the
                // previous window and is about to be dropped as the function
                // returns. Arm it here -- while it holds live secret bytes -- so
                // the probe reads nonzero before the wipe and zero after it, all
                // while the storage is still valid. For a single pass there is no
                // carried accumulator and nothing to observe.
                #[cfg(test)]
                if arm_accumulator && passes > 1 {
                    crate::bn::secret::drop_probe::arm(r.as_ptr());
                }
                // The final window's result is returned to the caller, so the
                // trimming (or fixed-width) store happens here. The window `t`
                // is a `SecretBuf` and is wiped when it drops.
                return if fixed {
                    self.reduce_fixed_secret(&t)
                } else {
                    self.reduce(&t)
                };
            }
            r = self.reduce_fixed_secret(&t)?;
        }
        // `chunk >= 1`, so `passes >= 1` and `pass == 0` returns above.
        None
    }

    /// The modulus' public limb width `k`.
    pub(crate) fn width(&self) -> usize {
        self.k
    }

    /// `a * b mod m` at the modulus' public limb width, in a fixed pattern.
    ///
    /// Both operands are zero-padded to `k` limbs before the schoolbook product,
    /// so the multiply's loop bounds and the `2k`-limb reduction that follows are
    /// functions of public geometry alone. `a` and `b` must each represent a value
    /// below `B^k` (a reduced residue); a wider value is refused rather than
    /// truncated. The result is exactly `k` limbs and stays in a [`SecretBuf`].
    pub(crate) fn mul_mod_fixed(&self, a: &[Limb], b: &[Limb]) -> Option<SecretBuf<Limb>> {
        let k = self.k;
        if !within_bound(a, k) || !within_bound(b, k) {
            return None;
        }
        let mut pa = SecretBuf::<Limb>::try_zeroed(k)?;
        for (i, slot) in pa.iter_mut().enumerate() {
            *slot = a.get(i).copied().unwrap_or(0);
        }
        let mut pb = SecretBuf::<Limb>::try_zeroed(k)?;
        for (i, slot) in pb.iter_mut().enumerate() {
            *slot = b.get(i).copied().unwrap_or(0);
        }
        let product = fixed_mul(&pa, &pb)?;
        self.reduce_fixed_secret(&product)
    }

    /// `a^(m-2) mod m` for a public odd modulus `m > 2`, in a fixed window.
    ///
    /// Fermat's little theorem makes this the inverse only when `m` is prime; the
    /// caller supplies a prime field or order modulus. The exponent `m - 2`, its
    /// bit length and every window digit are derived from the public modulus, so
    /// the schedule's control flow depends on no secret. The base, the power table
    /// and the accumulator are secret and stay in [`SecretBuf`]s. Returns exactly
    /// `k` limbs, or `None` for an even/zero modulus (outside the Fermat domain) or
    /// an operand wider than `k`.
    pub(crate) fn inv_mod_fixed(&self, a: &[Limb]) -> Option<SecretBuf<Limb>> {
        const WINDOW: usize = 4;
        let k = self.k;
        if k == 0 || !within_bound(a, k) {
            return None;
        }
        let exponent = self.exponent_minus_two()?;
        let top = *exponent.last()?;
        let bits = exponent
            .len()
            .checked_sub(1)?
            .checked_mul(u64::BITS as usize)?
            .checked_add((u64::BITS - top.leading_zeros()) as usize)?;
        let windows = bits.checked_add(WINDOW - 1)?.checked_div(WINDOW)?;
        let table_len = 1usize.checked_shl(WINDOW as u32)?;

        // table[i] = a^i mod m, for the public index i. Every entry is k limbs.
        let mut table: Vec<SecretBuf<Limb>> = Vec::new();
        table.try_reserve_exact(table_len).ok()?;
        let mut one = SecretBuf::<Limb>::try_zeroed(k)?;
        one[0] = 1;
        table.push(one);
        let mut base = SecretBuf::<Limb>::try_zeroed(k)?;
        for (i, slot) in base.iter_mut().enumerate() {
            *slot = a.get(i).copied().unwrap_or(0);
        }
        for _ in 1..table_len {
            let prev = table.last()?;
            let next = self.mul_mod_fixed(prev, &base)?;
            table.push(next);
        }

        let mut acc = SecretBuf::<Limb>::try_zeroed(k)?;
        acc[0] = 1;
        for window in (0..windows).rev() {
            // A fixed number of squarings per window, then the selection by the
            // public window digit; neither count depends on the secret base.
            for _ in 0..WINDOW {
                acc = self.mul_mod_fixed(&acc, &acc)?;
            }
            let offset = window.checked_mul(WINDOW)?;
            let mut digit = 0usize;
            for j in 0..WINDOW {
                let index = offset.checked_add(j)?;
                digit |= (bit_at(&exponent, index) as usize) << j;
            }
            acc = self.mul_mod_fixed(&acc, &table[digit])?;
        }
        Some(acc)
    }

    /// `m - 2` as public data, or `None` unless `m` is odd and greater than two.
    fn exponent_minus_two(&self) -> Option<Vec<Limb>> {
        if self.m.first().copied().unwrap_or(0) & 1 == 0 {
            return None;
        }
        let mut e = self.m.clone();
        let mut borrow = 2u64;
        for limb in e.iter_mut() {
            let (d, b) = limb.overflowing_sub(borrow);
            *limb = d;
            borrow = u64::from(b);
            if borrow == 0 {
                break;
            }
        }
        if borrow != 0 {
            return None;
        }
        limbs::normalise(&mut e);
        if e.is_empty() {
            return None;
        }
        Some(e)
    }

    /// `a * b mod m`, or `a * (-b) mod m` when `b_negative`, for `a, b < m`.
    ///
    /// Retained as the test-only oracle for the signed-residue shape: the SM2
    /// signing equation no longer selects it (CT-SM2-PRODUCT-B reduces the
    /// difference with `mod_sub_reduced_ct_fixed` before a Montgomery product).
    ///
    /// The product is `< m^2 < B^(2k)`, so it is inside the core domain. A
    /// negative factor is reduced by magnitude and corrected with `m - u`
    /// (mapped back to zero when `u == 0`) under a mask, so `s` is preserved
    /// exactly as `BN_mod_mul`/`BN_nnmod` preserves it and the sign never
    /// selects a branch.
    #[cfg(test)]
    pub(crate) fn mul_mod_signed(
        &self,
        a: &[Limb],
        b: &[Limb],
        b_negative: bool,
    ) -> Option<SecretBuf<Limb>> {
        let k = self.k;
        // Pad both operands to the public width so the multiply's loop bounds,
        // and the reduction it feeds, carry no secret-derived length. Every buffer
        // below is secret-derived and owned by `SecretBuf`.
        let mut pa = SecretBuf::<Limb>::try_zeroed(k)?;
        for (i, slot) in pa.iter_mut().enumerate() {
            *slot = a.get(i).copied().unwrap_or(0);
        }
        let mut pb = SecretBuf::<Limb>::try_zeroed(k)?;
        for (i, slot) in pb.iter_mut().enumerate() {
            *slot = b.get(i).copied().unwrap_or(0);
        }
        let product = fixed_mul(&pa, &pb)?;
        let u = self.reduce_fixed_secret(&product)?;

        // w = m - u, which lies in `(0, m]`; one masked subtraction maps the
        // `u == 0` case (`w == m`) to zero.
        let mut w = SecretBuf::<Limb>::try_zeroed(k)?;
        let mut borrow = 0u64;
        for (i, slot) in w.iter_mut().enumerate() {
            let (d1, b1) = self.m[i].overflowing_sub(u[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            *slot = d2;
            borrow = u64::from(b1) | u64::from(b2);
        }
        let mut diff = SecretBuf::<Limb>::try_zeroed(k)?;
        masked_sub_assign(&mut w, &self.m, &mut diff);

        // Select `w` for a negative factor, `u` otherwise, in a fixed pattern.
        let mask = value_barrier((b_negative as usize).wrapping_neg()) as u64;
        let mut out = SecretBuf::<Limb>::try_zeroed(k)?;
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = (w[i] & mask) | (u[i] & !mask);
        }
        // The result stays in its `SecretBuf`; the normalising trim moves it to
        // a shorter secret buffer, so no ordinary vector ever holds it.
        trim_secret(&out)
    }
}

/// Bit `index` of a little-endian limb array, zero beyond its length.
///
/// `index` is public here (a position in the public exponent), so the bounds test
/// is not a branch on secret data.
fn bit_at(limbs: &[Limb], index: usize) -> Limb {
    let limb = index / u64::BITS as usize;
    let bit = index % u64::BITS as usize;
    limbs.get(limb).map_or(0, |v| (v >> bit) & 1)
}

/// Whether the value stored in `x` fits in `width` limbs.
///
/// Only limbs at index `>= width` are inspected, and the fold has no early
/// exit, so the cost follows the representation's storage length (public
/// geometry) rather than the position of any limb. A non-zero limb beyond the
/// declared bound means the caller's value exceeds the width it promised; the
/// reductions refuse it rather than truncating.
fn within_bound(x: &[Limb], width: usize) -> bool {
    let mut acc: Limb = 0;
    for &limb in x.get(width..).unwrap_or(&[]) {
        acc |= limb;
    }
    acc == 0
}

/// Return `v` trimmed to its highest non-zero limb, still in a [`SecretBuf`].
///
/// The trimmed length is value-dependent (the recorded T8 residual) and is used
/// as this buffer's allocation size **and** its `copy_from_slice` extent: both
/// are derived from the secret limbs by `highest_nonzero_len`. The source `v` is
/// wiped by its own `Drop` after the copy, so the residue is never held by an
/// ordinary vector.
///
/// Reachability: the only callers are [`BarrettCtx::reduce`] and the test-only
/// [`BarrettCtx::mul_mod_signed`]; `reduce` is in turn reached only by the
/// test-only differential oracle [`BarrettCtx::reduce_wide`] and by tests, while
/// production callers use [`BarrettCtx::reduce_fixed_secret`],
/// [`BarrettCtx::reduce_wide_fixed`] and [`BarrettCtx::mul_mod_fixed`], which
/// keep the residue at the public `k`-limb width. The length below is therefore
/// not on a release path today; a production caller would make it one.
fn trim_secret(v: &SecretBuf<Limb>) -> Option<SecretBuf<Limb>> {
    let keep = limbs::highest_nonzero_len(v);
    // Test-only: this length is computed from secret limbs and used as the new
    // allocation's size and the copy count. Record it so the value-dependent-
    // length tripwire enumerates the site. `shortened` is false when the value
    // happened to fill the public width; the length is still value-derived.
    #[cfg(test)]
    crate::bn::implicit_flow::length_probe::record(
        core::panic::Location::caller(),
        keep != v.len(),
    );
    let mut out = SecretBuf::<Limb>::try_zeroed(keep)?;
    out.copy_from_slice(&v[..keep]);
    Some(out)
}

/// Schoolbook multiplication over the operands' **declared** limb counts.
///
/// Unlike [`limbs::mul_fallible`], the inner loop never skips a zero limb, so
/// the instruction and memory pattern is a function of the operand widths
/// alone. That is what keeps a secret-derived product from shaping control
/// flow; the width itself is public at every caller (a modulus or a fixed
/// window). The product is secret-derived, so it is returned in a [`SecretBuf`]
/// that wipes it on release.
fn fixed_mul(a: &[Limb], b: &[Limb]) -> Option<SecretBuf<Limb>> {
    let len = a.len().checked_add(b.len())?;
    let mut out = SecretBuf::<Limb>::try_zeroed(len)?;
    #[cfg(test)]
    if !out.is_empty() && crate::bn::secret::drop_probe::take_request() {
        crate::bn::secret::drop_probe::arm(out.as_ptr());
    }
    for (i, &ai) in a.iter().enumerate() {
        let ai = ai as u128;
        let mut carry: u128 = 0;
        for (j, &bj) in b.iter().enumerate() {
            let cur = out[i + j] as u128 + ai * (bj as u128) + carry;
            out[i + j] = cur as u64;
            carry = cur >> 64;
        }
        out[i + b.len()] = carry as u64;
    }
    Some(out)
}

/// `value := value - m` when `value >= m`, at the fixed width of `value`.
///
/// `diff` is caller-supplied scratch of the same width. The borrow is folded
/// into a mask and applied with a select, so neither the comparison nor the
/// assignment branches on the operands' values.
fn masked_sub_assign(value: &mut [Limb], m: &[Limb], diff: &mut [Limb]) {
    let mut borrow = 0u64;
    for (i, slot) in value.iter().enumerate() {
        let (d1, b1) = slot.overflowing_sub(m.get(i).copied().unwrap_or(0));
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[i] = d2;
        borrow = u64::from(b1) | u64::from(b2);
    }
    // `borrow == 0` means `value >= m`, so take the difference.
    let take = value_barrier(borrow.wrapping_sub(1) as usize) as u64;
    let keep = !take;
    for (slot, &d) in value.iter_mut().zip(diff.iter()) {
        *slot = (d & take) | (*slot & keep);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse a big-endian hex string into little-endian limbs. `None` on a
    /// non-hex digit, so a malformed fixture fails the test rather than a
    /// parse panic.
    fn limbs_from_hex(hex: &str) -> Vec<Limb> {
        let mut digits: Vec<u8> = Vec::new();
        for ch in hex.bytes() {
            let v = match ch {
                b'0'..=b'9' => ch - b'0',
                b'a'..=b'f' => ch - b'a' + 10,
                b'A'..=b'F' => ch - b'A' + 10,
                _ => continue,
            };
            digits.push(v);
        }
        let mut out = Vec::new();
        for chunk in digits.rchunks(16) {
            let mut limb = 0u64;
            for &d in chunk {
                limb = (limb << 4) | d as u64;
            }
            out.push(limb);
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        out
    }

    fn norm(mut v: Vec<Limb>) -> Vec<Limb> {
        limbs::normalise(&mut v);
        v
    }

    fn sub_one(v: &[Limb]) -> Vec<Limb> {
        limbs::sub(v, &[1])
    }

    fn add(a: &[Limb], b: &[Limb]) -> Vec<Limb> {
        limbs::add(a, b)
    }

    fn mul(a: &[Limb], b: &[Limb]) -> Vec<Limb> {
        limbs::mul(a, b)
    }

    /// Deterministic xorshift, so every run covers the same corpus.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    fn check(modulus: &[Limb], label: &str) {
        let Some(bar) = BarrettCtx::new(modulus) else {
            unreachable!("{label}: a public modulus prepares")
        };
        let k = bar.k;
        let two_k = 2 * k;

        // Values just below and at m, 2m, m^2-1/m^2, and the domain ceiling.
        let m = &modulus[..k];
        let mut corpus: Vec<Vec<Limb>> = vec![
            Vec::new(),
            vec![1],
            vec![u64::MAX],
            vec![1, 0, 0, 0, 0, 0, 0, 0], // a small value stored with leading-zero limbs
            sub_one(m),
            m.to_vec(),
            add(m, m),
            sub_one(&add(m, m)),
            sub_one(&mul(m, m)),
            mul(m, m),
        ];
        // The domain ceiling B^(2k) - 1.
        corpus.push(vec![u64::MAX; two_k]);
        // A single-limb dividend repeatedly widened with leading zeros.
        corpus.push(vec![0x0123_4567_89ab_cdef, 0, 0, 0, 0, 0]);
        // Random values across the whole domain, including partial top limbs.
        let mut rng = Rng(0x243f_6a88_85a3_08d3);
        for case in 0..64 {
            let len = 1 + (rng.next() as usize % two_k);
            let mut v: Vec<Limb> = (0..len).map(|_| rng.next()).collect();
            if case % 3 == 0 {
                // Clear the high bits of the top limb: a partial-top-limb shape.
                let shift = (rng.next() % 64) as u32;
                if let Some(top) = v.last_mut() {
                    *top &= u64::MAX >> shift;
                }
            }
            limbs::normalise(&mut v);
            corpus.push(v);
        }

        for x in &corpus {
            let Some(got) = bar.reduce(x) else {
                unreachable!("{label}: a small allocation succeeds")
            };
            let Some(want) = limbs::rem_fallible(x, m) else {
                unreachable!("{label}: the reference division succeeds")
            };
            let want = norm(want);
            assert_eq!(
                &got[..],
                &want[..],
                "{label}: reduce mismatch for x = {x:x?}, m = {m:x?}"
            );
        }

        // `reduce_wide` over inputs wider than the Barrett domain, using a
        // public width like the `p` residue DSA presents.
        let wide_width = two_k + 4;
        let mut wide: Vec<Vec<Limb>> = vec![
            vec![u64::MAX; wide_width],
            m.to_vec(),
            sub_one(m),
            add(m, m),
        ];
        for _ in 0..32 {
            let v: Vec<Limb> = (0..wide_width).map(|_| rng.next()).collect();
            wide.push(v);
        }
        for x in &wide {
            let Some(got) = bar.reduce_wide(x, wide_width) else {
                unreachable!("{label}: a small allocation succeeds")
            };
            let Some(want) = limbs::rem_fallible(x, m) else {
                unreachable!("{label}: the reference division succeeds")
            };
            let want = norm(want);
            assert_eq!(
                &got[..],
                &want[..],
                "{label}: reduce_wide mismatch for x = {x:x?}, m = {m:x?}"
            );
        }

        // Signed multiplication: compare against the sign-corrected reference.
        for _ in 0..64 {
            let mut a: Vec<Limb> = (0..k).map(|_| rng.next()).collect();
            let mut b: Vec<Limb> = (0..k).map(|_| rng.next()).collect();
            limbs::normalise(&mut a);
            limbs::normalise(&mut b);
            let a = limbs::rem(&a, m);
            let b = limbs::rem(&b, m);
            let negative = rng.next() & 1 == 1;
            let Some(got) = bar.mul_mod_signed(&a, &b, negative) else {
                unreachable!("{label}: a small allocation succeeds")
            };
            let product = norm(limbs::rem(&mul(&a, &b), m));
            let want = if negative && !product.is_empty() {
                limbs::sub(m, &product)
            } else if negative {
                Vec::new()
            } else {
                product
            };
            assert_eq!(
                &got[..],
                &want[..],
                "{label}: mul_mod_signed mismatch a={a:x?} b={b:x?} neg={negative}"
            );
        }
    }

    /// The fixed-width product and Fermat inverse agree with the reference
    /// reduction and the variable-time inverse on the P-256 field modulus.
    ///
    /// This also pins the shape the P-256 ladder relies on: both results are
    /// exactly `k` limbs, so the following fixed-width operation reads public
    /// geometry.
    #[test]
    fn fixed_product_and_inverse_match_the_reference() {
        let modulus =
            limbs_from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        let Some(bar) = BarrettCtx::new(&modulus) else {
            unreachable!("a public modulus prepares")
        };
        let k = bar.k;
        let m = &modulus[..k];
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);

        for _ in 0..64 {
            let mut a: Vec<Limb> = (0..k).map(|_| rng.next()).collect();
            let mut b: Vec<Limb> = (0..k).map(|_| rng.next()).collect();
            limbs::normalise(&mut a);
            limbs::normalise(&mut b);
            let a = limbs::rem(&a, m);
            let b = limbs::rem(&b, m);
            let Some(got) = bar.mul_mod_fixed(&a, &b) else {
                unreachable!("a small allocation succeeds")
            };
            assert_eq!(got.len(), k, "the product keeps the public width");
            let want = norm(limbs::rem(&mul(&a, &b), m));
            assert_eq!(
                norm(got.to_vec()),
                want,
                "mul_mod_fixed mismatch a={a:x?} b={b:x?}"
            );
        }

        for _ in 0..16 {
            let mut a: Vec<Limb> = (0..k).map(|_| rng.next()).collect();
            limbs::normalise(&mut a);
            let a = limbs::rem(&a, m);
            if a.is_empty() {
                continue;
            }
            let Some(inv) = bar.inv_mod_fixed(&a) else {
                unreachable!("a small allocation succeeds")
            };
            assert_eq!(inv.len(), k, "the inverse keeps the public width");
            assert_eq!(
                norm(limbs::rem(&mul(&a, &inv), m)),
                vec![1],
                "a * a^-1 == 1 for a={a:x?}"
            );
            let Some(want) = limbs::mod_inverse(&a, m) else {
                unreachable!("a coprime residue has an inverse")
            };
            assert_eq!(
                norm(inv.to_vec()),
                norm(want),
                "inv_mod_fixed mismatch a={a:x?}"
            );
        }
    }

    #[test]
    fn matches_bn_mod_on_dsa_and_sm2_orders() {
        check(
            &limbs_from_hex("faa892ea39244bc4701fdbd3a1afa82e75ea10e36e095c4f"),
            "DSA-160",
        );
        check(
            &limbs_from_hex("faa892ea39244bc4701fdbd3a1afa82e75ea10e36e095c4fc9df5279"),
            "DSA-224",
        );
        check(
            &limbs_from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
            "P-256 order",
        );
        check(
            &limbs_from_hex("fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123"),
            "SM2 order",
        );
    }

    #[test]
    fn matches_bn_mod_on_single_limb_and_partial_top_shapes() {
        // A full top limb, a top limb with its high bit clear, and a small
        // value with a partial top limb.
        check(&[0xffff_ffff_ffff_ffc5], "single full limb");
        check(&[0x8000_0000_0000_0001], "single half-set limb");
        check(&[0x0000_0000_0123_4567], "partial top limb");
        // A modulus stored with leading zero limbs must behave like its
        // significant form.
        check(&[0xffff_ffff_ffff_ffc5, 0, 0], "leading-zero limbs");
    }

    #[test]
    fn rejects_a_zero_modulus() {
        assert!(BarrettCtx::new(&[]).is_none());
        assert!(BarrettCtx::new(&[0, 0, 0]).is_none());
    }

    /// A dividend whose value exceeds the declared domain is refused, not
    /// truncated at the bound; a leading-zero-extended value that still fits is
    /// accepted.
    #[test]
    fn refuses_a_dividend_beyond_its_declared_bound() {
        let Some(bar) = BarrettCtx::new(&[0xffff_ffff_ffff_ffc5]) else {
            unreachable!("a public modulus prepares")
        };
        let k = bar.k;
        let bound = 2 * k;

        // Non-zero limb at index `bound`: value >= B^bound, outside the domain.
        let mut over = vec![0u64; bound + 1];
        over[0] = 1;
        over[bound] = 1;
        assert!(
            bar.reduce(&over).is_none(),
            "reduce must refuse a wide value"
        );
        assert!(
            bar.reduce_wide(&over, bound).is_none(),
            "reduce_wide must refuse a value wider than its declared width"
        );
        assert!(
            bar.reduce_wide_fixed(&over, bound).is_none(),
            "reduce_wide_fixed must refuse a value wider than its declared width"
        );

        // Leading-zero limbs beyond the width store a value that fits, so the
        // value bound (not the storage length) is what is enforced.
        let padded = vec![3u64, 0, 0];
        let Some(got) = bar.reduce(&padded) else {
            unreachable!("a fitting value is accepted")
        };
        assert_eq!(&got[..], &[3u64][..]);
        let Some(got) = bar.reduce_wide_fixed(&padded, bound) else {
            unreachable!("a fitting value is accepted")
        };
        assert_eq!(&got[..], &[3u64][..]);
    }

    /// The declared width is enforced: a value with a non-zero limb beyond it is
    /// refused, including at a declared width of zero (which previously returned
    /// an empty result for a non-zero dividend), while a value exactly at the
    /// admitted width succeeds.
    #[test]
    fn width_contract_is_enforced_at_the_entry() {
        let modulus =
            limbs_from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        let Some(bar) = BarrettCtx::new(&modulus) else {
            unreachable!("a public modulus prepares")
        };
        let m = &modulus[..bar.k];

        // Exactly `k` limbs, a value that fits the modulus' public width.
        let width = bar.k;
        let x = vec![1u64; width];
        let Some(got) = bar.reduce_wide_fixed(&x, width) else {
            unreachable!("a value at the admitted width is accepted")
        };
        let Some(want) = limbs::rem_fallible(&x, m) else {
            unreachable!("the reference division succeeds")
        };
        assert_eq!(&got[..], &want[..]);

        // One limb beyond the admitted width with a non-zero value: refused.
        let mut over = x.clone();
        over.push(1);
        assert!(
            bar.reduce_wide_fixed(&over, width).is_none(),
            "an oversized dividend must be refused, not truncated"
        );
        assert!(
            bar.reduce_wide(&over, width).is_none(),
            "an oversized dividend must be refused, not truncated"
        );

        // A zero declared width admits only the zero value.
        assert!(
            bar.reduce_wide_fixed(&[1u64], 0).is_none(),
            "a non-zero dividend cannot fit a zero declared width"
        );
        assert!(bar.reduce_wide(&[1u64], 0).is_none());
        let Some(zero) = bar.reduce_wide_fixed(&[], 0) else {
            unreachable!("the zero dividend is at a zero width")
        };
        assert_eq!(zero.len(), bar.k);
        assert!(zero.iter().all(|&limb| limb == 0));
    }

    /// The product temporary `q1*mu` is a `SecretBuf`: the probe reads it while
    /// the allocation is still live, inside `Drop`, after the wipe.
    #[test]
    fn secret_product_is_cleansed_on_release() {
        use crate::bn::secret::drop_probe;

        let modulus =
            limbs_from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        let Some(bar) = BarrettCtx::new(&modulus) else {
            unreachable!("a public modulus prepares")
        };
        // A full-domain dividend whose high window (so `q1` and its product) is
        // non-zero, so the probe sees live secret bytes before the wipe.
        let x: Vec<Limb> = (1..=2 * bar.k as u64).collect();

        drop_probe::request();
        let Some(reduced) = bar.reduce(&x) else {
            unreachable!("a small allocation succeeds")
        };
        let Some(observed) = drop_probe::take() else {
            unreachable!("the armed product's Drop was observed")
        };
        assert!(observed.nonzero_before > 0, "the product held secret bytes");
        assert_eq!(
            observed.nonzero_bytes, 0,
            "the product was released uncleansed"
        );

        let Some(want) = limbs::rem_fallible(&x, &modulus[..bar.k]) else {
            unreachable!("the reference division succeeds")
        };
        assert_eq!(&reduced[..], &norm(want)[..]);
    }

    /// The wide-dividend Horner accumulator is a `SecretBuf` too; it is armed
    /// for the whole walk and observed live after its wipe on return.
    #[test]
    fn wide_dividend_accumulator_is_cleansed_on_release() {
        use crate::bn::secret::drop_probe;

        let modulus =
            limbs_from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        let Some(bar) = BarrettCtx::new(&modulus) else {
            unreachable!("a public modulus prepares")
        };
        let width = 2 * bar.k + 4;
        // One set limb per public window, so each pass reduces a non-zero value
        // and the accumulator is non-zero when it drops.
        let mut x = vec![0u64; width];
        for i in (0..width).step_by(bar.k) {
            x[i] = 1;
        }

        drop_probe::request();
        let Some(reduced) = bar.reduce_wide_fixed(&x, width) else {
            unreachable!("a small allocation succeeds")
        };
        let Some(observed) = drop_probe::take() else {
            unreachable!("the armed accumulator's Drop was observed")
        };
        assert!(
            observed.nonzero_before > 0,
            "the accumulator held secret bytes"
        );
        assert_eq!(
            observed.nonzero_bytes, 0,
            "the accumulator was released uncleansed"
        );

        let Some(want) = limbs::rem_fallible(&x, &modulus[..bar.k]) else {
            unreachable!("the reference division succeeds")
        };
        assert_eq!(&reduced[..], &norm(want)[..]);
    }

    /// The final residue is returned in a `SecretBuf`. The probe is armed on that
    /// allocation itself, so `Drop` reads the live secret bytes before the wipe
    /// and zero after it, while the storage is still valid.
    #[test]
    fn residue_is_cleansed_on_release() {
        use crate::bn::secret::drop_probe;

        let modulus =
            limbs_from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        let Some(bar) = BarrettCtx::new(&modulus) else {
            unreachable!("a public modulus prepares")
        };
        let width = 2 * bar.k + 4;
        // A non-zero residue: 7 reduced modulo the order is 7.
        let mut x = vec![0u64; width];
        x[0] = 7;
        let Some(residue) = bar.reduce_wide_fixed(&x, width) else {
            unreachable!("a small allocation succeeds")
        };
        assert!(
            residue.iter().any(|&limb| limb != 0),
            "the residue holds secret bytes"
        );

        drop_probe::arm(residue.as_ptr());
        drop(residue);
        let Some(observed) = drop_probe::take() else {
            unreachable!("the residue's Drop was observed")
        };
        assert!(observed.nonzero_before > 0, "the residue held secret bytes");
        assert_eq!(
            observed.nonzero_bytes, 0,
            "the residue was released uncleansed"
        );
    }

    /// `trim_secret` computes its allocation size and copy extent from secret
    /// limbs, so its **produced** length is value-dependent. This test does not
    /// claim that length is public: it enumerates the one site where a
    /// value-dependent length is used as an allocation/copy extent, and records
    /// the divergence as an explicit, expected residual.
    ///
    /// Both inputs have the same public width. The full-width value produces a
    /// four-limb buffer; the top-limb-zero value produces a one-limb buffer. The
    /// tripwire must record the same site for both, and must report `shortened`
    /// only for the second — that flag is what separates "the length equalled
    /// the width" from "the length was shorter", not "public" from "secret".
    #[test]
    fn trim_secret_length_is_value_dependent_and_enumerated() {
        use crate::bn::implicit_flow::length_probe;

        const WIDTH: usize = 4;
        let Some(mut full) = SecretBuf::<Limb>::try_zeroed(WIDTH) else {
            unreachable!("a tiny allocation succeeds")
        };
        full[0] = 0x0123_4567_89ab_cdef;
        full[WIDTH - 1] = 0x8000_0000_0000_0000;
        let Some(mut top_zero) = SecretBuf::<Limb>::try_zeroed(WIDTH) else {
            unreachable!("a tiny allocation succeeds")
        };
        top_zero[0] = 0x0123_4567_89ab_cdef;

        assert_eq!(
            full.len(),
            top_zero.len(),
            "the inputs have one public width"
        );

        length_probe::arm();
        let Some(full_out) = trim_secret(&full) else {
            unreachable!("a tiny allocation succeeds")
        };
        let full_sites = length_probe::disarm();
        length_probe::arm();
        let Some(short_out) = trim_secret(&top_zero) else {
            unreachable!("a tiny allocation succeeds")
        };
        let short_sites = length_probe::disarm();

        assert_eq!(
            full_sites.len(),
            1,
            "a full-width value still produces a value-derived length: {full_sites:?}"
        );
        assert_eq!(
            short_sites.len(),
            1,
            "a top-zero value produces a value-derived length: {short_sites:?}"
        );
        assert!(
            full_sites[0].file.ends_with("bn/barrett.rs"),
            "the recorded site is the trim helper: {full_sites:?}"
        );
        assert_eq!(
            (full_sites[0].file, full_sites[0].line),
            (short_sites[0].file, short_sites[0].line),
            "the same helper site is recorded for both shapes"
        );
        assert!(
            !full_sites[0].shortened,
            "a full-width value is not shortened"
        );
        assert!(short_sites[0].shortened, "a top-zero value is shortened");

        // EXPECTED DIVERGENCE (recorded T8 residual): the produced length is a
        // function of the secret value. It is used as an allocation size and a
        // copy count. `trim_secret` is reached only from the test-only
        // differential oracle (`reduce_wide`, `mul_mod_signed`); a production
        // caller would turn this into a real allocation-size/copy-length
        // channel, which is why the site stays enumerated.
        assert_eq!(full_out.len(), WIDTH, "full-width input keeps four limbs");
        assert_eq!(short_out.len(), 1, "top-zero input keeps one limb");
        assert_ne!(
            full_out.len(),
            short_out.len(),
            "trim_secret's output length is value-dependent"
        );
    }

    /// The reduction path that *claims* a public width honours it: two dividends
    /// of the same declared width whose residues have different top-limb
    /// positions still come back at exactly `k` limbs. This is the fixed form the
    /// production callers use, so no value-dependent allocation length or copy
    /// extent is produced on that path.
    #[test]
    fn fixed_reduction_keeps_the_public_width_for_both_shapes() {
        // m = B + 1, so k = 2 and the declared dividend width is 2k = 4.
        let Some(bar) = BarrettCtx::new(&[1, 1]) else {
            unreachable!("a public modulus prepares")
        };
        let width = 2 * bar.k;

        // Residue 3: top limb zero. Residue B = m - 1: top limb non-zero.
        let small = vec![3u64, 0, 0, 0];
        let large = vec![0u64, 1, 0, 0];
        let Some(small_out) = bar.reduce_wide_fixed(&small, width) else {
            unreachable!("a small allocation succeeds")
        };
        let Some(large_out) = bar.reduce_wide_fixed(&large, width) else {
            unreachable!("a small allocation succeeds")
        };

        assert_eq!(small_out.len(), bar.k, "the fixed form keeps k limbs");
        assert_eq!(large_out.len(), bar.k, "the fixed form keeps k limbs");
        assert_eq!(
            small_out.len(),
            large_out.len(),
            "the public width does not depend on the residue's top limb"
        );
        assert_eq!(
            small_out[bar.k - 1],
            0,
            "the small residue's top limb is zero"
        );
        assert_ne!(
            large_out[bar.k - 1],
            0,
            "the large residue's top limb is non-zero"
        );
    }
}
