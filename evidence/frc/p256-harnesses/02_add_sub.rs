// FRC-P256 invariant 2 — `P256Scalar::add` / `sub` modular correctness.
//
// Source: `src/ec/p256.rs` at staging `d0a1c551`:
//   `add_canonical` L566-592, `sub_canonical` L596-610, `add_carry` L501-506,
//   `sub_borrow` L488-493, `mask_barrier` L517-519.
// `P256Scalar::add`/`sub` L1428-1436 dispatch to `Mont<OrderDomain>::add/sub`
// (`add_canonical`/`sub_canonical` with ORDER_MODULUS); the field kernels call the
// same functions with FIELD_MODULUS.
//
// SPECIFICATION (independent of the implementation's correction logic).
// For `val(x) = sum x[i]*2^(64i)` and `m` the modulus:
//   add:  given val(a) < val(m) and val(b) < val(m),
//         val(out) == (val(a) + val(b)) mod val(m)          ... and val(out) < val(m)
//   sub:  given val(a) < val(m) and val(b) < val(m),
//         val(out) == (val(a) - val(b)) mod val(m)          ... and val(out) < val(m)
// Congruence is expressed without division as an exact integer identity over
// five limbs: for add, `S = a+b` (five limbs) and `out == S` when `S < m`, else
// `out == S - m`; for sub, `out == a-b` when `a >= b`, else `out == a-b + m`.
// Because `S < 2m`, this is exactly `S mod m`; the correction is therefore also
// checked to be taken *exactly* when the mathematical condition holds, since the
// reference condition (`S >= m` / `a < b`) is computed independently of the
// function's masked borrow chain.
//
// The only replacement is `mask_barrier(x) = x`: `core::hint::black_box` is an
// optimisation barrier whose language-level result is its argument, and Kani has
// no lowering that preserves it as identity, so the value function below drops
// it. The *value* semantics are unchanged; the barrier's effect on codegen is
// outside this theorem (FRC-3/FRC-4).

type Limb = u64;
const LIMBS: usize = 4;

#[inline(always)]
fn sub_borrow(a: Limb, b: Limb, borrow: Limb) -> (Limb, Limb) {
    let t = (a as u128)
        .wrapping_sub(b as u128)
        .wrapping_sub(borrow as u128);
    (t as Limb, ((t >> 64) as Limb) & 1)
}

#[inline(always)]
fn add_carry(a: Limb, b: Limb, carry: Limb) -> (Limb, Limb) {
    let t = (a as u128)
        .wrapping_add(b as u128)
        .wrapping_add(carry as u128);
    (t as Limb, ((t >> 64) as Limb) & 1)
}

#[inline(always)]
fn mask_barrier(mask: Limb) -> Limb {
    // `core::hint::black_box(mask)` in the source; value-identical.
    mask
}

// --- Production functions, byte-identical except `mask_barrier`'s body. ------

#[inline(always)]
fn add_canonical(out: &mut [Limb; LIMBS], a: &[Limb; LIMBS], b: &[Limb; LIMBS], m: &[Limb; LIMBS]) {
    let mut carry = 0u64;
    for i in 0..LIMBS {
        let (v, c) = add_carry(a[i], b[i], carry);
        out[i] = v;
        carry = c;
    }

    let mut borrow = 0u64;
    for i in 0..LIMBS {
        let (_, b) = sub_borrow(out[i], m[i], borrow);
        borrow = b;
    }
    let (_, top_borrow) = sub_borrow(carry, 0, borrow);
    let subtract = mask_barrier(top_borrow.wrapping_sub(1));
    let mut c = 0u64;
    for i in 0..LIMBS {
        let (d, ci) = sub_borrow(out[i], m[i] & subtract, c);
        out[i] = d;
        c = ci;
    }
}

#[inline(always)]
fn sub_canonical(out: &mut [Limb; LIMBS], a: &[Limb; LIMBS], b: &[Limb; LIMBS], m: &[Limb; LIMBS]) {
    let mut borrow = 0u64;
    for i in 0..LIMBS {
        let (d, b) = sub_borrow(a[i], b[i], borrow);
        out[i] = d;
        borrow = b;
    }
    let mask = mask_barrier(borrow.wrapping_neg());
    let mut c = 0u64;
    for i in 0..LIMBS {
        let (d, ci) = add_carry(out[i], m[i] & mask, c);
        out[i] = d;
        c = ci;
    }
}

// --- Independent five-limb reference arithmetic. ----------------------------

fn to5(x: &[Limb; LIMBS]) -> [Limb; 5] {
    let mut r = [0u64; 5];
    r[..LIMBS].copy_from_slice(x);
    r
}

fn add5(a: &[Limb; 5], b: &[Limb; 5]) -> [Limb; 5] {
    let mut r = [0u64; 5];
    let mut carry = 0u64;
    for i in 0..5 {
        let (v, c) = add_carry(a[i], b[i], carry);
        r[i] = v;
        carry = c;
    }
    r
}

fn sub5(a: &[Limb; 5], b: &[Limb; 5]) -> [Limb; 5] {
    let mut r = [0u64; 5];
    let mut borrow = 0u64;
    for i in 0..5 {
        let (d, bo) = sub_borrow(a[i], b[i], borrow);
        r[i] = d;
        borrow = bo;
    }
    r
}

fn ge5(a: &[Limb; 5], b: &[Limb; 5]) -> bool {
    let mut borrow = 0u64;
    for i in 0..5 {
        let (_, bo) = sub_borrow(a[i], b[i], borrow);
        borrow = bo;
    }
    borrow == 0
}

fn lt4(a: &[Limb; LIMBS], b: &[Limb; LIMBS]) -> bool {
    let mut borrow = 0u64;
    for i in 0..LIMBS {
        let (_, bo) = sub_borrow(a[i], b[i], borrow);
        borrow = bo;
    }
    borrow == 1
}

// add: out == (a + b) mod m, for a, b < m; the correction is taken iff a+b >= m.
#[kani::proof]
#[kani::unwind(8)]
fn add_canonical_is_modular_sum() {
    let a: [Limb; LIMBS] = kani::any();
    let b: [Limb; LIMBS] = kani::any();
    let m: [Limb; LIMBS] = kani::any();
    kani::assume(m[0] | m[1] | m[2] | m[3] != 0);
    kani::assume(lt4(&a, &m));
    kani::assume(lt4(&b, &m));

    let mut out = [0u64; LIMBS];
    add_canonical(&mut out, &a, &b, &m);

    let s = add5(&to5(&a), &to5(&b));
    let expected = if ge5(&s, &to5(&m)) {
        sub5(&s, &to5(&m))
    } else {
        s
    };
    let out5 = to5(&out);
    for i in 0..5 {
        kani::assert(out5[i] == expected[i], "inv2/add: out != (a+b) mod m");
    }
    kani::assert(lt4(&out, &m), "inv2/add: out >= m");
}

// sub: out == (a - b) mod m, for a, b < m; the correction is taken iff a < b.
#[kani::proof]
#[kani::unwind(8)]
fn sub_canonical_is_modular_difference() {
    let a: [Limb; LIMBS] = kani::any();
    let b: [Limb; LIMBS] = kani::any();
    let m: [Limb; LIMBS] = kani::any();
    kani::assume(m[0] | m[1] | m[2] | m[3] != 0);
    kani::assume(lt4(&a, &m));
    kani::assume(lt4(&b, &m));

    let mut out = [0u64; LIMBS];
    sub_canonical(&mut out, &a, &b, &m);

    let expected = if lt4(&a, &b) {
        add5(&sub5(&to5(&a), &to5(&b)), &to5(&m))
    } else {
        sub5(&to5(&a), &to5(&b))
    };
    let out5 = to5(&out);
    for i in 0..5 {
        kani::assert(out5[i] == expected[i], "inv2/sub: out != (a-b) mod m");
    }
    kani::assert(lt4(&out, &m), "inv2/sub: out >= m");
}
