// FRC-1 base lemma (positive).
//
// Mechanically extracted from `src/bn/arith.rs` `fn mont_n0`, lines 1592-1600,
// commit 45ac2af08400ba7996d4aa8d64d669ea42a1f7ae. Exact source text:
//
//   fn mont_n0(m0: Limb) -> Limb {
//       // For odd `m0`, `m0 * m0 == 1 (mod 8)`, so `inv = m0` is correct in three
//       // bits and each iteration doubles the correct width (3 * 2^6 = 192 bits).
//       let mut inv = m0;
//       for _ in 0..6 {
//           inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
//       }
//       inv.wrapping_neg()
//   }
//
// This harness proves the BASE case stated in the source comment and encoded in
// the initialization `let mut inv = m0;`: for odd `m0`, `m0 * m0 == 1 (mod 2^3)`,
// i.e. the low three bits of `m0 * m0` equal `1`.

type Limb = u64;

#[kani::proof]
fn mont_n0_base_correct_mod_8() {
    let m0: Limb = kani::any();
    kani::assume(m0 & 1 == 1); // odd modulus: the declared domain

    // `inv = m0` is the exact initialization of the Newton iteration.
    let inv = m0;

    // Base: for odd m0, m0*m0 == 1 (mod 8), so the low 3 bits equal 1.
    kani::assert(
        m0.wrapping_mul(inv) & 0b111u64 == 1,
        "FRC-1 base: m0*m0 != 1 (mod 2^3) for odd m0",
    );
}
