//! FRC-2 kernel-path memory contract — Miri refusal canaries.
//!
//! Evidence-only source, never compiled into `openssl-rs` and never part of a
//! release. It exists so that the *instrument* used for the kernel-path memory
//! evidence (Miri) is shown to detect the three contract classes the contract
//! names, rather than merely reporting green on the kernels:
//!
//! * `canary_out_of_bounds`  — a read past a live allocation,
//! * `canary_uninitialised`   — a read of uninitialised storage,
//! * `canary_aliasing`        — two live exclusive references to one allocation.
//!
//! Each test is expected to be **refused** by Miri. The receipt records the
//! literal error for each invocation (`--exact <name>`), and that the same Miri
//! binary reports `ok` for the real kernel tests. A canary that passes would
//! mean the instrument did not fire and the negative control failed.

#![allow(clippy::needless_return)]

#[test]
fn canary_out_of_bounds() {
    let v = [0u8; 4];
    let p = v.as_ptr();
    // SAFETY: deliberately wrong. Reading eight bytes past a four-byte array is
    // undefined behaviour; Miri must refuse it.
    let x = unsafe { *p.add(8) };
    assert_eq!(x, 0);
}

#[test]
fn canary_uninitialised() {
    // SAFETY: deliberately wrong. `assume_init` on uninitialised memory is
    // undefined behaviour; Miri must refuse it.
    let x: u8 = unsafe { core::mem::MaybeUninit::uninit().assume_init() };
    assert_eq!(x, 0);
}

#[test]
fn canary_aliasing() {
    let mut v = [1u8, 2u8];
    let p = v.as_mut_ptr();
    // SAFETY: deliberately wrong. Two exclusive references derived from the same
    // pointer are simultaneously live; Miri must refuse the second use.
    let a: &mut [u8; 2] = unsafe { &mut *p.cast::<[u8; 2]>() };
    let b: &mut [u8; 2] = unsafe { &mut *p.cast::<[u8; 2]>() };
    a[0] = 3;
    b[0] = 4;
    let _ = (a, b);
}
