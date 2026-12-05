# FRC-2 — kernel-path memory contract (status: `ESTABLISHED_SCOPED`)

Scope: the five FRC-5 kernel symbols and the inlined helpers they call, at source
commit `03a7bc3dc` (`src/` unmodified; `git status` shows only untracked
`artifacts/` and `evidence/` files). This document closes **FRC-2 for the kernel
path only**. FRC-2 as a crate-wide item remains `PARTIAL`: the libc allocator
branch, DSO/dlopen, `ucontext`, `getrandom`/`rdtsc`, `FILE*` BIO and
`thread_arch` are still outside Miri's coverage (`evidence/frc2/RECEIPT.md` §6),
and the per-boundary contract is written here only for this path.

It claims nothing about FRC-1 (mathematical correctness), FRC-4 (source↔binary)
or FRC-6 (consumer reachability).

## 1. The claim

For every input satisfying the kernel's documented precondition, the five kernel
symbols — `mont_reduce_into`, `wide_mul_x86`, `mont_mul_fallible`,
`mont_mul_ladder_into`, `mod_exp_core_consttime_staged` — and the inlined
helpers on their path (`wide_mul_into`, `mont_mul_sos_into`, `redc_into`,
`mont_mul_cios_into`, `mont_mul_cios_fixed`, `mont_mul_cios_dispatch`,
`mont_mul_fallible_with`, `add_carry`, `sub_borrow`, plus `mont_n0` and
`mul_add_carry`) perform no undefined memory operation.

The claim is established by two independent facts:

1. **The interiors are safe Rust.** With comments and string literals removed,
   every one of those bodies contains **zero** `unsafe` tokens, **zero**
   `MaybeUninit`, `transmute`, `from_raw_parts`, `get_unchecked`, `set_len`,
   `*mut`/`*const` annotations. A safe Rust function cannot cause UB for any
   input; the compiler is the instrument, not a proof campaign
   (`evidence/frc2/KERNEL-SCOPE.json`, generator
   `evidence/frc2/kernel_scope_scan.py`, controls in §4).
2. **The one unsafe boundary has a sound contract.** `wide_mul_x86` is the only
   `unsafe fn` in the set. Its `# Safety` section requires BMI2+ADX; it carries
   `#[target_feature(enable = "bmi2,adx")]`; it is reachable only through
   `Arch`, whose constructor `ArchProof::new` returns `Some` only when
   `arch_supported()` (`has_bmi2() && has_adx()`). Its arguments are three live
   fixed-extent arrays (`[Limb; LIMBS]`, `[Limb; LIMBS]`, `[Limb; 9]`), and its
   writes are `out[i+j]` (≤ 7) and `out[i+LIMBS]` (≤ 7), inside the nine-limb
   accumulator by construction. No pointer, length or lifetime is caller-supplied
   beyond the borrow checker's own guarantees.

## 2. Per-boundary contract

| boundary | unsafe ops | precondition | who establishes it | release |
|---|---|---|---|---|
| `mont_mul_sos_into`, `redc_into` | none | `mont_geometry_ok`: `a.len()==b.len()==out.len()==diff.len()==n`, `t.len()==2n+1`, all via `checked_mul`/`checked_add`; refuses (returns `false`, writes nothing) otherwise | checked in the function before any write (`src/bn/arith.rs:1872-1875`) | ordinary drop |
| `mont_mul_cios_into`, `mont_mul_cios_dispatch` | none | same `mont_geometry_ok` | same | ordinary drop |
| `mont_mul_cios_fixed::<N,ACC>` | none | `N != 0`, `ACC >= N+2`, `t.len() >= ACC`, then `try_from` pins every slice to its exact array length | checked at entry, `return false` on mismatch (`src/bn/arith.rs:2067-2083`) | ordinary drop |
| `mont_mul_ladder_into` | none | delegates to SOS/CIOS, each of which re-checks geometry | checked in the callee | ordinary drop |
| `mont_mul_fallible(_with)` | none in the body | `n = m.len()`; `n.checked_mul(2)?.checked_add(1)?` for the accumulator, `n` for `out`/`diff`; `try_zeroed` returns `None` on allocation failure | checked and propagated as `Option` (`src/bn/arith.rs:2281-2289`) | `SecretBuf`/`Vec` drop; cleanse before release |
| `mod_exp_core_consttime_staged` | none in the body | `exponent.len() == width` (public); `n.checked_mul(64)?`; every scratch buffer is `checked`-sized and `try_zeroed` | checked and propagated as `Option` (`src/bn/arith.rs:2533-2554`) | `SecretBuf` drop; cleanse |
| `mont_reduce_into`, `wide_mul_into`, `add_carry`, `sub_borrow` (P-256) | none | compile-time fixed extents `[Limb; LIMBS]`, `[Limb; 9]` (`LIMBS = 4`); no runtime length reaches an index | the type system | ordinary drop |
| `wide_mul_x86` | 1 `unsafe fn` (target-feature call) | CPU supports BMI2 and ADX | `ArchProof::new` → `arch_supported()` → `has_bmi2() && has_adx()`; `Arch::wide_mul_into` calls it only through a constructed `Arch` | ordinary drop |
| `SecretWords`/`SecretLanes` `Drop` | 1 `unsafe { cleanse(ptr, N*8) }` each | pointer is `self.0.as_mut_ptr()` of a live `[Limb; N]`/`[i128; FOLDS]`; `Drop` has exclusive access | the type system (the array is owned by `self`, `drop` takes `&mut self`) | frees by the array's own drop after cleansing |
| `SecretBuf` | internals only | safe wrapper over `Vec`; no `Copy`/`Clone`/`into_inner` | the type system (`src/runtime/secret.rs`) | cleanses the full allocation then drops the `Vec` |

The `SecretBuf`/`SecretWords`/`SecretLanes` cleansers are **enumerated** with
their contracts in §2 (a live allocation owned exclusively by `Drop`, cleansed
before release); they are not re-proved as separate FRC-2 items here. The
allocator seam they use is the `CRYPTO_*` TCB already exercised by the
`miri_tcb` slice (`evidence/frc2/RECEIPT.md` §3).

## 3. What Miri observed (corroboration, not the primary instrument)

Miri `0.1.0 (75a3786afb 2026-11-30)`, in the court container, strict provenance,
on the crate at `03a7bc3dc`:

| test | verdict | Miri-reported time |
|---|---|---|
| `ec::p256::tests::select_and_cswap_are_masked` | `ok` (1 passed) | 0.14 s |
| `bn::arith::tests::pfp6_geometry_fails_closed` | `ok` (1 passed) | 0.17 s |
| `ec::p256::tests::squaring_is_exact_for_runs_of_equal_limbs` | `ok` (1 passed) | 497.27 s |

The third test drives `wide_mul_into` + `mont_reduce_into` for both the Solinas
and Montgomery kernels, including the reference oracle. No Miri refusal occurred
on these paths.

## 4. Negative controls (the instrument fires)

`evidence/frc2/miri-canary.rs` is an evidence-only source (never compiled into the
crate). Each test was built in a scratch crate in the court's `/tmp` and run with
`--exact` under the same Miri:

| canary | Miri verdict |
|---|---|
| `canary_out_of_bounds` | **refused**: `Undefined Behavior: in-bounds pointer arithmetic failed: attempting to offset pointer by 8 bytes, but got alloc… which is only 4 bytes from the end of the allocation` |
| `canary_uninitialised` | **refused**: `Undefined Behavior: constructing invalid value of type u8: encountered uninitialized memory` |
| `canary_aliasing` | **refused**: `Undefined Behavior: attempting a write access using <…> … but that tag does not exist in the borrow stack for this location` |

The scan has its own controls: a body that *does* contain `unsafe`
(`wide_mul_x86`, `cleanse_allocation`) is reported non-zero, and a comment-only
occurrence of the word is not counted. All fired (`KERNEL-SCOPE.json`).

## 5. What this does **not** cover

* It is **source-level**. Miri interprets MIR built by its own nightly
  (`75a3786afb`), not the pinned `1.98.1` and not the shipped DSO. It is not an
  FRC-4 result.
* It covers the five-kernel path only. The crate-wide FRC-2 acceptance (a
  per-boundary contract and a refused negative control for **every** boundary
  class) is unchanged; the unsupported FFI/intrinsic paths remain outside Miri.
* It does not establish mathematical correctness (FRC-1), source↔binary
  correspondence (FRC-4), or that any consumer reaches these kernels (FRC-6).
* A green Miri run is one interpreter model's observation over the executed
  tests; it is not a proof about unexecuted inputs. The *primary* instrument for
  the safe interiors is the Rust type system, which does cover all inputs.

## 6. Status and effect

FRC-2, kernel-path scope: **`ESTABLISHED_SCOPED`**. FRC-2 overall: **`PARTIAL`**
(unchanged). Under `AGENTS.md` §7 this is a `SAFETY_DISCHARGED` result *within
the stated scope*: every remaining unsafe operation on the path has a validity
contract, every precondition is established by its caller or by a checked
machine predicate, and no safe-Rust caller can cause UB through the safe
interfaces.

Its effect on the FRC-5 adjudication is precise: it removes **FRC-2** as the
blocking reason from all 26 object sites and all 37 production source sites.
It does **not** make any site `DISCHARGED`, because each site still requires
FRC-1 for its kernel and, for the inlined-helper source sites, FRC-4.
