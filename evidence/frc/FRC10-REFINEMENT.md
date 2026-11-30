# FRC-10 — instruction-extent resolution for the P-256 ECDSA signing kernels

```yaml
status:                 PARTIAL (2026-11-30)
candidate (bytes):      court/frc4/mech01fix/candidate/libcrypto.so.3
                        sha256 44ed26db2737f0b5d04ee9878e0a5f39b2b83dd8d65c26be7821ba5e12f00941
detached DWARF:         court/frc4/mech01fix/candidate/libcrypto.so.3.debug
                        sha256 c39aeb18dbde3bcb97c1da63983d815aef21d7890227ff22c3a1d80888954113
stripped sibling:       sha256 e44afcdb80909da2a649272da5ea4e782b0cb2792d72ca0e7de61c8555681619
GNU build-id:           7678ec50919585f93226e7dc43ed7bef680d5672  (all three forms)
candidate source:       eea6f81071cf2a1c3d2176c0c2cdd77a54c10117
.text:                  5,315,422 B, sha256 3f9f3883fa0ece27c4574b710b182c554277fe3be5a0b39f61d8e33c61087ff5
machine record:         evidence/frc/FRC10-EXTENTS.json
generator:              evidence/frc/resolve_frc10_extents.py
toolchain:              readelf/objdump/nm/addr2line (GNU Binutils 2.47), python 3.14.10
what this is:           instruction extents in these exact bytes, and the DWARF chain that
                        attributes each range to a source construct
what this is not:       a refinement proof. A DWARF attribution is the compiler's claim of
                        provenance, not a statement that the instructions mean what the
                        source means. FRC-10 remains incomplete.
```

This record does **not** upgrade any FRC-10 step. It supplies the extent layer the
campaign was missing and it makes the remaining gaps explicit. Nothing here is
`DISCHARGED`, `SAFE_COMPATIBLE` or `SUCCESS` beside an unresolved assertion.

---

## 0. Summary of what was established, and what was refused

| question | answer |
|---|---|
| Are `debug = 2` inline DIEs actually present? | **Yes.** The four parsed compilation units contain 278,247 DIEs, of which **71,300 are `DW_TAG_inlined_subroutine`**. So a target with no DIE is a real absence, not a `-gline-tables-only` artefact. |
| Can `P256Scalar::invert`, `mont_reduce_into`, `stage_private_scalar`, `adopts_scalar`, `sign_adopted`, `try_sign_scalar_typed` be located in the bytes? | **Yes**, each with a concrete or inlined DIE whose address ranges are recorded below. |
| Can `mont_n0` be located? | **No.** Zero DWARF records (abstract or inlined) anywhere in `.debug_info`, no symbol, no source line. A 107-byte region inside its only production caller *matches* the six-round Newton body by pattern; it is not compiler-attributed. |
| Is the **fixed-width publication path** in this candidate? | **No.** The candidate source has no `declassify_coordinate_fixed` / `store_coordinate_fixed`; it publishes through `declassify_coordinate` → `store_coordinate`, which normalises and installs a value-derived length. |
| Is `mont_n0` on the P-256 signing path? | **Arguably not** (source-level argument, not a dynamic trace): the P-256 method table uses the blinding-based `ossl_ec_GFp_simple_field_inv`, the order inverse takes `try_inverse_order`, and the scalar/field kernels use the compile-time `D::N0`. Details in §4.1. |
| Does the extent evidence make the chain compose? | **No.** Eleven links are classified in §6: 1 `MECHANICALLY_CHECKED` (source level), 6 `ARGUED`, 4 `UNKNOWN`. |

---

## 1. Candidate identity, and why the source line numbers are not the working tree's

Every digest below was verified by `resolve_frc10_extents.py` **before** any byte
was read; a mismatch aborts. The detached DWARF carries `.text` as `NOBITS`, so
addresses are resolved against the unstripped DSO `44ed26db`; the shared build-id
`7678ec50` is the binding between the two files.

The candidate was built from source `eea6f810`, which is **not** the staging
working tree (`3b0fb2a6`). Line numbers therefore differ, and every `decl_line` in
this record and in the JSON is a line in `eea6f810` (verified with
`git show eea6f810:<path>`). Examples:

| construct | `eea6f810` | working tree |
|---|---:|---:|
| `mont_n0` | 1592 | 1603 |
| `stage_private_scalar` | 998 | 993 |
| `adopts_scalar` | 885 | 886 |
| `sign_adopted` | 1658 | 1642 |
| `try_sign_scalar_typed` | 1613 | 1595 |

A second identity fact matters for the task's target list: **the candidate
predates the fixed-width publication.** `store_coordinate_fixed` and
`declassify_coordinate_fixed` do not exist in `eea6f810`; they were introduced by
commit `15c4551e` (“BN: division is value-based, and the typed signature is
published at fixed width”, 2026-11-30), a descendant of `eea6f810` and an
ancestor of `HEAD`. The candidate publishes `s` with the normalising
`store_coordinate`. There are no bytes for the fixed writer to bind to.

---

## 2. Method — and what was actually checked

1. `readelf --debug-dump=info` on the detached DWARF, because its DIE lines carry
   the **level**, which reconstructs the inlining chain. (`llvm-dwarfdump`'s flat
   dump does not; an attempt with it is recorded in this session's working notes
   and was discarded for that reason.)
2. `readelf --debug-dump=Ranges` joined to `DW_AT_ranges` offsets. There are no
   base-address selection entries in this artefact; the parser refuses one rather
   than mis-resolving it.
3. Compilation units parsed: the two that carry the signing path
   (`cgu.15`, DIE offset `0x1187650`, and `cgu.08`, `0x93990a`, the only
   `mont_n0` caller) **plus every CU that declares a target by linkage name** —
   two further CUs, both named `cgu.04` (`0x12b5a46`, `0x49ad4c`). Cross-CU
   `DW_AT_abstract_origin` is real here: the
   abstract DIEs for `declassify_coordinate`/`store_coordinate` live outside
   `cgu.15`, while their inlined instances live inside it. A parser that reads
   only one CU reports a false `NO_DWARF_RECORD` for them; this record does not.
4. Instruction counts from `objdump` over the resolved ranges (raw-byte column,
   so length is measured, not inferred).
5. `addr2line -f -i` at each range entry as an **independent** inlining chain;
   it agrees with the DIE chain for every resolved target.
6. Symbols from `nm -S`; each out-of-line extent's size equals its symbol's
   `st_size`, which is a consistency check on the DWARF ranges, not evidence of
   semantics.
7. Absence is established over the **whole** `.debug_info` (all 899 CUs) by
   counting the mangled linkage fragment, and independently over the DSO
   (symbols and raw bytes). A zero there is the evidence for `NO_DWARF_RECORD`.

What was **not** checked: any semantic correspondence between a range and its
source; any dynamic execution; any Miri/Kani/ctgrind run in this batch.

---

## 3. Extent table (bound to `44ed26db` + DWARF `c39aeb18`)

Sizes in bytes; instruction counts from `objdump`. Ranges are half-open.

| kernel (candidate source) | extent(s) | bytes | insns | DWARF basis |
|---|---|---:|---:|---|
| `mont_n0` (`bn/arith.rs:1592`) | **none.** Observed region `0x39f076..0x39f0e1` inside `mod_exp_core_consttime_staged` | 107 | 28 | **no DIE, no symbol, no line**; pattern only |
| `P256Scalar::invert` (`p256.rs:1473`) | `0x583a50..0x583fca` | 1,402 | 330 | concrete `DW_TAG_subprogram`, decl 1473 |
| `P256Scalar::mul` (`p256.rs:1422`) | `0x5836b0..0x583a4f` | 927 | 232 | concrete subprogram; **no** `mont_reduce_into` inline DIE |
| `mont_reduce_into` (`p256.rs:724`) | `0x589520..0x58995e` | 1,086 | 297 | concrete subprogram, decl 724; **0** inlined instances |
| `stage_private_scalar` (`fixed_base.rs:998`) | 5 inlined instances, each two ranges except the first: `0x5b1f40..0x5b1f65`; `0x5b24de..0x5b24fb` + `0x5b2503..0x5b2507`; `0x5b5103..0x5b512d` + `0x5b5131..0x5b5135`; `0x5b52bc..0x5b52dc` + `0x5b52e0..0x5b52e4`; `0x5b6745..0x5b6765` + `0x5b676d..0x5b6771` | 188 | 40 | abstract `DW_INL_inlined` DIE + 5 inlined DIEs |
| `adopts_scalar` (`fixed_base.rs:885`) | `0x5b1f40..0x5b208a` | 330 | 77 | concrete subprogram |
| `sign_adopted` (`fixed_base.rs:1658`) | `0x5b1130..0x5b1f34` | 3,588 | 858 | concrete subprogram |
| `try_sign_scalar_typed` (`fixed_base.rs:1613`) | `0x5b5200..0x5b5a6a` | 2,154 | 480 | concrete subprogram |
| `declassify_coordinate` (`smpl.rs:2693`) | out-of-line `0x289fb0..0x28a09f`; inlined into `sign_adopted` at `0x5b172d..0x5b18f7` | 239 + 458 | 71 + 111 | concrete DIE (cross-CU) + inlined DIE |
| `store_coordinate` (`smpl.rs:2663`) | 4 inlined instances; the signing one is `0x5b172d..0x5b18f7` | 1,502 total | — | inlined DIEs (cross-CU abstract origins) |
| `declassify_coordinate_fixed` / `store_coordinate_fixed` | **not present** | — | — | absent from candidate source and bytes |

`combined_bytes` in the JSON double-counts nested instances: `store_coordinate`
is inlined inside `declassify_coordinate`, so its 1,502 B include ranges already
counted under `declassify_coordinate` and the `0x5b172d` publication block.

Supporting built-in extents reached from these kernels (from the DWARF containment
walk, partial — see §5): `add_canonical` 357 B, `add_carry`/`sub_borrow`,
`wrapping_add`/`wrapping_sub`, `wide_mul_into` 423 B, `sqr` 818 B,
`reserve_cleansed` called at `0x5b173b`, `from_canonical_reduced`'s symbol at
`0x5832c0`.

---

## 4. Per-kernel detail

### 4.1 `mont_n0` — no extent, no symbol, and not on the signing path

* **DWARF**: `grep` over the complete `.debug_info` finds **0** occurrences of
  `mont_n0` and 0 of the mangled fragment `5arith7mont_n0`. There is neither an
  abstract nor an inlined DIE. `nm` finds no symbol; the raw DSO has 0
  occurrences of the mangled name.
* **Instructions exist anyway.** In `mod_exp_core_consttime_staged`
  (`0x39ef50..0x39f303`) the region `0x39f076..0x39f0e1` loads `md[0]` into
  `%r14` and executes the six doubling rounds with the final `wrapping_neg`
  folded in: measured **12 `imul`, 5 `sub`, 1 `add`** (plus 10 `mov`), 28
  instructions, 107 bytes. That is the shape of `mont_n0`'s body.
* **It is nevertheless unattributed.** `addr2line` for every instruction in that
  region returns `core/src/option.rs:?` — no source line, and no inline DIE names
  the function. The boundary is a reading of the disassembly, so this is recorded
  as `DISASSEMBLY_OBSERVATION_NOT_A_DWARF_EXTENT`. It is **not** an extent.
* **Reachability.** FRC-10 is about P-256 signing, and `mont_n0` is not on that
  path in this candidate (source-level argument, retained with its residual):
  1. the P-256/NIST method table sets `field_inv = ossl_ec_GFp_simple_field_inv`
     and `field_inverse_mod_ord = None` (`src/ec/nist.rs`);
  2. `ec_field_inverse_mod_ord` takes the P-256 fast path `try_inverse_order`
     before any `bn_mod_exp_mont_fixed_top` (`src/ec/lib.rs`);
  3. `ossl_ec_GFp_simple_field_inv` uses `BN_priv_rand_range` + `field_mul` +
     `BN_mod_inverse`, and `BN_mod_inverse` uses `limbs::mod_inverse`, not an
     exponentiation (`src/bn/arith.rs`);
  4. `P256Scalar`/`P256Field` use `Mont<D>` with the compile-time `D::N0`, never
     `mont_n0(md[0])`.
  Residual: a non-admitted group, or a caller reaching
  `bn_mod_exp_mont_fixed_top` directly (RSA, DH, `bn/mont.rs`), still executes
  `mod_exp_core_consttime_staged`, so the function is present and reachable *in
  the library*; it is the P-256 signing path that does not reach it. No dynamic
  trace was taken.
* **Consequence for FRC-1.** The symbolic result is about the Rust expression.
  It does not name a range in the shipped bytes, and this candidate gives no
  compiler-attributed range for it. FRC-1's own receipt already records the
  artefact link as `NOT_RUN`; this record supplies the measured reason.

### 4.2 `P256Scalar::invert` (the exponentiation) and `P256Scalar::mul`

* `P256Scalar::invert` is out-of-line at `0x583a50..0x583fca` (1402 B, 330 insns),
  DWARF concrete subprogram, decl 1473. `Self::one` and `sqr` are inlined inside
  it; the products are **calls** to `P256Scalar::mul` from one call site in the
  extent (`0x583ee7`, callee `0x5836b0`, inside the 256-iteration loop), plus one
  call to `from_canonical_reduced` at `0x583a8d` (callee `0x5832c0`). So the
  exponentiation is not one contiguous semantic unit: its products are a
  different extent.
* `P256Scalar::mul` is out-of-line at `0x5836b0..0x583a4f` (927 B, 232 insns),
  and it is the **carrier of the reduction**: its source is
  `wide_mul_into(acc,a,b); mont_reduce_into(out,&mut acc.0,MODULUS,N0,1)`, its
  extent contains no reference to `mont_reduce_into` and no call to it, and
  `addr2line` attributes the body to `p256.rs:799` (the call line) and
  `p256.rs:629–635` (`wide_mul_into`), never to `mont_reduce_into`'s own lines
  724–760. The reduction's machine code is therefore **present and inlined, with
  no DIE naming it**.
* Callers of `invert` (disassembly, direct calls): `TypedNonce::into_setup`
  (`0x57f846`, the signing nonce inverse) and `try_inverse_order` (`0x5b4649`).
  This is a *machine-code* edge, not a DWARF call-site attribute.

### 4.3 `mont_reduce_into` — one resolved copy, and one invisible copy

* DWARF resolves exactly one out-of-line instance: `0x589520..0x58995e`
  (1086 B, 297 insns), concrete subprogram, decl 724. There are **zero**
  `DW_TAG_inlined_subroutine` instances naming it anywhere in `.debug_info`.
* The out-of-line copy is reached by an **indirect** call: the only reference to
  `0x589520` in the whole disassembly is `lea 0xab1c(%rip),%r12` at `0x57e9fd`
  followed by `call *%r12` at `0x57ea1d`, inside `to_affine::<Mont<FieldDomain>>`;
  `addr2line` attributes the call instruction through
  `Mont::to_limbs (p256.rs:817)` and `P256Field::to_canonical (p256.rs:1260)`.
  **DWARF has no call-site attribute for this edge** — the callee is out-of-line
  and the call is indirect. The edge is machine-code evidence.
* The copy that signing actually executes is the inlined one inside
  `P256Scalar::mul` (§4.2), which is **not** compiler-attributed. A reader who
  takes `0x589520..0x58995e` as "the extent of `mont_reduce_into` on the signing
  path" would be wrong.

### 4.4 `stage_private_scalar` / `adopts_scalar` — the fixed-width ingress

* `stage_private_scalar` has only an abstract DIE (`DW_AT_inline = DW_INL_inlined`)
  and **five** inlined instances, with the following DWARF call sites:

  | addr inlined into | call line (`eea6f810`) | enclosing callers |
  |---|---:|---|
  | `adopts_scalar` `0x5b1f40` | `fixed_base.rs:887` | — |
  | `import_private_scalar` `0x5b24de` | `fixed_base.rs:1027` | `try_sign_scalar` |
  | `import_private_scalar` `0x5b5103` | `fixed_base.rs:1027` | `admit_private_scalar` |
  | `import_private_scalar` `0x5b52bc` | `fixed_base.rs:1027` | `try_sign_scalar_typed` |
  | `import_private_scalar` `0x5b6745` | `fixed_base.rs:1027` | `try_sign_scalar_with_typed_inverse` |

* At the instruction level the ingress is what the source claims: the class guard
  is `cmpl $0,0x18(base)` (`neg != 0`) and `cmpq $4,0x10(base)` (`len != LIMBS`),
  and then the four limbs are read at the **constant offsets** `0x0, 0x8, 0x10,
  0x18`. In the four instances whose staged value is materialised, LLVM vectorises
  them to two 16-byte `movups` at `0x00` and `0x10`; in the `adopts_scalar`
  instance, whose value feeds the inlined `ct_ge`, they are four scalar `mov`s at
  `0x0/0x8/0x10/0x18`. No instance contains a scaled-index addressing mode. This
  is a static observation of the bytes: it does not prove the absence of a timing
  channel, only the absence of a value-derived address in these five instances.
* `adopts_scalar` itself is `0x5b1f40..0x5b208a` (330 B, 77 insns), with
  `stage_private_scalar` inlined at its head and `ct_ge` inlined after it.

### 4.5 `sign_adopted` / `try_sign_scalar_typed` — the signing composition

* `try_sign_scalar_typed` `0x5b5200..0x5b5a6a` (2154 B, 480 insns), concrete
  subprogram, decl 1613. It calls `sign_adopted` **directly** at `0x5b54c4`;
  `import_scalar`/`import_private_scalar`/`stage_private_scalar` are inlined
  inside it. Its DWARF extent therefore contains the adoption of `m` (and of `d`
  on the non-`typed_d` arm) and the call, not the signature arithmetic.
* `sign_adopted` `0x5b1130..0x5b1f34` (3588 B, 858 insns), concrete subprogram,
  decl 1658. It carries the sequence `mul → add → mul → to_canonical` and the
  publication. The products are calls to `P256Scalar::mul` (call sites
  `0x5b1162` and `0x5b12ec`, callee `0x5836b0`), so the scalar kernel is again a
  separate extent; `add_canonical` (357 B), `to_canonical`, `to_limbs<OrderDomain>`
  (678 B) and the `Secret*` drop glue are inlined within it.
* `sign_adopted` is called directly from `try_sign_scalar` (`0x5b2783`),
  `try_sign_scalar_typed` (`0x5b54c4`, `0x5b57bb` — the two `typed_d` arms) and
  `try_sign_scalar_with_typed_inverse` (`0x5b69b6`); `try_sign_scalar_typed` is
  called from `ossl_ecdsa_simple_sign_sig` (`0x4c3d44`). Those are direct-call
  edges in machine code (recorded in `callers_from_disassembly`).

### 4.6 Publication — the candidate publishes with the *normalising* writer

The candidate's `sign_adopted` calls `declassify_coordinate` at
`fixed_base.rs:1676`:

* `declassify_coordinate` out-of-line `0x289fb0..0x28a09f` (239 B, 71 insns), and
  inlined into `sign_adopted` at `0x5b172d..0x5b18f7` (458 B, 111 insns), with
  DWARF call-line 1676 and `addr2line` chain
  `store_coordinate (smpl.rs:2669) ← declassify_coordinate (smpl.rs:2696) ← sign_adopted (fixed_base.rs:1676)`.
* `store_coordinate` is always inlined (4 instances). On the signing path it
  calls `limbs::reserve_cleansed` (`0x5b173b`), clears the vector, extends with
  four limbs (`extend_from_slice<u64>`, inlined), then runs `normalise_branchless`
  (inlined — it is not among the extent's call targets), i.e. it installs a
  **value-derived length** on `s`.

The fixed-width writer the task names is not in these bytes (§1). Any FRC-10
claim about fixed-width publication must point at a *different* candidate; the
code exists at `HEAD`, but no build of it has been frozen.

---

## 5. Where DWARF could not resolve the mapping

1. **`mont_n0`** — no DIE, no symbol, no line; pattern-only observation (§4.1).
2. **`mont_reduce_into`'s signing-path copy** — inlined into
   `P256Scalar::mul` with no inlined DIE and no attribution to its own lines
   (§4.2/§4.3).
3. **The `mont_reduce_into` call edge** — indirect `call *%r12`; DWARF records no
   call site for an out-of-line callee (§4.3).
4. **Cross-CU abstract origins** — not a failure of the compiler but a trap for
   the reader: `declassify_coordinate`/`store_coordinate`'s abstract DIEs are in a
   different CU from their inline instances. A single-CU parse reports absence
   for them; this record retained their declaring CUs.
5. **The fixed-width publication functions** — absent, not merely unresolved.
6. **Detached DWARF** — the `.debug` file carries `.text` as `NOBITS`; all address
   ranges are resolved against `44ed26db`. The build-id binds the two files.
7. **Containment is partial.** `contained_inlined_subroutines` counts inline DIEs
   whose abstract origins resolve inside the retained CUs; others fall under
   `<unresolved>` and are not claimed. `addr2line_entry` is the independent,
   complete-chain cross-check and is used for every claim above.
8. **Tail calls are not an issue here, and that was checked**: none of the seven
   out-of-line targets is the destination of a direct `jmp` (`tail_call_jumps` is
   0 for every target), so no edge is a tail call that would be missing from the
   `call`-based scan. Indirect calls are the one edge class the scan cannot fully
   enumerate; the single address reference to `mont_reduce_into` is reported as
   such, not asserted to be the only possible call.

---

## 6. The refinement chain, per link

Classification vocabulary: **MECHANICALLY_CHECKED** (a checker ran, with a
control), **ARGUED** (evidence supports it but no checker established it),
**UNKNOWN** (no evidence connects the two). A link is never upgraded because a
neighbouring link is established.

| link | from → to | class | basis |
|---|---|---|---|
| L1 | ring lemma `m0·(-m0⁻¹) ≡ 2⁶⁴−1 (mod 2⁶⁴)` → Rust `mont_n0` expression | **MECHANICALLY_CHECKED** | FRC-1: Kani 0.68.0 + CBMC 6.11.0, base + five step instances SUCCESS, `2u64→3u64` mutant FAILED. Over extracted source text; `mont_n0`’s text is byte-identical at FRC-1’s commit `45ac2af0` and candidate source `eea6f810` (lines 1592–1600) |
| L2 | Rust `mont_n0` → machine instructions | **UNKNOWN** | no DIE/symbol/line; 107-byte region matches by pattern only; FRC-1 records the artefact link `NOT_RUN` |
| L3 | ECDSA scalar equation `s = k⁻¹(m + r·d) mod n` → Rust sequence in `sign_adopted` | **ARGUED** | `docs/P-256-SPEC.md` states the equation independently; `p256_ecdsa_model.py` is a separate model with 9 controls but has never been run against the crate; no proof of the sequence |
| L4 | Rust `sign_adopted` → `0x5b1130..0x5b1f34` | **ARGUED** | DWARF concrete subprogram + inline DIEs, cross-checked by `addr2line`; provenance claim, not semantics |
| L5 | Montgomery REDC lemma (4 limbs, `subtractions ∈ {1,2}`) → Rust `mont_reduce_into` | **UNKNOWN** | no campaign proof (FRC-1 covers `mont_n0` only); `mask_barrier` discipline argued in comments |
| L6 | Rust `mont_reduce_into` → the instructions signing executes | **UNKNOWN** | the signing copy is inlined without a DIE; the resolved out-of-line copy is reached only indirectly from the field-affine path |
| L7 | Fermat lemma `a^(q−2) ≡ a⁻¹ (mod q)` → Rust `P256Scalar::invert` schedule over `ORDER_MINUS_2` | **ARGUED** | standard lemma; exponent is a public constant; no machine-checked proof |
| L8 | Rust `P256Scalar::invert` → `0x583a50..0x583fca` | **ARGUED** | DWARF concrete subprogram, `sqr` inlined, products are calls to `mul`; provenance only |
| L9 | fixed-width ingress contract → Rust `stage_private_scalar`/`adopts_scalar` → instructions | **ARGUED** | source invariant and recorded residual; the five instances read only constant offsets (`0x0/0x8/0x10/0x18`, vectorised to two `movups` in four of them) and branch only on the `neg`/`len` class. No dynamic leakage experiment in this batch |
| L10 | Rust `try_sign_scalar_typed` → `0x5b5200..0x5b5a6a` | **ARGUED** | DWARF concrete subprogram; direct call to `sign_adopted` at `0x5b54c4` |
| L11 | Rust fixed-width publication → instructions | **UNKNOWN** | the functions do not exist in candidate source or bytes; candidate publishes with the normalising writer |

The difference the task asked to keep visible: **L1 is established at the source
level and does not lift L2.** The ring identity is a theorem about the Rust
expression; the bytes that implement it are unattributed. Likewise L3/L5/L7 are
arguments at source level, and L4/L6/L8/L10 are attributions of provenance; none
of these establishes that the instructions *are* the lemma.

---

## 7. What would close each open link

| link | what would close it | instrument | feasible here? |
|---|---|---|---|
| L2 | attribute the 107-byte region to `mont_n0`, or prove the region refines the kernel | LLVM IR from the same source/flags with per-instruction `!dbg` inlined-at metadata (closes *attribution*); then translation validation (closes *semantics*) | IR emission is feasible in the court (one build, same recipe); translation validation needs an unadmitted tool (HOL4/Isabelle/Alive2-class) |
| L3 | prove the scalar sequence computes the ECDSA equation over four-limb values | Kani 0.68.0 (admitted for source-level BMC under its bundled rustc), or a hax/Lean extraction | plausible: fixed 4-limb bounds, no loops beyond `LIMBS`. Not attempted |
| L4, L8, L10 | semantic refinement source → machine code | translation validation / verified compiler; nothing admitted | **no** — this is the same blocker FRC-4 records |
| L5 | prove REDC over all 4-limb inputs and both `subtractions` values, with a mutant control | Kani/CBMC | yes in principle: constant loop bounds, no allocation. Not attempted |
| L6 | attribute the inlined reduction copies and the indirect call edge | IR `!dbg` for attribution; translation validation for semantics | attribution yes, semantics no |
| L7 | prove square-and-multiply over the 256-bit constant exponent | Kani/CBMC | yes in principle (256 fixed iterations, unrolled or with an invariant). Not attempted |
| L9 | confirm the address-pattern residual experimentally on these bytes | FRC-3 ctgrind / KEYCLASS at this candidate | ctgrind and KEYCLASS records already exist at `e44afcdb`; not rerun for this record |
| L11 | build a candidate that contains the fixed writer, then resolve extents | a new FRC-4 freeze | mechanically yes; out of scope for this analysis |

Instruments explicitly **not** able to close the instruction links: Miri (UB and
aliasing in Rust, not arithmetic refinement), CBMC/Kani (source/IR, not machine
code), callgrind (dynamic call counts, not semantics), dudect/ctgrind (timing,
not functional refinement). Disassembly (used here) names ranges but proves
nothing about them.

---

## 8. What this record does not establish

* It does not show that any instruction range *implements* its source construct.
  DWARF and `addr2line` establish provenance; the absence of a discrepancy is not
  correspondence.
* It does not prove `mont_n0` is unreachable from signing; that is a source-level
  argument with a stated residual (§4.1), not a dynamic trace.
* It does not measure leakage. The `stage_private_scalar` observation is static.
* It does not cover `mont_mul_cios_*`, the field-domain ladder, or any other
  kernel. Only the targets in §3 are covered.
* It does not bind to the working tree. The fixed-width publication exists there
  but has no candidate bytes.
* Invalidation rule: any change to the candidate source, build inputs, flags, or
  to `resolve_frc10_extents.py` invalidates these extents. The record is bound to
  `44ed26db` (DSO, build-id `7678ec50`), DWARF `c39aeb18`, source `eea6f810`.

---

## 9. Reproduction

```sh
export OPENSSL_RS_SUBAGENT=1
python3 evidence/frc/resolve_frc10_extents.py
# writes evidence/frc/FRC10-EXTENTS.json and the scratch dumps
#        court/frc10/dwarf-info.txt, court/frc10/dwarf-ranges.txt,
#        court/frc10/full-disasm.txt
```

The generator verifies both digests before reading, prints one line per target,
and refuses (exit non-zero) on any digest mismatch. It writes only scratch under
`court/frc10/` (on disk, not tmpfs) and the one tracked JSON. No production
source is modified.

Verified equality used as a consistency check (not a refinement claim): every
out-of-line extent size equals its `nm` symbol size:

| symbol | `st_size` | extent bytes |
|---|---:|---:|
| `P256Scalar::invert` | `0x57a` | 1,402 |
| `P256Scalar::mul` | `0x39f` | 927 |
| `mont_reduce_into` | `0x43e` | 1,086 |
| `adopts_scalar` | `0x14a` | 330 |
| `sign_adopted` | `0xe04` | 3,588 |
| `try_sign_scalar_typed` | `0x86a` | 2,154 |
| `declassify_coordinate` | `0xef` | 239 |
