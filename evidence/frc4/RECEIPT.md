# FRC-4 — source-to-binary refinement, first slice (status: PARTIAL; correspondence NOT_ESTABLISHED)

```yaml
task:              FRC-4 (docs/FRC-TODO.md; docs/FORMAL-REFINEMENT-CERTIFICATION.md §3)
claim:             the deployed object code preserves the verified source properties,
                   including the reassembly question
artefact:          artifacts/phase2/install/lib/libcrypto.so.3
artefact_sha256:   6188dbdcdcb6d6883a258d53347a9615ca37954d15e808f00cdc5a11269dad52
build_id:          929a451c16f821efeabe38bd17f06ccf96193b6c (sha1)
toolchain:         rustc 1.98.1 (48a229cea 2026-09-01)  [DWARF producer; the pinned compiler]
source_identity:   HEAD d018d2ada08cbaa11d5d2ba15c8fca3099b6021b
verdict:           PARTIAL — objdump slice produced and read; correspondence NOT_ESTABLISHED;
                   reassembly question unsettled; blocker ABSENT_INSTRUMENT
date:              2026-11-28
```

## 1. Instrument inventory (measured, `command -v`, no install, no network)

| instrument | `command -v` result | exit |
|---|---|---|
| `saw` | not found | 1 |
| `crucible` | not found | 1 |
| `hol4` | not found | 1 |
| `isabelle` | not found | 1 |
| `hax` | not found | 1 |
| `lean` | not found | 1 |
| `fstar` | not found | 1 |
| `creusot` | not found | 1 |
| `verus` | not found | 1 |
| `refinedc` | not found | 1 |
| `bap` | not found | 1 |
| `radare2` | not found | 1 |
| `ghidra` | not found | 1 |
| `objdump` | `/usr/bin/objdump` | 0 |
| `llvm-mca` | `/usr/bin/llvm-mca` | 0 |

Every **machine-code proof** instrument (HOL Light, Isabelle/HOL, HOL4, Crucible,
SAW) and every Rust source-verification instrument (Lean, Creusot, Verus, Hax, F*,
RefinedC) is **absent**. The two present tools are a **disassembler** (`objdump`)
and a **performance analyzer** (`llvm-mca`); neither is a machine-code proof
instrument, so neither can settle FRC-4. Names already in `forensics/frc/TOOLS.json`
(`SAW`, `Isabelle/HOL`, `Lean`, `Creusot`, `Verus`) map to the absent commands
`saw`, `isabelle`, `lean`, `creusot`, `verus`; `hol4` is distinct from the already
registered `HOL Light`. `objdump`, `llvm-mca`, `Crucible`, `HOL4`, `Hax`, `F*`,
`RefinedC`, `BAP`, `radare2`, `Ghidra` were missing and are now recorded in
`forensics/frc/TOOLS.json` as `REFUSED` (see §5).

## 2. The proved primitives have no named object-code extent

The FRC-1 kernel `mont_n0` (`src/bn/arith.rs` L1592-1600) and the FRC-11 primitive
`mul_add_carry` (`src/bn/arith.rs` L1814-1819) are both **fully inlined**:

- `objdump -t` / `nm` list **no** `mont_n0` symbol and no `mul_add_carry` symbol;
- `strings` and `readelf --debug-dump=info` contain **no** surviving `mont_n0`
  name (the mangled name `…2bn5arith7mont_n0` is absent);
- `mont_n0` is inlined into **9** call sites (`src/bn/arith.rs` L2530, L5073,
  L5110, L5130, L5158, L5173, L5199, L5371, L5395), so there is no single extent;
- `mul_add_carry` is `#[inline(always)]` and is inlined into the P-256
  `wide_mul_into` / `mont_reduce_into` columns.

Consequence for FRC-4: the *proved bytes* do not exist as a named symbol. Object-code
correspondence for the proved primitives must be established against an **inlined
extent** (interleaved into callers), which is exactly the reassembly/inlining
complication the FRC-4 acceptance text names. This receipt does **not** resolve that.

## 3. Concrete objdump slice: `ec::p256::wide_mul_x86`

The smallest **resolvable** arithmetic helper in the P-256 field kernel (the domain
FRC-11 explicitly ties to `mul_add_carry`) with a non-trivial arithmetic body.

| field | value |
|---|---|
| symbol | `_RNvNtNtCs9b9li1tRnxb_10openssl_rs2ec4p25612wide_mul_x86` |
| address | `0x5095c0` |
| size | `0x18c` (396 bytes) |
| extent | `0x5095c0..0x50974c` |
| source | `src/ec/p256.rs` L1042-1064 |
| DWARF name | `openssl_rs::ec::p256::wide_mul_x86` (via `addr2line -f -C`) |
| line info | `:?` — the shipped DWARF gives function identity, not per-address line numbers |
| disassembly | `/tmp/frc4_wide_mul_x86.dis` (120 lines: 16 `mulx` + `add`/`adc`/`setb`/`movzx` carry chain + ABI frame) |

### Instruction accounting (manual, not a proof)

The source body (`LIMBS = 4`, fully unrolled) is:

```rust
unsafe fn wide_mul_x86(a: &[Limb; LIMBS], b: &[Limb; LIMBS], out: &mut [Limb; 9]) {
    use core::arch::x86_64::{_addcarry_u64, _mulx_u64};
    out.fill(0);
    for i in 0..LIMBS {          // 4
        let mut carry = 0u64;
        for j in 0..LIMBS {      // 4
            let mut hi = 0u64;
            let lo  = _mulx_u64(a[i], b[j], &mut hi);            // -> mulx
            let mut lo1 = 0u64;
            let c1 = _addcarry_u64(0, lo, out[i + j], &mut lo1); // -> add/adc
            let mut lo2 = 0u64;
            let c2 = _addcarry_u64(0, lo1, carry, &mut lo2);     // -> add/adc
            out[i + j] = lo2;                                    // -> store
            let mut hi1 = 0u64;
            let _ = _addcarry_u64(0, hi, c1 as u64, &mut hi1);   // -> add/adc/setb
            let mut hi2 = 0u64;
            let _ = _addcarry_u64(0, hi1, c2 as u64, &mut hi2);  // -> add/adc/setb
            carry = hi2;
        }
        out[i + LIMBS] = carry;                                  // -> store
    }
}
```

Every instruction in the slice is accounted for by one of four stated origins:

1. **System V AMD64 ABI frame** — the `push`/`pop` of `rbp r15 r14 r13 r12 rbx`
   (callee-saved registers the body uses as scratch) and the final `ret`. ABI
   obligation, not source semantics.
2. **`_mulx_u64` → `mulx`** — exactly 16 (one per `(i,j)` column), each computing
   a 64×64→128 product.
3. **`_addcarry_u64` → `add`/`adc`/`setb`/`movzx`** — the 5 carry additions per
   inner iteration, lowered by LLVM to a scheduled `add`/`adc`/`setb` carry chain
   (note: **not** `adcx`/`adox`; the intrinsic's carry semantics are preserved but
   the ADX instruction selection is not what a naive reading predicts).
4. **`out.fill(0)` + column stores** — one `mov [r8+0x40],0` for `out[8]`
   (`out[0..8]` are all written by the multiply) and the eight stores
   `[r8]…[r8+0x38]` for `out[0..7]`.

This is a **manual correspondence by inspection** (objdump + reading). It is **not**
a refinement proof: no machine-checked semantics, no Hoare triple over the bytes,
no translation validation. "Every instruction is accounted for" here means "every
instruction has a stated origin in the ABI or in the source intrinsic", not "the
sequence is provably the compilation of the source".

## 4. The reassembly question, stated plainly

**Is the emitted instruction sequence derivable from the source under a named
semantics?** Not established. It is *plausibly* the LLVM lowering of the
`core::arch` intrinsics (`_mulx_u64`, `_addcarry_u64`) plus the System V ABI, but
"plausibly" is not "checked". Establishing it mechanically would require either:

- a **machine-code proof** — a HOL Light / Isabelle/HOL Hoare triple over the
  *actual* `0x5095c0..0x50974c` byte sequence, checked against the object file
  (the s2n-bignum bar), or
- **translation validation** — a per-run check that the rustc 1.98.1 output for
  `src/ec/p256.rs` L1042-1064 preserves the source semantics (no implementation is
  selected; the register records the mechanism as `REFUSED`).

No machine-code prover is admitted on this venue (§1), so the settling instrument
is **`ABSENT_INSTRUMENT`**. The exact tools that would settle it are **HOL Light**
(or **Isabelle/HOL**), run against the exact artefact digest above; `objdump`/`llvm-mca`
cannot, and are refused for the proof class.

## 5. Register update

`forensics/frc/TOOLS.json` gained 10 `REFUSED` entries (`Crucible`, `HOL4`, `Hax`,
`F*`, `RefinedC`, `BAP`, `radare2`, `Ghidra`, `objdump`, `llvm-mca`), each with a
`refusal_reason` (not installed, or present-but-not-a-prover for `objdump`/`llvm-mca`)
and a `verification.state = UNVERIFIED` with a settling method.
`docs/SPECIFICATION-HIERARCHY.md` §3 now names all 25 tools (was 15).

`python3 forensics/tools/frc_registers.py check` →
`frc: frontier=15 levels=6 edges=5 tools=25 admitted=1 refused=24 unverified=23 codes=FR_OK`
(exit 0).

## 6. Reproduction

```
command -v saw crucible hol4 isabelle hax lean fstar creusot verus refinedc bap radare2 ghidra objdump llvm-mca
sha256sum artifacts/phase2/install/lib/libcrypto.so.3
objdump -t artifacts/phase2/install/lib/libcrypto.so.3 | grep -E 'wide_mul_x86|mont_n0|mont_mul'
objdump -d -M intel --start-address=0x5095c0 --stop-address=0x50974c \
  artifacts/phase2/install/lib/libcrypto.so.3 > /tmp/frc4_wide_mul_x86.dis
addr2line -e artifacts/phase2/install/lib/libcrypto.so.3 -f -C 0x5095c0
python3 forensics/tools/frc_registers.py check
```

## 7. Honest limit

- Correspondence is **`NOT_ESTABLISHED`**: the slice is read, not proved; a pattern
  match (16 `mulx` ↔ 16 `_mulx_u64`) is not a refinement argument.
- The proved primitives (`mont_n0`, `mul_add_carry`) are inlined and have **no
  named extent**; `wide_mul_x86` is a *related* resolvable helper, not one of the
  proved primitives.
- The "shipped bytes are the proved bytes" check is **`NOT_RUN`** (no machine-code
  prover; the source-level proofs used Kani's nightly-2026-08-21, not the pinned
  1.98.1 that built this DSO).
- Nothing here moves `evidence/frc/RECEIPT.md` or the registers to a discharged
  state; FRC-4 stays `TODO` with the dated `PARTIAL` note below it in the queue.

## 8. Inlined-extent resolution — refused, no embedded DWARF for `openssl_rs`

`python3 evidence/frc4/resolve_extent.py` applied PFP-54's inlined-extent method
(`evidence/performance-frontier/campaigns/PFP-54/resolve_extent.py`) to the
**embedded** DWARF of this DSO (no detached companion exists for `6188dbdc…`).
The method is measured, and the measured answer is a refusal:

- the embedded `.debug_info` is DWARF4 and holds **644** compilation units, from
  two producers — `clang LLVM (rustc version 1.98.1 …)` (the `std`/`core`/`alloc`/
  `panic_unwind`/`std_detect`/`hashbrown`/`libc`/`memchr` `.rs` crates) and
  `clang version 22.1.0-rc2` (the `compiler-builtins` C files);
- **no** compilation unit names `openssl_rs`, and the crate disambiguator
  `9b9li1tRnxb` is absent from the DWARF info (`openssl_rs_crate_hash_in_dwarf_info = false`;
  it is present only in the non-stripped `.symtab`, hence the earlier
  `wide_mul_x86` name via `addr2line -f`);
- consequently **`mont_n0` has 0 abstract subprograms and 0 inlined subroutines,
  and `mul_add_carry` has 0 and 0** in the embedded DWARF — there is no
  `DW_AT_low_pc`/`DW_AT_high_pc`/`DW_AT_ranges` instance to collect, and no
  concrete caller to attribute;
- the raw DSO bytes contain the substrings `mont_n0`, `mul_add_carry`, `7mont_n0`,
  `13mul_add_carry`, `5arith7mont_n0`, `5arith13mul_add_carry` **0 times each** —
  neither symbol nor DWARF carries the names.

So the extent is **not resolved**; `INLINE-EXTENTS.json` records
`correspondence: "EXTENT_UNRESOLVED_EMBEDDED_DWARF_ABSENT"` and
`not_claimed: "EXTENT_RESOLVED_ONLY"`. A disassembly cross-check observes the
6-round Newton `imul` sequence of `mont_n0` inside its single production caller
`mod_exp_core_consttime_staged` (`0x195360`, size `0x38f`): 12 `imul` + 6
`sub`/`add` over `0x19545a..0x1954ca`, matching `inv = inv * (2 - m0*inv)` with
`wrapping_neg` folded into round 6. That is a pattern observation of a plausible
body, **not** a measured extent and **not** refinement. The proved primitives
still have no named object-code extent, and FRC-1/FRC-11 still cannot name a
range inside the artefact.

## The rebuild that would produce the DWARF (blocked, 2026-11-28)

The extent resolution needs crate DWARF, which this artefact does not contain.
The recipe is PFP-54's, unchanged:

1. `CARGO_PROFILE_RELEASE_DEBUG=1 bash forensics/tools/build_phase2.sh` in the court;
2. split the debug companion from the shipped object and confirm, as PFP-54 did,
   that the `.text` digest is identical before and after stripping and that the
   GNU build-id matches the shipped `929a451c…`;
3. run `evidence/frc4/resolve_extent.py` against the companion for `mont_n0` and
   `mul_add_carry`.

**Not started.** At the time of writing `free -g` reported `available 20 GiB`,
`Swap free 17 GiB`; the build class requires `available >= 24 GiB`. The refusal is
the memory gate, not the tool. A later attempt must re-measure and, if the figure
is still short, wait rather than lower the floor.

## The release-debug rebuild, measured (2026-11-28)

The build was run at last, under a calibrated floor (`available 21 GiB`, 4 GiB
cap, one command at a time), and it produced two findings that change the
problem.

### 1. The rebuild is not byte-reproducible

| property | shipped artefact | rebuilt with `CARGO_PROFILE_RELEASE_DEBUG=1` |
|---|---|---|
| whole-file sha256 | `6188dbdc…` | `57871b76…` |
| stripped sha256 | `6188dbdc…` | `fce7ca73…` |
| `.text` sha256 | `d9078cbb…` | `ff905c89…` |
| GNU build-id | `929a451c…` | `12ecd362…` |

PFP-54's correspondence precondition is that `.text` and the build-id are
identical before and after stripping. Here **neither matches the shipped
artefact**. So even if the extents were resolved in this build, they would not
describe the bytes that ship. A detached-DWARF proof cannot bind to `6188dbdc`
until the build is reproducible or the artefact is rebuilt from the exact
recorded inputs and that new digest becomes the shipped one.

### 2. `debug = 1` emits no inline DIEs for these symbols

The debug build is 36.69 MB and its DWARF names `openssl_rs` 25,596 times, so
crate debug info is present. But `mont_n0` appears **0 times in 3,870,656
lines** of `readelf --debug-dump=info`: `-C debuginfo=1` gives line tables, not
inlined-subroutine DIEs. PFP-54's note that `debug = 1` "carries inlined-subroutine
DIEs" does not hold for these symbols in this build.

The next attempt needs `CARGO_PROFILE_RELEASE_DEBUG=2` (or
`-C debuginfo=2`), and it needs the reproducibility question answered first,
because a proof about a non-reproducible build is a proof about nothing that
ships.

### State

`artifacts/phase2` was restored to the shipped bytes after the build; the debug
object and the full DWARF dump are at `/tmp/frc4-debug-libcrypto.so.3` and
`/tmp/frc4-dwarf.txt`. No extents are claimed.

## Correction (2026-11-28, later): the comparison does not show non-reproducibility

The section above says the rebuild "is not byte-reproducible". **That claim is
withdrawn.** The shipped artefact was built with no debug information; the
rebuild used `debug = 1`. Two different configurations are not expected to agree:

* GNU `ld`'s build-id hashes the whole linked output, debug sections included,
  so it must change when debug information does;
* `.text` can move because debug information can shift layout and the addresses
  code refers to, and LLVM does not guarantee that debug info leaves codegen
  untouched.

Same-configuration builds in fresh target directories have matched byte for byte
in this project many times (for example `842efa27`, `6302e05a`, `5b52e473`), so
the comparison does not test reproducibility.

### The narrower, correct finding

**The shipped artefact is not the stripped output of a debug build.** Detached-DWARF
correspondence therefore fails *by construction* for `6188dbdc`, not because of
nondeterminism. The measurement that remains true is the second one: at
`debug = 1`, `mont_n0` appears 0 times in 3,870,656 DWARF lines, so the inline
DIEs these symbols need are absent at that level. `debug = 2` is untested here.

### The fix is a release-process change, not a reproducibility campaign

1. Build the release candidate **once** at `debug = 2`.
2. Split the debug information into a detached companion.
3. Strip, and ship the stripped file.
4. Then the build-id and `.text` correspond **by construction**, and PFP-54's
   checks pass on the shipped bytes.

The shipped digest will change once. That is a new identity, not a defect. Before
the release depends on it, build twice at `debug = 2` from identical inputs and
compare the two outputs: that is the actual reproducibility check, and it has
not been run.
