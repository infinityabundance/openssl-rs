# FRC-3 context classification — ECDSA signing secret-dependence queue

**Status:** classification of the committed T12 ctgrind populations. This is a
remediation queue, not a defect count and not a timing result.

## 1. Identity and scope

| item | value |
|---|---|
| subject | `target/debug/deps/openssl_rs-15836397857dcb1e` |
| sha256 | `96ed8327c491e2df2bf683361db64337ce380aa2719e5caa16f208ab5dbc1899` |
| profile | test (debug, opt-level 0), x86_64-linux |
| debug info | **none**: no `.debug_info` / `.debug_line`; function names come from `.symtab` only |
| shipped DSO | `artifacts/phase2/install/lib/libcrypto.so.3`, sha256 `6188dbdc…` — **not the subject** |
| inputs | `t12_sign.xml`, `t12_control.xml`, `t12_ex.xml` (hashes match `raw/MANIFEST.json`) |
| machine output | `evidence/frc3/classification.json` |
| tool | `evidence/frc3/tools/frc3_classify.py` |

Every statement below is scoped to the **debug test binary**. Nothing here is
evidence about the shipped DSO, and the two must not be conflated.

## 2. Method

- Diagnostics are parsed from the XML. **Deduplication identity is the ordered
  tuple of `<stack><frame><fn>` strings** (full stack). Valgrind's internal
  `<unique>` ids are not stable across runs and are deliberately not used.
- Per-context occurrence weight comes from `<errorcounts>`, not from the number
  of `<error>` elements.
- Leak records (`Leak_PossiblyLost`, `Leak_DefinitelyLost`) are counted
  separately and never treated as timing contexts.
- The A–E layer model (`B` = `src/ec/p256`, `C` = `src/bn`, `D` = generic
  EC/ECDSA driver, `A` = test harness, `E` = runtime/libc) is reused from the
  PFP-2 attributor (see §8).
- `engine_on_path` / `bn_on_path` mean a `p256` / `bn` frame occurs anywhere in
  the stack, not necessarily at the faulting instruction.
- Function-relative offsets were derived by subtracting the PIE load bias
  (`0x108000`) from the XML `<ip>` and looking up the containing `.symtab`
  symbol. The bias was validated against several known symbols. This is a
  derived offset, **not** a source line: the binary has no DWARF, and the XML
  has no `<line>` for Rust frames (its `<file>/<line>` entries are libc-only).
- No measurement was re-run. All numbers below come from the committed XML.

### Corpus accounting

| run | `<error>` contexts | uninit contexts | uninit weight | leak contexts | unique fn-stacks |
|---|---:|---:|---:|---:|---:|
| sign | 167 | 131 | 308 | 36 | 84 |
| control | 168 | 132 | 312 | 36 | 85 |
| ex | 76 | 42 | 43 | 34 | 27 |
| **merged** | | | | | **112** |

Merged signatures: 112 = 84 (sign) + 27 (ex) + 1 (control-only); the control run
contains every sign signature plus that one additional context. Control-only signature:
`a956ef7c015979d2` (weight 4), the deliberate branch at
`src/ec/ecdsa_ossl.rs:1270-1279`. The negative control fires exactly once, so
the detector is live.

The `344 / 348 / 77` "ERROR SUMMARY" figures in the receipt include leaks. The
memcheck-core weights are `308 / 312 / 43`; only those are classified here.

The receipt's `97 / 98` unique first-12-frame signatures are the all-record
counts: the uninit-only counts are `84 / 85`, and each run also has 13 unique
leak-stack signatures (`84+13 = 97`, `85+13 = 98`). The `ex` run is `27` uninit
plus `13` leak signatures. This classification is deliberately uninit-only.

## 3. Mechanism queue

`ctx` = deduplicated function-stack signatures. `weight` = sum of occurrence
counts; `sign+ex` excludes the control run, which repeats the sign population.

| id | mechanism | ctx | weight sign | weight ex | prohibited | route |
|---|---|---:|---:|---:|---|---|
| MECH-01 | variable-length BIGNUM storage (secret-derived top/len) | 12 | 110 | 0 | mixed: 2 yes, 10 undetermined | generic boundary; typed kernel feeds it |
| MECH-02 | generic variable-length division / reduction | 22 | 65 | 0 | yes | generic |
| MECH-03 | generic Montgomery scalar arithmetic + fixed-top padding | 47 | 69 | 42 | yes | generic |
| MECH-04 | generic variable-length multiplication | 10 | 22 | 0 | no (verification/public) | generic |
| MECH-05 | variable-time comparison / value predicates | 6 | 17 | 1 | mixed: 1 yes, 1 undetermined, 4 no | generic |
| MECH-06 | nonce derivation: private-scalar serialisation + candidate rejection | 8 | 10 | 0 | yes | generic |
| MECH-07 | affine coordinate special case (`Z == 1` / infinity) | 4 | 12 | 0 | undetermined | mixed: kG typed, affine generic |
| MECH-08 | typed P-256 kernel internals | 0 | 0 | 0 | not observed in T12; release status unestablished | typed |
| MECH-09 | test control and declassification | 2 | 1 | 0 | no | test-only |
| MECH-10 | unattributed uninitialised-value use (truncated stack) | 1 | 2 | 0 | undetermined | unknown |

Aggregate: **80 contexts / 166 sign + 42 ex occurrences are prohibited**, 16
contexts / 104 sign occurrences are undetermined, and 16 contexts / 38 sign +
1 ex occurrences are permitted. These are occurrence weights, not 80 defects.

## 4. Mechanisms in detail

### MECH-01 — variable-length BIGNUM storage (secret-derived top/len)

**Route.** Hybrid. The P-256 fixed-base comb and order inversion run in the
fixed-width typed kernel (`src/ec/mult.rs:787-789`,
`src/ec/p256/fixed_base.rs:598-666` and `:685-718`), but their result is written
back through `store_coordinate` into a generic `BIGNUM`
(`src/ec/smpl.rs:2643-2659`), whose `d: Vec<Limb>` is normalised by
`limbs::normalise` (`src/bn/limbs.rs:41-45`) or `normalise_branchless`
(`:63-77`). Every later clone, pad, allocation, copy and deallocation uses that
value-derived `len()`.

**Affected contexts (12).**
`039cb444bdf8872e, 3abbb774270ab324, 5273cee32f974b04, 5b3aca423ffd16ea,
78b650476a4b3dfc, 8032f306c5af4b00, 85753c400d188392, 9f82a738a7945399,
b7ca38e289337578, bbba85940e48ffba, d51c241f78cce681, e8ec4e923b19c4f2`

- `3abbb774270ab324` (36) and `5273cee32f974b04` (4): `normalise_branchless`
  under `store_coordinate` under `try_fixed_base_mul`. **Prohibited:
  undetermined** — the same generic write-back is used for x, y and z, so this
  signature cannot be assigned to one coordinate from the XML. x(R) becomes
  public (r = x mod q is published); y(R) and the pre-reduction values are not.
- `9f82a738a7945399` (16): the same write-back under `try_inverse_order`
  (k⁻¹). **Prohibited: yes** — k⁻¹ is not published.
- `5b3a…`, `b7ca…`, `039cb…`, `bbba…`, `8032…`, `8575…`, `d51c…`, `e8ec…`:
  `BN_copy`/`try_assign_limbs`/allocator paths copying R's coordinates.
  **Prohibited: undetermined**, same x/y/z ambiguity.
- `78b650476a4b3dfc` (5): `BN_clear_free` → `cleanse_storage` after
  `ECDSA_SIG_free`. **Prohibited: yes (conservative)** — the loop bound is the
  allocation's capacity, which can retain a pre-reduction secret-derived width
  even though `declare_signature_public` marked only `len*8` bytes.

**Observation.** `normalise`'s `while v.last()==0` is a conditional branch;
`normalise_branchless` removes that branch but still installs a
value-derived length. Downstream, the same length becomes an allocation size, a
`memmove` length, a slice bound or a deallocation size. Several contexts are
Rust debug UB checks (`*::precondition_check`, `assert_unchecked`,
`offset_from_unsigned`, `from_raw_parts`, `maybe_is_nonoverlapping`); those
specific conditionals are debug-only, but the underlying secret-derived length
is not.

**Repair.** Keep the signing interior in the typed fixed-width domain
(`P256Scalar`/`Canonical4`, `[u64; 4]`) and construct a normalised `BIGNUM` only
at the public output boundary. Where a `BIGNUM` must be written inside the
secret region, use a fixed-top representation whose length is public geometry.
`normalise_branchless` is not sufficient by itself: it still installs a
value-derived length, and `[profile.release] overflow-checks = true` turns its
arithmetic into conditional branches.

**Control.** The existing ctgrind cases must go to zero in the secret interior;
add a must-fire case that reads `d.len()`/`BN_num_bits` on a tainted scalar, and
run it in release as well (the debug `set_len` check and the release overflow
check are different detectors).

### MECH-02 — generic variable-length division / reduction

**Route.** Generic. `BN_nnmod` (`src/bn/arith.rs:545-591`) reduces with
`limbs::rem_fallible` → `divide_fallible` (`src/bn/limbs.rs:810-900`). The sign
setup uses it for `r = x(R) mod q` (`src/ec/ecdsa_ossl.rs:479-483`). The typed
`P256Scalar` reduction exists but is not used at this site.

**Affected contexts (22).**
`1289d21b589e0b48, 151056b21c413641, 1e44f8f5ae46b0c2, 2001d563d4df7ddd,
23ecf3012f7de8df, 4b7d888276d56021, 5b39ce33d062f7e5, 6be2db20b0b471e1,
6d8b00f790e99788, 7408cf5e2b8ecf67, 7506c4f9815095b9, 76e227ca01a8d23e,
8248f8b0ba5a506b, acc996e52f0537de, b4b06336547f691c, b5a4fd82484c0226,
c0d5ee8899c8b427, cc104fb05d0f7e17, ce1ed065926017b7, cea361b9e722534e,
f2a1d322c636b4ee, f2bd545ef5ec8709`

**Provenance.** `x(R)` from the nonce `k`; `k` is derived from `d` (and defined
randomness) in the complete-sign arm. **Prohibited: yes.**

**Observation.** `cmp` trims trailing zeros and returns early; the Knuth-D
quotient estimate is corrected by a value-dependent `while` loop; the add-back
`if t < 0` is value-dependent; scratch allocations are sized by operand
lengths; the remainder is stored through `normalise`.

**Repair.** Reduce in the typed order domain (`P256Scalar` /
`src/ec/p256/fixed_base.rs:711-713`) for P-256, both for `r` and for field
reductions. Keep generic `BN_nnmod` only for the public digest reduction at
`src/ec/ecdsa_ossl.rs:701`.

**Control.** Differential reduction against the authority plus a tainted
`BN_nnmod` canary that must still fire.

### MECH-03 — generic Montgomery scalar arithmetic and fixed-top padding

**Route.** Generic. The signing sequence at `src/ec/ecdsa_ossl.rs:751-777`
calls `BN_to_montgomery` and `BN_mod_mul_montgomery`
(`src/bn/mont.rs:784-949`), which clone operands (`parts_fallible`,
`src/bn/bignum.rs:310-315`), pad via `pad_to` (`src/bn/arith.rs:1604-1609`),
dispatch on operand length, and store through `normalise` or
`store_consttime` (`src/bn/bignum.rs:443-475`). The typed `P256Scalar`
Montgomery kernel is **not** on this path.

**Affected contexts (47).**
`09b93a107c98187a, 0f92d1e6fd7b746f, 12a5b70b9adf75db, 13556b07435f0b0b,
201504a93f217cb4, 2140d26ee5c3e53c, 29825efc1376cde9, 2b65c8a5b4bce470,
2c2872f1ae696b70, 3279700ebbe8b0de, 35a4a2a6e75ecca2, 3c15292651f42962,
459484ef6fca7ec0, 4ad5fb290c4f80a5, 4e5abc2656764f9e, 4f1c4f4d170bf214,
5d0aeb6803d9dfcf, 6223a4a11a7f6a34, 63213ad06c970ff2, 65294bf6fd2d5fb3,
65465a9d91c749bf, 6ddbd0762fc8b0df, 6e64b5b1d365aae9, 70e5f7ca2b4f0ce3,
776a7505ed19dadd, 77e579947f74f556, 7832c9e6c8acc1a0, 81dffd27c23b334c,
8af5b7f51fbce36d, 94dc0686550ae23e, 981373884b045cd9, 9d4dcb3698c9052d,
a49a7a707e432587, a7dc7dcbe66a0813, a97d42cc5ae6fb9d, b3047483cac220a4,
c0463ee4223b3361, c681a6205519eb6b, c7d09e4366716871, d31e25c3626fd85b,
d9ad9b8be62fe034, da5c79f05cf666f4, de5674517bc4807a, e22081b6218e33d5,
e55fa2f5bf2f8d26, ea9e46bbed01dc2a, ec499f1fe7ddc0e3`

**Provenance.** `r` (nonce-derived), `d` (private scalar), k⁻¹ (nonce-derived;
directly tainted in the `_ex` arm) and the `s` intermediate. **Prohibited:
yes.** This mechanism is the whole `_ex` population (42 of its 43 occurrences)
and most of the sign-final population.

**Observation.** Length dispatch (`ad.len() <= mc.n.len()`), copies whose length
is `min(secret len, public width)`, allocation/deallocation sizes, and the
`normalise`/`normalise_consttime` store. One context, `5d0aeb6803d9dfcf`, is an
allocation-failure `Option::branch`; its taint path is not obvious and is
flagged as secondary/unexplained. `35a4a2a6e75ecca2` and `e22081b6218e33d5` are
debug `set_len` checks inside `normalise_consttime`.

**Repair.** Implement `s = k⁻¹(m + r·d)` over the fixed-width `P256Scalar`
type, with the existing constant-time add and the typed Montgomery kernel.
This is the **highest-consequence repair** in the queue: it removes the length
oracle from the final secret arithmetic, covers both the complete-sign and `_ex`
arms, and touches `d`, k⁻¹ and `r` directly.

**Control.** The committed `ctgrind_ecdsa_sign_ex_taints_nonce_inverse` test
already taints both `kinv` and `d`; the typed implementation must drive it to
zero contexts. Retain a must-fire tainted-scalar branch as the negative control.

### MECH-04 — generic variable-length multiplication (verification)

**Route.** Generic `mul_fallible` (`src/bn/limbs.rs:589-615`) / `BN_mul`
(`src/bn/arith.rs:393`).

**Affected contexts (10).**
`03d51582199be17b, 17ea12d47844beef, 2773995765d7ca58, 3de4d9b79e43aca4,
82315b35266c34bf, 8d2ae224cb639f89, 8e649d1d12fe9ebf, 9f256da6b575abcb,
a14760d2548b3a39, aa0e294dd3dfbda0`

All are under `ossl_ecdsa_simple_verify_sig` (the source filter is
`ossl_ecdsa_simple_verify_sig` / `ECDSA_do_verify`). **Prohibited: no.**
Verification processes public data. They fire because the test taints `d` and
never declassifies the public key `Q = d·G`, so the harness over-taints. Marking
`Q` public after key generation would remove this population; that is a
harness improvement, not a product repair.

### MECH-05 — variable-time comparison and value predicates

**Route.** Generic `limbs::is_zero` (`src/bn/limbs.rs:323-325`, an
`Iterator::all` short-circuit), `limbs::cmp` (`:328-347`, trims and returns
early), `BN_is_zero`/`BN_is_one`/`BN_is_word` (`src/bn/bignum.rs:900-940`) and
`ossl_bn_is_word_fixed_top` (`:2234-2249`, `is_empty` branch then a
constant-time limb scan). The typed constant-time helpers exist but are not used
at these decision sites.

**Affected contexts (6).**
`21396fa18603086c, 4bf5c3ecac8362e6, 4dffd4493d3f586e, dbe87599b3fd3c18,
f582f9f7f2f5ba68, fc79e86b817984e1`

- `21396…`, `4dff…`, `fc79…`: `BN_ucmp` in verification. **No** (public).
- `4bf5c3ecac8362e6`: `BN_is_zero(s)` at `src/ec/ecdsa_ossl.rs:779`.
  **No** — s is the published output; the reject/accept boolean is permitted,
  and the magnitude the early exit leaks is also public.
- `dbe87599b3fd3c18`: `ossl_bn_is_word_fixed_top(k, 0)` at
  `src/ec/ecdsa_ossl.rs:461`. **Yes** — k is secret; the `k==0` *decision* is a
  negligible-probability rejection, but the `is_empty` branch is a real length
  predicate on k. The `i32::try_from` on the constant-time result may be a
  conservative-taint artefact rather than a true value branch; either way it is
  not established as harmless.
- `f582f9f7f2f5ba68`: an `ecdsa_sign_setup` top-frame branch at
  `src/ec/ecdsa_ossl.rs` (function offset `0x4c7`). **Undetermined** — without
  line information the XML cannot distinguish the inlined `BN_is_zero(r)` at
  L484 (r is published, permitted) from the `k==0` branch at L461 (secret). The
  separate `dbe87599…` context already covers the `ossl_bn_is_word_fixed_top`
  callee, which makes the inlined `r==0` branch the more likely reading, but it
  is not established.

**Repair.** Use constant-time equality/zero tests on fixed-width typed values
for secret operands; carry the decision as a mask until the authorised decision
point. A negligible-probability rejection may branch on the final mask, but must
not use a magnitude-dependent predicate. Predicates on public values need no
change.

**Control.** Paired operands with equal length but different leading-zero
structure, so an early-exit predicate is observable; retain a tainted-branch
must-fire case.

### MECH-06 — nonce derivation: serialisation and candidate rejection

**Route.** Generic. `ossl_bn_gen_dsa_nonce_fixed_top`
(`src/bn/rand.rs:905-972`) calls `BN_bn2binpad` on the private scalar
(`:966-972`), which reaches `padded_bytes` (`src/bn/bignum.rs:1503-1521`):
`bit_len(d)` (`src/bn/limbs.rs:350-355`, `rposition` early exit), `div_ceil(8)`,
then a fixed 96-byte write. The candidate range check is `BN_ucmp`
(`src/bn/arith.rs:1338-1349`). The nonce mask also stores through `normalise`
(`src/bn/bignum.rs:409-421`) via `ossl_bn_mask_bits_fixed_top`.

**Affected contexts (8).**
`1d5a6c0c4afd25da, 229bb938dd9e4ec7, 515843868c6a7b57, 7898ebb64eeb904d,
8f0f5d7b65c646f8, 96080001bcc22cba, ea5a67e149a6c6a4, f6751edb6688b464`

**Provenance.** `d`, serialised into `SHA-512(i ‖ d_padded ‖ digest ‖ random)`;
`k` inherits the taint. **Prohibited: yes** — the source comment at
`src/bn/rand.rs:963` says the fixed local buffer exists "to avoid exposing the
private key's length", which the value-dependent `bit_len` contradicts. The
rejection/redraw path itself is not exercised by this test (only the candidate
comparison is), so the acceptance timing is not measured.

**Observation.** `bit_len` loop bound, `div_ceil` conditional, `padded_bytes`
error path, `BN_ucmp` early exit, `normalise` trim in the fixed-top mask.

**Repair.** Extract `d` as fixed-width bytes for P-256 (reject a wider scalar
without branching on its value), use `bit_len_consttime` on a public width, and
make the fixed-top mask preserve width instead of calling `normalise`. Replace
the candidate range comparison with a constant-time comparison on the
fixed-width scalar.

**Control.** Vary the top-bit position of `d` (1, 2⁶⁴, 2²⁵⁵) and require an
identical trace; taint `d` and require zero nonce-derivation contexts after the
repair.

### MECH-07 — affine coordinate special case

**Route.** Mixed. `EC_POINT_mul` of the generator enters the fixed-base comb
(`src/ec/mult.rs:787-789`), which is typed. The affine conversion is generic:
`EC_POINT_is_at_infinity` → `BN_is_zero(Z)`
(`src/ec/smpl.rs:850-853`) and `BN_is_one(Z)` chooses the copy vs inversion arm
(`src/ec/smpl.rs:891-917`). The comb writes `z_value = 1 & !affine.infinity`
(`src/ec/p256/fixed_base.rs:653-656`), so for a finite result Z is the constant
1, but valgrind still tracks it as tainted through the masked select.

**Affected contexts (4).**
`0a651bbf7871fdf6, 4be530ed59a63c14, 55cfd005e6b64158, f35a06bd138490b1`

**Prohibited: undetermined.** The branch outcome is constant for a finite
result, and valgrind's definedness taint cannot distinguish "constant value
computed through a tainted mask" from "secret value". A value trace is needed
(taint Z at the write-back and require no context). The generic
`BN_is_one`/`BN_is_zero` implementation is nevertheless variable-time, so it
must not be relied on for a secret Z on other curves.

**Repair.** Represent Z at the typed boundary as public constant geometry and
avoid constructing a tainted BIGNUM for it; or take the inversion arm under a
mask. For non-P-256 groups the generic affine conversion remains variable-time
and needs separate treatment.

### MECH-08 — typed P-256 kernel internals

**Route.** Typed `src/ec/p256.rs`, `src/ec/p256/fixed_base.rs:598-666` and
`:685-718`; selected at `src/ec/mult.rs:465-477` and `:787-789` from the public
modulus identity.

**T12 contexts: zero.** No faulting frame in these three files is a `p256`
function. This is **not** a clean result. PFP-2's release-DSO measurement faulted
inside `mont_reduce_into` at its `src/ec/p256.rs:690` via `overflowing_sub`,
with two real conditional jumps (`jne`/`je`) on a secret-derived borrow; the
same function at `-O0` has no such branch, and PFP-2 notes that the debug sign
case reports zero `mont_reduce_into` contexts.

**Identity caveat — do not transfer that finding to HEAD.** PFP-2 is bound to
source identity `d2d93c7d1`. The current tree's `mont_reduce_into` is at
`src/ec/p256.rs:709-752` and uses `sub_borrow` (`:473-478`, `u128` wrapping
arithmetic), not `overflowing_sub`; current `p256.rs:690` is a doc comment. The
specific PFP-2 mechanism appears to have been replaced. Whether the replacement
is branch-free in a **release** build has not been measured. The T12 debug
population cannot answer it (no `p256` top frame), and no current release probe
is in this evidence set. The correct status is **release behaviour
unestablished**, not clean and not contradicted.

**Repair.** Re-measure the current typed kernel in release before claiming
cleanliness. Audit the current `sub_borrow`/carry sequence and any remaining
checked arithmetic for value-dependent branches on secret limbs.

**Control.** Re-run the PFP-2 minimal MONT probe against the current release
DSO. Its C harness assumes a stale `BigNum` limb-pointer offset and must be
re-derived first (a mismatch aborts with exit 13, so it fails safe).

### MECH-09 — test control and declassification

**Affected contexts (2).** `a956ef7c015979d2` (control-only, weight 4) is the
deliberate branch at `src/ec/ecdsa_ossl.rs:1270-1279`. `8f81e569f9d7eea3`
(weight 1) is `declare_signature_public` (`:1163-1175`). **Prohibited: no.**
The control is the negative control and must be retained. The declassifier marks
only `len*8` bytes, not spare capacity, which is why the teardown context
(MECH-01, `78b650…`) still sees tainted capacity.

### MECH-10 — unattributed uninitialised-value use

`764be2ff2f22f427` (weight 2, `UninitValue`): `limbs::cmp` directly below an
**empty `<fn>` frame** and libtest (`test::run_test`). The caller chain was
lost, so neither the operation nor its provenance can be established from this
XML. **Prohibited: undetermined.** This is not a classified signing context.

## 5. Prohibited vs permitted — the reading

- **Prohibited (80 contexts / 166 sign + 42 ex occurrences):** division and
  reduction of nonce-derived values (MECH-02), the final Montgomery arithmetic
  over `d`, k⁻¹, `r` and `s` (MECH-03), nonce serialisation/rejection
  (MECH-06), the k⁻¹ write-back and the destructor capacity (MECH-01), and the
  `k==0` predicate implementation (MECH-05).
- **Permitted (16 contexts / 39 occurrences):** verification contexts
  (MECH-04 and the verify predicates), the `s==0` rejection on the published
  output (MECH-05), the test control, and the harness declassifier. Verification
  is public-data processing; the harness over-taints `Q` and should declassify
  it.
- **Undetermined (16 contexts / 104 occurrences):** the x/y/z write-back mix
  (MECH-01), the affine `Z==1`/infinity special case (MECH-07), the ambiguous
  `r==0` vs `k==0` branch (MECH-05), and the truncated-stack `cmp` (MECH-10).
  These are not cleared; they need a value trace or line information.

## 6. Highest-consequence repair

**MECH-03 — move the final ECDSA scalar arithmetic onto the fixed-width
`P256Scalar` domain.** It accounts for 47 contexts and 111 weighted occurrences
across both secret populations (69 sign + 42 `_ex`), and it is the only
mechanism that operates directly on `d`, k⁻¹ and `r` together. It is followed by
MECH-02 (the nonce-derived `r` reduction) and MECH-01/MECH-06 (length oracles
and the private-scalar serialisation).

## 7. What these measurements do and do not establish

**They establish:**

1. The detector is live: the control adds exactly one context (weight 4) at the
   documented deliberate branch.
2. The debug test binary's signing interior produces many secret-derived
   observations in the **generic BIGNUM layers**, not in the typed P-256
   kernel's own top frames. The typed kernel is on the path for kG and inversion
   (`try_fixed_base_mul`, `try_inverse_order` appear in the stacks), but the
   reported sites are the generic write-back and the generic scalar arithmetic.
3. A specific, source-attributable queue of mechanisms exists, with the file and
   function for each.
4. The `_ex` population is confined to the final arithmetic; the complete-sign
   population covers nonce derivation, kG, inversion and final arithmetic.

**They do not establish:**

- **Anything about the shipped DSO `6188dbdc…`.** The subject is the debug test
  binary `96ed8327…`.
- **A timing result.** Memcheck definedness is not a timing measurement; no
  dudect samples were persisted (the raw manifests record the dudect raw
  population as absent). The FRC-3 receipt's "LEAK DETECTED" verdicts come from
  separate ctgrind/dudect slices and are not re-derived here.
- **Release behaviour.** The debug profile adds UB-check contexts that release
  removes, while release keeps arithmetic overflow checks. The two profiles
  detect different things. PFP-2's release finding (MECH-08) is bound to the
  older source identity `d2d93c7d1`; the current kernel code has changed and
  has not been re-measured in release, so its current status is unestablished.
- **That the typed kernel is clean.** A zero top-frame count is not a clean
  result. PFP-2's release measurement shows the kernel *can* acquire a
  compiler-introduced branch under `overflow-checks`; it is bound to an older
  source identity and does not establish the current candidate either way.
- **That every reported context is a real secret leak.** Valgrind taints whole
  values, so a masked select of a constant (notably Z = 1) stays tainted; the
  model has no declassification for `r`/`s` until the test calls
  `declare_signature_public`, and it does not declassify the public key `Q`.
- **Per-instruction source lines.** The binary has no DWARF; the XML has no Rust
  `<line>`. Function names, absolute IPs and derived function-relative offsets
  are available; exact source lines are not.
- **A complete nonce-rejection population.** The test exercises the candidate
  comparison but not rejection/redraw.
- **A complete account of the 8 `UninitValue` occurrences.** One signature
  (`764be2…`) has a truncated caller chain.
- **That the 80 "prohibited" contexts are 80 defects.** They are deduplicated
  stack signatures with occurrence weights; several are multiple observations of
  the same mechanism, and some are debug-only checks on a real length oracle.

## 8. PFP-2 apparatus — status

Located at
`evidence/performance-frontier/campaigns/PFP-2/ctgrind/repro-2026-11-26/`:
`minimal_mul.c`, `attribute.py`, `commands.txt`, `variance.txt`,
`dso-identity.txt`, `disassembly-mont_reduce_into.txt`, `README.md`.

**What still applies and was reused.** The A–E layer model in `attribute.py`
still matches the current tree (`src/ec/p256`, `src/bn`, `ec::mult`/`smpl`/
`ecdsa_ossl`/`field`/`curve`/`lib`, test harness, runtime). Its
`engine_on_path`/`bn_on_path`, nearest-crate-frame and normalised-stack ideas
are adopted in `frc3_classify.py`. The PFP-2 disassembly note remains the
strongest evidence about its own `p256.rs:690` site (source identity
`d2d93c7d1`) and the release overflow branch; it is cited under MECH-08 with
that identity attached.

**What does not apply unchanged.**

- `attribute.py` parses **text** valgrind logs and recovers `origin file:line`
  from them. The FRC-3 evidence is **XML**, and the subject has no DWARF, so its
  parser and line-origin columns cannot be reused. Only its classification
  model was reused.
- `minimal_mul.c` assumes the `BigNum` layout is `neg, flags, then Vec`, with the
  limb pointer at byte offset **8** (`BN_D_PTR_OFFSET 8`). The current
  `BigNum` (`src/bn/bignum.rs:92-99`) declares `d: Vec<Limb>` **first**, then
  `neg`, `flags`; the limb pointer offset is therefore different. The harness
  validates every limb against a defined value and aborts with exit 13 on a
  mismatch, so it fails safe rather than tainting the wrong bytes, but it must
  be re-derived (preferably via a compile-time `offset_of!`) before reuse.
- PFP-2's counts are release-DSO counts from a different taint population
  (`minimal_mul`, `EC_POINT_mul`, `--num-callers=24`) and are **not**
  interchangeable with the T12 debug-test counts. They were not merged into the
  queue.
- PFP-2's `sign-taint` mode and T12's `ctgrind_ecdsa_sign_taints_nonce_and_key`
  taint the same kind of input (private-key limb values, length defined), but
  the artefacts and profiles differ. The PFP-2 harness's layout validation is a
  useful pattern; its hard-coded offset is stale.

**Net status:** the apparatus is still relevant as an attribution *model* and
as a pointer to the typed kernel's release risk, but not as a drop-in parser or
binary harness for the current tree. Two assumptions are now false or stale:
the `BigNum` limb-pointer offset, and the assumption that PFP-2's `p256.rs:690`
site still describes HEAD (the code moved to `:709-752` and uses `sub_borrow`).
The PFP-2 result remains evidence that the typed kernel *can* acquire a
compiler-introduced secret-dependent branch under `overflow-checks`; it is not
by itself evidence about the current candidate.
