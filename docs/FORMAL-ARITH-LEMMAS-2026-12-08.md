# FORMAL-ARITH — exact lemma statements and proof plan

Status: **OPEN**. Prepared 2026-12-09 at `staging` HEAD `bc3d9d2ce`. This
document drafts the obligation named by `FORMAL-ARITH` in `docs/TODO-LEDGER.json`
and `docs/REMAINING-TODOS-2026-12-08.md` §A/§E (P3). **Every lemma below is
STATED; none is PROVED.** No Lean, F*, hax or other proof artefact exists in
this tree, and no proof tool was run. The ledger status therefore does not move.

The requirement, verbatim from `docs/REMAINING-TODOS-2026-12-08.md`:

> machine-checked arithmetic proofs … draft lemma statements for the
> `checked_mul`/`checked_add` sites plus a proof plan; proving needs the toolchain

The ledger's old `evidence` text ("reference models exist; proofs not") is not
accurate for this item. The only reference models present in the tree are the
Python models under `forensics/reference/*` (ML-KEM, ML-DSA, SLH-DSA, Keccak,
curve constants), identified by their file names and `.log` receipts as **PQ
algorithm arithmetic** models; no model of the allocation-extent arithmetic
treated here was found, and they cannot be replayed against it. What exists for
the target sites is the Rust source, its `SAFETY` prose, the C authority's
corresponding expression, and tests; no mathematical model and no
machine-checked theorem was found. That correction is carried into the ledger.

---

## 1. Scope: the arithmetic candidates

The candidates are the `checked_mul` / `checked_add` expressions that size,
guard or index a memory operation. The primary candidate is the generic
allocation helper; the exported array allocators and the per-module extent
helpers are the same lemma shape. The inventory below is the `checked_*`
population in the files named by the campaign records
(`forensics/memory-safety/campaign/safe-c33/PERFILE-INDEX.md`, AGENTS.md §3),
plus the helpers those records point at. It is a **source inventory**, not a
claim that every occurrence has been modelled.

### 1.1 Primary candidate — `OwnedBlock<T>`

`src/asn1/owned.rs` (the generic alloc helper audited by AGENTS.md §3):

| id | Rust item | exact expression | operand type | allocation call |
|---|---|---|---|---|
| A1 | `OwnedBlock::<T>::malloc` (`:54-70`) | `count.checked_mul(core::mem::size_of::<T>())` (`:63`) | `usize × usize → Option<usize>` | `CRYPTO_malloc(s, file, line)` (`:66`), extent `s` |
| A2 | `OwnedBlock::<T>::zalloc` (`:78-91`) | same (`:84`) | `usize × usize` | `CRYPTO_zalloc(s, file, line)` (`:87`), extent `s`, zeroed |
| A3 | alignment gate (`:59-61`, `:80-82`) | `align_of::<T>() > SEAM_MALLOC_ALIGN` | `usize` const | none; refusal |
| A4 | `OwnedBlock::<T>::from_raw` (`:103-115`) | `addr().is_multiple_of(align_of::<T>())` | `usize` | none; re-adoption of a caller pointer |
| A5 | `Drop` (`:139-154`) | `CRYPTO_free(ptr, file, line)` | pointer | release |
| A6 | `into_raw` (`:130-134`) | `mem::forget(self)` | ownership | transfers |

`SEAM_MALLOC_ALIGN` is `core::mem::align_of::<*mut c_void>()`
(`src/mem_coords.rs:27`), i.e. 8 on the pinned x86_64 target.

### 1.2 Exported C array/aligned allocators — `src/runtime/mem.rs`

| id | Rust item | exact expression | notes |
|---|---|---|---|
| B1 | `CRYPTO_calloc` (`:707`) | `num.checked_mul(size)` (`:714`) | on `None`: raise `CRYPTO_R_INTEGER_OVERFLOW`, return NULL |
| B2 | `CRYPTO_malloc_array` (`:740`) | `num.checked_mul(size)` (`:746`) | on `None`: raise, return NULL |
| B3 | `CRYPTO_aligned_alloc` (`:770`) | `num.checked_add(align)` (`:791`) | `align==0` becomes `size_of::<*mut c_void>()`; `*freeptr` cleared first |
| B4 | `CRYPTO_aligned_alloc_array` (`:831`) | `num.checked_mul(size)` (`:843`) | `size==0` short-circuits `total=0`; `*freeptr=null` on overflow |
| B5 | `CRYPTO_realloc_array` (`:922`) | `num.checked_mul(size)` (`:930`) | on `None`: return NULL without releasing `addr` |
| B6 | `CRYPTO_clear_realloc_array` (`:957`) | `old_num.checked_mul(size)` (`:969`), then `num.checked_mul(size)` (`:978`) | either overflow refuses before release/cleanse |

### 1.3 `checked_add` extent and bound sites

| id | Rust item | exact expression | memory use |
|---|---|---|---|
| C1 | `ssl::ssl_rsa::extension_append_length` (`src/ssl/ssl_rsa.rs:1217`) | `extension_length.checked_add(extension_contextoff(version))` (`:1218`) | `OwnedBuf::new_zeroed_released(sinfo_length)`; `extension_append` writes `s` bytes |
| C2 | `passphrase::do_ui_passphrase` (`src/passphrase.rs:553`) | `pass_size.checked_add(1)` | two `CRYPTO_zalloc(buf_size)` buffers (`:595`, `:627`); `Drop` clear-frees `buf_size` |
| C3 | `passphrase` cache (`src/passphrase.rs:725`) | `len.checked_add(1)` guarded by `len <= pass_size` | `CRYPTO_clear_realloc(cached, cached_len, cache_len)` |
| C4 | `asn1::string` joined length (`src/asn1/string.rs:811,820,830`) | `length.checked_add(sep_len)` (`:811`), `length.checked_add(cur_len)` (`:820`), then `length.checked_add(1)` (`:830`) | `OwnedBlock::new(alloc_len)`; copy + NUL |
| C5 | `asn1::d2i` joined error length (`src/asn1/d2i.rs:1214,1347`) | `total.checked_add(n)` (`:1214`), then `total.checked_add(1)` (`:1347`) | joined error buffer |
| C6 | `asn1::tasn_prn` radix prefix (`src/asn1/tasn_prn.rs:680`) | `len.checked_add(3)` | temporary render buffer |
| C7 | `ct::ct_oct` encoded extents (`src/ct/ct_oct.rs:409,418-420,428`) | `4 + sig_len`; `43 + ext_len + 4 + sig_len`; `len2 + 2 + sct_len` (chained `checked_add`) | SCT encoding allocation sizes |
| C8 | `runtime::conf::def` extent sums (`src/runtime/conf/def.rs:563,707,1391-1392,1885`) | `from_len.checked_add(1)`; `strlen(p).checked_add(buf.length)` then `checked_sub`; `strlen(dir).checked_add(strlen(inc))` then `checked_add(2)`; `pathlen.checked_add(namelen)` then `checked_add(2)` | `BUF_MEM_grow` / `OwnedBuf::new_zeroed`; copies of the summed lengths |
| C9 | `params` size (`src/params/mod.rs:2249`) | `sz.checked_add(usize::from(type_ == UTF8 || sz == 0))` | allocation extent for a parameter copy |
| C10 | `params` packet writer (`src/params/mod.rs:3063`) | `written.checked_add(q.data_size)` | capacity guard before a `data_size`-byte copy |
| C11 | `runtime::bio::bss_mem::mem_write` (`src/runtime/bio/bss_mem.rs:391`) | `blen.checked_add(inl as usize)` | `BUF_MEM_grow_clean(newlen)`; copy `inl as usize` at `blen` |

### 1.4 Signed `checked_add` sites

| id | Rust item | exact expression | use |
|---|---|---|---|
| D1 | `asn1::text::a2i_ASN1_INTEGER` (`src/asn1/text.rs:521,526`) | `num.checked_add(i)`, then `new_num.checked_add(i)` (`c_int`) | growth extent `new_slen as usize` |
| D2 | `asn1::text::a2i_ASN1_STRING` (`src/asn1/text.rs:711,716`) | same | growth extent `new_slen as usize` |
| D3 | `asn1::d2i` header extent (`src/asn1/d2i.rs:616`) | `(hdrlen as c_long).checked_add(plen)` | `hdrlen + plen` length comparison |
| D4 | `asn1::d2i` recursion depth (`src/asn1/d2i.rs:483,1662`) | `depth.checked_add(1)` | recursion bound |

Out of scope for this lemma set, but named so the boundary is explicit:
`CRYPTO_strdup`/`CRYPTO_strndup`'s `len + 1` (`src/runtime/mem.rs:1082`,
`:1114`) are **not** `checked_add` sites; their safety rests on the
`strlen`/`strnlen` bounds and the NUL-termination precondition, a separate
lemma family. `CRYPTO_memdup`'s `siz >= i32::MAX` guard (`:1050`) is a refuse
threshold, not an extent proof.

---

## 2. Notation and model

Let `W = 2^64` for the pinned `x86_64-unknown-linux-gnu` target. `usize` values
are `w ∈ [0, W)`. For a concrete monomorphisation of `T`:

- `sz(T) = core::mem::size_of::<T>()`, a compile-time constant in `[0, 2^63-1]`;
- `al(T) = core::mem::align_of::<T>()`, a power of two in `[1, 2^63]`;
- `SEAM = SEAM_MALLOC_ALIGN = 8`;
- `mul_ok(a,b) ⇔ a·b < W`; `checked_mul_r(a,b) = Some(a·b)` when `mul_ok`, else `None`;
- `add_ok(a,b) ⇔ a+b < W`; `checked_add_r(a,b) = Some(a+b)` when `add_ok`, else `None`.

The allocation seam is modelled by partial functions `Alloc(n)` and `AllocZ(n)`
from byte counts to blocks, with the following **axiom schema** (each
instantiation is an assumption, not a theorem of this repository):

```
A-ALLOC  Alloc(n) = None
      ∨ ∃b. Alloc(n) = Some b ∧ usable(b) ≥ n ∧ align(b) ≥ SEAM ∧ live(b)
A-ZERO   AllocZ(n) = Some b ⇒ Alloc(n) = Some b ∧ ∀i<n. byte(b,i) = 0
A-FREE   Free(b) is defined only for a live block b and makes it dead exactly once
A-ZST    Alloc(0) is unconstrained: it may be None or a live block of usable extent 0
```

`usable(b) ≥ n` (not `= n`) is deliberate: `src/runtime/mem.rs` documents that
`malloc` returns "either NULL or a block of at least `n` bytes" (`:212`), which
is the libc contract the default arm relies on.

An `OwnedBlock<T>` is well-formed, `Wf(ob)`, when:

```
Wf(ob) ⇔ live(ob.ptr) ∧ usable(ob.ptr) ≥ s ∧ align(ob.ptr) ≥ al(T)
       ∧ exclusive(ob.ptr) ∧ s = count·sz(T) is the extent it was built with
```

and its `Drop` calls `Free(ob.ptr)` exactly once with the stored `file`/`line`.

---

## 3. Lemma statements

Each lemma is stated over the model of §2. "STATED" means the statement is
written; it does **not** mean proved. No lemma below is claimed to hold of the
compiled binary; see §7.

### L1 — `OwnedBlock<T>::malloc` / `zalloc` (A1, A2)

**Precondition.** `T` is a sized type; no guard on `count` or the allocator
(the function is safe).

Let `p = count.checked_mul(sz(T))`.

1. **Arithmetic exactness.** `p = Some(s)` iff `mul_ok(count, sz(T))`, and then
   `s = count · sz(T)` mathematically and `s < W`.
2. **Refusal before allocation.** If `al(T) > SEAM` or `p = None`, the function
   returns `None` and neither `CRYPTO_malloc` nor `CRYPTO_zalloc` is called.
   Consequently no block is allocated on either refusal path.
3. **Allocation success.** If `al(T) ≤ SEAM` and `p = Some(s)`:
   - if `Alloc(s) = None` (resp. `AllocZ(s) = None`), the function returns
     `None` and no block is owned;
   - if `Alloc(s) = Some b` (resp. `AllocZ(s) = Some b`), it returns
     `Some(ob)` with `ob.ptr = b`, `ob.file`/`ob.line` as passed, and
     `usable(b) ≥ s`, `align(b) ≥ al(T)`. For `zalloc`, additionally
     `∀i<s. byte(b,i) = 0`.
4. **Well-formedness and extent.** In case 3(b), `Wf(ob)` holds and the byte
   range `[ob.ptr, ob.ptr + i)` is inside the allocation for every `i ≤ s`.
5. **Single release.** `Drop(ob)` calls `Free(ob.ptr)` exactly once; `into_raw`
   suppresses it; `from_raw` re-establishes ownership only for a non-null,
   `al(T)`-aligned pointer, and returns `None` otherwise without freeing.

The step `align(b) ≥ SEAM ≥ al(T)` uses that both alignments are powers of two;
it is exactly the point where assumption **AS-ALLOC-ALIGN** (below) is consumed.

**Corollary L1.0 (zero extent).** If `sz(T) = 0` or `count = 0`, then
`s = 0`; by A-ZST the result is either `None` or a live zero-extent block. No
lemma permits a byte access through that block.

### L2 — `CRYPTO_aligned_alloc` (B3)

Let `a = if align = 0 { size_of::<*mut c_void>() } else { align }` and let
`t = num.checked_add(a)`.

**Precondition.** `freeptr` is NULL or writable for one pointer (the function's
C contract). Before any arithmetic the function stores `*freeptr = null`.

1. If `t = None`, it returns NULL, raises `CRYPTO_R_INTEGER_OVERFLOW`, performs
   no allocation, and `*freeptr` remains null. No pointer is leaked because no
   pointer was produced.
2. If `t = Some(u)`, then `u = num + a` mathematically and the call forwards
   exactly `u` to the aligned allocator.
3. **Conditional postcondition.** If the aligned allocator returns a non-null
   `p`, then `p` is `align`-aligned and `*freeptr` names the block to release;
   the `a` bytes of alignment slack are part of the `u`-byte request. This part
   is **not** proved by the overflow check; it is the external aligned-allocator
   contract **AS-ALIGNED**.

### L3 — exported array allocators (B1, B2, B4, B5, B6)

For each function, let `p = num.checked_mul(size)`.

1. **Refusal.** If `p = None`, the function returns NULL, raises
   `CRYPTO_R_INTEGER_OVERFLOW`, calls no allocator, and (for B5/B6) does not
   free or cleanse `addr`. B6 checks `old_num.checked_mul(size)` **before**
   `num.checked_mul(size)`; overflow of either refuses before any release.
2. **Exact request.** If `p = Some(t)`, then `t = num · size` mathematically
   and `t < W`; the forwarded byte count is exactly `t`. For B1 (`calloc`) the
   forwarded call is `CRYPTO_zalloc(t)`, so the zeroing covers exactly `t`
   bytes. For B4, `size = 0` yields `t = 0` without the checked product; the
   product is mathematically 0 either way.
3. **Postcondition on success.** If the underlying allocator returns non-null
   `b`, then `usable(b) ≥ t` by A-ALLOC. For B5/B6 the caller's `addr` must be
   NULL or live with usable extent `≥ old_num · size`; that is an **external
   precondition**, not established by the arithmetic (AS-REALLOC).

### L4 — `checked_add` as an allocation extent (C1–C9)

**Schema.** Let `s = a.checked_add(c)`, used as the extent of a fresh block,
with a write of `a` bytes at offset 0 and at most `c` further bytes at offset
`a`.

1. If `s = None`, the caller refuses (returns 0/NULL/false) before allocating
   or copying; no wrapped extent is used.
2. If `s = Some(u)`, then `u = a + c` mathematically, `u < W`, `u ≥ a`, and an
   allocation of usable extent `≥ u` covers `[0, u)`; in particular the range
   `[a, a+c)` is in bounds. The terminator/prefix byte at index `a` is in
   bounds whenever `c ≥ 1`.

Instantiations:

- **C1.** `a = extension_length`, `c = extension_contextoff(version) ∈ {0,4}`,
  `u = sinfo_length`. `OwnedBuf::new_zeroed_released(u)` supplies extent `≥ u`;
  `extension_append` writes the `c` context bytes at `0..c` and
  `copy_nonoverlapping(extension, serverinfo.add(c), a)`, i.e. `c + a = u`
  bytes in total. The in-bounds claim needs `extension_append`'s own
  `# Safety` premise (`serverinfo` writable for `u`), which the caller
  establishes from the checked length.
- **C2.** `a = pass_size`, `c = 1`, `u = buf_size`. Both buffers are
  `CRYPTO_zalloc(buf_size)`; `Drop` clear-frees exactly `buf_size`; the UI is
  told `maxsize = pass_size as c_int`. The extent lemma gives `buf_size ≥
  pass_size + 1`; the UI write bound additionally needs **AS-UI** (the UI method
  writes at most `maxsize` bytes and NUL-terminates) and the `as c_int`
  conversion for `pass_size > i32::MAX` (AS-CAST).
- **C3.** `a = len`, `c = 1`, guarded by `len ≤ pass_size`; `u = cache_len`.
  The copy of `len` bytes and the NUL at index `len` fit in `u`.
- **C4.** `a = length` (accumulated with checked adds), `c = 1`,
  `u = alloc_len`; `OwnedBlock::new(u)` and the `length + 1` byte write.
- **C5.** `a = total`, `c = 1`; the joined error buffer.
- **C6.** `a = len`, `c = 3`; the radix prefix plus the rendered digits.
- **C7.** Every intermediate `checked_add` must succeed; if all do, the final
  value equals the mathematical sum of the addends, by induction over the
  chain, and is the allocation extent.
- **C8.** `a = from_len`, `c = 1`; `BUF_MEM_grow(buf, u)` then `u` bytes copied. The `:707` chain adds two lengths and then subtracts a third with `checked_sub`; `:1391-1392` and `:1885` add two lengths plus a 2-byte separator/NUL. A chain is exact only if every checked step succeeds; the `checked_sub` is an additional underflow guard, not an instance of L4.
- **C9.** `a = sz`, `c = usize::from(type_ == UTF8 || sz == 0) ∈ {0,1}`;
  `alloc_sz = sz + c`; the copy uses `sz` bytes and, when `c = 1`, a terminator.

### L5 — `checked_add` as a capacity guard (C10, C11)

1. **C10.** If `written.checked_add(q.data_size) = None`, the writer refuses.
   If it is `Some(next)` and `next ≤ cap`, then the copy of `q.data_size`
   bytes at offset `written` ends at `next ≤ cap ≤ extent(out)`, so it is in
   bounds. The lemma is `written + data_size ≤ cap`; the checked add is what
   makes the implication true when the mathematical sum overflows.
2. **C11.** If `blen.checked_add(inl as usize) = None`, the write refuses. If
   `Some(newlen)` and `BUF_MEM_grow_clean` succeeds, the copy of `inl as usize`
   bytes at offset `blen` ends at `newlen`, inside the grown buffer. The
   `inl as usize` conversion is `AS-CAST`; a negative `inl` becomes a large
   `usize` and can only fail the grow.

### L6 — signed `checked_add` (D1–D4)

1. **D1/D2.** `num`, `i` are `c_int` (i32). If `num ≥ 0` and `i ≥ 0`, then
   `new_num = num + i` and `new_slen = new_num + i` are mathematical sums; if
   either `checked_add` is `None`, the function returns 0 before reallocating;
   if both are `Some`, both values are `≥ 0`, so `new_slen as usize` is exact
   and the realloc extent is `new_slen` octets. The non-negativity of `num`/`i`
   is a **precondition to be established from the scan** (AS-SIGNED); it is not
   supplied by `checked_add` alone.
2. **D3.** `hdrlen` is a `c_int` widened exactly to `c_long`; `plen` is a
   `c_long`. `checked_add` is i64 checked addition. If it is `None`, the
   function raises `TOO_LONG` and returns 0 before comparing lengths. If it is
   `Some(declared)`, `declared = hdrlen + plen` mathematically. The lemma
   assumes the parser invariants `hdrlen ≥ 0`, `plen ≥ 0`; if either can be
   negative, the comparison `declared > len` needs its own signedness lemma
   (AS-SIGNED).
3. **D4.** `depth: c_int`, `depth.checked_add(1)`; `None` refuses; `Some(d)`
   gives `d = depth + 1`, used as the recursion bound.

---

## 4. Model assumptions that must be validated

Every row is an assumption of the lemmas above. `UNVALIDATED` means no
observation in this batch supports it; a proof that depends on it is
conditional until the row is discharged.

| id | assumption | why the lemma needs it | validation plan | status |
|---|---|---|---|---|
| AS-ALLOC-ALIGN | Every non-null answer from the installed allocator has `align(b) ≥ SEAM`; the default libc `malloc` has `align ≥ alignof(max_align_t)`, and a caller-installed allocator is malloc-compatible | L1(3)'s `align(b) ≥ al(T)`; this is the **only** support for the safe constructor's alignment postcondition | read `CRYPTO_set_mem_functions`' documented contract, record the external obligation; test the default arm with a maximal-alignment type; do not claim it for arbitrary hooks | **UNVALIDATED** for installed hooks; default arm is supported by libc's contract, not measured here |
| AS-ZST | `Alloc(0)` may be NULL or a live zero-extent block; no access is justified through a zero-extent block | L1.0; `OwnedBlock::<Zst>::malloc(0)` | inspect both allocator branches and the zero-length arm; test both | UNVALIDATED |
| AS-USIZE | `usize` is 64-bit, `size_t` matches `usize`, `c_int` is i32, `c_long` is i64 | all `W`, `checked_*` domains and the `as` casts | `rustc --print cfg` / target spec and the C ABI header; compile-time `const _` size assertions where available | supported by the pinned target, **not recorded** here |
| AS-SIZE | `size_of::<T>()` is the compiled layout size for each monomorphisation and `≤ isize::MAX`; for `#[repr(C)]` types it equals C `sizeof` | `s = count·sz(T)` is the authority's byte count | list every `OwnedBlock<T>` instantiation; dump `size_of`/`align_of`; compare against the C `sizeof` where the type crosses the ABI | UNVALIDATED (inventory incomplete) |
| AS-CORE | `checked_mul`/`checked_add` implement mathematical product/sum with `None` iff the mathematical result is outside the type's range, identically in debug and release | L1–L6 arithmetic exactness | core library documentation and a boundary differential (values `0,1,MAX/size,MAX/size+1`); no reliance on debug overflow panics | core semantics; differential NOT_RUN |
| AS-ALLOC | `CRYPTO_malloc` returns NULL or a block with usable extent `≥ n`; `CRYPTO_zalloc` additionally zeroes exactly `n` bytes; `CRYPTO_free` accepts exactly the block it allocated | L1(3), L3(3), A-FREE | read `src/runtime/mem.rs` (`:212`, `:679-697`) and the installed-allocator contract; Miri/ASan controls at BOUNDARY | source-read only |
| AS-REALLOC | A realloc caller's `addr` is NULL or live with usable extent `≥ old_num·size` | L3(3), B5/B6 | external C contract; audit in-crate callers | not proved |
| AS-ALIGNED | The aligned allocator returns `align`-aligned memory and reports the block to free | L2(3) | read the aligned-allocation implementation and its contract; positive/negative alignment controls | UNVALIDATED |
| AS-CAST | `as` casts are the target's two's-complement reinterpretation: `c_int as c_long` widens, `c_int as usize` sign-extends to the pointer width then reinterprets, `c_long as usize` reinterprets | C11, D1–D3, `pass_size as c_int` | state the Rust reference rule for each cast; compile-time/target tests at the boundaries; model the cast explicitly in Lean | UNVALIDATED |
| AS-SIGNED | The parser/scan invariants give `i ≥ 0`, `num ≥ 0`, `hdrlen ≥ 0`, `plen ≥ 0` where L6 uses them | D1–D3 conversions and comparisons | read the producer of each value and state the source witness per site | UNVALIDATED |
| AS-UI | The `UI_METHOD` writes at most `maxsize` bytes into the buffer and NUL-terminates; `pass_size as c_int` is the authority's own conversion | C2 buffer bound | public `UI_METHOD`/`UI_STRING` documented contract; callback tests | external contract, not proved |
| AS-SEAM-IDENTITY | A block allocated through one copy of the seam is released through the same process-global table (`dso_shared` forwarding in `malloc_request`/`dealloc`) | L1(5) single release, if allocation and release resolve in different DSOs | read `dso_shared` identity checks and `CRYPTO_set_mem_functions`; split-lib court | source-read only |

Assumptions that are **not** needed and are not claimed: constant-time
behaviour (AGENTS §5.2), secret cleansing (the `OwnedBlock` family is plain
free), panic-freedom (`checked_*` is panic-free, but the surrounding FFI uses
`guard_ffi`), and binary/LLVM preservation (Article 7).

---

## 5. Proof plan (hax → Lean 4, with F* as the fallback)

The plan is **NOT_RUN**. No step below was executed. It is written so a later
build window can execute it without re-deriving the design.

### 5.1 Admission (FRC §5; ETP discipline)

1. Pin a proof toolchain in a way that is reproducible and *separate* from the
   product build: pinned `rustc` 1.98.1 (already in `rust-toolchain.toml`), a
   pinned hax release plus the exact Lean 4 or F* engine it targets, and the
   `lake`/`opam` lockfile. Record version, digest, TCB and the compiler range
   the frontend actually accepts.
2. Admission gate: a **positive control** (a true `checked_mul` lemma is
   proved) and a **negative control** (a false near-miss, e.g. unchecked
   multiplication, is refused). Neither control exists yet.
3. If hax cannot process the pinned rustc or the FFI/unsafe surface, the
   fallback is F* via hax, then a pure-model proof plus a separate
   source-refinement check. Do not silently replace a source proof with a
   hand-written model: that is the Article 6 defect.

### 5.2 Extraction boundary

Preferred: translate the actual functions with hax, modelling `CRYPTO_malloc`,
`CRYPTO_zalloc`, `CRYPTO_free`, `BUF_MEM_grow*`, `OwnedBuf`, and the UI calls
as opaque functions with the §2 axioms. The theorem is then conditional on
those axioms, and the axiom list is the TCB boundary.

Fallback (requires a source change, so not authorised by this doc): extract
the arithmetic into a `#[inline] const fn` helper with a `const _: fn(usize,
usize) -> Option<usize> = ...` signature binding, translate the helper, and
prove the call sites refine it. This is a candidate follow-on, not a licence
to edit source in a docs-only batch.

### 5.3 Lemma order

1. **Pure**: L1(1), L4(2), L5(1), L6 arithmetic — `checked_*` exactness,
   monotonicity, `u ≥ a`, and the composition of chained adds (C7).
2. **Relational**: L1(2)–(4), L2(1)–(2), L3(1)–(2), L4(1) — refusal-before-
   effect and extent coverage, with `Alloc` as an opaque monad.
3. **Ownership**: L1(4)–(5) — exclusivity, single `Free`, `into_raw`/`from_raw`
   round trip. This is the part that needs a separation-logic or ghost-state
   encoding; a plain functional model is not enough.
4. **Signed**: L6 after the AS-CAST/AS-SIGNED witnesses are written.

### 5.4 Model validation against the compiled semantics

- Dump `size_of`/`align_of` for every `T` instantiated by `OwnedBlock` and for
  `SEAM_MALLOC_ALIGN`; pin the target spec.
- Differential the model's `checked_mul`/`checked_add` against the Rust
  functions over boundary values (`0`, `1`, `sz`, `MAX/sz`, `MAX/sz+1`,
  `MAX`, and the signed boundaries for L6). This is evidence, not a proof of
  the Rust function.
- Run the existing negative controls (the `over_aligned_block_is_refused` and
  `seam_aligned_block_is_adopted_and_aligned` tests in
  `src/asn1/owned.rs:180-220`) and add the missing boundary controls only in a
  code batch.
- Record `NOT_RUN` for Miri/ASan, Kani, and any binary-level refinement; an
  L4 build is not an L7 result and neither is a proof about the model.

### 5.5 Deliverables and status discipline

- A proof artefact under a new `formal/` tree, its lockfile, a receipt naming
  the exact source identity and the axiom list.
- A ledger transition only after independent review: `OPEN → CONTRACTED` when
  the statements are admitted and the model assumptions are recorded;
  `CONTRACTED → ESTABLISHED`/`INDEPENDENTLY_CHECKED` only when the tool
  actually proves the statements and a reviewer who is not the author reads the
  output. `SAFETY_DISCHARGED`/`SAFE_COMPATIBLE` are not reachable from this
  item alone (AGENTS §7).

---

## 6. What this document does not establish

- No lemma is proved. The table in §3 is a specification, not a result.
- No statement is made about the compiled binary, LLVM, the linker, or the
  installed allocator; Article 7 still applies.
- `AS-ALLOC-ALIGN`, `AS-ALIGNED`, `AS-SIGNED`, `AS-CAST`, `AS-UI` and
  `AS-SEAM-IDENTITY` are assumptions, not findings. In particular, the safe
  `OwnedBlock::malloc`/`zalloc` alignment postcondition is conditional on the
  installed allocator's contract; that obligation is **retained**, not
  discharged, and is listed here rather than counted as hidden.
- The inventory in §1 is a source reading. It does not prove that no
  unchecked extent expression remains elsewhere; that remains the audit's
  job.
- The reference models under `forensics/reference/*` are not evidence for any
  lemma in this document. Their `.log` files are PQ-model results.

---

## 7. Validation performed for this document

Docs-only batch; no build, test, proof or court was run.

- Source mapping was checked by targeted `grep`/reads of the cited functions
  and line numbers.
- `docs/TODO-LEDGER.json` parses; `docs_consistency.ledger_findings` reports
  no failures (see the receipt for the exact invocation and output).
- The ledger row's status remains **OPEN**; only its evidence/next text is
  updated.

Receipt: `forensics/FORMAL-ARITH-2026-12-08.md`.
