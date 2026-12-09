# `trim_secret` reachability audit

**Status:** source audit. This document establishes *reachability* only. It is
**not** a timing measurement, not a dudect/ctgrind/ASan result, and makes no
constant-time claim about any machine code.

**Subject:** `trim_secret`, the recorded T8 "value-dependent length" residue in
`src/bn/barrett.rs`.

**Claim under audit (from the accepting review):** the residue is acceptable
*conditional on reachability* — it is reached only by test oracles today, but
"it would become a real channel the moment production code called it."

This audit converts that conditional into a checked invariant; the mechanical
check is `forensics/tools/tests/test_trim_secret_reachability.py`.

---

## 1. Definition

| field | value |
|---|---|
| path:line | `src/bn/barrett.rs:493` |
| signature | `fn trim_secret(v: &SecretBuf<Limb>) -> Option<SecretBuf<Limb>>` |
| visibility | private to the `barrett` module (no `pub`, no `pub(crate)`) |

The helper computes `keep = highest_nonzero_len(v)` (`src/bn/barrett.rs:494`),
allocates a new `SecretBuf` of exactly `keep` limbs (`:504`), and copies
`&v[..keep]` into it (`:505`). `keep` is derived from the secret limbs.

---

## 2. Every call and reference

Occurrences of the identifier across `src/` (a bounded grep; nothing in `tests/`,
`forensics/`, or `docs/` calls it):

| location | kind | enclosing item | classification |
|---|---|---|---|
| `src/bn/barrett.rs:493` | definition | — | definition |
| `src/bn/barrett.rs:125` | call | `BarrettCtx::reduce` | **not** `#[cfg(test)]`; test-only *by reachability* (§3) |
| `src/bn/barrett.rs:449` | call | `BarrettCtx::mul_mod_signed` | test-only (`#[cfg(test)]`, `:406`) |
| `src/bn/barrett.rs:1068` | call | `trim_secret_length_is_value_dependent_and_enumerated` | test-only (`#[test]`, inside `#[cfg(test)] mod tests`, `:558`) |
| `src/bn/barrett.rs:1073` | call | `trim_secret_length_is_value_dependent_and_enumerated` | test-only (same) |
| `src/bn/barrett.rs:1035,1047,1105,1114` | doc/test-name text | — | not a call |
| `src/bn/implicit_flow.rs:84` | doc comment | — | not a call |

**Verdict: test-only.** There is no production-reachable call. The one call in a
non-`cfg(test)` item (`:125`, inside `reduce`) is reached only through the chain
proved absent from production in §3.

---

## 3. Production reachability argument (proof of absence)

All paths to `trim_secret` are:

```
trim_secret
├── BarrettCtx::reduce                 (barrett.rs:125)
│     └── reduce_wide_impl(.., fixed = false)   (barrett.rs:272)
│           ├── reduce_wide_fixed  → fixed = true  → NEVER reaches :272
│           └── reduce_wide        → fixed = false → barrett.rs:199-201, #[cfg(test)]
└── BarrettCtx::mul_mod_signed         (barrett.rs:449, #[cfg(test)], :406)
```

1. **`mul_mod_signed` is `#[cfg(test)]`** (`:406`). It does not exist in a
   release build. Call `:449` is therefore test-only.

2. **`reduce` is only entered with a secret-derived trim from a test-only
   oracle.** `reduce` (`:123`) calls `trim_secret` (`:125`). Its only non-test
   caller is `reduce_wide_impl` at `:272`, inside the `else` branch selected when
   `fixed == false` (`:269-273`). `reduce_wide_impl` is entered from exactly two
   places:
   * `reduce_wide_fixed` (`:187-188`) passes `fixed = true` → the `:269` branch
     calls `reduce_fixed_secret`, never `:272`/`reduce`/`trim_secret`.
   * `reduce_wide` (`:199-201`) passes `fixed = false`, and is itself
     `#[cfg(test)]`.

3. **No other module calls `BarrettCtx::reduce`.** `reduce` is `pub(crate)`, so
   the crate is searched, not just the file. The external importers
   (`src/bn/arith.rs`, `src/dsa/ossl.rs`, `src/ec/smpl.rs`) use only
   `BarrettCtx::new`, `mul_mod_fixed`, `inv_mod_fixed`, and
   `reduce_wide_fixed`; none calls `.reduce(`. Within `barrett.rs`, the only
   non-test `.reduce(` call site is `:272`; the remainder (`:663,850,865,940`)
   are in `#[cfg(test)] mod tests`.

4. **The tests call it directly** (`:1068`, `:1073`) from a `#[test]` function
   inside `mod tests`.

Therefore no release-build path from any non-`cfg(test)` item reaches
`trim_secret`. The residue is a test-oracle property only.

The mechanical guard re-derives (1), (3) and (4) and fails if a new file or a new
non-test caller appears; see §5.

---

## 4. Constant-time consequence (what would change if it were reachable)

The body contains **no secret-dependent conditional branch and no early exit**:

* `highest_nonzero_len` (`src/bn/limbs.rs:58-68`) is branchless over the limb
  *value*: it folds `(x | -x) >> 63` over `v.len()` (public width), with no
  `if`/`match`/`return` on a limb. The branchless form removes conditional-jump
  leakage only.
* The production statements in `trim_secret` are `try_zeroed(keep)` (`:504`)
  and `copy_from_slice(&v[..keep])` (`:505`). The `?` on `:504` is an
  allocation-failure exit, not a value branch — though *whether* it fires depends
  on the secret-derived `keep`.
* Lines `:499-503` compare `keep != v.len()`, but that code is `#[cfg(test)]`
  and absent from a release build.

The residual is therefore **not a branch**, but `keep` — a function of the secret
limbs — is used as:

1. the **allocation size** of the destination `SecretBuf` (`:504`); and
2. the **memory length** of the copy (`:505`).

If a production caller appeared, the leading-zero-limb position of a secret
residue (i.e., an approximation of its magnitude) would influence allocator
size-class selection, `memcpy` length, and allocation-failure timing. That is a
value-dependent memory/control channel of the T8 class — distinct from a
conditional branch, and not removed by `highest_nonzero_len`'s branchlessness.

Under the **current** callers the code is not on any production path, so it
creates no production channel. This audit does not assert, and cannot assert,
that any translated machine code is constant time; that would require a timing
measurement (dudect/ctgrind), which was **not** run.

---

## 5. Structural guard

`forensics/tools/tests/test_trim_secret_reachability.py` scans `src/**/*.rs`
and enforces:

* **file allowlist** — `ALLOWED_CALL_FILES = {"src/bn/barrett.rs"}`, an explicit
  repository-relative path (never a `test` substring). Any call in another file
  fails.
* **production-caller rule** — a call in a non-`#[cfg(test)]` item is permitted
  only from `reduce` (`ALLOWED_NON_TEST_CALLER`). Any new production caller
  fails.
* **reachability pins** — exactly one non-test call exists and it is in
  `reduce`; `reduce` has no non-test caller other than `reduce_wide_impl`; and
  `reduce_wide`, `mul_mod_signed`, and `mod tests` remain `#[cfg(test)]`-gated.

Negative controls (run by the same suite) prove the detector fires:

* a synthetic call in a foreign file (`src/bn/mont.rs`) is refused;
* a synthetic production caller (`production_use`) in the definition file is
  refused;
* a synthetic `#[cfg(test)]` caller is accepted (so the guard is not a blanket
  ban).

The reachability argument in §3 is manual; the scanner's `#[cfg(test)]`
attribution is a source-level approximation. Together they make the review's
conditional checkable: adding a production caller — in a new file or a new
function — fails the guard, and re-enabling a non-fixed production path through
`reduce` violates the `reduce_wide_impl`-only rule.
