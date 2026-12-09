# SLH-DSA (FIPS 205) independent reference model, ADRS layout and geometry check

**Scope:** Campaign B — cryptography-axis assurance: SLH-DSA structural geometry
and the ADRS (address) layout.
**Nature:** build-free, standard-library Python only. No `cargo`/`rustc`, no
`src/` change, no commit. This is a **spec-model and constant/geometry** check,
not a runtime differential against the crate.

Evidence:

| item | path |
|---|---|
| reference model | `forensics/reference/slhdsa_ref.py` |
| tests | `forensics/reference/test_slhdsa_ref.py` |
| run log | `forensics/reference/slhdsa-ref.log` |
| command | `python3 -m unittest forensics.reference.test_slhdsa_ref -v` |
| result | `Ran 12 tests ... OK` (exit 0) |

## 1. What this establishes

1. **ADRS layout identity.** The 32-byte uncompressed address field offsets and
   lengths parsed from `src/slh_dsa/adrs.rs` equal the reference model, and the
   seven type constants are identical (`WOTS_HASH=0 … FORS_PRF=6`). The two
   aliases the crate implements are confirmed in **both** the uncompressed and
   compressed method tables: `set_tree_height == set_chain_address` (offset 24)
   and `set_tree_index == set_hash_address` (offset 28).
2. **ADRS domain isolation.** Each type selects exactly one domain (a field
   outside the current type is neither readable nor writable in the model). The
   crate's `set_type_and_clear` zeroes the whole 12-byte type-specific region
   (bytes 20..32), so switching type **cannot** leak a stale value across the
   `chain`/`tree_height` (offset 24) or `hash`/`tree_index` (offset 28) alias.
   The model *detects* the contamination a non-clearing type change would cause
   (a leaked value is observable and flagged) — see §4.
3. **Geometry identity (all 12 parameter sets).** WOTS+ `len1/len2/len`, FORS
   `2^a` leaves and `k·a` index bits, and hypertree `hm = h/d` with `h % d == 0`
   computed from the FIPS 205 closed forms equal the source constants for every
   set.
4. **Size formulas (all 12 parameter sets).** The derived `pk`, `sk` and `sig`
   formulas reproduce every declared `pk_len` / `sig_len` (0 mismatches) — see
   §3 for the exact signature formula and the brief correction.
5. **Mutation sensitivity.** Flipping a defining parameter changes the model's
   output, so no assertion is vacuous: `w: 16→4` changes `len` `35→68`; extra
   FORS height doubles the leaf count; a layer count that does not divide `h`
   is rejected; changing `n` changes the sizes.

## 2. Constants extracted from source (per parameter set)

Geometry is shared between the SHA-2 and SHAKE variants at each security
level/f/s; the twelve rows reduce to six distinct geometries.

| set (×2: SHA2, SHAKE) | n | h | d | hm=h/d | a | k | m | pk_len=2n | sig_len |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 128s | 16 | 63 | 7 | 9 | 12 | 14 | 30 | 32 | 7856 |
| 128f | 16 | 66 | 22 | 3 | 6 | 33 | 34 | 32 | 17088 |
| 192s | 24 | 63 | 7 | 9 | 14 | 17 | 39 | 48 | 16224 |
| 192f | 24 | 66 | 22 | 3 | 8 | 33 | 42 | 48 | 35664 |
| 256s | 32 | 64 | 8 | 8 | 14 | 22 | 47 | 64 | 29792 |
| 256f | 32 | 68 | 17 | 4 | 9 | 35 | 49 | 64 | 49856 |

Source witnesses: `src/slh_dsa/params.rs` (the `SlhDsaParams` table, rows
`:82-117`). `w = 16` and `lg w = 4` for every set (`src/slh_dsa/wots.rs:37-39`).

Derived WOTS+ lengths (independent FIPS closed form), matching the source's
`len1 = 2n`, `len2 = 3`, `len = 2n + 3`:

| n | len1 | len2 | len |
|---:|---:|---:|---:|
| 16 | 32 | 3 | 35 |
| 24 | 48 | 3 | 51 |
| 32 | 64 | 3 | 67 |

`params.rs` declares `pk_len` and `sig_len`; it has **no** `sk_len` column. The
model's `sk = 4n` is the FIPS 205 encoded secret-key length
(`SK.seed || SK.prf || PK.seed || PK.root`); at the source level this is the
`2n` secret seed (`src/slh_dsa/key.rs:541`) plus `2n` public key. It is checked
as `sk_len == 2 · pk_len`, not against a `params.rs` column that does not exist.

## 3. The exact size formulas, and a correction to the brief

Derivation (FIPS 205 §7.2 / §9). A signature is `R || SIG_FORS || SIG_HT`:

* `R`: `n` bytes;
* `SIG_FORS`: `k` trees, each `a` reveals plus one root → `k·(a+1)·n`;
* `SIG_HT`: `d` XMSS signatures; each is a WOTS+ signature `len·n` plus an
  authentication path of `hm = h/d` nodes `hm·n`. Summed over `d` layers:
  `d·(len·n + (h/d)·n) = d·len·n + h·n`.

```
pk  = 2n
sk  = 4n
sig = n + k·(a+1)·n + d·len·n + h·n
```

**Correction (recorded, not applied silently).** The task brief's parenthetical
gave `sig = n + k·(a+1)·n + (h/d)·len·n + d·n`. That is arithmetically a
*different* quantity: for `SLH-DSA-*-128s` it evaluates to **8080**, whereas the
declared `sig_len` is **7856** (and it misses every other set too). The model
implements the derived formula above, which reproduces all twelve declared
`sig_len` values exactly; `test_brief_formula_discrepancy_documented` pins the
8080 counterexample so the wrong expression cannot be reintroduced.

With `w = 16` the closed forms reduce to `len1 = 2n` and `len2 = 3`, because
`floor(lg(2n·15)/4) + 1 = 3` for every `n ∈ {16,24,32}`; the model computes the
general formula in exact integer arithmetic (`wots_len2`) rather than assuming
the collapse.

## 4. ADRS layout, the exact transform, and the domain-isolation finding

FIPS 205 Section 4.2 / Table 1 uncompressed address (32 bytes), as modelled and
as implemented in `src/slh_dsa/adrs.rs:66-104`:

| field | offset | len | crate constant |
|---|---:|---:|---|
| layer | 0 | 4 | `SLH_ADRS_OFF_LAYER_ADR` |
| tree | 4 | 12 | `SLH_ADRS_OFF_TREE_ADR` |
| type | 16 | 4 | `SLH_ADRS_OFF_TYPE` |
| keypair / OTS | 20 | 4 | `SLH_ADRS_OFF_KEYPAIR_ADDR` |
| chain **or** tree_height | 24 | 4 | `SLH_ADRS_OFF_CHAIN_ADDR` |
| hash **or** tree_index | 28 | 4 | `SLH_ADRS_OFF_HASH_ADDR` |

Per-type fields (FIPS 205 Table 1): `WOTS_HASH`/`WOTS_PRF` use
keypair+chain+hash; `WOTS_PK` uses keypair only; `TREE` uses tree_height+
tree_index; `FORS_TREE`/`FORS_ROOTS`/`FORS_PRF` use keypair+tree_height+
tree_index. The brief's "hash_tree" is the crate's `SLH_ADRS_TYPE_TREE`
(value 2); this is the only naming transform.

**Transform between FIPS field names and the crate.** The crate does not carry
separate `tree_height`/`tree_index` stores: `set_tree_height` *is*
`set_chain_address` (offset 24) and `set_tree_index` *is* `set_hash_address`
(offset 28). This is an exact alias, confirmed in both method tables, not a
re-encoding; the byte layout is identical to FIPS 205.

**Domain-isolation finding: no weakness in the representation.** The only way
the crate writes the type field is `set_type_and_clear`, which stores the type
and then zeroes `SLH_ADRS_SIZE_TYPECLEAR = 32 − (16 + 4) = 12` bytes starting at
offset 20 — exactly the whole type-specific region. Therefore a type change
cannot leave a `chain` value to be reinterpreted as `tree_height` (shared offset
24) or a `hash` value as `tree_index` (shared offset 28). The model
demonstrates both directions: clearing isolates (leaked fields read as 0), and a
*hypothetical* non-clearing switch is flagged (`is_contaminated()`) with the
leaked values observable (`chain 9 → tree_height 9`, `hash 11 → tree_index 11`)
and the residual keypair byte reported as stale. There is no raw type-store
accessor in the crate, so the guarantee is structural, not merely conventional.

**Residual (value-level, documented, not a defect).**
* `set_tree_address` stores a `u64` at offset 8..16 and assumes the leading four
  tree bytes (offset 4..8) are already zero (`adrs.rs:141-157`). This is a
  *value* precondition, not a validity one; the model exposes
  `tree_high_stale()` to flag a reused address whose high half is dirty.
* `copy` / `copy_keypair_address` propagate bytes verbatim from the source
  address; they cannot fabricate a stale field but preserve whatever a caller
  supplies. Both are stated as caller obligations in the crate.

## 5. Non-claims

This model **does not**:

* prove the Rust functions compute correctly (it does not call, build, or share
  code with `src/slh_dsa`);
* establish Rust↔model **runtime** agreement — that behavioural differential is
  **NOT_RUN** (build-gated, `AGENTS.md` §24.4 floor: `available` ≈ 6 GiB);
* prove constant-time behaviour, or anything about secret-dependent control flow;
* verify the hash primitives (`SHA-256/512`, `SHAKE256`) or any signature
  computation, WOTS+ chaining, FORS, or tree construction at the algorithm
  level;
* validate FIPS 205 test vectors (Wycheproof/ACVP `NOT_RUN`).

It establishes the **spec model**, the **ADRS layout identity**, and the
**structural geometry/constant identity** only.

## 6. How a build window consumes the reference values

When a build window is admissible (§24.4 floor met), the model feeds a
Rust↔model differential without being linked into the crate:

1. **Constant/geometry identity (done, cheap):** the parse-and-compare tests can
   be re-run at any commit to detect drift in `params.rs` / `adrs.rs` / `wots.rs`
   with no build.
2. **ADRS differential (build-gated):** drive the crate's `SlhAdrsFunc` table
   (both compressed and uncompressed) through the same set/clear/get sequences
   the model uses and compare the 32-byte blobs byte-for-byte, including the
   `set_type_and_clear` isolation case and the `set_tree_address` high-half
   precondition.
3. **Size differential (build-gated):** compare a built signature/public-key
   length against `sig_len(...)` / `pk_len(...)` for each parameter set.

None of steps 2-3 is claimed here; only the values and conventions needed to
run them are recorded.

## 7. Build-window and memory consumption

No build and no container were used: the run is `python3 -m unittest`, which
executed in ~0.003 s. `free -g` reported `available` = 6 GiB before the run; no
cargo/rustc, no court, no swap pressure was consumed by this unit. The full
Rust↔model differential remains deferred to a build window.
