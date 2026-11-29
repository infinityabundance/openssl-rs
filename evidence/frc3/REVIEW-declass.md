# Adversarial review — `fe41bc1f` (published-component header declassification)

**Role:** adversarial reviewer (AGENTS.md §15). **Subject:** `fe41bc1f` on
`staging`, parent `3f9e4da7` (Design B2). **Date:** 2026-11-29.
**Question:** the ctgrind harness now also marks the published `r`/`s` `Vec`
header defined; sign 75→29 contexts, ex 32→9, and all 41 removed contexts are
verify-side. A count fell because the instrument changed — is that legitimate
evidence or self-deception?

**Method.** Read the source diff; traced production sign/verify provenance;
re-parsed the committed XMLs independently (function-name stack + sha256[:16],
the tool's own dedup identity); re-ran the control on the exact measurement
binary; re-ran the gate. No source was modified; no commit/push.

---

## Environment and memory gate (AGENTS.md §6.1 / §24)

- `free -g` before the runs: **available 22 GiB**, swap full.
- **§24.4 governs** the cap (it is the operative tightening clause while
  incidents are recent): `cap = min(4g, 22 − 8 = 14g) = 4g`, floor 2g met.
  §6.1's literal "available < 24 GiB → do not start a build" is **not** met and
  is recorded, not silently overridden — the subject's own receipt
  (`DESIGN-B2-RECEIPT.md` §10.4) recorded the same 22 GiB / §24.4 decision.
- Fresh courts, cap 4g, `oom=0` before and after:
  `openssl-rs-review-declass` (minimal image) for fmt/clippy/test;
  `openssl-rs-review-declass-tools` (tools image) for valgrind. Both torn down.
  The three pre-existing courts were not touched.
- One heavy command at a time; `CARGO_BUILD_JOBS=4`; `--test-threads=4`.

---

## Verdict summary

| # | item | verdict |
|---|------|---------|
| 1 | declassification sound on success / retry / error | **CONFIRMED**, residuals noted |
| 2 | declassification narrow (bytes / range / aliasing / capacity) | **CONFIRMED** for the measured run, tightening recommended |
| 3 | control still fires exactly once, id `27fc8d10a8e8c6f0` | **CONFIRMED** (re-derived *and* re-run) |
| 4 | verify contributes zero contexts is correct | **CONFIRMED** |
| 5 | secret-side population unchanged | **CONFIRMED** for MECH-01/06/08 and "no context vanished"; **REFUTED** for the blanket "byte-identical" wording |
| 6 | gate: fmt / clippy / full lib | **CONFIRMED** 2623 / 0 / 56 |
| 7 | test-only; unreachable from production / release | **CONFIRMED** structurally (release-symbol check **NOT_RUN**) |
| 8 | §22 identity binding to `fe41bc1f` | **UNDETERMINED** without a clean rebuild; precise requirement stated |

---

## 1. Is the declassification sound on every path? — CONFIRMED (with residuals)

- **Success only.** `declare_signature_public` is reached only after
  `assert!(!sig.is_null())` (`ecdsa_ossl.rs:2861`, `:2972`). On any signing
  failure `sign_sig_err` frees the half-built signature and returns NULL
  (`:1065-1083`); a NULL `sig` panics before any declassification. There is no
  error path that declassifies.
- **Retry.** The internal loop redraws `k` and rewrites `(*ret).r` each attempt
  (`:852-878`); the caller-supplied `(kinv, r)` arm errors out on `s == 0`
  (`:1027-1049`). The `r`/`s` that are declassified are the final published
  components.
- **No aliasing to a secret, by construction.** `(*ret).r = BN_new()` and
  `(*ret).s = BN_new()` (`:773-774`). The internal nonce setup allocates
  `k = BN_secure_new()` and `r = BN_new()` as **distinct** objects and returns
  them separately (`:411-412`, `:633-634`); the `_ex` arm copies the caller's
  public `r` into the fresh destination with `BN_copy` (`:881`). `BN_copy` /
  `try_assign_limbs` deep-copy into the destination `Vec` (`bignum.rs:798-815`,
  `try_assign_limbs`), so limb storage is not shared either.
- **Runtime narrowness checks** run before declassification: `r/s != priv_key`
  and `r != s` (sign case, `:2872-2879`); `r/s != priv_key`, `!= kinv`,
  `!= rp` (`_ex` case, `:2981-2989`).

Residuals (none a soundness defect for the measured run):
- The asserts are **object-pointer identity only**; limb-buffer aliasing is
  excluded by `BN_copy`/`try_assign_limbs`/`store_coordinate` semantics (code
  read), not by a runtime assertion.
- The `_ex` case does **not** assert `sr != ss` (the sign case does); `r` and
  `s` are distinct because each is a separate `BN_new`.
- The helper's doc says the tests assert "the nonce objects"; in the non-`_ex`
  case the internal `k`/`k^{-1}` are not, and cannot be, asserted. The claim is
  true for `_ex` (`kinv`/`rp`) and rests on implementation provenance otherwise.

## 2. Is it narrow? — CONFIRMED for the measured run

- **What is iterated:** only `[(*sig).r, (*sig).s]` (`:1435-1436`). Nothing is
  reachable from `d`, `k`, `k^{-1}` or the nonce-derivation buffers.
- **Exact client request:** for each component,
  `valgrind_make_mem_defined(from_ref(d), size_of_val(d))` marks **24 bytes** at
  `&(*b).d` — the `Vec<u64>` header (pointer, capacity, length) — and then
  `d.len()*8` bytes of the initialised limb buffer (`:1443-1446`, `Limb = u64`,
  `limbs.rs:36`).
- **What is adjacent.** `BigNum` is `#[repr(C)] { d: Vec<Limb>, neg: c_int,
  flags: c_int }` (`bignum.rs:90-99`) = 32 bytes, `d` first. The mark covers
  `[&d, &d+24)`; `neg` and `flags` (the next 8 bytes, same allocation) are
  **not** touched. The mark does not follow `d.as_ptr()`; the limb buffer is a
  separate explicit request.
- **Can `r`/`s` share storage with a secret?** In these tests the key and nonce
  are generated internally (`EC_KEY_generate_key`, `ECDSA_sign_setup`), not
  attacker-crafted. By implementation `r` and `s` are always distinct `BN_new`
  objects, and setup's `k` and `r` are distinct allocations (`:411-412`); the
  `_ex` copy is deep. A crafted key/nonce cannot change this because the
  allocation structure does not depend on the operand values.
- **Can the marked header encode a secret?** The **length** is the canonical
  limb count of the public value (set branchlessly in `store_coordinate`,
  `smpl.rs:2643-2665`; its doc quantifies the residual information, and `r` is
  public output). The **capacity** is a public constant/path property: `r` is
  pre-sized to `order_bits` by `BN_set_bit(r, order_bits)` (P-256 → 5 limbs,
  public), and `store_coordinate`/`declassify_coordinate` reserve to the
  fixed 4-limb canonical width; `s` is a fresh `BN_new` written through
  `declassify_coordinate`. The **pointer** is an allocation address. None of the
  three is a secret-derived pre-normalisation width for these components.

Tightening recommendation (not a defect): only the **length** word was the
reported cause, so marking the whole 24-byte header is broader than necessary.
Marking just the length word (offset 16, 8 bytes) would be strictly narrower;
the pointer/capacity mark is justified here as public metadata and (empirically)
removed no non-verify context. Consider narrowing or recording the
capacity-provenance argument in the receipt.

## 3. Does the control still fire? — CONFIRMED (re-derived *and* re-run)

Independent XML parse (not the tool's JSON), same dedup as
`frc3_classify.py` (ordered `<frame><fn>` tuple, `sha256(...)[:16]`):

- B2: `control_only = ["27fc8d10a8e8c6f0"]`, weight 4, `UninitCondition`;
  `control − sign` is exactly that one; sign-only is empty.
- declass: `control_only = ["27fc8d10a8e8c6f0"]`, weight 4.
- Removed set: 41 contexts, all 41 contain `ossl_ecdsa_simple_verify_sig`,
  **0** removed without verify, **0** added.

Fresh re-run on the exact measurement binary
`target/debug/deps/openssl_rs-5db681622f212b68` = `6d7be78c…` (valgrind flags
from `DESIGN-B2-RECEIPT.md` §6):

```text
openssl-rs-review-declass-tools (cap 4g)
valgrind --tool=memcheck --error-exitcode=99 --error-limit=no \
  --track-origins=yes --num-callers=40 --xml=yes \
  --xml-file=/tmp/{sign,control}-fresh.xml <binary> --exact \
  ec::ecdsa_ossl::tests::ctgrind_ecdsa_sign_taints_nonce_and_key --nocapture
[CTGRIND_CONTROL=1 for control]
```

Fresh: sign 29 ctx / 55 errs / 19 unique; control 30 / 59 / 20; zero verify
contexts; `control_only = ["27fc8d10a8e8c6f0"]` weight 4. Fresh signature sets
are **identical** to the committed declass XMLs, and three sign repeats are
identical (29/55, same ids/weights). Exit 99 is expected (taint found). **The
control was not weakened.**

## 4. Is "verify contributes zero contexts" legitimate? — CONFIRMED

- B2 has **41** contexts containing `ossl_ecdsa_simple_verify_sig`; declass has
  **0** (raw XML, not the classification summary). The removal set is exactly
  those 41 (29 appear in the sign run, 12 in the ex run).
- **What verify reads:** `EC_KEY_get0_public_key` (`:1180`), the curve order,
  the digest, and `(*sig).r`/`(*sig).s` (`:1221-1275`). It does **not** read
  `priv_key`.
- **What is tainted:** only `priv_key` limbs in the sign test (`:2831`), and
  `priv_key` + `kinv` in the ex test (`:2968-2969`). `Q = priv·G` is computed by
  `EC_POINT_mul` during key generation (`key.rs:657-671`) **before** the taint,
  so `Q` is defined. `r`/`s` are declassified; the digest and order are public.
- **Why B2 saw 41:** B2 left the published components' `Vec` **length** word
  tainted (branchless `set_len(keep)` at the write-back); verify branches on
  `r`/`s` length (`BN_is_zero`, `BN_ucmp` → `limbs::is_zero`). Marking the
  header removes exactly that taint. Zero verify contexts is the correct
  expectation, and it is a *declassification-gap* explanation, not a hidden
  leak.

## 5. Secret-side population unchanged? — CONFIRMED for the enumerated mechanisms; blanket wording REFUTED

Byte-identical between `classification-designB2.json` and
`classification-declass.json` (same ids, same weights):

| mechanism | B2 | declass |
|---|---|---|
| MECH-01 | 5 ctx, sign 34 / control 34 / ex 17 | identical |
| MECH-06 | 8 ctx, sign 10 / control 10 / ex 0 | identical |
| MECH-08 | 0 / 0 / 0 | identical |

No context was removed without a verify frame, and no context was added
(`added = 0`), so **no signing-interior context vanished**. The
`symbol_resolution_mismatches` count is 10 → 2, as claimed.

**Discrepancy (the one place the commit overstates).** Two *retained* MECH-05
contexts changed occurrence weight:

| id | stack | B2 | declass |
|---|---|---|---|
| `47affa3e4f952935` | `BN_is_zero(s)` in `ossl_ecdsa_simple_sign_sig` | sign/control 5 | sign/control 1 |
| `51e2b8d4ffeb8232` | same | ex 2 | ex 1 |

Both are the same valgrind `<unique>` (`0x33`, `0x12`) with a smaller
`<errorcounts>`, i.e. the same instruction counted fewer times. They are
**sign-side**, not verify. Error ledger reconciles: removed verify contexts
account for **72** sign + **23** ex occurrences; these two retained deltas
account for **4** sign + **1** ex; totals 76 / 24 = 131−55 / 45−21. So ~95 of
the 100 removed occurrences are verify; 5 are this sign-side predicate.

This cannot be caused by the declassification call (it executes *after* signing
returns, and the branch is inside `ossl_ecdsa_simple_sign_sig`). The declass
binary is deterministic across three repeats; the B2 binary is gone. It is a
cross-build difference in a context that **remains present** and does not hide a
context or an increase. **Conclusion:** the commit's sentence "the secret-side
population is byte-identical" is **REFUTED** as a global statement; the
enumerated MECH-01/06/08 claims and "no sign-side context vanished" are
confirmed.

**Resolution (2026-11-29).** The population is now controlled. Both candidates
were re-measured with a fixed, test-only input population (three scalars
including `d = n - 1`, two digests including one longer than the order, and a
fixed nonce from a `#[cfg(test)]` deterministic `RAND_*_bytes_ex` source). Three
repeats per candidate are byte-identical in context set, per-context weight and
totals. The two MECH-05 weights reproduce at exactly the original ratio
(`47affa3e4f952935` 5→1 per sign; `51e2b8d4ffeb8232` 2→1), so the shift is a
build/source effect, **not** key or nonce variance. The four signatures are
byte-identical between the two builds and `BN_is_zero` is called once per sign
on the same value, so the shift is a compiled-debug-artefact taint observation,
not a signing change; the compiler-level cause is recorded as undetermined.
Evidence and the matched table: `DETPOP-RESOLUTION.md`,
`classification-detpop-b2.json`, `classification-detpop-declass.json`, and the
`t12_*-detpop*.xml` files.

## 6. Gate re-run — CONFIRMED

Inside `openssl-rs-review-declass` (minimal image, cap 4g, `oom=0`):

| command | result |
|---|---|
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --all-targets -- -D warnings` | exit 0 (cached, 0.46 s) |
| `cargo test --lib -- --test-threads=4` | **2623 passed / 0 failed / 56 ignored** (2679 run, 131.92 s) |
| `cargo test --lib ec:: -- --test-threads=4` | **126 passed / 0 failed / 1 ignored** (44.12 s) |

The test binary hash was unchanged by the gate (`6d7be78c…`), so the 2623/0/56
result is on the same binary whose XMLs are the evidence — not a rebuild.

## 7. Test-only claim — CONFIRMED structurally (release-symbol check NOT_RUN)

- `git show --name-only fe41bc1f`: the only source file is
  `src/ec/ecdsa_ossl.rs`; the rest is evidence.
- `#[cfg(test)]` at line 1327, `mod tests` at 1328. Every source hunk is at
  old/new line ≥ 1409 (`@@ -1409`, `-1412`, `-1419`, `-1423`, `-2839`, `-2844`,
  `-2936`) — all inside the test module.
- No `#[no_mangle]`, `pub extern`, or `pub fn` is added; the new helpers are
  private `unsafe fn`s in `mod tests`. Production function bodies are unchanged
  by this commit.
- A release build was **not** produced, so an empirical release-symbol check is
  **NOT_RUN**; the structural `#[cfg(test)]` argument is the evidence.

## 8. §22 identity — UNDETERMINED without a clean rebuild

- `raw/MANIFEST.json` `declassification_remeasurement.source_identity` names
  "`3f9e4da7` plus a test-only working-tree diff to `src/ec/ecdsa_ossl.rs`" and
  binary `6d7be78c…`; it does **not** name `fe41bc1f` or a tree hash.
- On disk, `target/debug/deps/openssl_rs-5db681622f212b68` **is** `6d7be78c…`
  (verified, and preserved to `/home/user/review-declass/` before any test).
  The declass XML hashes chain to the manifest and to
  `classification-declass.json` (`inputs_sha256` match; classification sha
  `8c74…` matches manifest and `PACKAGE.json`); `frc_package.py --check` exits
  0. My re-run reproduces the committed populations on this exact binary.
- **Can the entry be bound to `fe41bc1f` without re-running? No, not as
  recorded.** The only bridge is the author's assertion that the uncommitted
  diff equals the landing commit. The working tree is clean at `fe41bc1f` and
  the committed diff is test-only and matches the described change, but there is
  no recorded witness (tree hash, build log, or reproducible-build result)
  tying `6d7be78c` to `fe41bc1f`'s tree rather than to a slightly different
  working tree.
- **What a fresh re-measurement must establish:** (i) clean checkout of
  `fe41bc1f`; (ii) rebuild the test binary and record its sha256, and confirm it
  equals `6d7be78c…` (a deterministic rebuild — as the e19 identity recorded for
  a touch+rebuild), or record the new hash and re-run; (iii) re-run the three
  valgrind cases and reproduce 29/55, 30/59, 9/21, `control_only
  27fc8d10a8e8c6f0` weight 4, zero verify contexts; (iv) regenerate the
  classification and compare. My re-run establishes (iii) on the existing
  binary; (i)-(ii) remain **NOT_RUN**.
- **B2 subject `4201c28d` no longer exists on disk** (no file of its recorded
  size `119987520` under `target/`; the path now holds `6d7be78c`). B2 cannot be
  re-executed; its XMLs/classification are the only evidence. The manifest's
  change of `source_commit` `42118303` → `3f9e4da7` is **corroborated** by the
  B2 frames containing `try_sign_scalar_typed`, which `git log -S` shows was
  introduced exactly in `3f9e4da7` (so `4201c28d` cannot be from `42118303`),
  but it has no binary/build-log witness. Mark: plausible, not binary-witnessed.

**Resolution (2026-11-29).** The identity half is now witnessed: a pristine
checkout of `fe41bc1f` rebuilt at `/work` in a fresh target directory
reproduces `6d7be78c5375aec6b15138ee1c6a863946536889f3921629310cf8d8e05a23a8`
and 120,020,728 bytes exactly. (A build from a differently named directory does
not, because the debug artefact embeds its build path.) `raw/MANIFEST.json` now
names `fe41bc1f` (tree `86fec8b0...`) with that digest, and
`evidence/frc/PACKAGE.json` was regenerated (`--write`, then `--check` exit 0).
B2's original binary `4201c28d` remains unrecoverable, so the matched B2
comparison uses a rebuild of `3f9e4da7` with the same test-only population;
that limitation is recorded, not papered over. See `DETPOP-RESOLUTION.md` §6.

---

## Bottom line

**The reduction may be cited as evidence, with a precise and narrow scope.**
Evidence: with the declass harness on debug test binary `6d7be78c…`, default
P-256 `EC_KEY_METHOD`, the two ctgrind tests, valgrind memcheck taint
instrument, the 41 verify-side contexts present in B2 are gone (0 verify
contexts), all 41 contain `ossl_ecdsa_simple_verify_sig`, no context was removed
without a verify frame, no context was added, MECH-01/06/08 are byte-identical,
and the deliberate control still fires exactly once
(`27fc8d10a8e8c6f0`, weight 4), reproduced independently by re-running the exact
binary. This establishes that B2's verify contexts came from the published
`r`/`s` representation — the `Vec` length word left tainted by the branchless
write-back — being consumed on the verify path, and that declassifying the
component header removes them. Verify reads only public data in this harness.

**It does not establish** any constant-time property, anything about the shipped
DSO (`6188dbdc…`), cryptographic correctness, or that B2's sign-side population
is globally byte-identical.

**Scope caveats / required corrections.** The sentence "the secret-side
population is byte-identical" cannot stand as written: two retained MECH-05
sign-side `BN_is_zero(s)` contexts changed occurrence weight (5→1 sign/control,
2→1 ex), an unexplained cross-build difference (the declass call runs after the
sign, and the B2 binary is gone). The error removal is therefore ~95 % verify
and ~5 % this sign-side predicate. Separately, the §22 binding of `6d7be78c`
to `fe41bc1f` is not yet witnessed and needs a clean rebuild; a clean rebuild
from `fe41bc1f` reproducing `6d7be78c` would close it.

**Adjudication.** Item 5's blanket wording is **REFUTED**; per the review rule
**the commit must not stand with its current claims**. The **minimal
correction** is a claim/receipt correction, not a source revert:
1. scope "byte-identical" to MECH-01/06/08 and record the MECH-05 weight delta
   (5→1 sign/control, 2→1 ex) with the B2-binary-absence caveat;
2. record the §22 binding explicitly (fe41bc1f tree hash + a clean rebuild
   whose test-binary sha256 equals `6d7be78c`, or the re-measured values);
3. optionally narrow the header mark to the length word, or record the
   capacity-provenance argument (public pre-sizing/canonical width) in the
   receipt.

No memory-safety defect, no hidden secret-side context, and no weakened control
were found; the code change itself is sound and need not be reverted.

---

### Could not determine

- Root cause of the MECH-05 5→1 / 2→1 weight change: the B2 binary is gone, so
  it cannot be re-run; the declass side is deterministic across three repeats.
- Whether `6d7be78c` is the deterministic build of `fe41bc1f`'s committed tree
  (no clean rebuild performed; §22 requires it).
- Whether `4201c28d` was built from exactly `3f9e4da7`'s final tree or a
  near-identical B2 working tree (binary absent; only symbol-introduction
  corroboration).
- Release-build symbol absence (structural `#[cfg(test)]` evidence only; no
  release build was run).
