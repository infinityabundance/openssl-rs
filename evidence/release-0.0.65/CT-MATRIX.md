# 0.0.65 — mandatory constant-time matrix

Candidate under test (source `b36977a69`, build receipt
`evidence/release-0.0.65/BUILD.md`):

- `libcrypto.so.3` `012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250`
- `libssl.so.3` `4b0ce8f762ce1eab91e1456da1504811f716410649ffae550f6596db1d3d66af`
- canary `9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86`

Retained run identity `ea4b20ad4ed1b2a0`, `gate_sha256 588529e0…`,
`witness_table_sha256 adbac702…`.

## Result — PASS 13/13, exit 0

Subject carrier contexts **0**, recombination **0**, unclassified **0**.
Classification totals: 24 authorised-boundary, 10 inherent-fault-decision,
12 known-and-attributed residue.

Controls: `cmpcmp` PASS (silent, as intended), **`cmpnaive` FIRED**,
`length-taint` PASS, `recomb` SILENT, `canary-B` FIRED (decap 2).

## What the first run got wrong, and why it matters

The first run against this candidate returned exit 3,
`RG_CT_UNCLASSIFIED_CONTEXT`, with all 12 non-`bn-modexp` entries
`UNCLASSIFIED` and 46 unclassified contexts. The cause was **digest identity,
not detection**: the gate keys each accepted context on
`(dso_sha256, profile, top frame, load-image-relative range, caller frames)`,
and no witness had `dso_sha256 = 012ffd77…`. The recorded history named the
0.0.64 digest. That is the intended behaviour — evidence bound to one artifact
does not transfer to another — and it is why this matrix had to be re-earned.

One detail worth keeping: in that first run the `cmpnaive` positive control
also fell to `UNCLASSIFIED`. Its taint had fired (4096 errors, context at
`do_cmpnaive`); only its witness was keyed to the old digests, so it never
reached the `errors > 0 -> FIRED` branch. A failing positive control that turns
out to be a keying miss is itself a useful signal: it shows the gate refuses to
credit a control it cannot attribute.

## Classification, stated as adjudication rather than absolution

| mechanism | contexts | category | verdict |
|---|---|---|---|
| `BN_bn2binpad` fixed-width export (`padded_bytes`, `bit_len`, `macros.rs`) in rsa / rsa_blind / rsa_noncrt | 18 | authorised boundary | permitted — public signature export; value and length are public; decrypt rows produced none |
| `rsa_ossl_mod_exp` OR-fold fault decision, incl. control recombination | 7 | inherent fault decision | permitted — branchless OR-fold; one congruent/fallback bit is the authority's own fault check |
| ECDSA nonce: `sign_setup` k==0/r==0 redraw, `typed_base_mul_x` infinity, `from_bytes`/`normalise` equality, nonce rand closure | 6 | known residue | **recorded, not clean** — variable-time on nonce (PFP-7) |
| ML-KEM `matrix_expand`/`sample_scalar` rejection at key import | 6 | known residue | **recorded, not clean** — value-dependent rejection and count |
| ML-KEM `pairwise_test` `CRYPTO_memcmp` | 3 | inherent fault decision | permitted — constant-time memcmp, single PCT accept/reject bit |
| `mod_exp` fixed-width staging: `ladder_geometry` + `get` via `stage_fixed_width_exponent` | 5 | authorised boundary | permitted — public-width admission, masked fixed-width copy |
| `do_cmpnaive` control sink | 1 | authorised boundary | permitted — the positive control's own deliberate leak |

Reuse rule applied: a prior adjudication was reused only where the producing
code path was verified unchanged for this artifact (`git diff b36977a..HEAD --
src/` empty for these paths; `bignum.rs` gained only a test, `limbs.rs` only
moved the `Limb` alias).

## Non-claims

- **Context counts are not timing evidence.** A green matrix here does not
  establish constant-time behaviour; it establishes that the observed contexts
  are classified and that no prohibited carrier mechanism was found.
- The **12 residue contexts are not certified clean**. They are variable-time
  operations on nonce- or value-derived data, recorded so they cannot be
  mistaken for zero exposure.
- This is **not** a whole-library constant-time claim. The matrix covers 13
  named configurations, not the library.
- Nothing here concerns instruction timing under optimisation: that needs the
  statistical (dudect-class) or generated-code review path, which is
  `NOT_RUN`.

---

## Correction (2026-12-09): the candidate build now exists at `235afc629`

**Superseded 2026-12-09 — the `b36977a69` candidate and its `012ffd77…` /
`4b0ce8f7…` digests stated above were true when written and are preserved as the
record of what was believed.**

The release-evidence GitHub Actions run `48419701472` built the canonical split
pair at the published source commit `235afc629` — `libcrypto.so.3`
`147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4` (17,358,200 B)
and `libssl.so.3` `3dbc6e457d6ec10fde8e097f871583522a89543e91d864ef27191d1b2b74211a`
(6,999,760 B) — and measured `cargo test --lib -- --test-threads=4` = 2,833
passed / 0 failed / 56 ignored / 2,889 total there. `atlas-refresh/build-0.0.65.json`
now binds to `235afc629` with this pair.

Because the matrix keys each accepted context on `(dso_sha256, …)`, the PASS 13/13
recorded above was earned at the `012ffd77…`/`4b0ce8f7…` digests and is **not**
re-run at the `147b7b72…`/`3dbc6e45…` pair; it does not transfer to the newly
measured build.
