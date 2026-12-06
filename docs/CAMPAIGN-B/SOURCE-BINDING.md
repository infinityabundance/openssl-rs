# CAMPAIGN-B — mechanism-to-source binding (`source_refs`)

Status: **additive source-witness binding only**. This document records a grep-level
witness per assumption-graph mechanism (AGENTS.md §22, "per-call-site witnesses"),
not a proof of correctness, not a call-graph witness, and not any compatibility,
safety or cryptographic evidence. It is grounded in the Campaign-B graph and the
Campaign-C source inventories; it runs no build and touches no `src/`.

## 1. Why

AGENTS.md §22 requires that a classification carry a **witness** to the code it
names: the specific file and symbol, not an assertion that "the code exists".
Before this increment the graph's `mechanisms[]` entries cited `evidence_refs`
(paths only) and mathematical `properties`; nothing checked that the cited path
still contained the construct that grounds the mechanism. A rename or removal
could leave a mechanism "validated" while its witness had vanished.

## 2. The fields (additive, on each mechanism)

```jsonc
{
  "id": "MLKEM_512", "...": "...",
  "evidence_refs": ["src/ml_kem/mod.rs", "..."],
  "source_refs": ["src/ml_kem/mod.rs::ML_KEM_512_RANK", "..."],
  "absence_notes": ["... only where a layer is explicitly ABSENT ..."]
}
```

- **`source_refs`** — an array of `"path::symbol"` strings. The witness is: the
  file `path` (resolved against the repository root) exists **and** contains the
  literal `symbol` as a substring.
- **`absence_notes`** — an optional array of non-empty strings that records a
  layer that is **explicitly absent**, so a provider-only mechanism cannot be
  read as if the missing consumer existed.

Both fields are optional. Existing mechanisms validate unchanged.

## 3. Validator extension (`docs/CAMPAIGN-B/validate.py`)

The validator previously neither required nor forbade the fields. It now
**shape-checks** them additively (no existing rule is relaxed):

- `source_refs`, when present, is a non-empty array of `path::symbol` strings
  with non-empty parts;
- `absence_notes`, when present, is a non-empty array of non-empty strings.

Existence of the file and symbol is **not** re-checked in `validate.py`:
`forensics/tools/graph_source_bind.py` is the single authority for that, so there
is one definition of a bound witness rather than two that can drift.

## 4. The binder (`forensics/tools/graph_source_bind.py`)

Standard library only. For every mechanism:

- with `source_refs`: each `path::symbol` is checked (file exists, symbol
  substring present);
- with no `source_refs`: the mechanism is reported **UNBOUND** (a listing, never
  a pass, and not a failure);
- `absence_notes` is surfaced in the table but does not change the verdict.

Exit status is nonzero if **any** binding fails (missing file or absent symbol);
zero otherwise. A missing binding is named in a `FAILED BINDINGS:` block.

```
python3 forensics/tools/graph_source_bind.py
python3 forensics/tools/graph_source_bind.py --graph G --root .
```

## 5. Result on the committed graph

`docs/CAMPAIGN-B/source-bind.log` (real run) and
`docs/CAMPAIGN-B/source-bind-negative.log` (negative control):

| quantity | value |
|---|---|
| mechanisms with `source_refs` | **29** |
| bound (exit-relevant) | **29** |
| UNBOUND | **0** |
| failed bindings | **0** |
| mechanisms with `absence_notes` | **4** (the four hybrid KEMs) |

Representative witnesses (one per family):

| mechanism | witness |
|---|---|
| `MLKEM_512` | `src/provider/ml_kem_kmgmt.rs::ML_KEM_512_KEYMGMT_FUNCTIONS` |
| `MLDSA_44` | `src/provider/ml_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_ML_DSA` |
| `SLHDSA_SHA2_128S` | `src/slh_dsa/params.rs::SLH-DSA-SHA2-128s` |
| `AES_128_GCM` | `src/modes/gcm.rs::CRYPTO_gcm128_new` |
| `X25519` | `src/ec/curve25519.rs::ossl_x25519`; `src/ssl/t1_lib.rs::DEFAULT_GROUPS` |
| `P256_ECDSA` | `src/ec/ecdsa_ossl.rs::ossl_ecdsa_sign` |
| `RSA_2048` | `src/provider/rsa_sig.rs::RSA_SIGNATURE_FUNCTIONS` |

### 5.1 Negative control (fires)

A copy of the graph (`/tmp/gb.json`, since removed) with one `source_ref`
rewritten to a symbol that does not exist was refused:

```
MLKEM_512   FAILED   symbol 'THIS_SYMBOL_DOES_NOT_EXIST_GBCANARY' not found ...
SUMMARY bound=28 unbound=0 failed=1 absence_notes=4
RESULT: FAIL            (exit 1)
```

The bad binding is named, so a binder that only printed a green banner would be
detected.

## 6. The hybrids are provider-only; the TLS layer is ABSENT

The four hybrid KEM mechanisms bind to their **provider** witnesses and carry an
`absence_notes` entry stating the absent layer. This is deliberate: the
Campaign-C inventory establishes that no hybrid TLS handshake path exists.

| mechanism | provider witness (bound) | explicitly ABSENT |
|---|---|---|
| `X25519MLKEM768` | `src/provider/mlx_kem.rs::mlx_kem_encapsulate`, `.../capabilities.rs::OSSL_TLS_GROUP_ID_X25519MLKEM768` | no hybrid group id / key-share / `EVP_PKEY_encapsulate` under `src/ssl/` (C: H-04, H-13) |
| `X448MLKEM1024` | `src/provider/kem.rs::X448MLKEM1024`, `src/ec/curve448.rs::x448_int` | no TLS group id constant at all (C: H-10) |
| `SecP256r1MLKEM768` | `src/provider/capabilities.rs::OSSL_TLS_GROUP_ID_SecP256r1MLKEM768` | group id is provider metadata only; no negotiation (C: H-05, H-06) |
| `SecP384r1MLKEM1024` | `src/provider/capabilities.rs::OSSL_TLS_GROUP_ID_SecP384r1MLKEM1024` | group id is provider metadata only; no negotiation (C: H-07, H-08) |

Sources: `docs/CAMPAIGN-C/HYBRID-TLS-INVENTORY.md` §1.1, §4.2–4.3, §5.

## 7. Wiring

`forensics/tools/docs_consistency.py` runs the binder as the
`campaign-b-source-bind` check, **after** `campaign-b-cbom`, and **fails
closed**: a missing binder or graph, a failure to start the subprocess, or a
nonzero exit is each a finding. An UNBOUND mechanism does not, on its own, make
the gate nonzero; a *failed* binding does.

```
python3 forensics/tools/docs_consistency.py   # exit 0, exercises campaign-b-source-bind
python3 -m unittest forensics.tools.tests.test_source_bind -v
```

## 8. Non-claims

- This is a **grep-level witness**, not a proof that the symbol implements the
  mechanism, not a per-call-site indirect-call contract, and not evidence of
  correctness, compatibility, safety or cryptographic strength.
- `source_refs` grounding does **not** discharge any obligation (§7). Every
  Campaign-B obligation remains `OPEN` or `UNVERIFIED`.
- Binding is to the working tree's byte content at the recorded candidate; a
  rename or edit invalidates the witness until re-run (§22).
- No build, test, benchmark or `src/` change was performed to produce this
  document.
