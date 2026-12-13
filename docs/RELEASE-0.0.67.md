# Release 0.0.67 — prepared, not yet cut

## What this release would carry

Measured on `staging` at the time of writing (source tree after `ad304b713`):

- **Fused CIOS P-256 field multiply** (`mulx`/`adcx`), used **only** for public
  operands. Secret operations (signing, keygen, ECDH) stay on the generic arm.
  Publicness is established at the ECDSA verify boundary
  (`try_verify_double_scalar_mul`), not from the call shape.
- **RSA-2048 verify** bit-granular Montgomery path.
- **AES-256-GCM** scheduling/VAES improvements.
- **Constant-time matrix** with AES-GCM default and forced-portable rows, and a
  named justified SKIP for the fused P-256 row.
- **Population-wide consumer-closure instrument** with the accounting invariant
  and `read_set_reconciled` as a sixth graduation condition.
- **Corrected graduation record**: no consumer is `SAFE_COMPATIBLE`; the earlier
  milestone is refuted and every document points at the refutation.

## Measured performance (same-host A/B vs v0.0.66)

Run `49052904935`, `avx512-vaes`, six samples per subject:

| operation | candidate/release |
|---|---:|
| ECDSA P-256 verify | **1.978** |
| RSA-2048 verify | **1.623** |
| AES-256-GCM | **1.329** |
| ECDSA P-256 sign | 1.001 |
| RSA-2048 sign | 1.000 |
| SHA-256 | 0.996 |

Signing returned to parity when the fused arm was restricted to public operands.
That is the intended trade-off. These are ratios against the release, not parity
with OpenSSL/BoringSSL/AWS-LC, and not a same-binary attribution to one kernel.

## What 0.0.67 must not claim

- **Not** `SAFE_COMPATIBLE` for OpenSSH or curl: both closures are `ACCEPTED`
  with **16 failing** population-wide rows and `read_set_reconciled` still false.
- **Not** whole-library memory safety, reachability completeness
  (`completeness_proven: false`), or constant-time for the fused P-256 arm
  (named SKIP; the arm is public-operands-only).
- **Not** performance parity with the established libraries.

## Evidence identity — the obligation before cutting

The cited closures and CT results are bound to **their own** digests:

| property | identity | build profile |
|---|---|---|
| CT PASS WITH SKIP | libcrypto `ecc96ff1…` | release |
| Consumer closures | libcrypto `1a9ced35…` | debug-split |

`forensics/tools/build_equivalence.py` was run on that pair and **refused**: the
executable sections differ (`.text` alone differs in 5,178,231 bytes), so the two
properties cannot be combined as "one binary" by equivalence. A 0.0.67 release
must therefore do one of:

1. regenerate the CT evidence at the release binary's exact digest; and
2. regenerate the consumer closures at that same digest (or establish a verified
   equivalence witness for that exact pair), and
3. regenerate the freeze, claims and evidence graph at the release commit.

Until then, 0.0.67 has **no** safety or constant-time claim that spans both
properties over one distributed artefact.

## Cut checklist

- [ ] bump `Cargo.toml`/`Cargo.lock` to `0.0.67`
- [ ] refreeze (`etp6` → `t9` → `t12` → A13), `pin_resolvability --strict`
- [ ] `release-evidence.yml` at the release commit
- [ ] CT gate at the release binary digest; witnesses for that digest
- [ ] closure at the release identity (release or debug profile — one, not both)
- [ ] `claim_consistency --check` (a single admissible receipt per claim)
- [ ] `docs_consistency` 0 FAIL, instrument controls 0 new
- [ ] publish (a separate, irreversible step; not performed here)
