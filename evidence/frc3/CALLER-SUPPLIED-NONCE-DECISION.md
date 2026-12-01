# The caller-supplied nonce obligation — decision

**Status of this document:** decision, taken from a partial measurement. It says
what was measured, what was not, and what would reverse it.

## What was measured

`git grep` over `courts/`, `forensics/`, `tests/` and `docker/` for
`ECDSA_do_sign_ex`, `ECDSA_sign_setup` and `ECDSA_sign_ex` returns 335 lines
across 37 files, and the distribution matters more than the count:

- **Call sites in code** are our own verification harnesses:
  `courts/phase8/rt_ec_probe.c`, `forensics/etp5_crypto/etp5_harness.c`, and
  the in-crate ctgrind tests. These are instruments we control, not consumers.
- **Everything else is metadata**: atlas symbol inventories, parity
  obligations, candidate-freeze records, doxygen entities, the compatibility
  closure. Those cite the symbol as a declared export; they do not call it.
- **No consumer recipe** names these symbols. The OpenSSH and curl paths go
  through `EVP_DigestSign` and the provider, not the low-level caller-supplied
  nonce entry points.

## What was not measured

- Whether upstream 3.6.4 has the *same* address observation on a
  caller-supplied inverse. Its BIGNUMs are variable-width too, so parity is
  likely, but it was not measured this batch and is therefore not claimed.
- Usage by consumers outside this repository. The corpus in-repo is silent;
  that is not the same as the world being silent.

## Decision

**Keep the API, do not refuse it.** Three reasons, in order:

1. Refusing it removes the only instrument that measures the caller-supplied
   populations. The ctgrind arms P2/P2b exist precisely by passing a caller
   `kinv`; a refusal would delete the evidence for that path rather than
   resolve it.
2. The observation is already documented, bounded and scoped
   (`NONCE-INVERSE-RISK.md`). Refusing would replace a characterised residual
   with an unmeasured hole.
3. Nothing in the corpus depends on it, so the compatibility cost of keeping
   it is zero in-repo; the cost of refusing falls on callers we cannot see.

**Consequence:** release-gate item 11 refuses, and it should. `0.0.54` is
therefore published as a **recorded policy divergence**, not a green gate:
the single `RG_AUDIT_SECRET_ADDRESS` at `stage_magnitude` maps to a documented
`PROHIBITED_OPEN` residual, and the release claims repaired behaviour plus a
measured candidate — no constant-time, parity, `SAFE_COMPATIBLE` or
superiority result.

## What would reverse this decision

- A measured consumer that supplies its own nonce and relies on the
  constant-time property. Then the obligation becomes consumer-reachable and
  must be fixed rather than scoped.
- A measured finding that the authority does **not** have the observation.
  Then the residual is an openssl-rs-specific regression rather than a shared
  property, and the gate refusal becomes a defect to fix, not a divergence to
  record.
- A fixed-width representation that removes the observation for a cost we are
  willing to pay.

## What this does not do

It does not close the obligation. The item stays `PROHIBITED_OPEN` and the
release stays a divergence until one of the three conditions above is met.
