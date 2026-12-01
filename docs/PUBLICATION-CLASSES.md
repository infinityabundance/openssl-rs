# Publication classes

A release-gate refusal stops the release sequence. `0.0.54` was published while
the gate refused, so it must be described by a class that does not imply the
gate passed. This document defines the classes and assigns `0.0.54`.

## Classes

| class | meaning | what it may claim | what it may not |
|---|---|---|---|
| **Development snapshot** | source published for users who need the fixes; unverified | that it contains named repairs | anything about assurance, parity, or the gate |
| **Measured candidate** | an exact artifact with scoped empirical evidence bound to its digest | the specific measurements bound to that digest, in their declared scope | properties outside those measurements; anything about other artifacts |
| **Verified release** | every applicable release requirement satisfied | the release gate's claim set | properties the gate does not cover |
| **SAFE_COMPATIBLE** | complete applicable consumer security closure | graduation for that consumer | anything about other consumers or the library |

The classes are cumulative in evidence, not in convenience. A verified release
inherits the measured-candidate claims of its artifact; a development snapshot
inherits none of them, because it names no artifact.

## `0.0.54`

**Class: development snapshot carrying a measured candidate.**

- The crate is published and the registry payload matches the local package
  byte for byte (sha256 `a59b692c…`, 1156 files). That is distribution
  integrity for the payload that was sent.
- The measured artifact is `2ec587d7` (libcrypto) with `adc238f3` (libssl),
  bound to source `d6b0c395`. The four Campaign A populations are bound to it.
- **The release gate refused** on item 11 (one `RG_AUDIT_SECRET_ADDRESS`
  corresponding to the documented caller-supplied nonce residual), item 5
  (external package, now materially improved but not complete), and four
  external or governance items.

`0.0.54` therefore claims: *this source contains the named repairs, and a
measured candidate for it exists with scoped evidence.* It does **not** claim
the release gate passed, that it is a verified release, that the installation
libraries are promoted, or that any consumer is `SAFE_COMPATIBLE`.

## What would make the next publication a verified release

1. Item 11 must pass, which means either the nonce-inverse mechanism is
   removed or the audit's scope is narrowed by an argument the reviewer
   accepts — not by editing the check.
2. Item 5 must exist as a supplied package, which the reproduction entry point
   now makes achievable.
3. The external and governance items must be resolved or explicitly
   re-authorised, since they are human gates by construction.
4. The installation libraries must be promoted as a pair, with their own
   identity, because a source package is not an installation.

## The rule this sets

No release is described by a class its evidence does not support, and no
already-published release is retroactively described as having passed a gate
that refused it. `0.0.54` stays a development snapshot in the record even
after the gate would pass for a later version.
