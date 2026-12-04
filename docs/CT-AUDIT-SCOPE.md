# Constant-time audit scope: the branch classifier is register-borne

**Status:** recorded limitation. This document re-scopes what the binary branch
audit establishes. It does not assert that any kernel leaks, and it does not
withdraw any kernel's correctness evidence.

## What the classifier observes

The branch audit (`forensics/` kernel audit records; the PFP-31 and later
inventories) propagates taint over the disassembly: it tracks which registers
carry secret-derived values and reports a conditional jump whose condition
depends on one. As implemented, its taint state is **register-borne**. A secret
value that leaves the register file — spilled to a stack slot or a static, then
reloaded — is not followed.

## Why that matters, measured

`PQ-MLKEM-LEAKAGE` (`forensics/mlkem-ct/RECEIPT.md`) built two canaries that
branch on a secret mask held in **memory**:

| canary | register-borne classifier | ctgrind |
|---|---|---|
| A: `cmpl $0x0, 0xa4(%rsp)` / `je` | 0 secret-derived jcc | 2 `key::decap` contexts, all three parameter sets |
| B: `cmpb $0x0, CANARY_MASK(%rip)` / `je` | 0 secret-derived jcc | 2 `key::decap` contexts, all three parameter sets |

Both are genuine secret-dependent branches. The classifier reported none. The
candidate decapsulation at the same digest reported 0 contexts under ctgrind.

So the classifier is sound for what it sees and **blind to one class**:
secret-dependent branches on a memory-borne mask. This is the class the ML-KEM
`value_barrier` stack slot produces, which is why the obligation was reopened
until ctgrind was added.

## What this re-scopes

A verdict that rests **only** on the branch audit establishes:

> no secret-dependent conditional transfer whose condition is carried in a
> register over the audited extent

It does **not** establish:

> no secret-dependent conditional transfer

Affected as of this record:

- the PFP-2 and PFP-3 kernel branch audits, **except** where the same row also
  records ctgrind at the same artefact digest — in those rows the two
  instruments are paired and the memory-borne class is covered;
- the PFP-31 kernel inventories where the constant-time column names the audit
  alone;
- any `docs/KERNEL-VERIFICATION.md` row whose constant-time evidence is a branch
  audit with `NO_PROOF` and no ctgrind at the same digest.

Unchanged: correctness differentials, mutation controls, digests and
reproducibility. This is a statement about one instrument's reach, not about
the arithmetic.

## Required action for each affected kernel

At the current artefact digest, do one of:

1. run ctgrind with a memory-borne canary and record the contexts — the pairing
   used by `PQ-MLKEM-LEAKAGE`; or
2. re-scope the receipt explicitly to *register-borne branches only*, with a
   pointer to this document.

Neither action may be replaced by a disassembly re-read with the same
classifier, because the blindness is a property of the classifier, not of the
particular dump.

## What would overturn this

A classifier that follows taint through memory — a validated memory-taint
extension, or a relational tool such as BINSEC `-checkct` — promoted to the same
standing as ctgrind, with its own canary. BINSEC is present in
`openssl-rs-court-tools:1` but is `NOT_RUN` on this codebase: it stalls on
GOT-indirect calls in the shared object and needs a statically linked
executable (`forensics/mlkem-ct/RECEIPT.md`, `binsec/`).

## Cross-references

- `forensics/mlkem-ct/RECEIPT.md` — the canaries, the ctgrind counts, the
  BINSEC `NOT_RUN`.
- `docs/KERNEL-VERIFICATION.md` §5 — per-kernel limits; its rows are the
  population this document re-scopes.
- `docs/FRC-TODO.md` FRC-3 — the relational timing obligation, which this
  document narrows rather than discharges.
- `forensics/ct-survey/FIXED-TOP-SUBSTITUTION-SURVEY.md` — the RSA fixed-top
  finding applied to ECDSA, DSA, SM2 and the generic EC ladder; source read
  only, no ctgrind/dudect at this digest.
