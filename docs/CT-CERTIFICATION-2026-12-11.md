# Constant-time gate certification — 2026-12-11

**Status: a certified CI matrix at an exact identity. This is a complete
13-entry matrix at the bound digests, not a whole-library constant-time proof and
not a proof of constant-time behaviour for code outside the matrix.**

This record is separate from
`docs/PERFORMANCE-FRONTIER-AB-2026-12-11.md`: that document is timing-only and
explicitly makes no constant-time claim. Compatibility, safety and
cryptographic/timing evidence are distinct axes and are not merged here.

## Run identity

| field | value |
|---|---|
| run | `48738555165` (workflow_dispatch, ~7 min) |
| dispatched source | `staging` @ `5dea0d177` |
| conclusion | **success** |
| verdict | `PASS` |
| exit | `0` |
| `required_entries` | `13` |
| unclassified contexts | `0` |
| artifact | `16498651347` |
| subject `libcrypto.so.3` | `f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff` |
| subject `libssl.so.3` | `f52a352879ae515452c528f7c7e87bdc1b62a2ed1f4db99f97e2efab0ec83a9a` |
| canary | `3e9e286831bbdaf309ee04b39da34147894128f6107cbde0135f41fb1e88abaa` |

The digests are bound into the run; the verdict describes these bytes, not a
release asset and not an earlier candidate.

## Matrix — 13/13 required entries PASS

| entry | result |
|---|---|
| `bn-modexp` | PASS |
| `rsa-crt` | PASS |
| `rsa-crt-exp` | PASS |
| `rsa-crt-primes` | PASS |
| `rsa-crt-dec` | PASS |
| `rsa-crt-blind` | PASS |
| `rsa-crt-dec-blind` | PASS |
| `rsa-noncrt` | PASS |
| `rsa-noncrt-blind` | PASS |
| `ecdsa-sign` | PASS |
| `mlkem-decap-512` | PASS |
| `mlkem-decap-768` | PASS |
| `mlkem-decap-1024` | PASS |

## Controls

| control | observed behaviour |
|---|---|
| constant-time comparison | PASS (silent) |
| naive comparison | **FIRED** (positive control detects the variable-time form) |
| length-taint | PASS |
| recombination | SILENT — expected: `BN_sub`/`BN_mul` are absent from that context |
| canary B | **FIRED** |

Every context in the matrix is classified (`0` unclassified), and the known-bad
naive-comparison and canary-B controls fire. The recombination control being
silent is the expected result for that context, not a missed detector.

## Fail-closed, then witness — the honest sequence

Certification was not obtained in one step. The predecessor run `48737563669` at
`01eb45aa` **failed closed** with `16` unclassified contexts because the witness
table did not yet carry that digest. That is the gate behaving as designed: an
unknown digest is refused, not passed.

From that failing run the witness delta was derived — `39` subject entries plus
`3` canary entries, with no context refused. A local replay of the resulting
table was clean. Certification then required committing the witness table and
re-running in CI, which is exactly what run `48738555165` did at `5dea0d177`.
The pass is therefore a recorded, re-executed result at the committed identity,
not a hand-edit of a previous verdict.

## Non-claim

**This PASS asserts only that the 13-entry matrix is complete at the bound
digests — every context in that matrix is classified and the canary fired; the
gate's own text records that residue is not certified clean, so it is not a
proof of whole-library constant-time behaviour.**

Specifically, this record does not establish:

- constant-time behaviour of code outside the 13-entry matrix;
- that the accepted residue (the classified contexts the gate admits) is clean —
  the gate reports residue, it does not certify it clean;
- safety or compatibility, which are separate evidence axes;
- anything about the split-pair applicability of this matrix beyond the
  digests named above.

## Relationship to the ledger and session TODO

- `TODO-LEDGER.json` `REL-01` gains this run and digest as a fresh
  current-candidate certification; its scope remains the 13-entry libcrypto
  matrix.
- `TODO-LEDGER.json` `SPLIT-EVIDENCE-REBIND-CT` records this as current-candidate
  evidence at `libcrypto f5f99035…` / `libssl f52a3528…`; the earlier
  `147b7b72…` split-pair inference is historical and is not re-decided here.
- `SESSION-TODO-2026-12-11.md` items 10 and 11 are DONE against run
  `48738555165`.
