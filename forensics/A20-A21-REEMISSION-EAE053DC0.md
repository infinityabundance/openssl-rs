# A20/A21 re-emission — staging @ `eae053dc0` (S)

- **S** = `eae053dc026401cb2e1a33b8d6056eb706a60a0c` (HEAD; tree clean before the run)
- Python/git only; no Rust build; `available` 44 GiB; not committed by the subagent.
- Recorded by the orchestrator from the subagent's verified report; the subagent did
  not create the file itself.

## A. Driver run

```sh
python3 forensics/tools/freeze_all.py --reemit \
  --identity eae053dc026401cb2e1a33b8d6056eb706a60a0c \
  --only A20,A21 --snapshot-base /tmp/openssl-rs-snapbase-a20a21
```

rc = 0.

| generator | result | runs | deterministic | changed | unchanged |
|---|---|---|---|---|---|
| A20 | INSTALLED | `[0, 0]` | true | `DECISION.json`, `POLICY-PIN.json` | `CONTROLS.json`, `POLICY.json` |
| A21 | INSTALLED | `[0, 0]` | true | `RECONSTRUCTION.json`, `SUMMARY.envelope.json`, `SUMMARY.json` | `CONTROLS.json` |

Snapshot base emptied (no snapshot survives). `git diff --stat evidence/a20 evidence/a21`:
5 files, 11 insertions / 11 deletions. Changes are identity-derived
(`candidate.commit`, `pinDigest`, `decisionDigest`, `summaryDigest`, envelope
payload/signature, and the A19 `sourceDigest`/`sha256` corrected to live values).

## B. Verification

- `sha256(evidence/a20/DECISION.json)` = `7618d189…09d42`
- A21 `SUMMARY.decisionDigest` = `7618d189…09d42` — MATCH
- A20 `verify-decision` → `code=PE_OK decision=DENY order=8` (rc 0)
- Absolute paths in changed records: none (relative paths and JSON pointers only)

## C. Pins

A20 `5d7be7a6e…` → S in:

- `forensics/tools/freeze_all.py` (`observed_at`, `declared_pin`, comment)
- `forensics/tools/pin_manifest.json` (`declared`, `full`, provenance, reproduction)
- `forensics/tools/tests/test_policy_engine.py` `BASE_COMMIT` (the only other
  encoded A20-pin reference; without it two policy-engine tests fail)

A21 has no identity field; left untouched (overlay of A20).

## D. Tests (named modules, one process each)

| module | ran | result |
|---|---:|---|
| `test_policy_engine` | 40 | OK |
| `test_verification_summary` | 42 | OK |
| `test_a21_identity` | 12 | OK |
| `test_freeze_order` | 12 | OK |
| `test_freeze_reemit` | 16 | OK |
| `test_freeze_all` | 10 | OK |
| `test_pin_resolvability` | 17 | OK |

Total 149, 0 failed. A21→A20 staleness resolved: at HEAD the A21 record carried
`decisionDigest 8357c448…` and A19 `sourceDigest 582eb518…`; both now match live
(`7618d189…`, `9f3b99e1…`). `test_exemptions_are_live` and
`test_a21_digest_reference_is_ordered_by_the_registry` pass.

## E. Diff

8 files, 19/19: evidence 5 files (11/11) + tools 3 files (8/8).

## Next

1. A16 alone at the commit carrying this A20/A21 re-emission:
   `--reemit --identity <S'> --only A16`; commit A16, advance its pin.
2. A11 alone (requires A16) at the commit carrying A16:
   `--reemit --identity <S''> --only A11`; commit A11, advance its pin.
