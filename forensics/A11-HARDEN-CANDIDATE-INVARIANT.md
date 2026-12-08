# A11 parser-hardening candidate-invariant repair — receipt

Date: 2026-12-08. Branch `staging`, source HEAD `d61f3b959`.
Declared identity in A11 records: `579d1a91c9de8cbb5abbb35e865b475b7be1655a`.
`candidate(HEAD) == candidate(BASE_COMMIT) == ffb7ec426d65d813dbcd82f1ab2bd3a81dfd9c80`.
Working tree is dirty because this edit is uncommitted; the candidate is unchanged
because `forensics/tools/tests/**` is not a build-relevant input.
## Invariant change (test-only; producer untouched)
- `forensics/tools/tests/test_harden.py` no longer relies on `HEAD == BASE_COMMIT`.
- It requires `candidate(HEAD) == candidate(BASE_COMMIT)` through
  `evidence_currency.Repo.candidate`, i.e. the same `BUILD_RELEVANT_PATHS`
  semantics as the currency tool (AGENTS.md §22). No second definition was written.
- Reproduction of the committed A11 bytes now runs at HEAD and stamps the declared
  identity. The candidate check is what makes that equivalent to running at the
  declared identity; the previous exact-checkout requirement was the fragile part.
- The producer's `_require_working_tree` exact checkout guard was **not** changed
  or bypassed in the producer. `test_a11_identity` still exercises it: HEAD is
  accepted, an unrelated commit is refused, and a differing tool blob is refused.
- Negative control: `test_a_changed_build_input_breaks_the_candidate_invariant`
  builds a temporary git repo, commits `src/lib.rs`, records that commit, then
  changes `src/lib.rs` and commits again. `_require_same_candidate` must raise.
## Tests run (actual output)
| module | tests | result |
|---|---|---|
| `test_harden` | 71 | OK |
| `test_a11_identity` | 14 | OK |
| `test_corrections` | 58 | OK |
| `test_policy_engine` | 40 | OK |
| `test_verification_summary` | 42 | OK |
| `test_freeze_reemit` | 16 | OK |
| `test_freeze_order` | 12 | OK |
| `test_freeze_all` | 10 | OK |
| `test_pin_resolvability` | 17 | OK |
| `test_evidence_currency` | 11 | OK |
| `test_sigstore_bundle` (8 GiB cap) | 61 | OK |

Named set: 281 tests, 0 failed. With `test_harden`: 352 tests, 0 failed.
## Freshness scan (one run, 24 GiB cap, no OOM)
HEAD `d61f3b959`; candidate `ffb7ec426d65d813dbcd82f1ab2bd3a81dfd9c80`.
Records scanned 1255; with an observation 79; pre-work markers 16.
Counts: CURRENT=11, DRIFTED=14, OBSERVED_ON_OTHER_LINEAGE=25,
NO_OBSERVATION=1176, INCONSISTENT=29. CURRENT without checkable inputs: 5.
CURRENT paths: `evidence/a11/{SCAN,DIFFERENTIAL,CONTROLS}.json`;
`evidence/a16/{CONTROLS,PROFILE}.json`; `evidence/a19/PROPAGATION.json`;
`evidence/a20/{DECISION,POLICY-PIN}.json`;
`evidence/b8/{ENFORCEMENT,PENDING,SCHEMA}.json`.
Observed peak RSS 14,742,680 KiB (14.06 GiB); cgroup `memory.peak`
15,118,323,712 B (14.08 GiB); cap 25,769,803,776 B (24 GiB); exit 0.
This is higher than the 9.83 GiB previously recorded for this profile and remains
under the cap; the 24 GiB cap was therefore adequate and no 4/12 GiB run was made.
## NOT_RUN
- Rust build, `cargo fmt`, `cargo clippy`, and `cargo test --lib`: no Rust build was
  permitted in this batch; the change is test-only and does not touch `src/`.
- Full forensics unit-test discovery and the remaining test modules.
- ASan/Miri, differential/authority courts, and release-seal regeneration.
- Any commit or push: forbidden for this verification subagent.
