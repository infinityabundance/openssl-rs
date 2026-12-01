# Promotion adjudication — candidate `2ec587d7`

**Status: READ-ONLY ADJUDICATION. NOTHING WAS PROMOTED.** No committed evidence
DSO, install library, branch, release, or graduation state was changed by this
document. It decides five questions separately and names the gate for each.
Where a gate is unmet it names the smallest action that would meet it. Deferred
is never pass (`AGENTS.md` §7, §23 article 3).

**Normative references.** `AGENTS.md` §0–§7 (conversion contract and graduation),
§8 (three evidence axes), §17 (divergence), §22 (candidate identity and freeze),
§23 (earned-trust constitution); `docs/RELEASE_GATES.md` (the eleven-item release
gate and §10 article mapping); `evidence/frc3/dso/RETENTION.md` (one committed
candidate DSO); `docs/CHECKPOINT.json` (Campaign A unit 3).

## 0. Identity this adjudication is bound to

| item | value |
|---|---|
| `staging` | `e0bdd3a21f3fda589933db73c0adba27b90f07c1` |
| candidate stripped DSO | `2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb`, build-id `9ec9249d…` |
| candidate source | commit `d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac`, tree `f6cf959b…`, input root `24857a21…` (923 inputs) |
| candidate reproduction | `IDENTICAL`, 10 checks, 0 mismatches, second source tree |
| candidate split/strip | `VERIFIED`; executable sections identical; only the debug set removed |
| candidate test-seam scan | `ABSENT`; positive and negative controls both fire |
| build-relevant delta `d6b0c395..staging` | **empty** for `src/`, `Cargo.toml`, `Cargo.lock`, `build.rs` (staging adds evidence/checkpoint commits only) |
| committed evidence DSO | `606b63c3…`, build-id `a01fb203…`, 12,435,696 B |
| committed install libcrypto | `6188dbdc…`; libssl `b98a8ef1…` |
| `main` | `5e265b0a…`, 0 ahead / 149 behind `staging`; source differs |
| library tests at source commit | `d6b0c395` records 2674 passed / 0 failed / 56 ignored |

The candidate's build-relevant tree is the same tree `staging` would build, so
the candidate describes the current source even though `staging` HEAD is later.

## 1. Decision summary

| # | decision | gate | met? |
|---|---|---|---|
| 1 | replace committed evidence DSO `606b63c3` | FRC-7 evidence identity + §22 freeze | **MET for `2ec587d7`**; not for the `6054e5a7` proposal |
| 2 | promote tracked install libraries `6188dbdc` / `b98a8ef1` | SEAL/BOUNDARY shipped-binary gate | **NOT MET** |
| 3 | protected-branch integration of `main` | branch protection + Campaign D + release-point policy | **NOT MET** |
| 4 | release publication | `release_gate.py` all eleven items + A20 policy | **NOT MET** |
| 5 | any `SAFE_COMPATIBLE` graduation | §7 full dependency closure | **NOT MET** |

## 2. Decision 1 — replace the committed evidence DSO

**Gate.** A committed measurement subject is a content-addressed evidence
artifact (FRC-7, §22). To replace it the replacement must carry its own emitted
receipt (source, tree, toolchain, input families, artifact digests), a
`VERIFIED` split/strip, an `IDENTICAL` reproduction, a test-seam scan with
firing controls, and the populations for which the committed subject is cited
must be bound to the replacement's exact bytes.

**Evidence (bound to `2ec587d7`).** Emitted receipt
(`CANDIDATE-2ec587d7.json`/`.md`), split `VERIFIED`, reproduction `IDENTICAL`
(10 checks, 0 mismatches), seam scan `ABSENT` with both controls firing. The
FRC-3 populations the committed subject supports have been re-run against these
exact bytes: deployment ctgrind (all five contexts, controls fire), KEYCLASS
fixed-nonce dudect, the two-axis allocation-failure differential, the seam-axis
valgrind leak probe, machine-code relational timing, and the effective-address
trace. All name the `2ec587d7` digest and build-id.

**Verdict.** **MET for `2ec587d7`.** The gate is *not* met for the
`6054e5a7` target in `PROMOTION-PROPOSAL-6054e5a7.md`: it is a predecessor
candidate whose binary-bound measurements are explicitly `NOT_RUN` for
`2ec587d7`, so promoting it would immediately create a second stale subject.
The proposal is superseded by this adjudication. The mechanical replacement has
not been performed.

**Smallest action that completes it.** One evidence change that (a) replaces the
bytes at `evidence/frc3/dso/lib/libcrypto.so.3` with the `2ec587d7` stripped
form, (b) retains `606b63c3` by digest plus its rebuild recipe under the
one-candidate rule (not as a second committed 12 MB file), (c) updates the seven
subject-pinning scripts named in §6, (d) regenerates `MANIFEST.json`,
`SUBJECTS.sha256` and `evidence/frc/PACKAGE.json`, and (e) leaves every
historical record unedited. The random-nonce KEYCLASS population and the
allocation-failure subject-B arm remain historical at `606b63c3` and `NOT_RUN`
for the new subject; they are not inherited.

## 3. Decision 2 — promote the tracked installation libraries

**Gate.** SEAL/BOUNDARY for a shipped binary: release-DSO safety and
cryptographic evidence on the exact candidate, an ABI-surface differential, a
consumer closure/L7 replay at that identity, the release-gate item 11 branch
audit over the audited secret-bearing paths, and **both** shipped libraries
(`libcrypto.so.3` and `libssl.so.3`) built at one source identity.

**Verdict.** **NOT MET.** `2ec587d7` is a `libcrypto` build only; there is no
`libssl` candidate digest at this source. Consumer closure/L7 replay is
`NOT_RUN` for `2ec587d7`; the last ABI differential is bound to `642d3e74`, not
this candidate. The branch-audit record is not re-bound to `2ec587d7`. The
nonce-inverse address channel (§5 item 1) is a confirmed prohibited
secret-derived memory address and would be refused by gate item 11 if the
audited target covers the `kinv` staging path.

**Smallest action that meets it.** Build the install tree from `d6b0c395` for
both libraries, record both digests and build-ids, run the ABI differential and
the 307-family downstream replay at that identity, run the item-11 branch audit,
then update the pins that name `6188dbdc` (`forensics/tools/frc_callsites.py`,
`forensics/tools/frc_consumer.py`, `evidence/frc/closure-reeval/run_*.py`,
`evidence/frc3/tools/frc3_classify.py`, README/PFP/closure documents and the
release receipts). The crate payload ships source and documentation only; this
is a repository-artifact promotion, not a crate-payload change.

## 4. Decision 3 — protected-branch integration of `main`

**Gate.** The protected-branch required checks on the exact integration commit,
the release-point promotion policy (`main` is promoted to the same tree only at
release points, `docs/HANDOFF.md`), and Campaign D: OpenSSH and curl recovery,
the L7 court, execution witnesses and consumer-relevant closure.

**Verdict.** **NOT MET.** `main` is `5e265b0a`, 149 commits behind and 0 ahead,
with 42 source/build files differing. Consumer closure and L7 replay are
`NOT_RUN` at `2ec587d7`; FRC-6 reachability is `ABSENT`. The library-test floor
is recorded at `d6b0c395` (2674/0/56) and that tree is build-identical to
staging, so tests are not the blocker; the missing consumer evidence is.

**Smallest action that meets it.** Run the BATCH gate at the integration commit
(`fmt`, `clippy -D warnings`, `cargo test --lib`), complete Campaign D for
OpenSSH/curl at the candidate identity, and merge at the next release point.
This adjudication does not authorise a merge before those are recorded.

## 5. Decision 4 — release publication

**Gate.** `release_gate.py` must pass all eleven items at the candidate commit
under `--require-clean`, with an ETP-6 package, the identity triage, the A20
policy `ADMIT`, role authorisation and the threshold met. A green CI run is not
this gate.

**Verdict.** **NOT MET.** The full gate is `NOT_RUN` at the current head. The
last recorded run (at `2d31a23fb`) refused 31 items: 19
`RG_CLAIM_UNCERTIFIABLE_EVIDENCE`, 11 `RG_CLAIM_HISTORICAL_EVIDENCE` and
`RG_PACKAGE_MISSING`. The claim set conjoins to `SUPERSEDED` with 33 blocked
members and 37 open obligations. No ETP-6 package is present for this candidate.

**Smallest action that meets it.** Reconcile `evidence/etp/claims.json` and the
identity triage to the frozen candidate, build the ETP-6 package, and run the
gate in the qualified court at the release commit. The gate may still refuse at
item 11 while the nonce-inverse address channel is in an audited target; that
must be excluded with evidence or resolved, not waived.

## 6. Decision 5 — any `SAFE_COMPATIBLE` graduation

**Gate.** `AGENTS.md` §7: every applicable mechanism in the family's
conservatively established dependency closure is `SAFETY_DISCHARGED`,
unresolved dependencies are accounted for, compatibility is confirmed against
the exact converted implementation, and no open obligation remains.

**Verdict.** **NOT MET.** The cohort is 0/33. FRC-5 records 0 of 99 sites
`DISCHARGED` (36 `EXCLUDED`, 63 `BLOCKED`), with 37 source-side sites unaudited
and unbound to the candidate source; FRC-1, FRC-2 and FRC-4 remain `PARTIAL`;
FRC-10 semantics are `NOT_RUN`; consumer graduation is `NOT_RUN`. No family has
a discharged closure.

**Smallest action that meets it.** PFP-80 on the family with the smallest
conservatively established closure: enumerate that closure, discharge every
mechanism to the `SAFETY_DISCHARGED` standard, run the applicable BOUNDARY gate,
then confirm compatibility against `2ec587d7`. One truthful graduation is the
unit; no family inherits safety from a shared mechanism.

## 7. STOP-class assessment

**No open obligation currently meets the `AGENTS.md` §6/§18 STOP definition for
evidence replacement or branch integration:** there is no confirmed
memory-safety defect, no unexplained ABI regression, no weakened detector, no
newly hidden obligation, and no safe-Rust interface that can cause UB.

The **nonce-inverse item (residual decision 1)** is different in kind. It is a
confirmed prohibited secret-dependent **address** channel on
`ECDSA_do_sign_ex`/`ECDSA_sign_ex` with caller-supplied `kinv`; it is
`BLOCKED`/`PROHIBITED_OPEN` and cannot be moved by experiment. It is **not** a
memory-safety STOP, but it is **blocking** for release publication and for any
`SAFE_COMPATIBLE` claim over the P-256 signing path: it forbids a constant-time
or clean-branch-audit claim, and it is exactly the condition gate item 11
refuses as `RG_AUDIT_SECRET_ADDRESS` when the audited target covers the staging
path. It needs Design A (fixed-top storage), a fixed-width API that refuses
caller nonce material, or an explicit refused caller obligation — not a
re-measurement. For any release that claims a clean branch audit, that
obligation is decisive and publication must stop until it is resolved or
excluded with evidence.

FRC-5's 0/99 and the 37 unaudited source sites block graduation but are
recorded, not hidden. `BN_CTX` poison, the raw-axis valgrind verdict, FRC-10
semantics, silicon-cache behaviour, external-host reproduction and consumer
closure are `NOT_RUN`; they are evidence gaps, not STOP-class findings, and
none of them is a pass.

## 8. What currently references `606b63c3`

The digest occurs in the subject-pinning scripts, the generated subject records,
the historical measurement records, and the package. The classification is what
matters: only the first group must change on replacement; the second group is
regenerated; the third must not be rewritten.

**Subject-pinning scripts (must change in the same replacement change).**
`evidence/frc3/dso/scripts/build.sh`, `make_manifest.py` and `attribute.py`;
`evidence/frc3/dso/keyclass/scripts/build_keyclass.sh`,
`confirm_keyclass.sh`, `rand_extend.sh` and `run_keyclass.sh`. The last four
pin `EXPECTED=606b63c3…`; the first three pin the retained path, the digest and
the `DSO_BASE` name.

**Generated subject records (regenerate).** `evidence/frc3/dso/MANIFEST.json`
(including its subject path, symlink target and file digest),
`evidence/frc3/dso/SUBJECTS.sha256`, and `evidence/frc/PACKAGE.json` (which
content-addresses the committed bytes and every evidence file).

**Historical records (do not rewrite).** `evidence/frc3/dso/REPORT.md`,
`KEYCLASS.md`, `RETENTION.md`; the `harness/` comments, `keyclass/harness/`,
`keyclass/logs/build.identity`, `logs/` (`attribution.json`, `build.identity`,
the callgrind annotations, `classification_*.json`, `subjects.txt`,
`subject-verify.txt`, `summary.json`), and every `raw/` XML/data trace;
`evidence/frc3/dso/CTGRIND-2ec587d7.{json,md}`, `KEYCLASS-2ec587d7.md` and
`ctgrind-2ec587d7/report.py` (they cite `606b63c3` only as a comparison
subject); `evidence/frc3/ADJUDICATION-1d3aac93.md`,
`ALLOC-FAILURE-DIFFERENTIAL.md`, `SUPERSEDE-88d4a765.md`;
`evidence/frc3/alloc-failure/build/build.identity`, the harness comment,
`raw/B/*.json`, `sweep.json`, and `scripts/sweep.py` (its `606b63c3` row is a
historical pre-refinement baseline label, not a subject pointer — add a row, do
not rewrite it); `evidence/frc4/CANDIDATE-{1d3aac93,2d546e10,44ed26db,8e48150a,e44afcdb}.{json,md}`,
`CANONICAL-BUILD.md`, `MEASUREMENTS-6054e5a7.json`,
`MEASUREMENTS-6179ff38.json`, `PROMOTION-PROPOSAL-6054e5a7.md`; and
`docs/CHECKPOINT.json` (task text only).

**What breaks if the bytes are replaced without the rest of the change.** The
seven pinning scripts fail their digest checks or build against the wrong file;
`MANIFEST.json`/`SUBJECTS.sha256` are stale; `frc_package.py --check` refuses;
the allocation-failure subject-B rows name a path whose bytes no longer exist,
so that historical arm is no longer re-runnable from the committed tree without
the retained `606b63c3` artifact and recipe. The historical records themselves
stay internally consistent because they name their own subject; they do not
become false, they become historical.

## 9. Replace versus retain — recommendation

**Replace the canonical subject with `2ec587d7`, and retain `606b63c3` by digest
and rebuild recipe; do not overwrite it without retaining it, and do not execute
the `6054e5a7` proposal.**

Reasoning, not assertion:

1. `606b63c3` predates the `BnCtx` poison clamp, the ECDSA encoder failure-path
   fix, the leakage-model revision and the unattributed-context resolution.
   Every new measurement bound to it would describe a binary the current source
   no longer produces.
2. The replacement's identity gate is already met (`2ec587d7` is emitted,
   reproduced, split-verified, seam-scanned, and measured), so the cost of
   moving the canonical subject is mechanical, not evidentiary.
3. Retaining `606b63c3` only by digest and recipe is the existing one-candidate
   policy and preserves the historical raw records; committing a second 12 MB
   DSO would violate that policy without adding a measurement.
4. Replacing without retention would strand the allocation-failure subject-B
   arm and the random-nonce KEYCLASS population, whose bytes are not in any
   newer subject. Retention is the condition that makes the replacement
   non-destructive.

The replacement is therefore recommended **as one deliberate change**, not
piecemeal, and only after the retention path for `606b63c3` is recorded. Until
then the correct state is **retain the current bytes**.

## 10. Deferred gates and residual record

`NOT_RUN` for `2ec587d7` and not to be read as pass: consumer closure/L7 replay
(curl, OpenSSH, nginx, HAProxy, Redis and the 33-family cohort); the Rust
library BATCH gate for this build-only batch; `BN_CTX` poison transition model;
FRC-5 indirect-call census and witness discharge; FRC-10 semantic refinement;
silicon-cache behaviour; external-host reproduction; consumer graduation. The
nonce-inverse item remains `PROHIBITED_OPEN`; FRC-5 remains 0 of 99 discharged;
FRC-1/2/4 remain `PARTIAL`.

The reproducibility finding stands: a fresh clone is not a complete source tree
(twelve gitignored declared inputs are absent), so a second environment must
materialise the declared inputs before it can reproduce the artifact. That is a
SEAL/FRC-7 gap, not a reason to treat the current candidate as unreproduced.

No `SAFETY_DISCHARGED`, no `SAFE_COMPATIBLE`, no constant-time claim, no release,
and no branch promotion follows from this document.
