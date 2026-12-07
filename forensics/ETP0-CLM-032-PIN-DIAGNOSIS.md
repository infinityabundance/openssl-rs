# ETP0-CLM-032 stale-pin diagnosis — A19/A20 blocker

**Status:** bounded, evidence-first diagnosis. **No commit, no push, no branch
change, no expectation changed.** Python/git only; no Rust build, no Docker, no
full unittest discovery. The only file written is this receipt.

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` |
| branch | `staging` |
| HEAD | `d34881392` |
| work tree | clean (`git status --porcelain` empty before and after) |
| Python | `command -v python3` → `/usr/bin/python3` (3.14.10). `~/.cargo/bin` is on `PATH` but contains no `python3` memguard wrapper; recorded, not assumed. |
| memory | `free -g` → **48 GiB available**; Python/git workload only, no build cap required |
| scratch | the pin simulation wrote only under `tempfile.TemporaryDirectory()`; nothing under `evidence/` was modified |

---

## A. The claim store, the pinned expectation, and the canonicalisation

### Where the live claim lives

- Live claim object: `evidence/etp/claims.json`, claim `id = "ETP0-CLM-032"`.
- Pre-reconciliation history copy: `evidence/etp-t15/history/claims.before-reconciliation.json`.

There is no `evidence/etp/spec` and no separate corrections table holding this
digest. The pinned expectation is the `CLAIM_SPECS` entry in the A19 producer:

`evidence/a19/build_evidence.py:385-395`

```
{
    "id": "ETP0-CLM-032",
    "old_sha": "3344bd92ecff32f9226338216fde0df83c750a9e9b466f03f868c84f028b171e",  # line 387
    "new_verdict": "SUPERSEDED",
    "new_sha": "bac28d0afabc4ed35bb1c10eacc145df6331f799b593146f19609d82c5042b89",  # line 389
    "reason": (...),
},
```

The `bac28d0a…` string occurs in only two `.py`/`.json` files:

- `evidence/a19/build_evidence.py:389` — the pin (the subject of this report);
- `evidence/a19/EVENTS.json` — the committed A19-E22 event, whose
  `newValue.digest` and embedded `newValue.value` are the object at
  `bac28d0a…`. That is the record the pin exists to protect, not a second
  independent expectation.

### The canonicalisation / digest function

`forensics/tools/corrections.py:227-231` and `:250-252`:

```python
def canonical_bytes(document):
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")

def value_digest(value):
    return sha256_bytes(canonical_bytes(value))
```

So the digest is
`SHA-256( json.dumps(obj, sort_keys=True, separators=(",",":"), ensure_ascii=False).encode("utf-8") )`
over the **claim object**, not over the file that carries it. The A19 producer
calls `cr.value_digest` at `evidence/a19/build_evidence.py:691-706` and guards
the result at `:707-716`.

### Reproduced digests (independently, with the current function)

| object | source | `value_digest` |
|---|---|---|
| live `ETP0-CLM-032` | `evidence/etp/claims.json` (HEAD `d34881392`) | `f03d038a1605718a0615409aa8117f3a96091cd3c2ebb9bc2e782ebb0a9a4cf7` |
| pinned target | `evidence/etp/claims.json` at commit `2bbf23a71` | `bac28d0afabc4ed35bb1c10eacc145df6331f799b593146f19609d82c5042b89` |
| history copy | `evidence/etp-t15/history/claims.before-reconciliation.json` | `3344bd92ecff32f9226338216fde0df83c750a9e9b466f03f868c84f028b171e` |

The history copy reproduces `old_sha` exactly. The pinned `new_sha` reproduces
exactly from the claim object at `2bbf23a71` using the **same current**
canonicalisation, so **the digest function did not change**. The live object
and the pinned object differ only in their bytes (next section).

---

## B. Field-level diff and the introducing commit

### The object that produces `bac28d0a…`

`evidence/etp/claims.json` at commit
`2bbf23a71b8214fa843102c94715a067b5bcf4af` (2026-11-23 12:26:42 -0500,
subject: `a0: repair the claim that cited its own contradiction, and bind the
package`). That commit's message describes precisely the object the pin
records: `ETP0-CLM-032` now cites the live record `EV-04` and retains the `S`
blob as labelled history.

### The object that produces `f03d038a…`

Introduced by commit
`a53d4bb1ee391c254f0624825f6a9428a3e6da85` (2026-12-06 18:36:17 -0500,
author `orchestrator`, subject:
`evidence: advance a stale evidence pin after confirming the substance did not
move`). It is an ancestor of HEAD `d34881392`, and the live file at HEAD is
byte-identical to its version (`e11c2e4e…` file SHA-256).

`git show --stat a53d4bb1e`:

```
 evidence/etp/claims.json | 2 +-
 1 file changed, 1 insertion(+), 1 deletion(-)
```

`git show a53d4bb1e -- evidence/etp/claims.json`:

```diff
           "id": "EV-04",
           "path": "forensics/memory-safety/campaign/safe-c33/CAMPAIGN-STATUS.json",
           "kind": "record",
-          "sha256": "8affeac4d2280289cda17b1716e39bc63535cd893d71642b8cda21735e314e38",
+          "sha256": "879f91aa63b641b15f0462a2c2fed758a9cdf0bb949b7ed9f57090f47225a079",
           "digest_identity": "E",
```

Key sentences of its rationale:

> etp_claims refused on a digest mismatch for CAMPAIGN-STATUS.json. The file is
> hand-authored, has no producer, and last changed in 1f72e5183 and ff9687996
> where closure_receipts moved from b86 to b88. The pin 8affeac4 was correct at
> 2bbf23a71 and went stale against committed edits, not against an uncommitted
> tree, so this is a pin advance rather than a regeneration. […] Updated only
> the EV-04 sha256. The settled_by prose is untouched, and so are the sixteen
> historical artefacts that quote the old claims.json digest under the identity
> rule that a correction preserves what was believed.

### Exact object diff (`2bbf23a71` → HEAD)

A recursive field walk of the two `ETP0-CLM-032` objects reports **exactly one
changed leaf and no structural change**:

```
evidence[1].sha256:
   OLD = "8affeac4d2280289cda17b1716e39bc63535cd893d71642b8cda21735e314e38"
   NEW = "879f91aa63b641b15f0462a2c2fed758a9cdf0bb949b7ed9f57090f47225a079"
```

- `evidence[1]` is `EV-04` at
  `forensics/memory-safety/campaign/safe-c33/CAMPAIGN-STATUS.json`,
  `digest_identity: "E"`.
- No other field, list length, or key differs.
- The canonical bytes are 9,259 bytes for both objects; only that 64-hex value
  differs.

### Pin provenance

- `bac28d0a…` was written into `CLAIM_SPECS` by
  `12b1571e3` (`a19: a correction is bound to the original it supersedes`,
  2026-11-25). At that time it was correct: `2bbf23a71` is an ancestor of
  `12b1571e3`, and the live `claims.json` object then digested to
  `bac28d0a…`.
- `a53d4bb1e` (2026-12-06) changed the live object and did **not** update the
  A19 pin. `4c5bc67fa` (2026-12-07, `evidence: explicit identity for A19/A20;
  correct B8 pin`) touched the A19 producer but also did not update the pin.
  HEAD `d34881392` therefore carries the stale pin.

### Residual inconsistency inside the live object

`a53d4bb1e` intentionally left the `verdict.basis` prose untouched. The live
object's `verdict.basis` still names `sha256 8affeac4…` for `EV-04`, while its
`evidence[1].sha256` is now `879f91aa…`. This is a property of the live bytes
the pin would bind; it is not part of the diff (the prose is identical in both
objects) but it matters to any regeneration (see §C).

---

## C. Disposition

**Finding:** the live change is committed and intentional, and the pinned
`new_sha` is literally stale. **But the expectation was not changed**, because
a pin-only edit is not the sanctioned correction in this repository:

1. **The pin is a record-binding tripwire, not a free-floating expectation.**
   The committed `evidence/a19/EVENTS.json` `A19-E22` event embeds the successor
   object at `bac28d0a…` (`newValue.digest` *and* `newValue.value`). The guard at
   `evidence/a19/build_evidence.py:712-716` exists to stop the producer from
   writing a record whose bound object silently differs from the committed one.

2. **A pin-only change does not fix the determinism test — verified, not
   assumed.** In memory, patching only `CLAIM_SPECS[ETP0-CLM-032]["new_sha"]`
   to `f03d038a…` (output to a temporary directory; the repository was not
   edited) makes the producer exit `0` and regenerate:
   - `A19-E22.newValue.digest = f03d038a1605718a0615409aa8117f3a96091cd3c2ebb9bc2e782ebb0a9a4cf7`,
     `evidence[1].sha256 = 879f91aa…`;
   - `EVENTS.json` **≠** committed (same 807,886 bytes, different content);
   - `PROPAGATION.json` **≠** committed;
   - `STATUS.json` / `CONTROLS.json` equal.

   `test_corrections.Determinism.test_two_runs_are_byte_identical_and_match_committed`
   compares each generated file to the committed file at
   `forensics/tools/tests/test_corrections.py:609`, so it would still fail,
   merely moving from the guard to the byte comparison. The pin-only edit would
   also disarm the tripwire that produced the explicit refusal.

3. **The sanctioned correction is the ordered regeneration.**
   `forensics/IDENTITY-CONVERSION-RECEIPT.md` §D fixes the order
   **A19 → A20 → A21 → A16 → A11** (A20/DECISION embeds A19's source digest;
   A21/SUMMARY embeds A20/DECISION's digest; A16 and A11 digest the population).
   That chain is outside this bounded diagnosis and would change five evidence
   families. The change message for `a53d4bb1e` supports advancing the *claim's*
   `EV-04` pointer; it does not claim to have re-observed A19, and the identity
   rule it cites ("a correction preserves what was believed") argues against
   silently re-pinning the A19 record.

**Blocker (explicit):** A19 cannot be honestly re-emitted at HEAD while
`CLAIM_SPECS.new_sha` is `bac28d0a…` and the live object is `f03d038a…`. A19 is
therefore blocked; A20 (which requires A19 and embeds its `PROPAGATION` digest)
is blocked behind it. The narrowest next check/action is the ordered
regeneration at the chosen `S`, performed as one authorised batch:

1. Decide whether to correct the live claim's stale `verdict.basis` prose
   (`8affeac4…` vs the `EV-04` field `879f91aa…`) **before** regeneration;
   otherwise `A19-E22` will faithfully embed that inconsistency.
2. Update `evidence/a19/build_evidence.py:389` `new_sha` to
   `f03d038a1605718a0615409aa8117f3a96091cd3c2ebb9bc2e782ebb0a9a4cf7`
   **as part of** that regeneration, not as a standalone edit.
3. Regenerate `evidence/a19/{EVENTS,PROPAGATION,STATUS,CONTROLS}.json`, then
   A20 → A21 → A16 → A11, and re-run the named tests.

---

## D. Downstream test mapping (actual failing assertions)

Actual command results at HEAD `d34881392` (named modules only; no discovery):

| module | result |
|---|---|
| `forensics.tools.tests.test_corrections` | 51 ran, **2 failed** |
| `forensics.tools.tests.test_policy_engine` | 40 ran, **3 failed** |
| `forensics.tools.tests.test_sigstore_bundle` | 60 ran, **6 failed, 2 errors** |

### Shares the ETP0-CLM-032 root cause (group A)

| test | first failing assertion |
|---|---|
| `test_corrections.Determinism.test_two_runs_are_byte_identical_and_match_committed` | `AssertionError: 1 != 0 : ETP0-CLM-032: the live claim object digest changed (f03d038a1605718a0615409aa8117f3a96091cd3c2ebb9bc2e782ebb0a9a4cf7 != bac28d0afabc4ed35bb1c10eacc145df6331f799b593146f19609d82c5042b89)` (`test_corrections.py:603`) |

This is the **only** downstream failure that shares the `ETP0-CLM-032`
live-object drift.

### Independent root cause B — propagation false-positive dependent

| test | first failing assertion |
|---|---|
| `test_corrections.CommandLine.test_propagate_exits_zero_and_prints_the_code` | `AssertionError: 1 != 0 : propagate: code=CR_REFUSED_INVALIDATION_NOT_PROPAGATED dependents=15 evidence/build-window-2026-12-02/mldsa-rng-cleanup.md cites ['3546517c184012f7d5c5cdbd1caaf1f0daaefa62150554222384209510345bc9'] and is VALID` (`test_corrections.py:644`) |

Cause: `derive_dependents` treats the literal `0xA5` at
`evidence/build-window-2026-12-02/mldsa-rng-cleanup.md:35` ("`0xA5` over the
caller's buffer…") as a citation of A19-E01's superseded
`A4/L3-md32-update/byteLength` value (`3546517c…`, superseded by A19-E02). The
file carries no supersession marker, so it is `VALID`, and `propagate` refuses.

Independence evidence: the file was added by `173dd127f` (2026-12-02, an
ancestor of `a53d4bb1e`); `evidence/a19/EVENTS.json` has not changed since
`a1c3fa61b`; `a53d4bb1e` touches only `evidence/etp/claims.json`. The failure is
therefore not caused by the claim-digest change (it predates it). It is an
over-broad textual dependent scan (the `0xA5` citation token), separate from
this diagnosis and not repaired here.

### Independent root cause C — committed A20/DECISION is stale against A5/ADMISSION

All three share one cause: the live `evidence/a5/ADMISSION.json` is
`333141b261b5269d3ce93a5bbd7c52008d960d44d737278cb80cdc2369b44216`, while the
committed `evidence/a20/DECISION.json`
`obligations[0]` (`id=A05.populations-admitted`, source
`evidence/a5/ADMISSION.json`) still declares
`recordSha256=d4871ec97ae3a27b8ec820896e292429e44b4db4d11d2671a69b9dc0230ddc0a`.

| test | first failing assertion |
|---|---|
| `test_policy_engine.Determinism.test_the_committed_decision_matches_a_live_evaluation` | `AssertionError: b'…333141b261b5269d…' != b'…d4871ec97ae3a27b8…' : the committed decision is stale: regenerate it with python3 evidence/a20/build_evidence.py` (`test_policy_engine.py:249`) |
| `test_policy_engine.Determinism.test_two_processes_are_byte_identical` | `AssertionError: b'…333141b2…' != b'…d4871ec9…'` (`test_policy_engine.py:261`) |
| `test_policy_engine.Producer.test_the_producer_reproduces_the_committed_bytes` (name=`DECISION.json`) | `AssertionError: b'…333141b2…' != b'…d4871ec9…'` (`test_policy_engine.py:492`) |

Independence evidence: `evidence/a5/ADMISSION.json` was regenerated by
`512089eb4` (2026-12-06 18:03), after A20/DECISION's last regeneration
`8354cf346` (2026-11-25); `8354cf346` is an ancestor of `512089eb4`. The A20
decision's A19 source (`obligations[7]`, `evidence/a19/PROPAGATION.json`,
`recordSha256=bc476f73…`) **matches the live** A19 file, so A20 is current with
respect to A19 and stale only with respect to A5. Not caused by the claim
change.

### Independent root cause D — A16 frozen population / candidate identity drift

The committed A16 records declare candidate
`983d1ef20b0452bae177c12a5f0e26525990a988`
(`INVENTORY.json sourceIdentity.baseCommit` and
`population.frozenAtCandidate`), while the test expects
`FULL_COMMIT = e946294ff0950d704852d06e79abd2d2bf30d60a`
(`test_sigstore_bundle.py:45`). `e946294f` is an **older** commit
(2026-11-26) than `983d1ef2` (2026-12-06).

| test | first failing assertion |
|---|---|
| `test_sigstore_bundle.CommandLine.test_inventory_prints_zero_and_not_run` | `AssertionError: 1 != 0 : PH_REFUSED_POPULATION_DRIFT: changed: evidence/a23/DIFFERENTIAL.json: sha256 c9a60b0e3e76febdda2b578d06a1e1fcba3af44b193e7b6c0daae807bd4a502c != declared 517752afb584014564017ab136fdd4464c902a19fd71dd0d9e234b5dd89e03ef outcome=NOT_RUN` (`:428`) |
| `test_sigstore_bundle.DeterminismAndRecords.test_every_record_parses_and_is_bound` | `AssertionError: '983d1ef20b0452bae177c12a5f0e26525990a988' != 'e946294ff0950d704852d06e79abd2d2bf30d60a' : INVENTORY.json` (`:515`) |
| `test_sigstore_bundle.DeterminismAndRecords.test_two_runs_are_byte_identical_and_match_committed` | `AssertionError: 1 != 0 : evidence/abi-surface/fingerprint.json is not readable at candidate e946294ff0950d704852d06e79abd2d2bf30d60a: fatal: path … exists on disk, but not in …` (`:498`) |
| `test_sigstore_bundle.FrozenPopulation.test_the_frozen_population_is_the_candidate_population` | `AssertionError: Lists differ: ['evi…ence/abi-surface/fingerprint.json', …] != ['evi…ence/b0/REGISTRY.json', …]`; first differing element 100; 529 additional elements (`:636`) |
| `test_sigstore_bundle.FrozenPopulation.test_the_inventory_command_reports_growth_separately` | same `PH_REFUSED_POPULATION_DRIFT` on `evidence/a23/DIFFERENTIAL.json` (`:902`) |
| `test_sigstore_bundle.FrozenPopulation.test_the_population_is_bound_to_a_declared_candidate` | `AssertionError: '983d1ef2…' != 'e946294f…'` (`frozenAtCandidate`, `:609`) |
| `test_sigstore_bundle.DeterminismAndRecords.test_the_producer_is_deterministic_in_process` (**ERROR**) | `SystemExit: evidence/abi-surface/fingerprint.json is not readable at candidate e946294f…` (`:476`, via `evidence/a16/build_evidence.py:802`) |
| `test_sigstore_bundle.FrozenPopulation.test_the_frozen_population_reproduces_at_this_tree` (**ERROR**) | `harden.Refusal: PH_REFUSED_POPULATION_DRIFT: changed: evidence/a23/DIFFERENTIAL.json …` (`:627`) |

Independence evidence: none of these names `evidence/etp/claims.json`; the
drifted members are `evidence/a23/DIFFERENTIAL.json` and
`evidence/abi-surface/fingerprint.json`, and the candidate mismatch is
`e946294f` (test constant) vs `983d1ef2` (committed records). Not caused by the
claim-object change.

### Summary

- Root cause A (`ETP0-CLM-032` live-object drift): **1** test.
- Root cause B (propagate `0xA5` false-positive): **1** test.
- Root cause C (A20/DECISION stale against A5/ADMISSION): **3** tests.
- Root cause D (A16 candidate/population drift): **6 failures + 2 errors**.
- Only A is the A19 blocker; B/C/D are independent and were not repaired.

---

## E. Correction applied

**None.** No expectation was changed in this task, for the reasons in §C: the
pin is bound to the committed `A19-E22` record, and an in-memory pin-only
simulation shows a pin-only edit regenerates different `EVENTS.json` /
`PROPAGATION.json` bytes and therefore does not satisfy
`test_corrections.Determinism`. The sanctioned correction is the ordered
regeneration, which is out of scope.

Before counts (HEAD `d34881392`): `test_corrections` 51/2,
`test_policy_engine` 40/3, `test_sigstore_bundle` 60/6+2. After counts: not
applicable — the tree is unchanged; re-running the same modules produces the
same counts.

If the orchestrator instead authorises a pin+regeneration batch, the minimal
source delta is one line (`evidence/a19/build_evidence.py:389`), and it must be
committed with the regenerated A19/A20/A21/A16/A11 records in dependency order.

---

## F. Commands run (selection) and NOT_RUN

```sh
free -g
git --no-pager status --porcelain=v1
git --no-pager log --oneline -- evidence/etp/claims.json
git --no-pager log --oneline -S 'bac28d0a' -- evidence/a19/build_evidence.py
git --no-pager show --stat a53d4bb1e
git --no-pager show a53d4bb1e -- evidence/etp/claims.json
git show 2bbf23a71:evidence/etp/claims.json   # piped into the digest script
python3 - <<'PY'  # reproduce value_digest for live/history/pinned; recursive field diff
PY
python3 -m unittest forensics.tools.tests.test_corrections -v
python3 -m unittest forensics.tools.tests.test_policy_engine -v
python3 -m unittest forensics.tools.tests.test_sigstore_bundle -v
python3 - <<'PY'  # in-memory pin simulation, output only to tempfile.TemporaryDirectory()
PY
python3 - <<'PY'  # derive_dependents / propagate_report for the mldsa dependent
PY
```

**Files changed:** `forensics/ETP0-CLM-032-PIN-DIAGNOSIS.md` (this receipt) —
new, untracked. No source, evidence, test, pin or expectation file modified.

**NOT_RUN:** full unittest discovery (AGENTS.md §24.3); any Rust build, fmt,
clippy or `cargo test` (no Rust source changed); A19/A20/A21/A16/A11
regeneration; `certbot`/court runs; commit/push. The A16, A20 and propagate
failures were diagnosed, not repaired.

---

## Witness (cited even though the expectation was not changed)

- **Introducing commit:** `a53d4bb1ee391c254f0624825f6a9428a3e6da85`,
  `evidence: advance a stale evidence pin after confirming the substance did
  not move`, 2026-12-06 18:36:17 -0500.
- **Exact diff:** `evidence/etp/claims.json` `evidence[1].sha256`
  (`EV-04`, `CAMPAIGN-STATUS.json`):
  `8affeac4d2280289cda17b1716e39bc63535cd893d71642b8cda21735e314e38`
  → `879f91aa63b641b15f0462a2c2fed758a9cdf0bb949b7ed9f57090f47225a079`.
- **Correctness of the pin at its creation:** `bac28d0a…` was written by
  `12b1571e3` on 2026-11-25, when the claim object at ancestor `2bbf23a71`
  digested to `bac28d0a…`.
- **Live object at HEAD:** `f03d038a…`,
  `SHA-256(canonical_bytes(object)) = f03d038a1605718a0615409aa8117f3a96091cd3c2ebb9bc2e782ebb0a9a4cf7`.
