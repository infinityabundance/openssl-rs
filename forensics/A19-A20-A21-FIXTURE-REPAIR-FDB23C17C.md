# Fixture repair after the phase-1 re-emission (A19 → A20 → A21)

**Status:** bounded test/fixture repair only. Three test modules were corrected;
no producer, evidence record, `docker/` file, or production tool was edited. The
16 named modules run **319 tests with 0 failures**. This subagent did not commit
or push.

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` |
| branch | `staging` |
| HEAD (measurement) | `fdb23c17cd09f4a45966c8fb280f37f6b14e313c` (`fdb23c17c`) |
| `S` (candidate the phase-1 records name) | `918575ed1a6e82406ccf68b0497ee4c7572409d6` (`918575ed1`) |
| toolchain | Python/git only (`/usr/bin/python3`, 3.14.10); no Rust build, no court |
| memory | `free -g` → **47 GiB available**; Python-only workload, no OOM risk |
| unittest scope | named modules only (AGENTS.md §24.3); no discovery |

The phase-1 re-emission (`forensics/A19-A20-A21-REEMISSION-918575ED1.md`) wrote
the A19/A20/A21 records at `S`. Two consequences are fixture-shaped, not
producer defects: the policy-engine test still named the **old** identity
`157ffc0cd`, and the freeze-order test met a **new, live** A21 → A20 digest edge
the classifier cannot place. A third (A21 identity) had become silently
HEAD-dependent and was made robust so it cannot regress on the next re-emission.

## A. Policy-engine candidate constant (identity advance)

`forensics/tools/tests/test_policy_engine.py`:

```diff
-BASE_COMMIT = "157ffc0cd"
+BASE_COMMIT = "918575ed1a6e82406ccf68b0497ee4c7572409d6"
```

**Why this is an identity consequence, not a weakened check.** The module
evaluates the real policy against a candidate resolved from `BASE_COMMIT` and
compares the result byte-for-byte with the committed `evidence/a20/DECISION.json`.
The decision records `candidate.commit = S`, so an evaluation at the old
constant cannot equal it. This is the exact convention advanced in commit
`8354cf346` (`BASE_COMMIT = "f34e429f…"` → `"a1c3fa61…"`, a full 40-char SHA).
The full SHA is required because `resolve_candidate` stores the input verbatim
and the committed record carries the full SHA.

- `test_the_committed_decision_matches_a_live_evaluation`: still an exact
  byte-equality between a live evaluation and the committed decision; nothing
  relaxed.
- `test_the_pin_records_the_policy_and_verifies`: still
  `pin.candidate.commit == BASE_COMMIT`, now the true identity; the
  `verify_pin`/policy-digest assertions are unchanged.

## B. A21 identity fixtures (distinct, resolvable mismatch)

`forensics/tools/tests/test_a21_identity.py`. Added a helper and a stable
"other" identity; the mismatch controls now use it instead of `HEAD`:

```diff
+def _resolve(rev: str) -> str: … git rev-parse --verify f"{rev}^{commit}" …
+OTHER_COMMIT = _resolve(f"{decision_candidate()}^")

     def test_a_different_identity_is_refused(self) -> None:
         …
-        self.assertNotEqual(HEAD, decision_candidate())
+        self.assertNotEqual(OTHER_COMMIT, decision_candidate())
         with self.assertRaises(SystemExit):
-            builder._require_identity(HEAD, decision)
+            builder._require_identity(OTHER_COMMIT, decision)

     def test_a_mismatched_flag_is_refused_before_writing(self) -> None:
-            builder.main(["--out", str(target), "--source-commit", HEAD])
+            builder.main(["--out", str(target), "--source-commit", OTHER_COMMIT])
```

**Why this is an identity consequence, not a weakened check.** The phase-1
receipt recorded 2 failures at `S` because A20 was re-emitted **at** `S = HEAD`,
so `HEAD == decision.candidate.commit` and `HEAD` was no longer a "different"
identity. At the current HEAD (`fdb23c17c`, the evidence commit) they are not
equal again, so the module happened to pass — but the fixture still encoded the
fragile `HEAD != candidate` assumption and would fail again on the next
re-emission at HEAD. The repair makes the "other" identity a **resolvable real
commit** (the candidate's parent), so:

1. **(i) mismatch is refused** — `_require_identity(OTHER_COMMIT, decision)`
   raises because the two *resolved* object ids differ. This is stronger than
   the old fixture, which passed `HEAD` and relied on HEAD having moved; and it
   is distinct from the pre-existing `test_a_syntactically_valid_non_commit_is_refused`
   (`"0"*40`, refused by `git rev-parse`, not by a mismatch).
2. **(ii) the A20 decision candidate is corroborated** —
   `test_the_matching_identity_is_accepted`,
   `test_the_identity_is_read_from_the_committed_decision`, and
   `test_an_absent_flag_reaches_the_decision` are unchanged and still prove the
   producer derives and accepts the decision's own `candidate.commit`.
3. **no control deleted** — the `assertNotEqual(OTHER_COMMIT, candidate)`
   distinctness guard is retained, and
   `test_a_mismatched_flag_is_refused_before_writing` still asserts nothing was
   written (`target` never exists).

`HEAD` is still used by `test_the_summary_schema_admits_no_identity_field`, where
it is only a syntactically valid string; that control does not assume any
inequality.

## C. A21 → A20 digest edge classification

`forensics/tools/tests/test_freeze_order.py`. With A21's records now matching
live bytes, the graph contains **two** real cross-generator edges:

```
evidence/a21/SUMMARY.json        -> evidence/a20/DECISION.json   (unclassified)
evidence/a21/RECONSTRUCTION.json -> evidence/a20/DECISION.json   (unclassified)
```

Both are the **same** field: `decisionDigest = sha256(evidence/a20/DECISION.json)`
(`8357c448e9f5b669fb2c9870852e22761540b4ac906ca2ee6fd9ffb87fc6f7d9`, verified
equal to the live bytes). The classifier (`evidence_graph.classify_edge`) has no
rule for a `decisionDigest` key, so the edges are `unclassified`, and the test
correctly refuses to treat an unplaceable edge as harmless. Two `EXEMPT_EDGES`
entries were added with a precise reason; this is the established per-edge
mechanism, not a blanket skip:

```diff
+    ("evidence/a21/SUMMARY.json", "evidence/a20/DECISION.json"):
+        "A21's summary carries A20's decision as a content digest (decisionDigest
+         = sha256 of DECISION.json). The field is a digest reference into A20's
+         bytes, not a second producer-ordering constraint: the order it reflects
+         is declared by 'A21 requires A20' and asserted by
+         test_a21_digest_reference_is_ordered_by_the_registry …",
+    ("evidence/a21/RECONSTRUCTION.json", "evidence/a20/DECISION.json"):
+        "… records the same decisionDigest reference to A20's decision; the order
+         (A20 before A21) is declared by 'A21 requires A20' and asserted by
+         test_a21_digest_reference_is_ordered_by_the_registry",
```

**Producer order is confirmed correct.** `freeze_all.GENERATORS` places `A20` at
index 8 and `A21` at index 9, and `A21.requires == ("A20",)`. To ensure the
exemption does not *skip* the ordering property it reflects, a new RealRegistry
control asserts it explicitly:

```python
def test_a21_digest_reference_is_ordered_by_the_registry(self) -> None:
    order = [generator.id for generator in fa.GENERATORS]
    self.assertLess(order.index("A20"), order.index("A21"))
    a21 = next(g for g in fa.GENERATORS if g.id == "A21")
    self.assertIn("A20", a21.requires)
```

The exemption removes the edge from the *generic classifier walk* only because
the field has no classification rule; the ordering it implies is still tested.

**The check still fails for a genuinely unclassified producer dependency.** This
was observed directly, not assumed: before the exemption entries were added, the
real-registry run failed with exactly

```
('unclassified', 'evidence/a21/RECONSTRUCTION.json', 'evidence/a20/DECISION.json', …)
('unclassified', 'evidence/a21/SUMMARY.json',        'evidence/a20/DECISION.json', …)
```

and `SyntheticControl.test_unclassified_edge_needs_an_exemption` independently
proves the machinery: an unclassified cross-generator edge with the *correct*
order (`P`, `C`) is still reported (1 problem) until it is explicitly exempted,
and `test_reversed_pair_fails` proves a reversed derivation pair is caught. No
new synthetic control was needed.

`test_exemptions_are_live` also confirms both new entries are live (they appear
in `classified["unclassified"]`), so they cannot become silent stale licences.

## D. Named-module results (actual counts, no discovery)

Command: `python3 -m unittest forensics.tools.tests.<module>` per module, in four
sequential batches (one command at a time). After the repairs:

| module | ran | failed |
|---|---:|---:|
| `test_policy_engine` | 40 | 0 |
| `test_a21_identity` | 12 | 0 |
| `test_freeze_order` | 12 | 0 |
| `test_corrections` | 58 | 0 |
| `test_verification_summary` | 42 | 0 |
| `test_a19_pin` | 5 | 0 |
| `test_a19_identity` | 9 | 0 |
| `test_a20_identity` | 8 | 0 |
| `test_freeze_reemit` | 9 | 0 |
| `test_freeze_all` | 10 | 0 |
| `test_freeze_observed_at` | 14 | 0 |
| `test_freeze_snapshot` | 18 | 0 |
| `test_pin_resolvability` | 17 | 0 |
| `test_evidence_currency` | 5 | 0 |
| `test_record_identity` | 17 | 0 |
| `test_continuous_enforcement` | 43 | 0 |
| **total** | **319** | **0** |

Before the repair (measured at HEAD `fdb23c17c`, and per the phase-1 receipt at
`S`): `test_policy_engine` 40 ran / 2 failed; `test_freeze_order` 11 ran / 2
failed; `test_a21_identity` 12 ran / 0 at `fdb23c17c` but 2 failed at `S` (the
brittle `HEAD != candidate` assumption). `test_freeze_order` is now 12 as the
explicit order control was added.

**Remaining failures: none.** No failure names A16/A11 downstream staleness in
the named set. The A16 inventory still reports
`changed = evidence/a19/{CONTROLS,EVENTS,PROPAGATION}.json` and the freshness
table still shows A16/A11 records as drifted, but those are not surfaced by any
named test here.

## E. Files changed

| path | change |
|---|---|
| `forensics/tools/tests/test_policy_engine.py` | `BASE_COMMIT` → `S` (1 line) |
| `forensics/tools/tests/test_a21_identity.py` | stable `OTHER_COMMIT`; mismatch fixtures use it (+23/−4) |
| `forensics/tools/tests/test_freeze_order.py` | 2 `EXEMPT_EDGES` entries + order control (+26) |
| `forensics/A19-A20-A21-FIXTURE-REPAIR-FDB23C17C.md` | this receipt |

`git diff --stat`: 3 files, `47 insertions(+), 4 deletions(-)` (this receipt is
untracked). No `evidence/` record, producer (`evidence/*/build_evidence.py`),
`forensics/tools/evidence_graph.py`, `docker/` or Rust source was modified.

## NOT_RUN

- **A16/A11 re-emission** (phase 2 of the prior receipt) and its pin advance —
  still `NOT_RUN`. Downstream staleness is expected and is **not** claimed green.
- Full unittest discovery (AGENTS.md §24.3); only the 16 named modules ran.
- Rust `cargo fmt`/`clippy`/`cargo test` — no Rust source changed and no Rust
  toolchain permitted by this brief.

## Acceptance mapping

| requirement | observed |
|---|---|
| suite green except A16/A11 staleness | 319 ran, 0 failed; A16/A11 phase 2 `NOT_RUN` |
| no assertion deleted or weakened | every control retained; mismatch now uses a real resolvable non-candidate commit; A21→A20 order asserted explicitly |
| equality/refusal properties still tested | policy exact byte-equality; A21 match accepted + mismatch refused; order A20 < A21 |
| no evidence record / producer / production tool changed | diff confined to 3 test files + receipt |
| negative control for unclassified dependency | observed pre-fix failure on both edges + `SyntheticControl.test_unclassified_edge_needs_an_exemption` |
| diff bounded to tests/fixtures/receipt | `git diff --stat`: 3 files, +47/−4 |
