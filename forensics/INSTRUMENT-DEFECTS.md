# Instrument defects — the campaign's transferable result

Written at `staging` @ `47ecb53df` (tree clean at the time of writing). This is a
descriptive engineering record, not a safety or compatibility claim. Every class
below was verified against the repository (source, test, commit, or receipt) and
names the citation that establishes it.

The point of the document is narrow: the instruments that judge this campaign
have themselves failed in recurring ways. Each failure class has a standing
control; where a control still reports live findings, the document says so and
records them in `forensics/instrument-controls-baseline.json` rather than
reporting the class as green.

A class is only closed when a control can fail. A control that has never been
observed to fire is a check, not evidence.

---

## ID-GLOB-NARROW — enumeration silently omits a region

- **Presents:** a document is reported as having lost an identifier, even though
  the identifier plainly exists in the tree. The guard calls it drift; nothing
  was removed.
- **Mechanism:** `spec_guard` enumerated sources with `src/**/*.rs`. In git's
  glob, `**` requires at least one intervening directory, so it matches
  `src/sub/mod.rs` but not a top-level `src/*.rs`. When `guard_ffi` moved to
  `src/ffi_guard.rs`, it left the lexicon and three documents were reported as
  having lost it.
- **Instance:** commit `a93cd4253` — "spec-guard: the extractor was missing every
  top-level src file".
- **Fix:** `rust_sources()` unions `src/**/*.rs` with `src/*.rs`.
- **Standing control:** the union in `forensics/tools/spec_guard.py`
  (`rust_sources`) plus `test_rust_sources_include_a_top_level_leaf`, which
  builds a throwaway Git repository containing both `src/top.rs` and
  `src/sub/mod.rs` and asserts both are enumerated. A glob change that drops a
  region now fails a test rather than a document.

## ID-NAME-NORMALISE — distinct identities collapsed to a shared leaf

- **Presents:** two unrelated types with the same final path component compare
  equal, so a real signature change passes the manifest. The tool reports
  `agree` where a human sees two different types.
- **Mechanism:** the ABI signature manifest normalised a qualified path to its
  last `::` component before comparing.
- **Instance:** commit `7602532f9` — "abi: compare fully qualified type identity,
  add negative control".
- **Fix:** compare a fully qualified identity (whitespace collapsed,
  import/re-export aware) instead of the final segment.
- **Standing control:** `QualifiedIdentityTests` in
  `forensics/tools/tests/test_abi_signature_manifest.py`. It carries negative
  controls: `module_a::Context` vs `module_b::Context` must **disagree**, a
  qualified path vs a bare leaf must **disagree**, and a genuinely identical
  qualified path must still **agree**. The last assertion is what stops the
  control from being satisfied by making everything disagree.

## ID-ALIAS-UNEXPANDED — a declaration through an alias compares unequal

- **Presents:** a declaration written through an imported `type` alias disagrees
  with a definition that spells the expansion inline. The signatures are the
  same; the manifest reports drift.
- **Mechanism:** the comparison did not expand aliases on both sides, so one
  side remained the alias name and the other its expansion.
- **Instance:** commit `31e2b8f87` — "abi: expand imported type aliases before
  comparing signatures". The same area later needed per-file alias scope (D13):
  a single global alias table returned whichever file sorted first.
- **Fix:** expand aliases on both sides, qualified in the declaring module's own
  scope, with a fallback only for a name defined in exactly one file.
- **Standing control:** `test_cross_module_alias_matches_expansion` asserts an
  alias-vs-expansion pair agrees, and the negative control
  `test_alias_expansion_does_not_hide_a_different_type` asserts that a
  different type still **disagrees**. Expansion cannot pass by erasing
  distinctions.

## ID-MACRO-INVISIBLE — definitions emitted by a macro are not found

- **Presents:** entries stay `unresolved` even though their definitions exist,
  because the resolver only saw literal `fn` items. `unresolved` does not fail
  `--check`, so the residue is easy to ignore.
- **Mechanism:** the resolver scanned for literal `fn` and did not follow
  `macro_rules!` expansion.
- **Instance:** commit `365e242a7` — "abi: resolve macro-expanded signatures,
  closing the last 10 unresolved" (ten signatures).
- **Fix:** deterministic `macro_rules!` arm parsing and substitution, with
  eligibility rules: string literals are masked before structural scanning;
  repetition (`$(...)`) or any unrecognised shape makes the whole macro
  ineligible, so an unproven expansion is never guessed.
- **Standing control:** the macro tests in
  `test_abi_signature_manifest.py`. `test_repetition_template_is_not_guessed`
  requires `unresolved` (never `agree`) for a repetition body;
  `test_different_invoked_type_never_agrees` requires `disagree` when the macro
  is invoked with a different type; `DEMO_macro_ok` still requires `agree` where
  the type genuinely matches.

## ID-DIGEST-WITNESS — witnesses keyed to an artifact digest

- **Presents:** after a rebuild, the constant-time gate returns `UNCLASSIFIED`
  for every context, **including the positive control**. The control that should
  demonstrate detection cannot fire, so the gate proves nothing.
- **Mechanism:** gate witnesses are keyed on the DSO's `dso_sha256`. A new
  artifact produces no matching witness, so no context is classified — a
  fail-closed refusal that looks like a detection failure.
- **Instance:** `docs/STATUS-2026-12-06.md` §4. The first matrix run at libcrypto
  `147b7b72…` exited 3 (`UNCLASSIFIED`) because no witness was bound to that
  digest; the witnesses were then recorded data-only and the run repeated.
  Commit `2497b360e` binds the matrix to the shared libcrypto.
- **Fix:** keep the refusal (an unbound artifact is never a pass) and re-record
  witnesses from a retained, measured run.
- **Standing control:** the gate's fail-closed `UNCLASSIFIED`, which the
  evidence adjudicator must treat as a refusal rather than a result, plus
  `forensics/tools/ct_witness_record.py`, which only accepts a witness whose
  `dso_sha256`, instruction and timing markers match the measured run. A
  witness cannot be manufactured for a different function.

## ID-STALE-PRODUCER — a stale expectation mistaken for a stale record

- **Presents:** a test asserts 15 tools while the committed record holds 25. The
  obvious reading — "the record is stale" — is wrong; the record is right and
  the test's producer is stale.
- **Mechanism:** the producer had never been taught the 10 rows added in
  `f6c69f91c`. The "expected" value was a frozen producer, not the authority.
- **Instance:** `docs/RE-FREEZE-PLAN.md` item **G-4** (`25 != 15`), resolved by
  commit `2293a8881` — "frc: teach the producer the FRC-4 rows instead of
  deleting them".
- **Fix:** update the producer to emit all 25 rows; do not delete real rows to
  satisfy an outdated expectation.
- **Standing control:** `test_producer_is_byte_identical_across_two_runs`
  regenerates the producer twice and byte-compares both against the committed
  record, and `test_summary_reproduces_the_declared_shape` asserts the actual
  counts (`tools == 25`, `tools_refused == 24`). A record and its producer now
  have to agree with each other and with the tree.

## ID-ABSENT-TOOL — an environment gap reported as a failure

- **Presents:** a `rc=127` aborts the instrument register. The run looks like a
  failing control when in fact a binary is missing; nine control-detection tests
  are masked behind the first `127`.
- **Mechanism:** `instrument_qualify` treated exit 127 as an ordinary failure
  and stopped, instead of distinguishing "the command does not exist" from "the
  command ran and failed".
- **Instance:** `docs/STATUS-2026-12-06.md` §0.1; resolved by commit `c4e0ae558`
  — "verify: absent tools are NOT_RUN".
- **Fix:** detect `rc=127` together with the shell naming the missing command,
  record `NOT_RUN` naming that command, and continue validating the remaining
  controls. `NOT_RUN` is a status, never a pass.
- **Standing control:** `forensics/tools/tests/test_instrument_qualify.py` carries
  both halves: an absent tool yields `NOT_RUN` (and does not abort the rest), and
  `test_present_but_failing_version_probe_is_not_not_run` proves a present but
  failing tool stays `IQ_VERSION_NONZERO`, never `NOT_RUN`. The two states must
  remain distinguishable.

## ID-PROBE-INCOMPILE — inability to run is not a failing result

- **Presents:** the generated `ABI-LOAD` probe fails while the other ten ABI
  courts pass. The court silently verified nothing: the probe never reached
  `dlopen`.
- **Mechanism:** the generated probe called `dlvsym` without defining
  `_GNU_SOURCE`. The harness compiles C with `clang -std=c11`, which suppresses
  GNU extensions in `<dlfcn.h>`; the declaration was absent and the call was
  rejected.
- **Instance:** `forensics/rt-split/ARCHIVE-SPLIT-BREAKDOWN-2.md`, "ABI-LOAD
  probe compile regression (2026-12-06)"; commit `2aaa08841` fixes the load
  probe.
- **Fix:** emit `#define _GNU_SOURCE` as the first line of the generated probe,
  before `<dlfcn.h>`. Compiling with `-std=gnu11` was tested and is **not**
  sufficient in this toolchain.
- **Standing control:** the probe defines `_GNU_SOURCE`, and a compile failure is
  a court failure rather than a pass. After the fix all eleven courts report
  `pass` with `all_pass=True`. The lesson is encoded in the exit contract: an
  inapplicable or non-compiling probe is never allowed to look green.

## ID-BASE-MARKER — a pre-work commit treated as the described identity

- **Presents:** comparing recorded digests at a record's `baseCommit` reports
  inconsistency for records that were never wrong. In this repository **63 of
  74** identity-declaring records fell into this class under the default check.
- **Mechanism:** `baseCommit` records the HEAD **before** the work, so the record
  (and often its producer) did not yet exist at that commit. Comparing digests
  there measures an identity the record never described.
- **Instance:** commit `d9c60478a` — "evidence: the base commit is a pre-work
  marker, so the check measured the wrong identity". The ledger entry
  `EVIDENCE-REBASE-DECISION` records the counts.
- **Fix:** classify `base-predates-record` separately and make the identity
  selectable. `--identity=introducing` verifies at `git log --diff-filter=A`
  (the commit that introduced the record) rather than at the declared base.
- **Standing control:** `forensics/tools/evidence_currency.py` reports
  `base-predates-record` as its own class and never lets it fail `--check`
  silently; `--negative-control` is run in both modes. The record now states
  which identity it measured instead of equating "base" with "described".

## ID-SPLIT-WITNESS — an assertion kind that cannot apply to the artifact

- **Presents:** LOCAL-offset witnesses fail against a split libssl that does not
  define the probed symbols. The failure reads as a missing witness or a
  regression when the assertion is simply inapplicable.
- **Mechanism:** the witnesses dereferenced symbols at file offsets, which is
  only valid for a monolithic artifact that carries those LOCAL definitions. A
  split libssl defines none of them; adding a stale offset would be unsound.
- **Instance:** commit `a318307a3` — "rt-split: the missing split assertions are
  inapplicable, not a gap". Twenty-five assertions (22 behavioural-through-libssl-local
  plus 3 libssl offset-dereference) are inapplicable by construction.
- **Fix:** `forensics/rt-split/witness-sym.h` resolves the symbol from
  `.symtab`/`.dynsym`; when there is no applicable definition it prints
  `N/A by construction: <symbol>` instead of dereferencing a stale offset. Exit
  `77` means "nothing applicable".
- **Standing control:** the `.symtab`/`.dynsym` lookup and the explicit
  `N/A by construction` output. The exit contract is deliberately narrowed to
  "all **applicable** assertions passed", and the receipt says so; it is not
  allowed to claim "all assertions passed".

## ID-LINK-PERMISSIVE — a permissive flag chooses the answer

- **Presents:** a link succeeds despite a duplicate definition; link order picks
  the survivor. The build looks clean while one collision is masked.
- **Mechanism:** `-Wl,--allow-multiple-definition` lets the linker accept the
  first (or last) definition rather than diagnosing the duplicate. Here it masks
  exactly the `rust_begin_unwind` collision between the no_std shell's
  `#[panic_handler]` and the std runtime in the crate archive.
- **Instance:** `forensics/tools/build_phase2.sh` links libssl with that flag;
  found 2026-12-06 by static inspection and tracked as
  `SPLIT-LINK-NO-MULTIPLE-DEFINITION` in `docs/TODO-LEDGER.md` (`OPEN`).
- **Fix:** generate the libssl shell in std mode like libcrypto and drop the
  flag, then confirm no multiple-definition diagnostic and that
  `DT_NEEDED libcrypto.so.3` remains. The plan is recorded in
  `forensics/rt-split/CANONICAL-SPLIT-PLAN.md` step 1.
- **Standing control:** `check_link_permissive` in
  `forensics/tools/instrument_controls.py` (static; no build, no link), wired
  into `docs_consistency.py` as the `instrument-controls-baseline` check. It
  fails on every `--allow-multiple-definition` / `-z muldefs` in the known link
  producers, naming `path:line`; a negative control proves a synthetic flag
  fires and a clean fixture passes. On the current tree it reports the **five
  live sites** above, so the class is controlled but **not discharged**: the
  fix remains `SPLIT-LINK-NO-MULTIPLE-DEFINITION` (`OPEN`), and the five
  findings are accepted-known in `forensics/instrument-controls-baseline.json`,
  never a pass.

## ID-RECEIPT-OVERSHOOT — a receipt describing work the tree lacks

- **Presents:** a receipt claims two records were rewritten. Neither contains the
  claimed key. A reader who trusts the receipt believes the tree already does
  something it does not.
- **Mechanism:** the transform ran in a scratch tree (or its output was never
  committed) and the receipt was written from the intended result rather than
  the committed tree.
- **Instance:** `evidence/performance-frontier/campaigns/PFP-66/RECEIPT.md` §1
  claimed both JSON records were stamped; at `a9a2e6d0aa` none of M-A1's nine
  `/workloads/*` rows carried a `workload_identity` — only the PFP-11 record
  did. Corrected in §7 by commit `c806e1522` — "perf: complete the M-A1 workload
  identities and correct the receipt".
- **Fix:** re-run the committed producer against the tree, then append a
  correction that preserves the false claim as what was believed and states
  what the tree actually contained. Measurement values were proven unchanged
  (136 numeric leaves, same digest).
- **Standing control:** `generated_obj_table_check.py` regenerates generated
  sources and byte-compares them with the committed files; the FRC producer is
  byte-compared against its committed record; and the PFP-66 producer's output
  is byte-identical across runs and against the committed record. A receipt that
  disagrees with the bytes its producer emits now has a check that can fire.
- **Proactive control:** `check_receipt_overshoot` in
  `forensics/tools/instrument_controls.py` (wired into `docs_consistency.py`)
  byte-compares every declared `sha256` / `content_sha256` / `digest` against
  the file's actual bytes and fails on a mismatch, naming `path` and both
  digests; it also fails an explicit `claim_kind` / `claimKind` with no
  raw-observation field. Negative controls prove a wrong declared digest fails
  and a correct one passes. The current tree still has **2,469 byte
  mismatches**, accepted-known in
  `forensics/instrument-controls-baseline.json`; the class is controlled but
  **not discharged**.

## ID-CONSUMER-CASCADE — one upstream record invalidates every consumer

- **Presents:** modules that were green turn red after an *unrelated* record is
  regenerated, and re-fixing them turns other modules red. Independent repairs
  do not converge: each fix rewrites a record whose digest another module
  quotes, so the repairer needs an order. This does not imply nontermination —
  a finite acyclic graph can be regenerated in topological order — but an
  unordered repair pass leaves stale consumers.
- **Mechanism:** the records embed the digests of other records. One upstream
  regeneration moves those digests, so every consumer that pins them is stale
  even though the consumer's own subject did not change. A corpus of mutually
  quoting records cannot be repaired reliably evidence-by-evidence *without an
  order*, because each repair invalidates its consumers.
- **Instance:** three upstream regenerations in the 2026-12-06 session — the
  SARIF population `evidence/a1/SARIF.json` (SECRETS 51→49) at `73eb63760`, the
  A5 admission `evidence/a5/ADMISSION.json` at `512089eb4`, and
  `evidence/etp-t4/SAFETY-SITES.json` (62,297→63,261) at `ec5367166` — left eight
  previously-green modules red: `test_tlog` and `test_independent_verify`
  (quoted the old `a1/SARIF.json` digest), `test_policy_engine` and
  `test_publication` (quoted the old `a5-admission.json`),
  `test_verification_summary` (a15/a17/a5), `test_sarif_adapter`,
  `test_evidence_preservation`, and `test_vertical_slice` (SAFETY-SITES
  provenance). The same shape explains the earlier A11/A16 population pins and
  the `a15/a17/a5` chases.
- **Fix so far:** `forensics/tools/freeze_all.py` declares the generators'
  dependency order in one place and refuses to run when they disagree about the
  base identity, so a freeze can be ordered rather than repaired record by
  record.
- **Standing control:** `check_consumer_cascade` in
  `forensics/tools/instrument_controls.py`, built on `evidence_graph.py`'s
  derivation model and `freeze_all.py`'s declared generator order. It groups
  stale upstream quotes **by upstream record** (a fan-out count, not N
  independent defects) and fails any derivation edge whose consumer generator
  precedes its producer. Negative controls prove a stale quote reports exactly
  one cascade group and a matching digest passes. The current tree reports
  **29 upstream groups (119 stale consumer quotes) and 13 order violations**
  (for example `B2`'s timestamp records precede the `A9` statements they quote,
  and `A19` precedes `TRACE`). The class is therefore controlled but **not
  discharged**; every finding is accepted-known in
  `forensics/instrument-controls-baseline.json`.
- **Associated defect, same class:** `build_slice` in
  `forensics/tools/vertical_slice.py` reports a provenance refusal as "the chain
  completed with no recorded stop" (`VS_REFUSED_STOP_NOT_RECORDED`, ~L1649),
  which hides the real reason the slice refused. Fixing it is a small
  message-mapping change in that tool: let the underlying refusal code and
  detail survive instead of collapsing them into the generic stop message.

---

## ID-HASH-DOMAIN-CONFLATION — distinct hash domains counted as one population

- **Presents:** an "unmatched digest tokens" metric reports a large number
  (18,930 at `f1ec6d612`) that reads as a stale-claim backlog, so a genuine stale
  set of a few hundred claims is indistinguishable from benign noise. Reported as
  one figure, the metric says the corpus is far more stale than it is.
- **Mechanism:** every 64-hex token is treated as a file digest and matched
  against the same evidence-record index, but the corpus mixes domains: SARIF
  `partialFingerprints` and baseline/delta `exact`/`logical` hashes; code-span and
  binary-section hashes (`span_hash`, `sections.sha256`); paths under an
  experiment root (`subject/`, `current/`, `bridge/`, `paired-main/`, `court/`)
  that no longer exist; and genuine `{path, sha256}` content claims. A fingerprint
  can never match a file's bytes, so it is counted "unmatched" forever and
  inflates the same number as a stale claim.
- **Instance:** at `f1ec6d612`, `forensics/tools/evidence_graph.py` reported
  18,930 unmatched tokens. Domain tagging gives 70,224 content-digest occurrences
  (6,612 unique), 42,346 fingerprint occurrences (9,254 unique), 275,169
  span/section occurrences (737 unique), 3,107 ephemeral occurrences (2,598
  unique) and 161,800 unknown occurrences (7,164 unique). The content digests are
  5,223 matched claims, **797 stale claims** (789 distinct tokens) and 1,715 absent
  claims. The stale set concentrates in `inputs.sha256` (578) and
  `families.inputs.sha256` (424). The low-hundreds stale set was hidden behind
  nearly two orders of magnitude more non-file tokens.
- **Standing control:** `python3 forensics/tools/evidence_graph.py
  --domain-control` builds a synthetic record with one fingerprint, one span
  hash, one ephemeral-path digest and one genuinely stale content digest, and
  requires exactly one in each bucket with `unknown` empty; it exits non-zero
  otherwise. The report also prints the per-domain counts and the matched /
  stale / absent claim sets.

---

## Why these matter

An instrument that silently passes, or a record that describes an identity it
never measured, is **worse than a missing check**. A missing check leaves the
question open. A false green — a narrow glob, a collapsed type name, a witness
keyed to the wrong digest, a receipt describing uncommitted work — closes the
question without answering it, and the next session inherits a conclusion it has
no reason to doubt.

The same is true of the honest refusals: `NOT_RUN`, `UNCLASSIFIED`,
`N/A by construction` and `base-predates-record` are only useful if they stay
distinguishable from `FAIL` and from `PASS`. Several defects above were exactly
a conflation of those three states.

**Rule.** Every defect class must end in a control that can be observed to fail,
or be explicitly marked `control pending` with the fix recorded in the ledger.
A class is never closed by prose, and a class whose control has never fired is
not evidence. On the current record, every one of the fourteen classes above has
a standing control. Three — `ID-LINK-PERMISSIVE`, `ID-CONSUMER-CASCADE` and
`ID-RECEIPT-OVERSHOOT` — are checked prospectively by
`forensics/tools/instrument_controls.py`, wired into `docs_consistency.py` as
`instrument-controls-baseline`. Each still reports live findings accepted-known
in `forensics/instrument-controls-baseline.json`; a control is not a discharge,
so none of the three is closed.
