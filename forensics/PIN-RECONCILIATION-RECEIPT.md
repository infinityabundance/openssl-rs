# Pin-reconciliation receipt — declared `observed_at` vs the identity each committed record describes

**Status:** read-only reconciliation and a bounded reproduction experiment. **No
generator, producer, record, manifest or gate was edited.** No `cargo`, `rustc` or
Rust build was run. The only in-tree change is this receipt.

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` (branch `staging`) |
| HEAD | `d806e58ae6156abef0b1f39d6046cb4fb39c29fa` (`d806e58ae`) |
| work tree | clean before and after; `git status --porcelain` → only this receipt |
| memory | `free -g` → `available` = 50 GiB before every command |
| toolchain wrapper | the memguard `python3` was **not** present (`command -v python3` → `/usr/bin/python3`); no build ran, so the OOM cap was immaterial. Recorded, not silently assumed. |
| transient data | snapshots and outputs under `/home/user/DEV/openssl-rs-pin-reconcile/` (on `/home`, **not** a RAM-backed tmpfs); removed after measurement. Nothing under the repository or `/tmp`. |
| reproduction identity | the committed identity each record declares; **no substitute or run-commit was used** |
| `CURRENT` source | `forensics/tools/evidence_currency.py --freshness` (see §E) |

### Correction to the task brief (observed, not silently accepted)

The brief said A19/A20/A16/A11 "reproduce deterministically from their pins but
differ from the committed records" and named A19→`ed2143d5a`, A16→`cebb10fae`,
A11→`dc24cb4a8`. Those are the identities declared by the **record committed at
each declared pin**. That is confirmed below. It is **not** the whole picture:
the record committed at **HEAD** declares a different identity for A16 and A11
(`983d1ef20` and `249a97c79`). Both records are real and both are quoted below;
neither is silently discarded.

## A. Reconciliation table (all 10 pinned generators)

`observed_at` is read from `freeze_all.GENERATORS`. A record's identity is parsed
from its own identity fields (`sourceIdentity.baseCommit`, `baseCommit`,
`frozenAtCandidate`, `candidate.commit`, `candidateCommit`). *record@pin* is the
record committed **at the declared pin**; *record@HEAD* is the record committed
**now**. `prod`/`rec` are `git cat-file -e <sha>:<path>`; `anc` is
`git merge-base --is-ancestor <sha> HEAD`.

| gen | declared `observed_at` | record@pin declares | record@HEAD declares | pin resolve/anc/prod/rec | record-declared@pin resolve/anc/prod/rec | record-declared@HEAD resolve/anc/prod/rec |
|---|---|---|---|---|---|---|
| **A15** | `b099cd599b6728a7b7686a76b515ff0b67a7acc1` | — (absent at pin) | `b099cd599…` | yes / no / no / no | — | `b099cd599…` yes / no / no / no |
| **A17** | `731b066e261ebc64cf8acb909df18d23b9b11883` | — (absent at pin) | `731b066e2…` | yes / no / no / no | — | `731b066e2…` yes / no / no / no |
| **B2** | `ebc539869` | — (absent at pin) | `ebc539869` | yes / no / no / no | — | `ebc539869` yes / no / no / no |
| **A19** | `f45cacbd2ccd3b7804e16cdbc804c2cb9b373060` | **`ed2143d5ac6c2266dcba60dad65be2572dc4c03f`** | `f45cacbd2…` | yes / yes / yes / yes | `ed2143d5a…` yes / yes / yes / yes | `f45cacbd2…` yes / yes / yes / yes |
| **A20** | `a1c3fa61b4c225ea002e321e0ab50937253101e0` | **`f34e429f13aa3cc1566e1ecebc185a466765f321`** | `a1c3fa61b…` | yes / yes / yes / yes | `f34e429f1…` yes / yes / yes / yes | `a1c3fa61b…` yes / yes / yes / yes |
| **B4** | `dc5855733d6c98095425b4f1a36655afaec866ce` | — (absent at pin) | `dc5855733…` | yes / no / no / no | — | `dc5855733…` yes / no / no / no |
| **B8** | `2ed2cd79f` | — (absent at pin) | `2ed2cd79f` | yes / yes / no / no | — | `2ed2cd79f` yes / yes / no / no |
| **A13** | `6b33f1caa` | — (absent at pin) | `6b33f1caa`; `candidateCommit` `6c174518e9cc38eb5f036ea9071c9be25e35e98a` | yes / no / no / no; `6c174518e` yes / no / no / no | — | same two: both no / no / no |
| **A16** | `e946294ff0950d704852d06e79abd2d2bf30d60a` | **`cebb10fae3ad0a9249968b6981268c5104d72c44`** | **`983d1ef20b0452bae177c12a5f0e26525990a988`** | yes / yes / yes / yes | `cebb10fae…` yes / yes / yes / yes | `983d1ef20…` yes / yes / yes / yes |
| **A11** | `ceef3c6f33e2aee8b0fb8468b1c8599d95ea6fde` | **`dc24cb4a86595436ddc6b370b8055f9109b14f8c`** | **`249a97c7923dbafd9117903a6e51706464230799`** | yes / yes / yes / yes | `dc24cb4a8…` yes / yes / yes / yes | `249a97c79…` yes / yes / yes / yes |

**Observations from the table.**

1. The **declared identity is an ancestor of HEAD** for B8, A19, A20, A16 and
   A11; it is **not** for A15, A17, B2, B4 and A13 (the recovered abandoned
   chain).
2. For the five pre-work pins the record@pin does not exist (record dir absent),
   and the record@HEAD declares the declared pin. At that identity the producer
   and record are also absent — the pre-work-marker shape.
3. A19/A20/A16/A11 are the four generators whose record@pin declares a
   different commit than the declared pin. A16 and A11 additionally have a
   **newer** record at HEAD declaring a **third** identity (`983d1ef20`,
   `249a97c79`). A19/A20's record@HEAD declares the declared pin again.
4. A13's `candidateCommit` `6c174518e` is a second declared identity; it is
   non-ancestor and has no producer/record, so it is not a recovery candidate.

Exact record fields read (representative, not exhaustive): A19
`CONTROLS/PROPAGATION.baseCommit`; A20 `DECISION/POLICY-PIN.candidate.commit`;
A16 `CONTROLS/PROFILE.baseCommit` and `INVENTORY.population.frozenAtCandidate`;
A11 `CONTROLS/DIFFERENTIAL.baseCommit` and `SCAN.population.frozenAtCandidate`.

## B. Reproduction at the record-declared identity (B)

Command shape (the driver's own snapshot path, one generator at a time; identity
is the value a record declares, not the run commit):

```
python3 -c 'from forensics.tools import freeze_all as fa; ...'
# calls fa.reproduce_generator(<generator>, <record-declared identity>,
#       snapshot_base=..., output_base=..., timeout=900, keep_snapshots=False)
```

The driver creates a detached read-only `git worktree` at the identity, runs the
**snapshot's** producer twice, compares the runs byte for byte, and compares the
produced tree with the record committed **at that identity**
(`reproduce_generator`). A second, independent comparison was made against the
record committed **at the declared pin** (and at HEAD where relevant), because
the record the pin contains is the one that declares the identity under test.

| gen | identity tested | ran | rc | deterministic (2 runs) | driver: vs record@identity | vs record@pin | vs record@HEAD | status |
|---|---|---|---|---|---|---|---|---|
| **A19** | `ed2143d5a…` | yes | 0,0 | **yes** | **DIFFERS** (`EVENTS.json`) | 0/4 equal (`CONTROLS`, `EVENTS`, `PROPAGATION`, `STATUS` differ) | 0/4 equal | `DIFFERS` |
| **A20** | `f34e429f1…` | yes | 0,0 | **yes** | **DIFFERS** (`DECISION.json`) | 2/4 equal (`CONTROLS`, `POLICY`); `DECISION`, `POLICY-PIN` differ | 2/4 equal | `DIFFERS` |
| **A16** | `cebb10fae…` | yes | 0,0 | **yes** | **DIFFERS** (`CONTROLS`, `INVENTORY`, `PROFILE`) | 2/3 equal (`INVENTORY`, `PROFILE`); `CONTROLS` differs | 0/3 equal | `DIFFERS` |
| **A11** | `dc24cb4a8…` | yes | 0,0 | **yes** | **DIFFERS** (`CONTROLS`, `DIFFERENTIAL`, `SCAN`) | **3/3 equal** | 0/3 equal | `DIFFERS` (driver) / **reproduces the pin record** |
| **A11** | `249a97c79…` (HEAD-declared) | yes | 0,0 | **yes** | **DIFFERS** (3 files) | — | **3/3 equal** | `DIFFERS` (driver) / **reproduces the HEAD record** |
| **A16** | `983d1ef20…` (HEAD-declared) | run1 only | **1** | not established | — | — | — | `NOT_RUN`: `PH_REFUSED_POPULATION_DRIFT: removed since the record: evidence/safe-compatible/…/auth-p256-auth.der (+24 more)` |

Determinism is claimed **only** for the five `[0,0]` pairs above, which were
compared byte for byte. The `CONTROLS.json` difference for A16 is the
previously documented location-dependent absolute path (the record embeds the
working-tree path, not the snapshot path); it is not nondeterminism.

### What the reproduction establishes

- **None of the four reproduces the record committed at its own declared pin**
  (`freeze_all --reproduce` at `f45cacbd2`/`a1c3fa61b`/`e946294ff`/`ceef3c6f3`
  remains `DIFFERS`, measured in `forensics/EVIDENCE-SNAPSHOT-RECEIPT.md`).
- **A11 is the one positive witness.** Producing at `dc24cb4a8` emits the three
  producer files **byte-identical** to the record committed at the declared pin
  `ceef3c6f3`, and producing at `249a97c79` emits them **byte-identical** to the
  record committed at HEAD. So the pin's record describes `dc24cb4a8` and the
  HEAD record describes `249a97c79`; **`ceef3c6f3` describes neither.**
- **A16** reproduces 2/3 of the pin record at `cebb10fae` (`CONTROLS` is
  location-dependent), so it is not a clean reproduction; at the HEAD-declared
  `983d1ef20` the producer refuses with population drift.
- **A20** reproduces 2/4 of the pin record at `f34e429f`; `DECISION` and
  `POLICY-PIN` differ.
- **A19** reproduces 0/4 of the pin record at `ed2143d5a`; `EVENTS` alone is the
  driver-visible difference against the record at `ed2143d5a`, but the pin
  record's `CONTROLS`/`PROPAGATION`/`STATUS` also differ over the pin tree.

## C. The five pre-work pins (C)

Criterion: does the record declare an identity at which the producer exists?

| gen | declared pin | other declared identity | producer present at any declared identity |
|---|---|---|---|
| A15 | `b099cd599…` | — | **no** |
| A17 | `731b066e2…` | — | **no** |
| B2 | `ebc539869…` | — | **no** |
| B4 | `dc5855733…` | — | **no** |
| A13 | `6b33f1caa` | `candidateCommit` `6c174518e…` | **no** (both absent) |

No reproduction is possible at any record-declared identity: the producer and
record directory are absent at every one. **No substitute identity was
invented.**

**Recommendation — follow the A12/A21 pre-work-marker convention exactly.** The
established convention is recorded in
`forensics/EVIDENCE-MIGRATION-PREFLIGHT.md` §2 ("Four identity verdicts"):

- verdict: **pre-work marker** (the record's measured bytes did not exist at the
  declared base);
- fix: **`NO_OBSERVATION`** — do **not** stamp the base as `observed_at` — and,
  where a unique commit satisfying the record's declared digests is found, add
  `generated_at` recording it (A12 → `eeb8b96d82`, A21 → `a1c3fa61b`);
- the record itself is not rewritten; re-observation at the current candidate is
  a separate owner decision.

This also agrees with `forensics/EVIDENCE-INCONSISTENCY.md` §4
(`history-divergence`: the old observation is valid for the candidate it
measured; re-observation is optional and separate) and with
`docs/RE-FREEZE-PLAN.md` §"Identity fields mean observed at" (re-stamping the
identity would be false for pre-work markers).

**`generated_at` was NOT determined for these five in this batch.** The A12/A21
analysis found the unique full-set commit by an exhaustive digest search; that
search was not run here. Recording a `generated_at` without that search would be
an invented identity, so it is **NOT_RUN** and queued as the convention's next
step.

## D. Production-config decision (D)

**No pin was changed.** `observed_at` remains exactly as committed; the seven
`WITHHELD` generators and the two `SKIP-DECISION` items are unchanged.

The condition in the brief ("a record-declared identity is a valid, resolvable
commit at which the producer exists **and the record reproduces**") is **not
unambiguously satisfied** for any of the four:

| gen | record-declared identity | producer there | reproduces? | why no correction |
|---|---|---|---|---|
| A19 | `ed2143d5a` | yes | **no** (0/4 vs pin record; driver `DIFFERS`) | not a reproduction |
| A20 | `f34e429f` | yes | **no** (2/4 vs pin record; driver `DIFFERS`) | not a reproduction |
| A16 | `cebb10fae` | yes | **no** (2/3 vs pin record, `CONTROLS` location-dependent; `983d1ef20` refuses) | not a clean reproduction |
| A11 | `dc24cb4a8` (pin record) / `249a97c79` (HEAD record) | yes | **yes at both, for different records** | two valid witnesses; choosing one is a re-observation decision, not a mechanical pin fix |

For **A11** the two witnesses are both real:

- `dc24cb4a8` reproduces the record committed at the declared pin;
- `249a97c79` reproduces the record committed at HEAD.

Changing `observed_at` to either would still require re-pinning
`evidence/a11/build_evidence.py`'s `BASE_COMMIT` (currently
`ceef3c6f…`) and `forensics/tools/pin_manifest.json`, or
`test_freeze_observed_at::RealRegistry` and `pin_resolvability --strict` would
report drift/MISMATCH. It would also contradict the documented current candidate
(`docs/PARSER-HARDENING.md`: `ceef3c6f…` is "the current candidate";
`forensics/tools/tests/test_harden.py` pins `BASE_COMMIT = ceef3c6f…`). That is a
change of **which candidate the evidence describes**, which AGENTS.md §6 and
`docs/RE-FREEZE-PLAN.md` reserve as a decision, not an engineering convenience.
Moreover, `freeze_all --reproduce` at the new identity would still report
`DIFFERS` against the record committed *there*, so a pin swap would not turn the
driver green.

**Residual (exact, per generator):**

- **A19** — pin `f45cacbd2` and record-at-pin `ed2143d5a` disagree; neither
  identity reproduces the pin record. This is the `producer-pinned-base` /
  `nested-history-flattening` class (`EVENTS.json` `oldValue`/`newValue`).
- **A20** — pin `a1c3fa61b` and record-at-pin `f34e429f` disagree; `DECISION`
  does not reproduce at `f34e429f`. `candidate.commit` is not in
  `BASE_IDENTITY_FIELDS`, so `evidence_currency --freshness` classifies all A20
  records `NO_OBSERVATION` (tool blind spot, recorded).
- **A16** — pin `e946294ff`, record-at-pin `cebb10fae`, record-at-HEAD
  `983d1ef20`: three identities; `CONTROLS` is location-dependent; the
  HEAD-declared identity refuses with population drift.
- **A11** — pin `ceef3c6f`, record-at-pin `dc24cb4a8`, record-at-HEAD
  `249a97c79`: three identities; two positive reproductions (different records);
  the pin `ceef3c6f` is the documented candidate. Needs the Option-D
  re-observation decision.

## E. Focused suites and `CURRENT` claims

### Focused tests (actual counts)

All four are the modules that guard the reproduction/identity path. Run one named
module at a time.

| module | result |
|---|---|
| `forensics.tools.tests.test_freeze_observed_at` | **13 ran, 13 passed, 0 failed** |
| `forensics.tools.tests.test_freeze_all` | **10 ran, 10 passed, 0 failed** |
| `forensics.tools.tests.test_freeze_snapshot` | **18 ran, 18 passed, 0 failed** |
| `forensics.tools.tests.test_pin_resolvability` | **17 ran, 17 passed, 0 failed** |

```
python3 -m unittest forensics.tools.tests.test_freeze_observed_at
python3 -m unittest forensics.tools.tests.test_freeze_all
python3 -m unittest forensics.tools.tests.test_freeze_snapshot
python3 -m unittest forensics.tools.tests.test_pin_resolvability
```

The guard, read-only, at this HEAD (`pin_resolvability.py` and `--strict` both
exit 0): `resolved=10 missing=0 drift=0 manifest_problems=0`.

### Can `CURRENT` claims be emitted in one run?

`CURRENT` is recorded by `forensics/tools/evidence_currency.py --freshness`: a
record is `CURRENT` only when its declared `observed_at` equals `HEAD` **and**
every recorded input matches at `HEAD` (otherwise `DRIFTED`, `INCONSISTENT`,
`OBSERVED_ON_OTHER_LINEAGE` or `NO_OBSERVATION`).

**One run at this HEAD reports `CURRENT=0`:**

```
FRESHNESS HEAD d806e58ae6156abef0b1f39d6046cb4fb39c29fa  tree=clean
records scanned: 1255
records with an observation: 74
classifications: CURRENT=0, DRIFTED=22, OBSERVED_ON_OTHER_LINEAGE=17,
                 NO_OBSERVATION=1181, INCONSISTENT=35
```

Per-record for the ten generators: A11 → `DRIFTED` (`obs=249a97c79`); A16 →
`DRIFTED`/`INCONSISTENT` (`obs=983d1ef20`); A19 → `DRIFTED`/`INCONSISTENT`
(`obs=f45cacbd2`); A15/A17/B4/A13/B8 → `INCONSISTENT` or `NO_OBSERVATION` at
their declared pins; A20 → `NO_OBSERVATION` (its `candidate.commit` field is not
recognised); B2 → `OBSERVED_ON_OTHER_LINEAGE`. **No generator record is
`CURRENT`.**

**Exact remaining blocker.** No record declares `HEAD`: the ten generators pin
historical bases, and the producers hardcode them (`BASE_COMMIT` /
`--source-commit` default), so a write pass binds `HEAD` bytes under an older
identity (`inconsistent-at-base`) rather than producing `CURRENT`. Emitting
`CURRENT` in one run therefore requires a single ordered **re-observation at
`HEAD`** by producers that derive `observed_at` from the tree they hash — the
`EVIDENCE-REBASE-DECISION` / Option-D decision plus a whole-chain re-emission.
Until that decision is taken, one `--freshness` run can only emit `CURRENT=0`.
A second, smaller blocker: `candidate.commit` is absent from
`BASE_IDENTITY_FIELDS`, so A20 can never be seen as observed until the tool
recognises its field (tool fix, not a record fix).

## NOT_RUN (explicit)

1. **`generated_at` for the five pre-work pins** — the A12/A21 convention's
   exhaustive unique-commit search was not run; no identity was invented.
2. **A16 at `983d1ef20`** — the producer refused (`PH_REFUSED_POPULATION_DRIFT`)
   on run 1; determinism not established.
3. **A13 build** — `NEEDS_BUILD` (Rust-built `libcrypto.so.3`); no build.
4. **A pin change** — deliberately not made; see §D. No producer, record,
   manifest or test was edited.
5. **`test_freeze_order`** — not run; it measures the derivation graph and is not
   evidence for this identity-only question.
6. **Full unittest discovery** — forbidden by AGENTS.md §24.3; only the four
   named modules above ran.
7. **Freshness delta from `b233925e5`** — the earlier receipt reported
   `OBSERVED_ON_OTHER_LINEAGE=22, INCONSISTENT=30`; this HEAD reports `17/35`.
   The five recovered pins now resolve in the object database. The exact
   attribution of the 22→17 / 30→35 shift was not investigated (NOT_RUN).

## Residuals and blockers

1. **A19/A20/A16/A11 each describe at least two identities** (record@pin and
   record@HEAD); A16/A11 additionally have a newer HEAD record. "The identity
   the committed record describes" is therefore not single-valued without
   choosing which record is authoritative — an owner decision.
2. **No driver reproduction is green at any tested candidate.** The driver
   compares produced bytes with the record committed at the reproduction
   identity; the pin's record and the identity it declares are different commits,
   so the comparison target is mismatched (the `producer-pinned-base` shape).
3. **A11 is the one positive reproduction**, and it points at both
   `dc24cb4a8` (pin record) and `249a97c79` (HEAD record). Not substituted.
4. **A16's `CONTROLS.json` is location-dependent** (absolute repository path in a
   control fixture), so byte-identical reproduction is impossible outside a
   fixed path.
5. **The five pre-work pins are recommended for the A12/A21 pre-work-marker
   treatment** (`NO_OBSERVATION`, no re-stamp), with `generated_at` pending the
   unique-commit search.
6. **`CURRENT` remains 0** until the re-observation decision; see §E.

## Acceptance mapping

| criterion | evidence |
|---|---|
| complete reconciliation table with observed witnesses, no guessed identities | §A; every identity is a `git cat-file -t = commit` object and every presence/ancestry fact is a `git cat-file -e` / `merge-base --is-ancestor` result |
| reproduction attempted at record-declared identities | §B: A19@`ed2143d5a`, A20@`f34e429f`, A16@`cebb10fae`, A11@`dc24cb4a8` (plus A16@`983d1ef20`, A11@`249a97c79`); actual rc/determinism/byte-compare |
| any pin correction witness-backed; no silent substitution; no invented identity | §D: no pin changed; the two A11 witnesses are quoted, not adopted |
| pre-work pins handled by the established convention | §C: A12/A21 pre-work-marker / `NO_OBSERVATION` convention cited; no invented `generated_at` |
| focused tests with real counts | §E: 13/13, 10/10, 18/18, 17/17 |
| receipt written; diff bounded | this file; `git status --porcelain` → only this receipt |
| `CURRENT` status and exact blocker | §E: one run emits `CURRENT=0`; blocker named |

## Exact commands run (selection)

```sh
# identity / presence / ancestry
git cat-file -t <sha>; git cat-file -e <sha>:evidence/<g>/build_evidence.py
git merge-base --is-ancestor <sha> HEAD
git show <pin>:evidence/<g>/<record>.json | grep -oE '"(baseCommit|frozenAtCandidate|commit)"...'

# reproduction (driver's own snapshot path), one generator at a time
python3 -c 'from forensics.tools import freeze_all as fa; ... fa.reproduce_generator(...)'

# currency
python3 forensics/tools/evidence_currency.py --freshness
python3 forensics/tools/pin_resolvability.py
python3 forensics/tools/pin_resolvability.py --strict

# focused tests
python3 -m unittest forensics.tools.tests.test_freeze_observed_at
python3 -m unittest forensics.tools.tests.test_freeze_all
python3 -m unittest forensics.tools.tests.test_freeze_snapshot
python3 -m unittest forensics.tools.tests.test_pin_resolvability
```
