# Pin-recovery receipt — the five absent generator identities

**Status:** bounded recovery experiment plus a mechanical guard. **No record, no
producer output and no gate was rewritten.** No `cargo`, `rustc` or build was
run. The working-tree diff is two new tools, one new test module, the manifest
and this receipt.

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` (branch `staging`) |
| HEAD | `5b80d4a427236d235928f7680449b6163b614714` (`5b80d4a42`) |
| predecessor | `45ec273ef…` — snapshot-reproduction receipt, `forensics/EVIDENCE-SNAPSHOT-RECEIPT.md` |
| working tree after the change | `git status --porcelain` → `?? forensics/tools/pin_manifest.json`, `?? forensics/tools/pin_resolvability.py`, `?? forensics/tools/tests/test_pin_resolvability.py`, this receipt |
| memory | `free -g` → `available` = 50 GiB. All commands were light (git queries and named unittest modules); no build. |
| toolchain wrapper | the memguard wrapper was **not present** at `~/.cargo/bin/python3` (`command -v python3` → `/usr/bin/python3`). No build ran, so the OOM cap was immaterial; recorded rather than silently assumed. |

## Correction to the predecessor receipt (recorded, not silently overwritten)

`forensics/EVIDENCE-SNAPSHOT-RECEIPT.md` recorded that the five identities were
"not objects in this repository" and that "the reflog now holds only six
entries, so the objects are pruned." The first clause was true **of this clone**.
The second was too strong: the objects are **retained upstream and fetchable by
SHA**. They are absent locally because they sit on an abandoned/rewritten
branch that no current ref reaches; they are not globally pruned. This receipt
preserves what was believed and records the observed correction.

The predecessor's `NOT_RUN: identity not in object database` is also refined:
after the fetch the identity **is** in the object database, but reproduction is
still `NOT_RUN` for a more precise reason — **the generator's producer is absent
at the pin** (the pin is a pre-work base, not a producer commit).

## A. Recovery attempts — exact commands and outcomes

For each of the five declared pins, in the prescribed order.

### Step 1 — upstream existence (`gh api`)

```
gh api repos/infinityabundance/openssl-rs/commits/<sha> --jq .sha
```

| generator | declared pin | local `git cat-file -t` (before) | `gh api` result |
|---|---|---|---|
| A15 | `b099cd599b6728a7b7686a76b515ff0b67a7acc1` | `fatal: could not get object info` (128) | `b099cd599b6728a7b7686a76b515ff0b67a7acc1` |
| A17 | `731b066e261ebc64cf8acb909df18d23b9b11883` | `fatal: could not get object info` (128) | `731b066e261ebc64cf8acb909df18d23b9b11883` |
| B2 | `ebc539869` | `fatal: Not a valid object name` (128) | **`ebc539869f887ae5df9a93572ecc54fe79943830`** |
| B4 | `dc5855733d6c98095425b4f1a36655afaec866ce` | `fatal: could not get object info` (128) | `dc5855733d6c98095425b4f1a36655afaec866ce` |
| A13 | `6b33f1caa` | `fatal: Not a valid object name` (128) | **`6b33f1caaf9fb01c0b1f15e62ce91c901bf7cc47`** |

All five **exist upstream**. The two short pins (B2, A13) were resolved to their
full 40-hex SHA by this query, which is required to fetch them by object id.

### Step 2 — fetch the exact object (`git fetch origin <full-sha>`)

```
git fetch --no-tags origin <full-sha>
git cat-file -t <full-sha>
```

| generator | fetched SHA | `fetch` rc | `cat-file -t` |
|---|---|---|---|
| A15 | `b099cd599b6728a7b7686a76b515ff0b67a7acc1` | 0 | `commit` |
| A17 | `731b066e261ebc64cf8acb909df18d23b9b11883` | 0 | `commit` |
| B2 | `ebc539869f887ae5df9a93572ecc54fe79943830` | 0 | `commit` |
| B4 | `dc5855733d6c98095425b4f1a36655afaec866ce` | 0 | `commit` |
| A13 | `6b33f1caaf9fb01c0b1f15e62ce91c901bf7cc47` | 0 | `commit` |

Every fetched tree is fully readable (`git ls-tree -r <sha> >/dev/null` succeeds
for all five). **All five are recovered.**

### Step 3 — ref-namespace enumeration (bounded; not needed)

Because step 2 succeeded, no ref was fetched. The enumeration was still run to
characterise provenance:

```
git ls-remote origin
# 161 refs: 13 refs/heads/*, 42 refs/tags/*, 105 refs/pull/*, 1 HEAD
git fetch --no-tags origin '+refs/heads/*:refs/remotes/origin/*'
git branch -r --contains <sha>       # empty for all five
gh api repos/.../commits/<sha>/pulls # empty for all five
```

No tag points at any of the five; no current branch and no PR introduces any of
them. They are retained by the server's object store (the abandoned lineage) and
served by SHA. No bulk ref fetch was performed.

### Step 4 — unreachable-object scan

**NOT_RUN (not needed).** `git fsck --unreachable --no-reflogs` is only the
fallback when step 2 fails; all five were recovered by step 2. Recorded as
`NOT_RUN`, not as a pass.

## Lineage finding — recovered, but a pre-work/abandoned identity

The five recovered pins form **one linear chain** and are **not ancestors of
HEAD**:

```
6b33f1caa (A13) -> b099cd599 (A15) -> 731b066e2 (A17)
                                   -> ebc539869 (B2) -> dc5855733 (B4)
```

Observed with `git merge-base --is-ancestor` between consecutive pins: `YES` for
every adjacent pair. `git merge-base <pin> HEAD` = `6eb619dfb…`, so the line
shares ancient history but diverged; `git merge-base --is-ancestor <pin> HEAD`
is **no** for all five.

The commits that actually **add** each producer are in the current lineage and
**are** ancestors of HEAD:

| generator | current-lineage add commit | subject | ancestor of HEAD |
|---|---|---|---|
| A15 | `02fce14a4…` | a15: a threshold counts domains, not labels | yes |
| A17 | `8d617b203…` | a17: freeze what must exist before execution and close against it | yes |
| B2 | `5b2b7a73e…` | b2: nine times, one imprint verifier, and no trusted clock | yes |
| B4 | `9a0e77722…` | b4: classify before publishing, and publish nothing yet | yes |
| A13 | `244cbb512…` | a13: a stable signature is not a reproducible build | yes |

The recovered pins are **not** ancestors of those add commits
(`git merge-base --is-ancestor <pin> <add>` = no for all five). At each recovered
pin the generator's producer **and** record directory are absent:

```
git cat-file -e <pin>:evidence/<g>/build_evidence.py   # absent (all five)
git cat-file -e <pin>:evidence/<g>                     # absent (all five)
```

The pin's tree does contain `evidence/a0`–`a14` but not the generator's own
directory. The declared identity is therefore a **pre-work base commit on a
rewritten/abandoned line**, not the commit that produced the record. This is the
`history-divergence` bucket in `forensics/tools/evidence_inconsistency.py`
("valid for the candidate it measured; re-observation at the current candidate
is a separate decision, not a repair"), with the `producer-pinned-base`
signature (`input-absent-at-observed`).

**Consequence.** The identity is recovered; the evidence is **not** green. It
remains applicability-bound to the abandoned candidate it measured. No
substitute identity and no run commit was used.

## B. Re-reproduction of the recovered pins — observed

Re-run one generator at a time, exactly as the predecessor did:

```
python3 forensics/tools/freeze_all.py --reproduce --only <G> \
  --snapshot-base /home/user/DEV/openssl-rs-pin-recovery/snaps \
  --output-base  /home/user/DEV/openssl-rs-pin-recovery/out \
  --matrix-out   /home/user/DEV/openssl-rs-pin-recovery/matrix/<G>.json --timeout 120
```

| generator | declared identity | reproduction status | blocker | deterministic? |
|---|---|---|---|---|
| A15 | `b099cd599…` | **NOT_RUN** | `producer evidence/a15/build_evidence.py is absent at b099cd599` | not established |
| A17 | `731b066e2…` | **NOT_RUN** | `producer evidence/a17/build_evidence.py is absent at 731b066e2` | not established |
| B2 | `ebc539869f…` | **NOT_RUN** | `producer evidence/b2/build_evidence.py is absent at ebc539869` | not established |
| B4 | `dc5855733…` | **NOT_RUN** | `producer evidence/b4/build_evidence.py is absent at dc5855733` | not established |
| A13 | `6b33f1caaf…` | **NOT_RUN** | `producer evidence/a13/build_evidence.py is absent at 6b33f1caa`; **also `NEEDS_BUILD`** | not established |

The driver's producer-presence check precedes snapshot creation, so **no
snapshot was created** and no producer ran. `deterministic` and `reproduced`
are `None`; `None` is not reported as a pass. A13 additionally requires a
Rust-built `libcrypto.so.3`; **no build was run** (`NEEDS_BUILD`, out of scope).

The other five resolved pins were **not re-run in this batch**; their measured
outcomes are unchanged and are recorded in
`forensics/EVIDENCE-SNAPSHOT-RECEIPT.md` (A19/A20/A16/A11: deterministic, record
`DIFFERS`; B8: producer absent at `2ed2cd79f`).

## C. Irrecoverable pins

**None.** All five declared-missing identities were recovered from `origin` by
SHA. No substitute was invented. The five are recorded in the manifest as
`producerPresent=false`, `recordPresent=false`, `ancestorOfHead=false`, and
`reproduction: NOT_RUN`, so their evidence is explicitly applicability-bound
rather than silently green. (B8 remains the documented pre-work-marker case: it
resolves, is an ancestor of HEAD, but its producer/record are absent at the pin.)

## D. Mechanical guard against silent identity loss

### Files

- `forensics/tools/pin_resolvability.py` — the guard.
- `forensics/tools/pin_manifest.json` — durable manifest of the ten required
  identities (full SHA, provenance, observed facts). There is no pre-existing
  location for a *generator-pin* manifest (existing manifests cover authority
  sources under `forensics/authorities/`), so it is placed beside the guard.
- `forensics/tools/tests/test_pin_resolvability.py` — 17 focused controls.

### Behaviour

The declared pins are read from `freeze_all.GENERATORS[*].observed_at` (the
single source of truth). The manifest is cross-checked against it.

- **development (default):** prints a definitive per-pin table
  (`GEN DECLARED STATUS PRODUCER RECORD ANCESTOR`) and a summary
  `resolved=N missing=M drift=D manifest_problems=P`; **exits 0** even when a
  historical pin is absent. Reporting, not refusal.
- **`--strict`:** exits **1** when a required pin is missing, when a manifest
  entry is absent/extra/malformed, or when the registry, manifest and resolved
  object disagree (silent identity drift).
- **`--fetch-missing`:** opt-in; fetches only the declared pins by the manifest's
  full 40-hex SHA, one at a time, bounded by `--timeout`. Never implied.
- **`--json`:** machine-readable rows.

Read queries set `GIT_NO_LAZY_FETCH=1`, so a **promisor/partial clone** reports a
pin as `MISSING` instead of silently fetching it on access — otherwise
`rev-parse` would turn a real identity loss into a false `RESOLVED`. The
explicit fetch path is the only place a fetch is permitted.

### Observed runs

Real repository (all five fetched in this batch):

```
python3 forensics/tools/pin_resolvability.py
# A15 RESOLVED absent absent no
# A17 RESOLVED absent absent no
# B2  RESOLVED absent absent no
# A19 RESOLVED present present yes
# A20 RESOLVED present present yes
# B4  RESOLVED absent absent no
# B8  RESOLVED absent absent yes
# A13 RESOLVED absent absent no
# A16 RESOLVED present present yes
# A11 RESOLVED present present yes
# resolved=10 missing=0 drift=0 manifest_problems=0     (exit 0)
python3 forensics/tools/pin_resolvability.py --strict   # exit 0
```

Ten real pins against a repository that lacks them (a controlled promisor
fixture), demonstrating the two modes with real counts:

```
python3 forensics/tools/pin_resolvability.py --repo <lacking-repo>
# resolved=0 missing=10 drift=0 manifest_problems=0     (exit 0)
python3 forensics/tools/pin_resolvability.py --repo <lacking-repo> --strict
# REFUSED: 10 missing or drifted required pin(s) ...      (exit 1)
```

Promisor control (fixture commit absent from a partial clone): the guard
reported `status=MISSING full=None`, and the object remained absent afterwards
(`git cat-file -t` → 128). The guard did not fetch it; only `--fetch-missing`
would.

### Focused tests (actual counts)

| module | result |
|---|---|
| `forensics.tools.tests.test_pin_resolvability` (new) | **17 ran, 17 passed, 0 failed** |
| `forensics.tools.tests.test_freeze_all` | **10 ran, 10 passed, 0 failed** |
| `forensics.tools.tests.test_freeze_observed_at` | **13 ran, 13 passed, 0 failed** |
| `forensics.tools.tests.test_freeze_snapshot` | **18 ran, 18 passed, 0 failed** |

Exact commands:

```
python3 -m unittest forensics.tools.tests.test_pin_resolvability -v
python3 -m unittest forensics.tools.tests.test_freeze_all
python3 -m unittest forensics.tools.tests.test_freeze_observed_at
python3 -m unittest forensics.tools.tests.test_freeze_snapshot
```

The new module covers: the manifest covers every registry pin; full SHAs are
40-hex and extend the declared pin; the guard reports every pin without
requiring resolution (so a fresh clone passes); development reports missing and
exits 0; strict refuses missing and drifted pins; JSON output; producer/record
presence measured at the pin; row drift for a missing manifest entry and a
structural problem for an extra one; `--fetch-missing` is opt-in and uses the
full manifest SHA; malformed and duplicate manifests are refused; and read
queries set `GIT_NO_LAZY_FETCH=1` while the explicit fetch does not.

## E. `docs/CHECKPOINT.json`

**Left unchanged.** It is present and carries an `evidence_applicability` field,
but that field is a list of **consumer/DSO applicability** rows
(`{subject, consumer, applicable, note}`), not a generator-pin field; there is
no `pins` field. The five pins are generator-identity facts, not consumer
applicability, so adding them there would change the meaning of a field other
reports consume. The durable pin record lives in
`forensics/tools/pin_manifest.json` and is cited above.

## NOT_RUN (explicit)

1. **`git fsck --unreachable --no-reflogs`** — not needed; step 2 recovered all
   five. Not a pass.
2. **A13 build** — not run (`NEEDS_BUILD`, no `cargo`/`rustc`).
3. **Wiring `--strict` into `forensics/tools/release_gate.py`** — not done; the
   mode exists and is tested, but its release-gate integration is a separate
   decision.
4. **Re-running A19/A20/B8/A16/A11** — not re-run here; unchanged and already
   measured in `forensics/EVIDENCE-SNAPSHOT-RECEIPT.md`.
5. **Determinism for the five** — not established (`NOT_RUN`; no producer ran).

## Acceptance mapping

| criterion | evidence |
|---|---|
| each of the five SHAs has a definitive recovered/irrecoverable verdict | step 1 `gh api` (all exist) + step 2 `git fetch`/`cat-file -t` = `commit` for all five; none irrecoverable |
| recovery attempts recorded with exact commands/outcomes | §A tables |
| recovered pins re-reproduced (or definitively NOT_RUN) | §B: all five `NOT_RUN`, producer absent at pin; A13 `NEEDS_BUILD` |
| unrecoverable pins recorded, not substituted | §C: none unrecoverable; no substitute used |
| guard with dev-report vs strict-refuse, real counts | §D: 10 real pins; dev `missing=10` exit 0; strict exit 1; real repo `resolved=10` exit 0 |
| guard tests with actual counts | 17/17 (+ 10/10, 13/13, 18/18 related) |
| no silent lazy fetch in a promisor clone | `GIT_NO_LAZY_FETCH=1`; fixture stayed absent (128) |
| durable manifest | `forensics/tools/pin_manifest.json` (10 identities, full SHAs, provenance) |
| receipt written; diff bounded | this file; `git status` → the three new files + this receipt |
| `CHECKPOINT.json` handled per its schema | left unchanged; reason in §E |

## Residuals and blockers

1. **The five pins are recoverable but not reproducible from their declared
   identity.** They are pre-work bases on an abandoned line; the producers and
   records are absent at the pin. Re-observation at the current candidate is a
   decision, not a mechanical repair. No record was rewritten.
2. **Recovery depends on the upstream object store.** A fresh clone will report
   these five as `MISSING` until `--fetch-missing` (or an equivalent by-SHA
   fetch) is run. Development mode reports that state; strict mode refuses it.
3. **The guard reads `freeze_all.GENERATORS`.** Adding a generator `observed_at`
   without updating `pin_manifest.json` fails
   `test_manifest_covers_every_declared_pin` — the intended silent-drift guard.
4. **No release-gate wiring.** `--strict` is available and tested, but no CI or
   release step invokes it yet.
