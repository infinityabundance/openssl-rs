# Claim-first migration inventory — 2026-12-08

Verification subagent receipt. Source identity: repository
`/home/user/DEV/openssl-rs`, branch `staging`, HEAD
`cdc20ef2540b0ddf5f2cfac3010a3b0b83feba2c` (`cdc20ef25`). Nothing was
committed or pushed; `docker/` was not touched. Toolchain: Python 3.14.10
(`/usr/bin/python3`) and git only — **no Rust build, no court, no authority
build was run** (all build-dependent work is `NOT_RUN`).

One family was re-emitted and installed: **A11, the 1,288-member frozen
evidence population**, through the enforcing `freeze_all.py --reemit` driver.
It is deterministic (`runs=[0, 0]`), moves the freshness counter
`CURRENT 0 → 3`, and advances the A11 pin/manifest. A second candidate (the
split ABI-surface fingerprint) was re-emitted deterministically, observed to
make `test_sigstore_bundle` refuse on frozen-population drift, and was then
reverted; that negative result is recorded in §6 and explains why A11, not the
fingerprint, is the delivered family.

---

## 1. Scope and method

Part A is a read-only inventory of the committed records and producers behind
five claims, with the declared identity each record carries and its current
freshness class. Part B prioritizes them. Part C re-emits exactly one family.
Part D runs the named tests and the freshness scan. Part E is this receipt.

Freshness classes are the output of
`python3 forensics/tools/evidence_currency.py --freshness` (read-only; it
writes nothing and re-pins nothing). Per-record identity facts were read with
the canonical `forensics/tools/record_identity.py` module over the named
records only (no second classification implementation). Where a claim is a
prose `.md` record, it is not in the scanned JSON population and is marked
*prose* rather than given a fabricated class.

---

## 2. Claim-group inventory

### 2.1 Constant-time gate — reported 13/13 at the libcrypto digest

| field | value |
|---|---|
| record | `evidence/release-0.0.65/CT-MATRIX.md` (**prose**); restated in `docs/RELEASE-0.0.65-CANDIDATE.md:107,134,153-155` |
| declared identity | source `b36977a69`; `libcrypto.so.3` `012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250`; `libssl.so.3` `4b0ce8f762ce1eab91e1456da1504811f716410649ffae550f6596db1d3d66af`; canary `9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86`; retained run `ea4b20ad4ed1b2a0`; `gate_sha256 588529e0…`; `witness_table_sha256 adbac702…` |
| result | PASS **13/13**, exit 0; subject carrier 0, recombination 0, unclassified 0; 24 authorised-boundary, 10 inherent-fault-decision, 12 known residue; `cmpnaive` FIRED, canary-B FIRED |
| producer | `forensics/tools/ct_release_gate.py`; witness catalogue derived by `forensics/tools/ct_witness_record.py`; drivers `courts/phase18/timing/{ct_bn.c,ct_rsa.c,ecdsa_ct.c}`, `evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c`, canary `forensics/mlkem-ct/build_canary.sh` |
| freshness | **prose — no JSON record, no `observed_at`.** The nearest JSON, `forensics/ct-release-gate/RESIDUE-RANKING.json`, is `NO_OBSERVATION` and is bound to a *different* run (`6ba0f75e81e449a4`, source `44035527…`, libcrypto `d90996fa…`) |
| build / external binaries | **required**: a built libcrypto/libssl pair, the memory-borne canary DSO, `valgrind`/ctgrind and `cc` |
| measured / estimated cost | high; the gate itself does not build, but a pair build is a precondition and the matrix runs 13 valgrind rows plus 4 controls (`--timeout` default 900 s per run). **No wall time is retained** because the run is absent |
| claim it supports | the release constant-time artefact matrix is PASS at the 0.0.65 pair |

**Reviewability defects observed (not safety conclusions):**

1. The retained run named by the prose (`forensics/ct-release-gate/runs/ea4b20ad4ed1b2a0/`)
   is **absent** from the tree. `git ls-files | grep -c ea4b20ad` is `0`; the
   tracked run directories are 19 older identities only. `court/` is
   gitignored, and the witness-table comment names a *different* court path
   (`court/tmp/build65-retain-final/723cc85363039d79`) that is also absent.
2. The gate has moved since the record. Current
   `sha256(forensics/tools/ct_release_gate.py)` is
   `b629054bb64e55fc95b17257096893f8dcb57a6148f83f9d7ba769db8050d5d0`
   (declared `588529e0…`) and current
   `witness_table_digest()` is
   `e5d64709bf16ffe493285485512c575470602b50dd37ae2c567aca6df5084ad6`
   (declared `adbac702…`). The run identity includes both, so
   `ea4b20ad4ed1b2a0` is not reconstructible from the current source. The
   current `WITNESSES` table still contains 39 witnesses keyed to
   `012ffd77…`, so the pair remains in the acceptance catalogue — but the claim
   cannot be re-derived without re-running the gate on that pair.
3. No machine-readable record carries the 13/13 result; only the prose table
   and the release-candidate document do.

### 2.2 The 1,000-family corpus result

| field | value |
|---|---|
| records | `forensics/downstream/p1000-run.json` (schema `openssl-rs/atlas/downstream-p1000-run/v1`, `generator: forensics/tools/downstream_p1000_run.py`); supporting `family-freeze.json`, `candidate-freeze.json`, `runtime-functional-atlas.json`, `build-link-atlas.json`, `holdout.json` |
| declared identity | `body.candidate_identity.identity_hash e7ca50c4686d2ccb2408ebf84f76bbf0be9522d6de403cd538b4cf4d5fd8b3c1`; crate `0.0.54`; `libcrypto 836b3675…`; `libssl 11ec3121…`; **no commit field** |
| result | 1,000 families; 226 measurable; 223 reach the authority baseline; 307 recipe-backed; 774 `DROP_IN_NOT_APPLICABLE`; 2,000 rows; verdicts PASS 203, PARTIAL 20, FAIL 3, NOT_APPLICABLE 774, UNKNOWN 0; ladder L7-functional 184; `elapsed_seconds 7758.632` |
| producer | `downstream_p1000_run.py` (imports 24.6/24.7 machinery); Docker-only guard; real builds, loads, runs and loopback peers |
| freshness | `NO_OBSERVATION` (0 `observed_at`; the 13 `inputs` have `{name,path,sha256}` but no commit) |
| build / external binaries | **required**: court container, every family's pristine source, compiler toolchain, network acquisition, the frozen candidate install |
| measured / estimated cost | **measured 7,758.6 s (2 h 9 m)** at the 8 GiB court cap (`resource_limits.memory_max 8589934592`) for `p1000-run` alone; the runtime and build/link atlases are separate multi-hour passes |
| claim it supports | the frozen-P1000 drop-in result (203 pass of 226 measurable) |

**Identity fragmentation observed.** The four downstream artifacts name four
different candidate pairs and none names the committed install:

| artifact | libcrypto | libssl |
|---|---|---|
| `p1000-run.json` / `candidate-freeze.json` | `836b367539246e4b30e62d97859a2db4b72c5805718a62d5d57818075aa7b6c7` | `11ec312106d0dc9ea221fae4224acf18ed01463fb2b20a1eddb54f56f817be36` |
| `runtime-functional-atlas.json` | `6188dbdcdcb6d6883a258d53347a9615ca37954d15e808f00cdc5a11269dad52` | `b98a8ef11b072f91d1de0c555fde6d407085569552ddcfbac64e9c13f23ecf1f` |
| `build-link-atlas.json` | `06b5f3384e3480c694ef2735c84b845311e1b86152026c26e50853f89f618f71` | `1901de061d9d9793849b8c2d2b73847c7feb61339708062aea064a95f0e60b2b` |
| committed `artifacts/phase2/install` (tracked) | `0ba5490f8e1a2d7b070714efd614b21fb7682a67f6e3a792091a3f37c2d7f3a9` | `2db69850673ce0e36324db04ab3a323024147f28b654a68fab17ea892e51ff43` |

The 24.11 candidate-freeze control in
`forensics/EVIDENCE-DETERMINISM-VERIFICATION-2026-12-08.md` already records a
related contradiction: the record's `identity_hash e7ca50c4…` does not
reproduce from the committed install (derived `456a570e…`). The four pairs above
are the same defect at the artefact level.

**A second contradiction in the claim's counts.** `docs/CI-QUARANTINE.json`
entry `q-courts-phase24-downstream-1000-seal` (gate
`run_courts/phase24/DOWNSTREAM-1000-SEAL`) records
`{"measurable_families":181,"not_applicable_families":819}` and its own
`exit_condition` says "today 819/1000 DROP_IN_NOT_APPLICABLE; regenerate and
remove". `p1000-run.json` says 226/774. Both are presented as "the final P1000
run". The quarantine entry is a refusal, not a pass, and it is already flagged
for regeneration.

### 2.3 curl and OpenSSH courts

| field | value |
|---|---|
| records | `courts/phase17/downstream/curl/result.json`; `courts/phase17/downstream/openssh/result.json`; prose `EVIDENCE.md` in each; aggregate rows in `forensics/downstream/runtime-functional-atlas.json` |
| declared identity | curl 8.22.0 / OpenSSH 10.5p1; `candidate 0.0.54`; `authority openssl-rt-3.6.4-r2`; curl source `d54dd598…`; OpenSSH source `d44d28a8…`; link target `artifacts/install-2ec587d7-adc238f3/lib/…`; **no commit field** |
| result | curl: TLS 1.3 verified fetch of the authority `s_server` (HTTP 200), unrelated CA rejected (`curl_negative_exit=60`), links `libssl.so.3` + `libcrypto.so.3`. OpenSSH: `probe SUMMARY: 31 pass, 0 fail`, `regress unit 12 pass, 1 fail` (UTF-8 locale residual on both subjects), `concurrent_logins=16/16`, libcrypto-only |
| producer | `courts/phase17/downstream/lib/record.py` plus each court's `build.sh`/probe script (`live_tls_probe.sh`, `probe.sh`) |
| freshness | `NO_OBSERVATION` for both `result.json` (no `observed_at`; `record_identity` reads no commit) |
| build / external binaries | **required**: consumer source, authority prefix (`forensics/authorities/prefix/openssl-3.6.4-production`), court toolchain, loopback peers |
| measured / estimated cost | medium-high; no wall time is recorded in `result.json`; two consumer builds plus the probe suites |
| claim it supports | named downstream consumers build, link and function against the candidate |

The runtime atlas independently records `family:curl` and `family:openssh` at
`authority_applicable_level: L7-functional`; `family:openssh-server` is
`L5-loaded`. The atlas names a different pair from `result.json` (§2.2), so the
"curl/OpenSSH courts" claim is not bound to one candidate identity.

### 2.4 The split's ABI surface and single-ownership witnesses

| field | value |
|---|---|
| records | `forensics/rt-split/SPLIT-ABI.md` (**prose**); `forensics/rt-split/SPLIT-OWNERSHIP.md` (**prose**); `RUNTIME-WITNESS.md`, `ALLOCATOR-WITNESS.md`, `OBJ-WITNESS.md`, `RNG-WITNESS.md`, `PROVIDER-WITNESS.md`, `INIT-THREAD-WITNESS.md`, `INTERPOSITION-WITNESS.md`; C probes and `run-witnesses.sh`; the one machine-checkable record is `evidence/abi-surface/fingerprint.json` |
| declared identity | `SPLIT-ABI.md`: HEAD `afe32ac2f`; split `libssl.so.3 3dbc6e457d6ec10fde8e097f871583522a89543e91d864ef27191d1b2b74211a`; monolithic `0b1f22b8728c232fff0a27b0dd15a4256946e3032692daa139613c42ee893ee1`; authority symbol list `3e4ff935…`; 603/603 symbols, 0 missing, 0 extra. `SPLIT-OWNERSHIP.md`: source `c9eac5264`, measurement point `7749baa8d`; split libssl `3dbc6e45…`; libcrypto `147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4`; seven witness classes, no `shared → split` regression. `fingerprint.json`: `source_commit b7f29a8e5`, `fingerprint 7169786f…`, 38 files |
| result | ABI: split and monolithic both export exactly the authority's 603 libssl symbols. Ownership: runtime/allocator/OBJ/RNG/provider/init-thread/interposition all witnessed; OBJ split eliminated by construction |
| producer | `nm`/`readelf` over the built pair (manual), the C witness probes, and `forensics/tools/abi_surface_fingerprint.py` for the source-layout fingerprint |
| freshness | prose documents: not scanned. `evidence/abi-surface/fingerprint.json`: **`DRIFTED`** (`source_commit=b7f29a8e5`, an ancestor of HEAD, 0 checkable inputs; `--check` still PASSes at HEAD, i.e. the 38 surface files are unchanged and only the identity is stale) |
| build / external binaries | **required** for the export comparison and the seven witness classes (split-link pair + probes). The fingerprint alone is Python-only |
| measured / estimated cost | export comparison is cheap once the pair exists; the ownership probes need the pair and a run; the pair build is high |
| claim it supports | the split libssl keeps the authority export surface and shares one owner for mutable runtime state |

The fingerprint is the only part of this group with a deterministic,
build-free producer, but it is a member of A11's frozen population — see §6
for the measured consequence.

### 2.5 Build reproducibility

| field | value |
|---|---|
| records | `evidence/release-0.0.65/BUILD.md` (**prose**, full digests); `evidence/frc4/REPRODUCTION-2ec587d7.json`; `evidence/candidate/7f8821ce/REPRODUCTION-7f8821ce.json`; `evidence/etp2/reproducibility.json` |
| declared identity | `BUILD.md`: source `b36977a69`; **REPRODUCIBLE 8/8**, `libcrypto 012ffd77…`, `libssl 4b0ce8f7…`, debug/stripped/unstripped digests; same-environment only, explicitly not functional. `REPRODUCTION-2ec587d7.json`: `current_source.commit d6b0c395…`, verdict `IDENTICAL`, `recorded_receipt_path /work/court/frc4/pair-src/…` (absolute). `REPRODUCTION-7f8821ce.json`: `current_source.commit 5aea0509…`, `IDENTICAL`, absolute path. `etp2/reproducibility.json`: `candidate.commit: null`, `identity_status UNCOMMITTED_PENDING_ORCHESTRATOR_COMMIT`, parent freeze `9372bb28…` |
| result | two canonical builds byte-identical (8/8 artifacts); historical FRC reproduction `IDENTICAL` |
| producer | `forensics/tools/build_reproducibility.sh`; `forensics/tools/frc_canonical_build.sh`; `forensics/tools/frc_candidate_receipt.py`; `forensics/tools/reproducibility.py` |
| freshness | `NO_OBSERVATION` for the JSON records: `current_source.commit` is not a recognised identity field, `etp2` has `commit: null`, and the recorded receipt paths are absolute `/work/…` (unverifiable) |
| build / external binaries | **required**: two full court builds (release profile; measured peaks on record 2.69–3.56 GiB at a 4 GiB cap) |
| measured / estimated cost | high (two full builds; no wall time is recorded in the receipts) |
| claim it supports | the release pair is a byte function of its inputs (same-environment determinism, not independent reproduction) |

---

## 3. Prioritization — (claim value × reviewability) ÷ cost

| rank | claim | value | reviewability | cost | score | build-free? |
|---|---|---|---|---|---|---|
| 1 | **A11 frozen evidence population** (chosen) | high — 1,288-record corpus | **high** — 1,288 machine-checked inputs; `harden.py` refuses drift | low-medium (Python-only, ~2 min) | **highest** | **yes — done** |
| 2 | split ABI-surface fingerprint | medium-high | high (`--check` + negative control) | very low (0.1 s) | high, but **blocked** by A16/A11 population closure; vacuous CURRENT | yes, but not in one family |
| 3 | curl + OpenSSH courts | high | medium (concrete JSON, version-only identity) | medium-high | medium | no |
| 4 | split ownership witnesses | high | medium (prose with exact digests; no JSON record) | medium (needs pair + probes) | medium | no |
| 5 | build reproducibility | high | medium (full digests; JSON not identity-mapped) | high (two builds) | medium-low | no |
| 6 | CT gate 13/13 | very high | **low** (prose only; retained run absent; gate/witness digests moved) | very high (pair + valgrind) | low | no |
| 7 | 1,000-family corpus | very high | **low** (four candidate pairs; 226 vs 181 contradiction) | very high (2 h 9 m measured for one pass) | lowest | no |

**Bringable CURRENT without a build:** only the evidence-population families
(A11; and A16, but that is the closure half of the same chain) and the
ABI-surface fingerprint. None of the five *claim* records outside
`evidence/*.json` can be refreshed without a build and/or built
artifacts/authority binaries.

---

## 4. Chosen family: A11 — why

The brief prefers the constant-time gate. It is **not** reachable in this
environment: `ct_release_gate.py` requires a built libcrypto/libssl pair and a
canary DSO, `valgrind`/ctgrind and `cc`, and the 13/13 pair (`012ffd77…` /
`4b0ce8f7…`) and its retained run are not in the tree. Among the five claim
groups, the only build-free producer is the ABI-surface fingerprint, and §6
shows it cannot be re-emitted as a bounded single family.

A11 is the other build-free family, and it is the one the context names as
stale: the 1,288-member `evidence/*.json` population was last re-emitted with
identity `S = e37a68db3` (installed at `6daa6fc12`). It is in the enforcing registry, its producer takes
`--source-commit`/`--freeze-population`, and it has a pin and a manifest
entry — exactly the "enforcing driver + pin/manifest" path the brief asks for.
A16 explicitly excludes A11's three records from its population ("mutual
digest binding"), so A11 can be re-emitted alone without a cycle.

## 5. A11 re-emission — command, determinism, substance, pin

### 5.1 Command and driver output

```sh
python3 forensics/tools/freeze_all.py --reemit \
    --identity cdc20ef2540b0ddf5f2cfac3010a3b0b83feba2c \
    --only A11 \
    --snapshot-base /tmp/reemit-snaps-cdc20ef25
```

Run under `systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0`,
from a clean tracked tree (`git status --porcelain` empty), one heavy command
at a time. Exact output:

```
freeze_all: reemit snapshot /tmp/reemit-snaps-cdc20ef25/reemit-cdc20ef25 at cdc20ef2540b0ddf5f2cfac3010a3b0b83feba2c
freeze_all: reemit A11 run1: .../evidence/a11/build_evidence.py --out .../A11/run1 --source-commit cdc20ef25... --freeze-population cdc20ef25...
freeze_all: reemit A11 run2: ... --out .../A11/run2 --source-commit cdc20ef25... --freeze-population cdc20ef25...
freeze_all: re-emission matrix (snapshots are read-only worktrees):
  A11     identity=cdc20ef25  INSTALLED runs=[0, 0] deterministic=True
      changed   CONTROLS.json
      changed   DIFFERENTIAL.json
      changed   SCAN.json
```

`runs=[0, 0]` and `deterministic=True` are the driver's own two-run
byte comparison inside the snapshot. Exit 0.

### 5.2 Installed files

| file | sha256 after | delta |
|---|---|---|
| `evidence/a11/CONTROLS.json` | `e431bb54f72906d161076b8f4bcf9ea3e1afedf142b72eebdd760552025c7271` | 1 line: `sourceIdentity.baseCommit` |
| `evidence/a11/DIFFERENTIAL.json` | `4b6dbc833f612dab61364168756b4eb877ff9797ce80b745364b84bd0c20a1b9` | 1 line: `sourceIdentity.baseCommit` |
| `evidence/a11/SCAN.json` | `90ce71d80ece6abc005cfe729e7c2b6f9f14e405e651f4e0882c029f99ccf993` | 2 lines: `population.frozenAtCandidate` + `sourceIdentity.baseCommit` |

`git diff --stat` for the three records is `4 insertions(+), 4 deletions(-)`.
The 1,288 member digests do **not** change: the `evidence/*.json` population is
byte-identical at `e37a68db3` and `cdc20ef25`. The A19/A20/A21 phase-1 records
were committed at `fdb23c17c`, before `e37a68db3`, so they are already in the
`e37a68db3` population; the commits after `e37a68db3` change only `forensics/`
and documentation (`a29b8e005`, `a89622aa6`, `cdc20ef25`). This is an
identity-only advance, not a content change.

### 5.3 Substance verification (not exit codes)

| check | result |
|---|---|
| `population.binding` / `files` / `members` | `FROZEN`, **1288**, **1288** |
| `sourceIdentity.baseCommit` | `cdc20ef2540b0ddf5f2cfac3010a3b0b83feba2c` |
| `population.frozenAtCandidate` | `cdc20ef2540b0ddf5f2cfac3010a3b0b83feba2c` |
| `harden.py scan --frozen evidence/a11/SCAN.json` | `code=PH_OK population=FROZEN glob=evidence/*.json files=1288 examined=1109 strictOk=1109 skippedSize=179 refused=0 newSinceRecord=0` (rc 0) |
| `abi_surface_fingerprint.py --check` (unchanged record) | PASS — the source-layout surface is unchanged at HEAD |

### 5.4 Pin and manifest advanced to `S`

`forensics/tools/freeze_all.py`, A11 entry only: `observed_at` and
`declared_pin` → `cdc20ef2540b0ddf5f2cfac3010a3b0b83feba2c`, with the comment
naming this receipt. `forensics/tools/pin_manifest.json`, A11 entry only:
`declared`/`full` → the full SHA; `provenance` records the 1288/1288 member
identity and the 0 added / 0 removed / 0 digest-changed result; `reproduction`
names this receipt and the `PH_OK` figures.

`forensics/tools/tests/test_harden.py`: `BASE_COMMIT` →
`cdc20ef2540b0ddf5f2cfac3010a3b0b83feba2c` (the test-side pin; without this
one-line advance the three identity assertions fail, exactly as in the
`PHASE2-REEMISSION-E37A68DB3.md` precedent).

Verification:

```
python3 forensics/tools/pin_resolvability.py --strict
pin_resolvability: resolved=10 missing=0 drift=0 manifest_problems=0   (rc=0)
  A11    cdc20ef2540b0ddf5f2cfac3010a3b0b83feba2c  RESOLVED  present  present  yes
```

`freeze_all.py --commit cdc20ef25… --dry-run` (rc 0) shows
`A11 pinned=cdc20ef25… effective=cdc20ef25 (observed_at) match`; the other 19
rows are unchanged (`A16` still `ffb7ec426`, `A19`/`A20` `918575ed1`, the
pre-work markers and withheld rows unchanged).

### 5.5 Freshness before → after

Both scans are the same read-only command at HEAD
`cdc20ef2540b0ddf5f2cfac3010a3b0b83feba2c`:

| classification | before (clean tree) | after (A11 installed) |
|---|---:|---:|
| CURRENT | **0** | **3** |
| DRIFTED | 25 | 22 |
| OBSERVED_ON_OTHER_LINEAGE | 25 | 25 |
| NO_OBSERVATION | 1176 | 1176 |
| INCONSISTENT | 29 | 29 |
| records scanned | 1255 | 1255 |
| records with an observation | 79 | 79 |
| CURRENT without checkable inputs | 0 (not printed) | **0 (not printed)** |

The three CURRENT records are exactly the A11 set, and each carries checkable
inputs (no vacuous CURRENT):

```
evidence/a11/CONTROLS.json:     observed_at=cdc20ef25 via sourceIdentity.baseCommit  is_head=True  inputs=1
evidence/a11/DIFFERENTIAL.json: observed_at=cdc20ef25 via sourceIdentity.baseCommit  is_head=True  inputs=1
evidence/a11/SCAN.json:         observed_at=cdc20ef25 via sourceIdentity.baseCommit  is_head=True  inputs=1289
```

`SCAN.json` has 1,289 checkable inputs: the 1,288 population members plus the
`forensics/tools/harden.py` tool record. The `INCONSISTENT` set is unchanged
(no new inconsistency); `DRIFTED` falls by exactly the three records that moved.

**E/S caveat, stated rather than hidden.** CURRENT is a property of the tree at
`S = cdc20ef25`. The orchestrator's commit will create an evidence commit `E`
whose parent is `S`; at `E`, `observed_at` is an ancestor, so the same three
records become `DRIFTED` by identity only (their 1,288 inputs still match at
`S`). That is the established `E/S` model and the same property the
`PHASE2-REEMISSION-E37A68DB3.md` result has. It is not a regression and not a
claim of CURRENT at `E`.

---

## 6. Negative result: the split ABI-surface fingerprint

`evidence/abi-surface/fingerprint.json` is a Python-only, deterministic record
with a recognised identity field (`source_commit`, mapped by
`record_identity`). It was chosen first because it is the only build-free
record in the five claim groups. Observed:

| step | result |
|---|---|
| before | `sha256 09b948fb…`, `source_commit b7f29a8e5`, `fingerprint 7169786f…`, freshness **DRIFTED** |
| two producer runs | `--record /tmp/abi-fp-run1.json` and `run2`; both exit 0; **byte-identical** (`00ec4dd4…`) |
| delta | exactly the two identity fields (`source_commit`/`source_commit_full` → `cdc20ef25`); `fingerprint` and all 38 `file_digests` unchanged |
| installed + `--check` | PASS at `cdc20ef25`; freshness **CURRENT**, but `CURRENT without checkable inputs: 1` (the manifest encodes per-file digests as a `file_digests` map, which `record_identity` does not parse as `{path,sha256}` inputs) |
| named test | `test_sigstore_bundle`: **3 failures + 1 error**, all `PH_REFUSED_POPULATION_DRIFT` naming `evidence/abi-surface/fingerprint.json` (`FrozenPopulation.test_the_frozen_population_reproduces_at_this_tree`, `.test_the_frozen_population_is_the_candidate_population`, `.test_the_inventory_command_reports_growth_separately`, `CommandLine.test_inventory_prints_zero_and_not_run`) |
| action | **reverted** (`git checkout -- evidence/abi-surface/fingerprint.json`; `sha256 09b948fb…` restored; tree clean; `test_sigstore_bundle` 61/61 OK) |

Cause: the fingerprint record is a member of A11's 1,288-member frozen
population (and of A16's inventory). Re-emitting it changes its bytes, so the
A11 scanner refuses the drift. A standalone re-emission would require
`ABI-SURFACE → A16 → A11` — **three** generators, outside the one-family bound.
This is why the delivered family is A11.

**Registration needed if this family is to be migrated later** (not edited
here, per the brief):

1. `forensics/tools/freeze_all.py`: add a `Generator` entry, e.g.
   `_g("ABI-SURFACE", "evidence/abi-surface", ("{python}",
   "forensics/tools/abi_surface_fingerprint.py", "--record",
   "evidence/abi-surface/fingerprint.json"), ("{python}",
   "forensics/tools/abi_surface_fingerprint.py", "--check",
   "evidence/abi-surface/fingerprint.json"), note=...)`, **before** A16 in the
   declaration order, and add `"ABI-SURFACE"` to A16's `requires` (A16
   inventories `evidence/*.json`).
2. Add an ABI-SURFACE identity to `forensics/tools/pin_manifest.json` and set
   `observed_at`/`declared_pin`; `pin_resolvability` will then report 11
   declared generators, not 10.
3. Add `--source-commit` to `abi_surface_fingerprint.py` (it currently derives
   `git rev-parse HEAD` from the snapshot; the driver's `{commit}` substitution
   is the explicit form), and have it emit `input_digests` (`path → sha256`) in
   addition to `file_digests`, so the CURRENT is non-vacuous.
4. Run `freeze_all.py --reemit --only ABI-SURFACE,A16,A11` — the closure, not a
   single family.

---

## 7. Named tests (actual counts)

One process per module (or per small batch), each inside a kernel-enforced
`systemd-run --user --scope` with an explicit `MemoryMax` and
`MemorySwapMax=0`:

| module(s) | cap | ran | result |
|---|---:|---:|---|
| `test_harden` | 8 GiB | 69 | **OK** |
| `test_sigstore_bundle` | 8 GiB | 61 | **OK** |
| `test_a11_identity`, `test_a19_pin`, `test_freeze_reemit`, `test_freeze_all`, `test_freeze_observed_at`, `test_freeze_order`, `test_freeze_snapshot`, `test_pin_resolvability`, `test_evidence_currency`, `test_record_identity`, `test_corrections`, `test_verification_summary`, `test_policy_engine` | 4 GiB | **265** | **OK** |
| `test_evidence_currency`, `test_record_identity`, `test_abi_signature_manifest` (run during the fingerprint experiment) | 4 GiB | 42 | OK |
| `test_sigstore_bundle` before the ABI revert | 8 GiB | 61 | **FAILED (3 failures, 1 error)** — `PH_REFUSED_POPULATION_DRIFT`, see §6 |
| `docs_consistency.py` (pre-A11 and post-A11) | 4 GiB | — | **exit 0** both times; `split-abi-surface-fingerprint` seam wired |
| `pin_resolvability.py --strict` | 2 GiB | — | resolved=10 missing=0 drift=0 manifest_problems=0 |
| `freeze_all.py --commit … --dry-run` | 4 GiB | 20 rows | exit 0; A11 `match` |
| `harden.py scan --frozen evidence/a11/SCAN.json` | 2 GiB | — | `PH_OK … files=1288 refused=0 newSinceRecord=0` |
| `abi_surface_fingerprint.py --negative-control` | 2 GiB | — | fired: `7169786f… → 13e4775a…` |

No test was edited except the one identity constant `BASE_COMMIT` in
`test_harden.py`; no assertion was changed. No gate was weakened or skipped.

**A missing module, recorded rather than hidden:** `test_a11_pin` (named in
older receipts) does not exist in this tree; the batch that included it
reported 261 tests with 1 `ModuleNotFoundError` and was re-run without it.
The 265-test result above is the clean run.

---

## 8. Memory, caps, and the one incident

All heavy commands ran one at a time in a transient systemd user scope; the
host had `available` 45–46 GiB throughout, swap unused. Caps used: 24 GiB for
`evidence_currency --freshness` (the documented measured profile, 9.83 GiB
peak), 12 GiB for the A11 driver, 8 GiB for `test_harden`/`test_sigstore_bundle`,
4 GiB for the cheap modules and `docs_consistency`, 2 GiB for the small
queries. The `~/.cargo/bin` §26 wrappers are absent in this environment (the
phase-2 receipt records the same), so `systemd-run --user --scope` is the
capping mechanism used.

**Incident (2026-12-08).** The first baseline freshness attempt used
`--freshness --list` at a 12 GiB cap. It was **OOM-killed**:

```
run-p205206-i259928.scope: The kernel OOM killer killed some processes in this unit.
run-p205206-i259928.scope: Failed with result 'oom-kill'.
run-p205206-i259928.scope: Consumed 28.227s CPU time over 26.161s wall clock time, 12G memory peak.
```

exit 137. `available` before: 46 GiB; after: 45 GiB; no editor/session crash;
nothing was compiling; no work was lost (the scan writes nothing). Per §24.2
the same command was not retried at 12 GiB or larger. The reduced unit was the
documented `--freshness` profile (without `--list`) at 24 GiB, which succeeded
(9.83 GiB is the recorded peak for that profile). Per §24.6 an
`evidence/incidents/…/RECEIPT.md` should exist; the diff bound for this task is
the chosen family's records/pin/receipt, so the incident is recorded here for
the orchestrator to promote. This is a cap-calibration event, not a test or
product failure.

`free -g` immediately before the A11 driver: `available=46`. Before the final
freshness scan: `available=45`.

---

## 9. What remains, per family (exact blockers)

| claim | remaining steps | blocker |
|---|---|---|
| **A11 (delivered)** | orchestrator commits; do not expect CURRENT at the evidence commit `E` (identity-only `DRIFTED` by the E/S rule); a seal re-observes at the seal commit | none for the re-emission; commit is the orchestrator's |
| CT gate 13/13 | rebuild/obtain the 0.0.65 pair (`012ffd77…` / `4b0ce8f7…`) and canary (`9905dc99…`); run the current `ct_release_gate.py` with `--retain-root forensics/ct-release-gate/runs`; re-record `CT-MATRIX.md` with the current `gate_sha256 b629054b…` and `witness_table e5d64709…` | **Rust build + valgrind/ctgrind + the exact pair**; the claimed retained run is absent |
| 1,000-family corpus | choose one frozen candidate (`identity_hash`) and re-run `downstream_p1000_run.py`, `downstream_runtime.py`, `downstream_build_link.py` at that pair; give the record an `observed_at`; reconcile 226/774 with `CI-QUARANTINE` 181/819 and remove the quarantine entry | court + full population build (~2 h 9 m measured for p1000 alone) + network |
| curl / OpenSSH courts | re-run both courts at the current install pair (`0ba5490f…` / `2db69850…`); add `candidate_identity`/commit fields to `result.json`; update `artifacts/install-2ec587d7…` references | consumer sources + authority prefix + court |
| split ABI / ownership | rebuild the split pair from the current source (or prove `3dbc6e45…`/`147b7b72…` still binds); re-run `SPLIT-ABI.md` (`nm`/`readelf`) and the seven witness probes; emit a JSON with the pair digests and `observed_at` | split-link build + probes |
| build reproducibility | run `build_reproducibility.sh` (or `frc_canonical_build.sh` twice) at the current source; record full digests + commit + `observed_at`; make `recorded_receipt_path` repo-relative | court + two full builds |
| ABI-surface fingerprint | registration + closure in §6 (four steps) | three-family closure (`ABI-SURFACE → A16 → A11`); a 2-field identity advance is otherwise vacuous |

---

## 10. Files changed (working tree)

| path | change |
|---|---|
| `evidence/a11/CONTROLS.json` | driver-installed; `sourceIdentity.baseCommit` → `cdc20ef25…` (1 line) |
| `evidence/a11/DIFFERENTIAL.json` | driver-installed; `sourceIdentity.baseCommit` → `cdc20ef25…` (1 line) |
| `evidence/a11/SCAN.json` | driver-installed; `population.frozenAtCandidate` + `sourceIdentity.baseCommit` → `cdc20ef25…` (2 lines) |
| `forensics/tools/freeze_all.py` | A11 `observed_at`/`declared_pin` + comment → `cdc20ef25…` |
| `forensics/tools/pin_manifest.json` | A11 `declared`/`full` + provenance/reproduction → `cdc20ef25…` |
| `forensics/tools/tests/test_harden.py` | `BASE_COMMIT` → `cdc20ef25…` (1 line, test-side pin) |
| `forensics/CLAIM-MIGRATION-INVENTORY-2026-12-08.md` | this receipt (new) |

Tracked diff: 6 files, `19 insertions(+), 19 deletions(-)`, plus this
untracked receipt. No producer, `docker/`, `docs/`, A16, A19/A20/A21 or other
record was edited. The ABI-surface fingerprint was re-emitted and reverted; it
is byte-identical to HEAD (`sha256 09b948fb…`).

Cleanup: the driver removed its snapshot and staging
(`/tmp/reemit-snaps-cdc20ef25` and `/tmp/openssl-rs-reemit-*` absent); no
commit, no push, no branch change.

---

## 11. NOT_RUN

- Commit/push — the subagent does not commit or push.
- Rust `cargo fmt`/`clippy`/`cargo test`, any court container, any release
  build — no Rust source changed and no Rust toolchain permitted.
- The CT gate, the 1,000-family re-run, the curl/OpenSSH re-run, the split
  ownership probes and build reproducibility — all require builds/authority
  binaries; marked `NOT_RUN` with the blockers in §9.
- Full `unittest discover` (AGENTS.md §24.3); only the named modules above ran.
- Promoting the OOM event to `evidence/incidents/2026-12-08-*/RECEIPT.md` — the
  diff bound is the chosen family; the event is recorded in §8.
- Editing the `freeze_all.py` registry to register the ABI-surface fingerprint —
  reported as the four-step registration in §6 instead of edited speculatively.

---

## 12. Acceptance mapping

| requirement | observed |
|---|---|
| complete table for all five claim groups with evidence paths and identities | §2.1–§2.5: records, declared identity fields/values, freshness, producer, build needs, cost, claim |
| at most one family re-emitted, deterministic, observed freshness change | §5: A11 only, `runs=[0,0] deterministic=True`, `CURRENT 0 → 3` (`DRIFTED 25 → 22`); the ABI fingerprint was reverted and is not left changed |
| otherwise a precise blocker | §6 (ABI fingerprint: three-family population closure, vacuous CURRENT) and §9 (build/authority blockers per family) |
| no fabricated status | prose records are marked prose, not given a class; `NOT_RUN` is stated for every build-dependent step; the E/S post-commit class is labelled expected, not observed |
| no gate weakened | no test/gate assertion changed; `test_harden` identity constant advanced with the pin (phase-2 precedent); `pin_resolvability --strict`, `docs_consistency`, `harden --frozen` all exit 0 |
| diff bounded to the chosen family's records/pin/receipt | §10: three A11 records + A11 pin + A11 manifest + the test-side pin + this receipt; A16/A19–A21 untouched |
| report files changed, commands, results, NOT_RUN | §5.1, §7, §8, §10, §11 |
