# CI receipt — `instrument-controls-baseline` advanced for the A-chain re-emission

**Status:** `docs_consistency.py` exits **0** at HEAD `a29b8e005` on the corrected
tree. The only failure at HEAD was the known-findings baseline refusing five
`receipt_overshoot` digests that went stale when `157ffc0cd` changed
`forensics/tools/corrections.py`. Those five — and only those five — were added
to both baseline scopes. No finding was deleted, no ignore rule was broadened, no
evidence record was edited, and no tool was changed.

## Source identity and environment

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` |
| branch / HEAD | `staging` / `a29b8e005dd9b8c956a01ebe9f59508ae45a7b93` |
| tree before | clean except the two files below (baseline + this receipt) |
| toolchain | Python 3.14 + git only; **no Rust build, no cargo, no docker** |
| memory | `free -g` → **47 GiB available**; every run under `systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0` (AGENTS.md §24.4) |
| `docker/` | untouched (out of scope) |

## A. Reproduced failure at HEAD

```sh
python3 forensics/tools/docs_consistency.py      # exit 1
```

The single failing item (verbatim, abridged only where it repeats stale paths):

```
FAIL: 1 instrument-controls-baseline problem(s)
  forensics/tools/instrument_controls.py exited 1; an instrument-defect finding
  is absent from the known-findings baseline:
    ... 6 STALE-BASELINE lines for evidence/a21/RECONSTRUCTION.json and
        evidence/a21/SUMMARY.json ...
    NEW: evidence/a24/PACKAGE/PACKAGE-MANIFEST.json :: forensics/tools/corrections.py
    NEW: evidence/b6/ARCHIVE/members/state/current-state-21.json :: forensics/tools/corrections.py
    NEW: evidence/b6/ARCHIVE/members/state/current-state-22.json :: forensics/tools/corrections.py
    NEW: evidence/b6/CONTROLS.json :: forensics/tools/corrections.py
    NEW: evidence/b6/CURRENT-STATE.json :: forensics/tools/corrections.py
  RESULT: FAIL (5 new finding(s) absent from the baseline)
```

Tool-level measurement against the unmodified HEAD baseline
(`git show HEAD:... > /tmp/baseline-head.json`, run `--check-baseline`):

| check | accepted-known | new | stale | exit |
|---|---:|---:|---:|---:|
| `link_permissive` | 5 | 0 | 0 | |
| `consumer_cascade` | 95 | 0 | 37 | |
| `receipt_overshoot` | 2373 | **5** | 29 | **1** |

### Classification

* **Not failures — stale-baseline notes (29 `receipt_overshoot` + 37
  `consumer_cascade`).** The six `a21` entries are the legitimate residue of the
  A21 re-emission at `fdb23c17c` ("evidence: re-emit A19/A20/A21 through the
  enforcing driver"): the re-emitted records no longer carry the old declared
  digests/edges, so the corresponding baseline entries no longer occur. Stale
  entries are printed as notes and never fail the check; they were left in place
  (removing them is not needed for this gate and would enlarge the diff).
* **Failures — five genuine stale *declarations*, mechanically explained.** Each
  is a `receipt_overshoot` digest finding whose target is
  `forensics/tools/corrections.py`. The declared digest is **exactly** the bytes
  of that tool before the A-chain re-emission identity:

| | |
|---|---|
| declared in all five records | `2c24c57e327726e1b912579d3a0a953ddd410d8b69c753afd3881d13c53850bb`, 54,260 B |
| `git show 157ffc0cd^:forensics/tools/corrections.py` | **`2c24c57e…`** (identical) |
| `git show 157ffc0cd:forensics/tools/corrections.py` | **`db31aaa0698949570e8053c07cc802cffe6224c8a95cf11d93e2a15791540dfd`** |
| current working tree | `db31aaa0…` |

Causal chain (all ancestors of HEAD):

1. `2dc0b37da` ("A21, A27 and B6: regenerate downstream of the A20 rebind") is
   the last commit to write the five b6/a24 records; it predates `157ffc0cd` and
   therefore froze `corrections.py` at `2c24c57e…`.
2. `157ffc0cd` ("forensics: bind propagation citations to artifact identity")
   changed `corrections.py` to `db31aaa0…`.
3. `4a68692b7` ("evidence: re-emit A19 and A20 at `157ffc0cd`") made
   `157ffc0cd` the identity of the A19/A20 re-emission, which is exactly the
   A-chain identity these b6/a24 records project (each names item `A19` and
   declares `corrections.py` as its producing tool).

So the declarations are stale as a **consequence of the A-chain re-emission**;
they are not a documentation contradiction and not an unexplained finding.

The durable repair is to re-emit b6/a24 downstream of a later `S`, which needs
the freeze driver and the full population and is outside this bounded CI task.
The baseline entry records the known defect; per its own note it is "a record,
never a certificate".

## B. Baseline mechanism and sanctioned advance

* Location: `forensics/instrument-controls-baseline.json`.
* Asserted property: **"no instrument-defect finding absent from the
  known-findings baseline"** — `new` fails, `stale` is reported only. The
  baseline is a record of accepted-known findings, not a pass certificate.
* Sanctioned regeneration: `python3 forensics/tools/instrument_controls.py
  --write-baseline PATH`; prior advances (e.g. `8a5294815`) edit the exact keys
  and explain the change in the commit message. This change follows that
  convention: the five keys were inserted in sorted position, and the file was
  re-serialised byte-for-byte in the tool's own format
  (`json.dumps(..., indent=2, sort_keys=True) + "\n"`, verified identical before
  the edit).
* Both scopes were updated because the default set is a **strict subset** of the
  deep set (measured: 0 default-only keys, 76 deep-only binary keys before this
  change). The five new text-file keys therefore belong in `receipt_overshoot`
  *and* `receipt_overshoot_deep`; a later `--deep` audit must not call them new.

## C. Minimal correction

```diff
 forensics/instrument-controls-baseline.json | 10 ++++++++++
 1 file changed, 10 insertions(+)
```

Five keys in `receipt_overshoot`, the same five in `receipt_overshoot_deep`, no
deletions, no other change, no ignore-rule change, no evidence-record edit.

## D. Post-correction verification (observed)

| command (all under a 4 GiB cap) | result |
|---|---|
| `python3 forensics/tools/docs_consistency.py` | **exit 0**; 30 hand-written claims agree; notes: 66 stale-baseline, 5 kernel `UNAVAILABLE_DECLARED`, 1 input `UNAVAILABLE` |
| `instrument_controls.py --check-baseline …` | **exit 0** — `link 5/0/0`, `cascade 95/0/37`, `overshoot 2378/0/29` (accepted/new/stale), `RESULT: PASS` |
| `instrument_controls.py --check-baseline … --deep` | **exit 0** — `receipt_overshoot_deep 2454/0/29`, `RESULT: PASS` |
| `python3 forensics/tools/earned_trust.py` | **exit 0** — "ok: every article is enforced or declares none, every citation resolves, and the release mapping is complete" |
| `python3 -m unittest -v forensics.tools.tests.test_docs_consistency_unavailable forensics.tools.tests.test_instrument_controls forensics.tools.tests.test_earned_trust` | **exit 0**, `Ran 66 tests … OK` (including `Baseline.test_roundtrip_accepts_known_and_fails_on_new`, which proves a new finding still fails, and `NegativeControl.test_negative_control_passes`) |

No Rust build, clippy, `cargo test`, or full unittest discovery was run: the
change is one JSON baseline plus this receipt, so the Rust gate is unaffected and
discovery is excluded by §24.3.

## E. Residual `UNAVAILABLE` inputs (unchanged, not passes)

`generated-obj-table` remains `UNAVAILABLE` because the authority sources are
absent from this checkout:

* `forensics/authorities/src/openssl-3.6.4/crypto/objects/obj_dat.h` (obj_table, nid_leaf)
* `forensics/authorities/build/openssl-3.6.4-production/apps/progs.c` (apps_tables)
* `forensics/authorities/src/openssl-3.6.4/crypto/ml_dsa/ml_dsa_ntt.c` (ml_dsa_tables)
* `forensics/authorities/src/openssl-3.6.4/crypto/ml_kem/ml_kem.c` (ml_kem_tables)

This is an absent build input, not a finding: the default run tolerates it and
reports it; it is not counted as a pass.

## F. CI implication and strict mode

* `.github/workflows/ci.yml:394` and `.github/workflows/qualification.yml:310`
  both run `python3 forensics/tools/docs_consistency.py` **without**
  `--require-inputs`. With this baseline advance, the docs-consistency step is
  green on both lanes again; the failure was never in a document, only in the
  stale-advance gate.
* No workflow invokes the strict mode. `docs/RELEASE_GATES.md:264-269` requires
  release qualification to run
  `python3 forensics/tools/docs_consistency.py --require-inputs`, which fails
  closed on any `UNAVAILABLE`.
* **Where strict mode belongs, and where it must not go:** it belongs to the
  release **admission** path (`release_gate.py` item 6, `check_docs`, which today
  also invokes the tool without `--require-inputs`, `release_gate.py:797`) run in
  the qualified court venue where the authority tree is present. It must **not**
  be added to `qualification.yml`'s `static` job: that job deliberately stands the
  authority tree down before the static steps
  (`qualification.yml:204-216`, "every later static step is designed to run
  without the authority source tree"), so strict mode there would fail on the
  intentional `generated-obj-table` `UNAVAILABLE`, not on a defect.
* `release_gate.py:797` running item 6 without the documented strict switch is a
  **separate, real gap**, reported here rather than changed: it is outside the
  bounded baseline correction, and fixing it changes release-admission behaviour
  and needs its own evidence.

## Files changed

| file | change |
|---|---|
| `forensics/instrument-controls-baseline.json` | +5 keys in `receipt_overshoot`, +5 in `receipt_overshoot_deep` (10 insertions) |
| `forensics/DOCS-CONSISTENCY-INSTRUMENT-CONTROLS-2026-12-08.md` | this receipt |

## NOT_RUN

* `--require-inputs` on this tree (fails closed on the legitimate absent
  authority input that `qualification.yml` stands down by design).
* `release_gate.py` item 6 in the qualified court venue (needs the authority
  tree and the court; unchanged by this task).
* Rust `cargo fmt`/`clippy`/`cargo test` (no Rust input changed).
* Full unittest discovery (excluded by AGENTS.md §24.3; named modules only).

## Acceptance mapping

| requirement | result |
|---|---|
| `docs_consistency.py` exits 0 at HEAD | **yes, exit 0** (observed above) |
| no baseline broadening beyond the five witnessed findings | **yes** — 5 keys × 2 scopes, all `corrections.py` digest findings explained by `157ffc0cd` / `4a68692b7` |
| diff bounded to baseline + receipt | **yes** — 1 JSON + 1 new receipt |
| genuine defect fixed if present; unexplained finding reported, not baselined | no genuine doc defect; all five explained; the `release_gate.py` strict-mode gap is **reported, not baselined** |
