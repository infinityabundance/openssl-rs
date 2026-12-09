# FRF store re-freeze — attempted at staging c8e772948 (2026-12-03)

Scope: re-freeze the FRF store at the current candidate (0.0.54) so the covering
`sensitivity-backed` claim records the current identity, then regenerate the
derived evidence and re-run `prerequisite_gate.py` / `evidence_determinism.py`.
No commit, no push. No threshold lowered, no verdict hand-edited, no divergence
records bulk-authored.

## 1. Procedure identified (documented, not invented)

The FRF store is written by the external `frf` compiler (and `gemel`):

* `docker/openssl-rs-frf-court.sh up` — Debian trixie tooling container, with
  host-built `frf`/`gemel` copied in from
  `/mnt/1tb_kingston/{frf/target/release/frf,gemel/target/debug/gemel}`.
* `bash docker/openssl-rs-frf-court.sh exec bash forensics/frf/run_courts.sh` —
  performs `authority admit -> court run -> challenge -> receipt emit ->
  claim compile --policy sensitivity-backed` (see `forensics/frf/run_courts.sh`
  and `docs/DECISIONS.md` D94/D200/D413).

`openssl-rs-court-tools:1` is **not** the FRF image; it is the timing-instrument
image (valgrind/perf/dudect/BINSEC/TIMECOP) and carries no `frf`.

## 2. Claim identity, old -> new

| field | old (committed covering claim) | new |
|---|---|---|
| claim id | `d12f64cf251cef4a6a62ab88e5de919942cc9a7c7f14d3546c35c0e7cb1f977b` | **none produced** |
| policy | `sensitivity-backed` | — |
| `candidate.version_or_commit` | `0.0.46` | — |
| `candidate.identity_hash` | `e4f60d8b9d69ce277f0fe3463b61f26e3afd4ad9422867a2a062efe2c17d5685` (matches current) | — |
| blockers | 0 | — |
| current candidate | `Cargo.toml` = `0.0.54` | `0.0.54` |

The identity hash already matches the current candidate; only the provenance
field `version_or_commit` is stale. A second `sensitivity-backed` claim
(`e04f704720be…`) also records `0.0.46`; **no claim records `0.0.54`**.

## 3. Result of the documented attempt

`bash docker/openssl-rs-frf-court.sh up` (mem=4g, memswap=4g, memres=4g):

```
Unable to find image 'debian:trixie-slim' locally
...
lstat /mnt/1tb_kingston: no such file or directory
UP_EXIT=1
```

The trixie image pulled and the container started, but the step that copies the
`frf`/`gemel` binaries failed because the host volume they lived on is absent.
Probes: `/mnt` is empty; `find / -xdev -name frf` and `-name gemel` find nothing;
no source directory exists; `lsblk` shows only `sda` (128 G), `sr0`, `zram0` —
there is **no 1 TB Kingston device, mounted or unmounted**; every local Docker
image lacks `frf`. The container was removed with `... down`. Log:
`frf-refreeze-court-up.txt`.

**No new claim could be compiled. The FRF store was not re-frozen.**

## 4. Derived evidence and gate results at HEAD

`evidence_determinism.py` regenerated the generators up to
`prerequisite_gate.py`, then stopped. No tracked file changed (the regenerated
outputs are byte-identical to the committed ones); only the new untracked logs
were added.

* `python3 forensics/tools/prerequisite_gate.py` -> **exit 1**
  * `unwired_function_in_the_current_stratum`: **846**
  * `sealed_stratum_census`: **0**
  * by owner phase: `{3: 5, 4: 1, 5: 53, 14: 674, 16: 2, 17: 111}`
  * one informational blocking dependency: `OSSL_provider_init -> phase 13`
  * log: `frf-refreeze-prerequisite-gate.txt`
* `python3 forensics/tools/evidence_determinism.py` -> **exit 1**
  * stops at `forensics/tools/prerequisite_gate.py` with the same 846 findings
  * log: `frf-refreeze-determinism.txt`

## 5. The causal chain, verified

* At `HEAD^` (`0982cf7b8`) phases 3–17 and 22 were `complete` (19 complete).
* At `c8e772948` all of phases 3–25 became `in-progress`; the recorded blocking
  reason for the six strata that own the 846 names is **FRF-only** (their
  `deferred`/`evidence_absent` sets are empty; phase 3's 43 deferrals are
  recorded and not blocking).
* `prerequisite_gate.py` places an unwired name in the failing
  `unwired_function_in_the_current_stratum` class while its owner stratum is
  open, and in the non-failing `sealed_stratum_census` once the stratum is
  `complete`. So recording `0.0.54` on the covering claim (making those strata
  `complete` again) moves exactly these 846 names to the sealed census and the
  gate exits 0.

## 6. Remaining genuine blocker

The FRF compiler/venue is absent from this machine: `frf` and `gemel` have no
binary, no source, and no backing volume, so the store cannot be re-frozen and
no claim recording `0.0.54` can be produced. The alternative — 846 individually
justified `forensics/prerequisites.json` divergence records — was not taken: it
is a bulk re-labelling of findings the task forbids, and it is not the
documented mechanism. Re-labelling the claim JSON by hand would fabricate an
identity and is likewise forbidden.

**To clear the blocker:** restore the FRF tooling (the `frf`/`gemel` binaries or
their source at the recorded version), run
`openssl-rs-frf-court.sh up` + `exec bash forensics/frf/run_courts.sh` at
`Cargo.toml` 0.0.54, confirm a `sensitivity-backed` claim with
`version_or_commit=0.0.54` and `identity_hash=e4f60d8b…` and zero blockers, then
re-run `phase_state` / `prerequisite_gate` / `evidence_determinism`.

## 7. Memory / cap (one heavy command at a time)

* Host `available` at start: **26 GiB**.
* §6.1 formula -> 8 GiB; §24.4 operative formula ->
  `min(4g, 26-8) = 4g`; the reused court is capped at **4 GiB**.
* `memory.max` 4,294,967,296; `memory.peak` 4,295,245,824 (historical,
  **unchanged** by these runs); `memory.events` `oom=3`, `oom_kill=2`
  (**unchanged**, no new OOM).
* Measured per-run peak RSS (`ru_maxrss`, helper `measure_peak.py`):
  `prerequisite_gate.py` **111.6 MiB** / 10.0 s; `evidence_determinism.py`
  **3.30 GiB** / 904.9 s. Log: `frf-refreeze-peak.txt`.
* All project commands ran in `openssl-rs-court`; nothing compiled or executed
  the authority on the host.

## 8. No commit, no push

The working tree was not committed or pushed. New untracked files are only the
logs in this directory plus the measurement helper.
