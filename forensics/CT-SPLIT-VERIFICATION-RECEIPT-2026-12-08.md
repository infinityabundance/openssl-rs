# CT split-run verification receipt — 2026-12-08

Single verification subagent. Branch `staging`, HEAD `7b1e477ab`. Read-only: Python, `git`, `sha256sum`, `find`; no Rust build, court, gate execution or heavy scan. Nothing committed or pushed. CT prose/evidence records untouched.

## A. Run directory and recorded verdict

`forensics/ct-release-gate/runs/2029c25a6ad2fc85/` — **present**, 39 files: `IDENTITY.txt` 729 B, `summary.txt` 4,099 B, `report.json` 1,186,641 B, 36 `logs/` files (all ≤4,452 B). `report.json`/`summary.txt`: verdict **`PASS`**, `exit_code 0`, `2026-12-06T18:48:48Z`→`18:48:59Z`. `required_entries` = 13; all 13 (`bn-modexp`; `rsa-crt{,-exp,-primes,-dec,-blind,-dec-blind}`; `rsa-noncrt{,-blind}`; `ecdsa-sign`; `mlkem-decap-{512,768,1024}`) **`PASS` 13/13**. Controls: `control-bn-cmpcmp` PASS, `control-bn-cmpnaive` FIRED, `control-length-taint` PASS, `control-recomb` SILENT, `control-canary-B` FIRED. `failure`/`refusal` = null.

## B. Recorded vs live digests

| field | recorded | live (this audit) | match |
|---|---|---|---|
| gate `sha256(ct_release_gate.py)` | `b629054bb64e55fc95b17257096893f8dcb57a6148f83f9d7ba769db8050d5d0` | same | **yes** |
| `witness_table_digest()` | `e5d64709bf16ffe493285485512c575470602b50dd37ae2c567aca6df5084ad6` | same | **yes** |
| `src_fingerprint` | `68897a0ddbed557c967852ab04ef17464b3866447ddcfece42a74437b2f7336f` | same | **yes** (== HEAD) |
| `gate_identity` recomputed from `IDENTITY.txt` | `2029c25a6ad2fc85` | `2029c25a6ad2fc85` | **yes** |
| libcrypto `147b7b72…` | recorded in IDENTITY/summary/report | DSO **absent** (0 of 10 on-disk `libcrypto.so.3`) | **not live-hashable** |
| libssl `0b1f22b8…` | recorded | DSO absent | **not live-hashable** |

Identity = `sha256(canonical 9 fields)[:16]` (`ct_release_gate.py:4736-4748`); the recompute substitutes the retained `IDENTITY.txt` values (source `a86024f45`, src `68897a0d…`, both DSOs, canary `9905dc99…`, RSA fixture `e21dc604…`, gate `b629054b…`, witness `e5d64709…`, `ld_preload none`) and reproduces `2029c25a6ad2fc85` exactly.

## C. Ancestry / candidate

- `git merge-base --is-ancestor a86024f45… HEAD` → exit **0** (ancestor); `rev-list --count a86024f45..HEAD` = **124**, of which **0** touch `src Cargo.toml Cargo.lock build.rs`.
- `Repo.candidate(a86024f45)` = `73eb6376…`; `Repo.candidate(HEAD)` = `ffb7ec42…`. The 9 intervening §22 build-relevant commits all touch `evidence/*/build_evidence.py` / forensics tooling; **none** touches the crate's `src/`, `Cargo.toml`, `Cargo.lock` or top-level `build.rs`. The measured crate `src_fingerprint` is unchanged, so the CT-measured binary inputs are invariant; only evidence tooling moved.

## D. Claim status and CHECKPOINT

Split CT claim (libcrypto `147b7b72…`, run `2029c25a6ad2fc85`): **`VERIFIED_AT_DECLARED_IDENTITY`** (record-level). The retained record is complete, internally consistent, bound to the current gate/witness tools, its `src_fingerprint` equals HEAD's, and its identity recomputes. It is **not** re-executable and the measured DSO digest cannot be re-derived from bytes, because the `147b7b72…` DSO is absent (NOT_RUN below). Distinct from the 0.0.65 record.

`docs/CHECKPOINT.json` `evidence_applicability[15]` note updated to the status above; `[14]` (0.0.65 = `NOT_RECONSTRUCTIBLE_AT_HEAD`) unchanged; schema `openssl-rs/checkpoint/v4`, 18 entries, `json.load` parses. Diff: 1 line.

## NOT_RUN

- Rust build / `fmt` / `clippy` / test; court/CT-gate execution; any DSO re-hash (the `147b7b72…` bytes are absent); re-execution of run `2029c25a6ad2fc85`.
- `evidence_currency.py --freshness` and full `unittest discover`; `/work` resolution (`/work` absent). Any commit or push.
