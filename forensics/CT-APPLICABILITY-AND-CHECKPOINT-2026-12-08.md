# CT applicability audit and checkpoint refresh — 2026-12-08

Single verification subagent. Branch `staging`, HEAD
`e1c2c7228b2370eae4741c77d4951c70a3382283`. Python, `git` and documentation
only. Nothing committed or pushed; no Rust build, court, gate execution or
heavy scan. The CT prose was **not** edited to make it current; its
applicability is recorded here and in `docs/CHECKPOINT.json`.

## 1. Claim under test

`evidence/release-0.0.65/CT-MATRIX.md` (restated in
`docs/RELEASE-0.0.65-CANDIDATE.md`) claims:

- source `b36977a69`;
- `libcrypto.so.3`
  `012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250`;
- `libssl.so.3`
  `4b0ce8f762ce1eab91e1456da1504811f716410649ffae550f6596db1d3d66af`;
- canary `9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86`;
- retained run `ea4b20ad4ed1b2a0`, `gate_sha256 588529e0…`,
  `witness_table_sha256 adbac702…`;
- result PASS 13/13, exit 0.

## 2. Observed values

Commands were run from the repository root. No output is inferred.

### 2.1 Does the retained run resolve?

| check | observed |
|---|---|
| `test -d forensics/ct-release-gate/runs/ea4b20ad4ed1b2a0` | exit **1** (absent) |
| `git ls-files \| grep -c ea4b20ad` | **0** |
| `grep -rIl ea4b20ad` outside `.git` | three prose files only: `docs/RELEASE-0.0.65-CANDIDATE.md`, `evidence/release-0.0.65/CT-MATRIX.md`, `forensics/CLAIM-MIGRATION-INVENTORY-2026-12-08.md` |
| run directories present | 19, all older identities; none is `ea4b20ad4ed1b2a0` |

**The named run does not resolve to a saved run directory or artefact.**

### 2.2 Do the recorded gate/witness digests match?

| quantity | recorded | current (observed) |
|---|---|---|
| `sha256(forensics/tools/ct_release_gate.py)` | `588529e04b4528d33bd1e7a255120b1b10fe35c0ad4f128c9ef8f4e1a2b6cf21` | `b629054bb64e55fc95b17257096893f8dcb57a6148f83f9d7ba769db8050d5d0` |
| `witness_table_digest()` | `adbac702d1b504b2b0e60988f96e1b0e33142b5432b5b8813baca7b10afcb391` | `e5d64709bf16ffe493285485512c575470602b50dd37ae2c567aca6df5084ad6` |

The current table has **839** witnesses; **39** are keyed to `012ffd77…`
and **39** to `147b7b72…`. The run identity is a SHA-256 over the source,
`src_fingerprint`, both DSO digests, the canary, the RSA fixture, the gate file
and the witness table (`ct_release_gate.py:4736-4748`). Because both tool
digests moved, `ea4b20ad4ed1b2a0` cannot be recomputed from HEAD even if the
DSO were present.

The recorded gate/witness pair **does** identify a real retained run:
`forensics/ct-release-gate/runs/a35dec2a7bb3d5c0/IDENTITY.txt` has
`gate_sha256 588529e0…` and `witness_table_sha256 adbac702…`, but its
`libcrypto_sha256` is `147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4`
and its verdict is **UNCLASSIFIED, exit 3** (`RG_CT_UNCLASSIFIED_CONTEXT`). It is
not the claimed `012ffd77…`/PASS run.

### 2.3 Source ancestry and separation

| check | observed |
|---|---|
| `git merge-base --is-ancestor b36977a69 HEAD` | exit **0** (ancestor) |
| `git rev-list --count b36977a69..HEAD` | **166** |
| `-- src Cargo.toml Cargo.lock build.rs forensics/tools` | **108** (the AGENTS.md §22 build-relevant set) |
| `-- src Cargo.toml Cargo.lock build.rs` | **7** |
| last commit touching `src/` | `c9eac5264` (2026-12-06) |
| `build.rs` | +28 lines; `Cargo.toml`/`Cargo.lock` unchanged since `b36977a69` |

The seven source-relevant commits are the six split commits and the
`trim_secret` tripwire between `b36977a69` and `a86024f45`. After
`a86024f45`, **0** commits touch `src/Cargo.toml/Cargo.lock/build.rs` (123
commits total), and the current `src_fingerprint` is
`68897a0ddbed557c967852ab04ef17464b3866447ddcfece42a74437b2f7336f`, equal to
that run's.

### 2.4 Is the claim reconstructible at HEAD without a build?

The `012ffd77…` / `ea4b20ad4ed1b2a0` claim is **not**. Reasons, each observed:

1. The named run directory is absent (`git ls-files` count 0).
2. The current gate and witness-table digests differ, and the run identity
   hashes them.
3. No `012ffd77…` DSO is retained. `find` located twelve `libcrypto.so.3`
   entries. Ten are real files; `sha256sum` observed `2ec587d7…`
   (`artifacts/install-2ec587d7-adc238f3`), `3ddeb977…`, `64e8a439…`,
   `7f8821ce…`, `8f61f271…`, `b240aa41…`, `0ba5490f…`
   (`artifacts/phase2/install`), `606b63c3…`
   (`evidence/frc3/dso/lib/retained`), and `67371d71…`
   (`forensics/ct-rsa-crt/raw-tailsub/before`). Two are dangling symlinks into
   the absent `/work` (`evidence/ct-sm2/gate-subject/lib/libcrypto.so.3` and
   `evidence/release-0.0.59/gate-blinding/control/work/lib/libcrypto.so.3`).
   None is `012ffd77…`. `/work` does not exist on this host.
4. `evidence/release-0.0.65/BUILD.md` itself states: “the constant-time matrix
   [is] `NOT_RUN` at `012ffd77…`.” The release record is internally
   contradictory.

**Status: `NOT_RECONSTRUCTIBLE_AT_HEAD`.** This is a statement about the claim
as written, not a finding that the underlying implementation is unsafe.

### 2.5 Separate retained record at `147b7b72…`

Commit `2497b360e` added `evidence/release-split/CT-MATRIX.md` and retained run
`2029c25a6ad2fc85`. Observed:

- `IDENTITY.txt`: libcrypto `147b7b72…`, libssl `0b1f22b8…`, canary
  `9905dc99…`, gate `b629054b…`, witness `e5d64709…`, source
  `a86024f45`, src fingerprint `68897a0d…`;
- `summary.txt`: **PASS, exit 0**, 13/13, 39 subject contexts, carrier 0,
  recombination 0, unclassified 0; controls `cmpnaive` FIRED, canary-B FIRED.

This result is verifiable from the retained report/logs at HEAD without a build,
but it is **not** the release-0.0.65 claim and cannot be re-executed without the
`147b7b72…` DSO bytes (absent).

## 3. Status recorded for the claim

| claim | status |
|---|---|
| release-0.0.65 CT (/ `012ffd77…`, run `ea4b20ad4ed1b2a0`) | `NOT_RECONSTRUCTIBLE_AT_HEAD` |
| release-split CT rebind (/ `147b7b72…`, run `2029c25a…`) | `RECONSTRUCTIBLE_FROM_RETAINED_RUN`, not the 0.0.65 record |
| `A19/A20/A21/A16/A11` re-emission chain | `RE_EMITTED_AND_APPLICABLE_AT_HEAD` subject to `candidate(S)==candidate(HEAD)`; exact freshness scan `NOT_RUN` here |

## 4. CHECKPOINT fields changed

`docs/CHECKPOINT.json` still declares schema `openssl-rs/checkpoint/v4` and
parses (`json.load`; 145,669 bytes). Changed or replaced:

- `written` → `2026-12-08T00:00:00Z`;
- `written_because` → this audit's reason;
- `source_commit` → `e1c2c7228b2370eae4741c77d4951c70a3382283`;
- `source_commit_note`, `source_identity_note` → HEAD vs the build-relevant
  candidate `c9eac5264`, `src_fingerprint 68897a0d…`, and the 166/108/7
  separation from `b36977a69`;
- `active_obligation` → `CLAIM-APPLICABILITY-RELEASE-0.0.65`, with the CT
  status, the retained `a35dec2a…`/`2029c25a…` runs, the chain status, and a
  `prior` summary of `CONSUMER-SAFE-COMPATIBLE-OPENSSH-CURL` (still open, not
  closed);
- `completed_claims` → 36 → **46** (ten 2026-12-08 closures appended);
- `blocked_claims` → 11 → **18** (seven blockers appended: CT not
  reconstructible, Docker/court, registry token, split default, 27 CI
  regressions, 23 stale artefacts/seal, 844 prerequisite findings);
- `evidence_applicability` → 14 → **18** (CT 0.0.65 = not applicable at HEAD;
  the `147b7b72…` rebind = applicable; the A19/A20/A21/A16/A11 chain =
  applicable; the regression baseline = not applicable);
- `next_task` → `CLAIM-APPLICABILITY-AUDIT-REMAINDER` (read-only), with
  `inputs`, `acceptance_criteria`, `context_budget`, `memory_cap`,
  `blocked_by`, and a `supersedes` note retaining TLS-HYBRID-INTEROP as open.

All other top-level fields were left in place.

## 5. Handoff

`docs/HANDOFF-2026-12-08.md` contains the closed set (with commits), the open
set (with exact blockers), the CT status, two verbatim next briefs (read-only
remainder audit; venue-gated seal rebaseline), the process rules that cost time,
the resource state, and `NOT_RUN`.

## 6. Files changed by this audit

| path | change |
|---|---|
| `docs/HANDOFF-2026-12-08.md` | new |
| `docs/CHECKPOINT.json` | fields above; schema preserved |
| `forensics/CT-APPLICABILITY-AND-CHECKPOINT-2026-12-08.md` | this receipt |

No CT evidence record, no source file, no test, no producer tool and no
`docker/` file was changed.

## 7. NOT_RUN

- Any Rust build, `cargo fmt`/`clippy`/`test`, court container, CT gate
  execution, downstream court or release build.
- Re-running the CT gate at `012ffd77…` or `147b7b72…`; the DSO bytes are
  absent and `/work` does not exist.
- `evidence_currency.py --freshness` (measured 14.08 GiB peak) and full
  `unittest discover` (requires `available >= 24 GiB`).
- Regenerating the 23 stale artefacts, the regression baseline or the phase24
  candidate-freeze adjudication.
- Any commit or push.
