# Split-pair L4/L7 re-validation — PASS (2026-12-10)

A single observed `workflow_dispatch` run of the split-pair build venue that, in the
same job, ran the split-pair runtime witnesses and the L4 build/link and L7
functional courts for **curl** and **OpenSSH** against the split pair. It is an
L4/L7 result for **two families at this candidate**, not a whole-corpus claim
(`AGENTS.md` §7, §8).

## A. Run and retained artifact

| field | value |
|---|---|
| workflow | `.github/workflows/split-build.yml` |
| run id | **48443688096** |
| trigger / ref | `workflow_dispatch` / `staging` |
| source commit | **`819256257`** |
| conclusion | **success** |
| retained artifact | **16354041697** (`split-pair`) — identity manifest + both DSOs + the regenerated `downstream/` L4/L7 atlases |

## B. Steps executed

1. `Split-pair runtime witnesses`
2. `L4 build/link — curl and OpenSSH against the split pair`
3. `L7 functional — curl and OpenSSH against the split pair`

The runner also asserts that **no tracked source changed** before the build and
again after the checks (the canonical scripts regenerate tracked build evidence
only; no `git add`/`commit`/`push` happens in the job).

## C. Pair identity and toolchain

| field | value |
|---|---|
| libcrypto | `147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4` |
| libssl | `3dbc6e45…` |
| cargo / rustc | `1.98.1` |

The libcrypto digest is the same `147b7b72…` bound by the CT re-execution receipt
(`CT-REEXECUTION-PASS-2026-12-10.md`) and the published v0.0.65 bytes.

## D. Families measured

- **curl** — L4 build/link and L7 functional, measured at candidate `819256257`.
- **OpenSSH** — L4 build/link and L7 functional, measured at candidate `819256257`.

## E. Carried-forward caveat

Only curl and OpenSSH were measured at this candidate. The remaining families in
the atlases are the **committed rows, carried forward**, and are recorded as such
(`candidate_identity_match=false` for them). They were **not** run against this
split pair, so they are not evidence at `819256257`. This matches the workflow's
own contract (`.github/workflows/split-build.yml` header: "the rest of the atlases
are the committed rows, carried forward and recorded as such").

## F. Non-claims

- L4/L7 for **curl and OpenSSH at this candidate** is **not whole-corpus** and is
  **not** a `SAFE_COMPATIBLE` graduation. No safety or cryptographic claim is made
  for either family by this receipt.
- A green L4/L7 run is not a memory-safety result; compatibility and safety remain
  separate axes (`AGENTS.md` §8).
- Other families (nginx, HAProxy, Redis, …) are untouched by this run.

## NOT_RUN (relative to this receipt)

- No local Rust build, `fmt`/`clippy`/test, court or Docker command was performed by
  this documentation subagent; the receipt records the external CI run above.
- L4/L7 for any family other than curl and OpenSSH at this candidate.
- The full 1000-family corpus and any `SAFE_COMPATIBLE` adjudication.
