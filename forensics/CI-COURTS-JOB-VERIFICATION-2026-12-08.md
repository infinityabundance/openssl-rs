# CI receipt — `every active stratum's courts, and the re-derived guard`

Verification-only, 2026-12-08. Candidate: `staging`, HEAD `0e22bd432`, tree clean
before and after. No source/workflow/test/evidence plane changed; this receipt is
the only added file. No Rust build, no court container, no commit.

## 1. Job definition and step matrix

`.github/workflows/ci.yml:440-584`: job `courts`, name above, `ubuntu-latest`,
`if:` main/PR/dispatch, `timeout-minutes: 120`. `qualification.yml:353` repeats it
(`qualification: courts`, same commands).

| # | ci.yml | command | prerequisite | class |
|---|---|---|---|---|
| 1 | 449 | `actions/checkout@v4`, `fetch-depth: 0` | runner, network, history | NOT_RUN (runner action) |
| 2 | 460 | `mkdir -p court` | none | RUN (no-op; `court/` exists) |
| 3 | 463 | `docker/openssl-rs-court.sh build` | docker daemon+socket, network, ~GB image | NOT_RUN (socket EACCES) |
| 4 | 466 | `... up` | image #3 | NOT_RUN (same) |
| 5 | 469 | `... verify` | running container | NOT_RUN (same) |
| 6 | 474 | `... exec python3 forensics/tools/authority_acquire.py --all` | container; **network** to `github.com/openssl/openssl/releases/...` (`authority_acquire.py:86,182`) | NOT_RUN (container) |
| 7 | 477 | `... exec python3 forensics/tools/authority_build.py --all` | container, C toolchain, acquired sources | NOT_RUN (container) |
| 8 | 488-495 | `... exec env GITHUB_ACTIONS=true python3 forensics/tools/run_courts.py` | container, **Rust build** (`build_phase2.sh`), authority | NOT_RUN (container+build) |
| 9 | 503-513 | `... exec python3 forensics/tools/gen_prerequisite_atlas.py` + `git diff --exit-code` (4 atlases) | authority **build** tree, crate archive from #8, clang/binutils | NOT_RUN (container+build) |
| 10 | 525-535 | `... exec python3 forensics/tools/probe_hygiene.py` + `git diff` `probe-hygiene.json` | clang, links probes against #7/#8 libraries | NOT_RUN (container+build) |
| 11 | 537-560 | resolve baseline ref (`git fetch`, `merge-base`/`event.before`) | `fetch-depth: 0`; network | RUN, local analog (refs present, no fetch): `merge-base HEAD origin/main`=`843c91c09`; also `HEAD~1`=`d61f3b959` |
| 12 | 567-573 | `git show <ref>:forensics/regression-baseline.json > court/trusted-baseline.json` | #11 | RUN → `/tmp/rg-courts/*.json`, 64,222 B each |
| 13 | 577-581 | `... exec python3 forensics/tools/regression_guard.py --baseline-file /work/court/trusted-baseline.json` | #12; reads only committed evidence (`observe()`, `regression_guard.py:151-243`) | **RUN on committed evidence** |
| 14 | 583 | `... down` | container #4 | NOT_RUN (nothing started) |

**Without a Rust build / without the court container: no.** Steps 6-10 are
`docker exec`; #3-#5/#14 need the daemon; #8 is the Rust build and #9/#10 eat its
products. Only #13 is answerable outside them, and it was run.

Runtime/size: ≤120 min; dominant #7 (authority C build, minutes, hundreds of MB)
and #8 (crate build + ~94 courts + probes, multiple GB). Not measured — not run.

## 2. Runs, caps, exit codes

`free -g` before each: `available=43` GiB. Cap per §24.4 `min(4, 43-8)=4 GiB`
(floor 2 satisfied). Each run: `systemd-run --user --scope --collect
-p MemoryAccounting=yes -p MemoryMax=4G -p MemorySwapMax=0`; one at a time; no
OOM event.

| run | command | cap | exit | peak |
|---|---|---:|---:|---|
| A | guard `--baseline-file` @ `origin/main` | 4 GiB | **1** | not measured |
| B | guard `--baseline-file` @ `HEAD~1` (push-path analog) | 4 GiB | **1** | 46.6 MiB RSS |
| C | adjacent static job form: `--baseline-ref 843c91c09 --require-current --allow-missing-baseline` (`ci.yml:435-438`) | 4 GiB | **1** | not measured |

A and B print the **same 27 regressions**: `open_obligations[phase20] 0→2`,
`[phase24] 0→1`; `court[DOWNSTREAM-1000-SEAL]`, `[RT-RECEIPT-CLOSURE]`,
`[RT-SUBSTITUTION-WITNESS]` pass→fail; `phase[6..25] complete→in-progress` (19);
`prerequisites[blocking_dependencies] 0→1`; `prerequisites[findings] 846 ...
the gate does not pass`. C adds `the proposed baseline is stale: 34
disagreement(s)` (`RT-CIPHER` 7291→7308). These match
`docs/HANDOFF-2026-12-03-SESSION-3.md:100-101`.

## 3. Cause — pre-existing, not this session

`forensics/regression-baseline.json` last regenerated at `0a86e1252` (2026-10-14);
its observed planes last moved at `d72c60d9c` (2026-12-02, courts), `c8e772948`
(2026-12-03, ledgers + prerequisite gate), `cd684d759` (2026-12-06, phase state).
`git log --since=2026-12-07 -- <those planes>` = **0 commits**, and
`git diff 93d42fc5e^..HEAD -- <those planes>` is empty: the session's eight
re-emission commits touched A-records, pins, tests, receipts only. **No failure
above is attributable to the re-emissions.** A≡B despite different authority refs,
which is a baseline-level defect.

**Minimal repair: none at this level; `--update` is forbidden as a repair.** It is
the self-certifying loop `regression_guard.py:10-25` exists to prevent and would
lower the baseline over 3 failing courts and 846 prerequisite findings. Repair
(or re-derive and explain) those in the court venue, then one refresh bound to
that candidate with an independent read of the diff — a seal-level step.

## 4. CI implication and strict mode

The `courts` job stays red at `ci.yml:577`. Re-derivation (#8) cannot move 21 of
27 lines (phase states, ledgers, prerequisite gate are not `run_courts.py`
outputs); the 3 verdicts move only if the court defects are fixed. `static`'s
`--require-current` is red for the same root (run C).

Strict mode: `docs/RELEASE_GATES.md:264-270` requires release qualification to run
`docs_consistency.py --require-inputs`; `forensics/tools/release_gate.py:797`
(`check_docs`) omits it, as do `ci.yml:394` and `qualification.yml:310`. The
`courts` job runs no docs step, so the mismatch is not inside this job. Not
changed, and not one line: `release_gate.py:1903-1904`'s self-test positive
control calls `check_docs(ROOT)` with the default command and demands zero
refusals, while `qualification.yml:208-216` stands the authority tree down before
`qualification.yml:319` runs `--self-test`; a default strict flag would fail it on
the intentional `generated-obj-table` `UNAVAILABLE`. Correct wiring is an
admission-only parameter needing its own verification — reported, not applied.

## 5. NOT_RUN

Steps 1 and 3-10, 14: blocker is the docker socket (`/var/run/docker.sock`
`root:docker 0660`; this user cannot connect) plus the host-build prohibition.
Steps 9-10's `git diff` assertions were not evaluated, so atlas/probe staleness is
`NOT_RUN`, never pass. Exact CI commands are quoted in §1 at the cited lines.
