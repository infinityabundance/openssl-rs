# Handoff — 2026-12-12 evening (OpenSSH graduated)

## What is closed — do not reopen

**The OpenSSH graduation claim is REFUTED.** Commit `8541600c3` was subject-lined
"milestone: OpenSSH SAFE_COMPATIBLE"; that claim did not survive its own
re-execution. At the frozen source the closure reported **35 failing residual
rows** (run `48986414219`), then **3 in the 200-row embedded sample** (run
`48994945569`), and the **live population-wide** audit at `47dfc98b1` reports
**27 failing of 2,514** (2,447 pass + 40 scoped, invariant holds; run
`49026130670` for OpenSSH, `49026133446` for curl). An earlier **1,898** figure
come from a read-only replay whose scratch root lacked the installed pair, so
the slot/field contracts could not be applied; **that figure is withdrawn**.

Neither OpenSSH nor curl is graduated (`safe_compatible: false`; 27 population-wide
failing rows). Do not cite `8541600c3` as a safety result.

Records: `docs/CLOSURE-OPENSSH-RUN-48986414219.md`,
`docs/CLOSURE-OPENSSH-RUN-48994945569.md`, `docs/CLOSURE-CURL-RUN-48994948946.md`.
The v1 receipt (`docs/CLOSURE-OPENSSH-RUN-48970797497.md`) is refused by verifier
v2 because its records carry no artifact digest.

The historical `734ab3827` measurement (0/246 on the 200-row sample) remains
valid **for that sample and identity only**:

| field | value |
|---|---|
| verdict | `ACCEPTED`, `safe_compatible: true` |
| conditions | all five true, incl. `no_failing_exclusions` (observed 0) |
| failing exclusions | **0 / 246** (was 7) |
| attribution | `405,073 / 405,073`, 0 unattributed |
| read-set | `complete: true`, `missing: []`, `extra: []`, `all_match: true` |
| non-claim | `LIMIT-0003` (residual may-bound), `material_limit: false` |
| libcrypto (stripped) | `f3347268…` |
| libssl (stripped) | `ee88148c…` |
| openssh `ssh` | `952a4a42…` |

Receipt: `docs/CLOSURE-OPENSSH-RUN-48970797497.md`. The 7 → 0 reduction came from
three legitimate resolver rules (`734ab3827`): the out-of-line
`dso_shared::resolve_shared_symbol` publication, the second enumerated
`STOP_HANDLERS` drain, and a kill-aware reaching-definition for the allocator
slot. No site was declared away.

Also closed today (evidence in the named files): DWARF spec-chain attribution
(398,757/398,757 in the prior run), the whole-file read-set witness, the
non-claim/failing-row partition, fused CIOS P-256, benchmark CPU identity, the
published 941-file census, the delegated-contract re-classification (97% in-crate),
and the reentrancy-edge court.

## What is open — with its specific blocker

1. **Promote to `main`.** PR **#134** is open, body updated, `BEHIND` cleared by a
   merge of main into staging. It is **red** on two required checks:
   - `Evidence determinism` — `prerequisite_gate.py` 844
     `unwired_function_in_the_current_stratum` (phases 3–25 are `in-progress`);
     the gate has **no** budget path and is refusing correctly. Closing it means
     either wiring those functions or writing 844 evidenced per-name divergence
     records — not raising a budget.
   - `Active-stratum courts` — `HOSTILE-BOUNDARY-REGISTER` 7 residual
     unsafe-footprint rows (attributable growth, avoidability not established;
     46 → 7 after attribution), and `RT-DOWNSTREAM-CORPUS` /
     `RT-SUBSTITUTION-WITNESS` witnesses still at `0.0.54`.
   Do **not** narrow protection without a recorded development admission
   (`docs/HANDOFF-2026-12-10-EVENING.md` §4). The prior session deliberately left
   this open; the decision is the maintainer's.

2. **Refresh the downstream witness registers.** The new lane
   `.github/workflows/downstream-corpus.yml` runs `run_all.sh` and uploads the
   registers. It **cannot be dispatched yet**: GitHub requires a
   `workflow_dispatch` workflow to exist on the default branch. It becomes
   dispatchable after the first promotion. The driver now stamps the measured
   pair (`6022ae473`) and the courts accept a measured identity (`466be92ed`).

3. **CT gate.** The fused P-256 arm cannot execute under valgrind 3.19 (its
   virtualised CPUID never exposes BMI2/ADX), so `p256-fused-mul` is a named
   `SKIP`; the generic row is mandatory. A real fused-arm CT result needs a
   newer instrument or a non-valgrind method. No CT pass is claimed for it.

4. **Release gate** — **44** refusals, of which 3 are structurally impossible
   solo (independent trust domain, release authority separation). The other 41
   need rebuilds/refreezes at a release candidate, not code.

5. **curl closure.** L4/L7 is re-measured (run 48956792363), but a curl
   *closure* run has still never completed. Dispatch on an isolated ref after
   the corpus lane work; queued dispatches on the same ref cancel each other
   (GitHub keeps only one pending run per concurrency group).

## Process rules that cost time today

- **CI dispatch refs.** Pushing to `staging` cancels a *pending* split-build run
  (one pending per concurrency group). Use an isolated ref (`ci/closure`,
  `ci/corpus`) for heavy dispatch and do not push that ref twice.
- **Valgrind 3.19 hides BMI2/ADX.** Any capability-gated CT row must be a named
  `SKIP`, never a hard failure and never a fabricated PASS.
- **`readelf --debug-dump` must be streamed.** A `debug=2` libcrypto produces
  >4 GiB of text; `subprocess.run(capture_output=True)` OOMs. The scratch-file
  stream (`58a66d890`) is the fix; keep it.
- **New files in the MANIFEST** create one-time `receipt_overshoot` findings;
  regenerate the baseline with `--write-baseline` and restore the `note`
  verbatim.
- **Force-push is blocked** by a repository rule on `staging`; fix a missed file
  with a follow-up commit, never an amend.
- **Ledger updates blow context** if an agent reads the file. Use `jq`
  projections only; see `docs/INCIDENT-CONTEXT-2026-12-12.md`.

## Next brief (verbatim)

> On branch `staging` at `e5809fa6a`, dispatch the downstream-corpus workflow on
> an isolated ref once it exists on `main`, then ingest the uploaded
> `downstream-corpus-<run_id>` registers into `forensics/atlas/downstream-corpus.json`
> and `courts/phase17/downstream/*/result.json`, re-run `RT-DOWNSTREAM-CORPUS`
> and `RT-SUBSTITUTION-WITNESS`, and report whether the measured identity is
> accepted. Do not dispatch two runs on the same ref.
