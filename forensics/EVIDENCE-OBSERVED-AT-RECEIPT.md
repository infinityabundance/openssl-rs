# Evidence-migration receipt — per-generator `observed_at` in `freeze_all.py`

**Status:** tooling change only. No record was generated, rewritten, re-emitted or
deleted. No commit, `cargo`, `rustc` or court command was run (a read-only
`docker ps` was attempted and failed with permission denied; no container was
used). The write pass was **not** attempted (task forbids writes and the tree
carries this change).

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` (branch `staging`) |
| HEAD | `d6d9f92fb6cbaf2bdf12392bbf05dcd6634f3def` (`d6d9f92fb`) |
| precursor | `2cd613fa61722a3fa4cacdcf92757cb2b618124c` — added `Generator.observed_at`; no generator activated it |
| working tree after the change | `git status --porcelain` → the three changed files plus this receipt; no `forensics/freeze-rebases/` record was written |
| memory admission | `free -g` → `available` = 54 GiB; every Python command bounded by a timeout |

### Correction to the brief (not material; recorded, not silently accepted)

The brief calls the precursor a "`--observed-at` override". There is **no CLI
flag** by that name. `freeze_all.py` has always taken only `--commit`,
`--dry-run` and `--allow-rebase`; the override is the dataclass field
`Generator.observed_at`. Everything else the brief described was confirmed
exactly: no generator set it, and the pre-flight reported the stated counts.

## What changed

Files (the whole working-tree diff):

- `forensics/tools/freeze_all.py`
  - each of the ten generators with a discovered pin now declares that pin as
    `observed_at` in the `GENERATORS` registry (explicit, not inferred from the
    run commit);
  - `_render(argv, identity)` takes a resolved identity; the run-wide `--commit`
    is no longer substituted;
  - `_effective_identity(generator, pinned)` resolves `observed_at` first, then
    the discovered pin, else `(None, "withheld")`;
  - `_pin_rows()` classifies a generator with no declared identity as
    `WITHHELD` (was `NO-PIN` and silently rendered at the run commit);
  - `_print_plan` / `_run` render at the per-generator identity and skip
    withheld generators with an explicit `WITHHOLD` line;
  - a write pass prints the withheld set at the end.
- `forensics/tools/tests/test_freeze_all.py` — `_pin_rows` status test updated
  to the new semantics (`WITHHELD`, declared-vs-pin `MISMATCH`); refusal-before-
  write regression now uses a declared-vs-pin disagreement.
- `forensics/tools/tests/test_freeze_observed_at.py` — extended and updated:
  identity precedence, no-pin ⇒ withheld, no run-commit fallback, withheld not a
  refusal, two simultaneous mismatches, real-registry consistency/counts,
  dry-run renders the pin and withholds the no-pin generator.

No new dependencies. The behaviour for the two `DECISION` generators (`A9`/D-6,
`FRC`/D-1) is unchanged: they remain `SKIP-DECISION` and are never run.

## Pre-flight before → after

Command (read-only; exits 0; writes nothing):

```
python3 forensics/tools/freeze_all.py --dry-run --commit HEAD
```

### Before (HEAD `d6d9f92fb`, unmodified driver)

- `MISMATCH`: **10** — A15, A17, B2, A19, A20, B4, B8, A13, A16, A11
- `NO-PIN`: **7** — UNSAFE, TRACE, A5, A22, A26, CBOM, RENDER
- `SKIP-DECISION`: **2** — A9 (D-6), FRC (D-1)
- `match`: **0**
- every row printed `effective=d6d9f92fb (run-commit)`, i.e. every generator was
  rendered at the run commit (or, for the seven, would have been).

### After (same HEAD, changed driver)

- `match`: **10** — A15, A17, B2, A19, A20, B4, B8, A13, A16, A11
- `WITHHELD`: **7** — UNSAFE, TRACE, A5, A22, A26, CBOM, RENDER
- `SKIP-DECISION`: **2** — A9 (D-6), FRC (D-1)
- `MISMATCH`: **0**
- no row is rendered at the run commit; `effective` is the generator's own
  declared/pinned identity, or `<none> (withheld)`.

### Generators that now activate `observed_at`

`A15`, `A17`, `B2`, `A19`, `A20`, `B4`, `B8`, `A13`, `A16`, `A11`.

The pinned identity appears **in the rendered invocation** for the four commands
that carry a `{commit}` token:

| generator | rendered identity |
|---|---|
| A15 | `--source-commit b099cd599b6728a7b7686a76b515ff0b67a7acc1` |
| A13 | `--source-commit 6b33f1caa` |
| A16 | `--source-commit e946294ff0950d704852d06e79abd2d2bf30d60a --freeze-population e946294ff…` |
| A11 | `--source-commit ceef3c6f33e2aee8b0fb8468b1c8599d95ea6fde --freeze-population ceef3c6…` |

`A17`, `B2`, `A19`, `A20`, `B4`, `B8` have **no `{commit}` token** in their
existing `write`/`verify` argv: their producers are already hardcoded at the pin
(`BASE_COMMIT`), so the identity is asserted by the pre-flight row, not by an
argument the driver can add. The pre-flight verifies their declared
`observed_at` against the producer constant, so drift is caught.

## Withheld decision (recorded, not silent)

The seven generators with no declared identity are withheld from a write pass:

```
freeze_all: WITHHOLD <id>: no pinned identity; the run commit is not
substituted (recorded decision)
```

They are also shown as `WITHHELD` in the plan and in the pre-flight table. The
run-wide `--commit` is never substituted for them.

## Tests run (actual counts)

| module | result |
|---|---|
| `forensics.tools.tests.test_freeze_observed_at` | **13 ran, 13 passed, 0 failed** |
| `forensics.tools.tests.test_freeze_all` | **10 ran, 10 passed, 0 failed** |

Exact commands:

```
python3 -m unittest forensics.tools.tests.test_freeze_observed_at -v
python3 -m unittest forensics.tools.tests.test_freeze_all -v
```

`test_freeze_order` was **NOT_RUN**: it measures the derivation graph over ~22 MB
of generator output and is unrelated to identity rendering. It is not evidence
for this change, and its status is not claimed.

## Residual blockers (none introduced by this change)

1. **Rendering at the pin is not reading at the pin.** The producers hash the
   *working tree*; passing `--source-commit <pin>` does not make them read the
   tree at that commit. A write pass would still bind working-tree bytes under
   the pinned identity for the affected producers (the `producer-pinned-base`
   class in `forensics/EVIDENCE-INCONSISTENCY.md`). This change removes the
   driver's silent run-commit substitution; it does not make the producers
   historical. No write pass was attempted.
2. **Withholding is a behavioural change.** A full write pass would now skip
   UNSAFE, TRACE, A5, A22, A26, CBOM and RENDER until each either declares an
   identity or is explicitly accepted as identity-free. This is the requested
   "no pinned identity ⇒ withheld" rule; its downstream ordering consequences
   are **NOT_RUN**, not passed.
3. **A22 documentation/code divergence (pre-existing).** `docs/RE-FREEZE-PLAN.md`
   records an A22 pin of `97bde65`; the current
   `forensics/tools/adversarial_qualification.py` derives the identity from HEAD
   and refuses a fixed commit, so `_discover_pin` correctly returns none and A22
   is withheld. Not caused by this change; recorded as an open discrepancy.
4. **No global override exists.** Precedence is: explicit `observed_at` >
   discovered pin > withheld. The run-wide `--commit` does not override any
   generator's identity. An explicit `observed_at` that disagrees with the pin
   still refuses (exit 1) before the first write.

## Acceptance mapping

| criterion | evidence |
|---|---|
| per-generator value derived from the pinned identity | registry declares the ten pins; `RealRegistry.test_every_pinned_generator_declares_its_own_identity` |
| appears in the rendered invocation | A15/A13/A16/A11 argv above; `test_declared_observed_at_wins_over_the_pin`, `DryRun` |
| no-pin ⇒ explicitly withheld, recorded | `WITHHELD` rows + `WITHHOLD` line; `test_preflight_counts_and_withheld_set`, `test_no_pin_is_withheld_not_the_run_commit` |
| no silent HEAD fallback | `_render` has no commit parameter; `test_no_pin_is_withheld_not_the_run_commit`; after-preflight has 0 run-commit rows |
| focused tests with counts | 13/13 and 10/10 above |
| before/after numbers recorded | this file |
| diff bounded | `git status --porcelain` → the three files named above only |
