# Split pair is now the canonical default — 2026-12-10

The canonical build scripts — `forensics/tools/build_phase2.sh` and
`forensics/tools/frc_canonical_build.sh` — now **emit the split pair by default**.
This receipt records the change, the retained monolithic rollback, the RUNPATH
rationale, the two observed CI runs that verify it, and the exact scope of the
L4/L7 evidence. It claims no `SAFE_COMPATIBLE` graduation and no whole-corpus
result (`AGENTS.md` §7, §8).

Source at documentation time: `staging` @ `fa6577189`. The workflow's own
identity manifest carries the exact per-run source; this receipt cites the run
ids below.

## A. The change

A single `cargo build` compiles exactly one artifact configuration
(`src/lib.rs` gates `ossl_rs_artifact_{crypto,ssl}`), so the split pair is two
sequential crate builds into separate target directories:

| DSO | archive | how it is built |
|---|---|---|
| `libcrypto.so.3` | `target/release/libopenssl_rs.a` | full crate archive (default cfg) |
| `libssl.so.3` | `<obj>/ssl-target/release/libopenssl_rs.a` | `RUSTFLAGS="--cfg ossl_rs_artifact_ssl" CARGO_TARGET_DIR=<obj>/ssl-target cargo build --release` |

`build_phase2.sh` selects the split with `ARTIFACT_CONFIG=split` (the default);
`frc_canonical_build.sh` does the same in its canonical receipt path. Both link
`libssl` from the ssl-gated archive with

```
-Wl,--no-as-needed -L. -lcrypto -Wl,--as-needed
```

which is what creates `DT_NEEDED libcrypto.so.3` (the ssl archive references
libcrypto's variadic ABI; nothing else would force the dependency). The split
libssl's static archive `libssl.a` carries the ssl-gated object graph, so a
static consumer must also link `libcrypto.a` — the recorded divergence from the
monolithic pair.

## B. Monolithic rollback

`OPENSSL_RS_MONOLITHIC=1` restores the previous one-archive recipe exactly: both
DSOs linked from the full crate archive. It is the comparison/rollback escape
hatch, not a supported product configuration. The monolithic rollback is
**byte-identical to before**: the split flip changed only the default selection
and the split link inputs, not the monolithic link.

## C. RUNPATH rationale

`libssl.so.3` imports the versioned internal ABI from `libcrypto`
(`OPENSSL_RS_INTERNAL_1.0`) plus the variadic symbol surface. Without a
`DT_RUNPATH`, the loader resolves `DT_NEEDED libcrypto.so.3` against the system
search path and picks the **host's** libcrypto, which does not export the
candidate's versioned/internal symbols — a load or binding failure, or a
second, foreign libcrypto with its own allocator and provider state.

The split link therefore carries

```
-Wl,--enable-new-dtags -Wl,-rpath,$ORIGIN
```

- `$ORIGIN` is the DSO's own directory in both the build tree and `install/lib`,
  so the sibling `libcrypto.so.3` ships and resolves beside it.
- `--enable-new-dtags` emits `DT_RUNPATH` (not the legacy `DT_RPATH`), so
  `LD_LIBRARY_PATH` can still override it — the ABI-SUBSTITUTION court relies on
  that override.

Because the RUNPATH is part of `libssl.so.3`, the libssl digest **changes** from
the pre-flip value. The tracked `artifacts/split/libssl.so.3` is the pre-flip
`3dbc6e45…` and was **not** regenerated in this batch; the new libssl identity is
the one recorded by the run's artifact, not the tracked bytes.

## D. Verification — two observed runs

### D1. Push run `48460778102` (build + structural/ABI)

`.github/workflows/split-build.yml`, push. This run:

- builds **both** configurations (default split and the monolithic rollback),
- links the split pair with the RUNPATH above,
- runs `split_artifact_check`: **0 duplicate definitions** in the split libssl,
- checks the **pair contract** (required internal exports present),
- checks the **ABI surface/signature**, and
- runs **all 11 phase-2 ABI courts — all pass, including `ABI-LOAD`**.

Result: the split pair is structurally loadable and ABI-consistent, and the
permissive `--allow-multiple-definition` link flag masks no libcrypto body (the
split-artifact check counts 0 duplicates).

### D2. Dispatch run `48461605160` (`l4_l7=true`)

`.github/workflows/split-build.yml`, `workflow_dispatch` with `l4_l7=true`. This
run:

- runs the **7-class runtime witnesses** on the canonical split pair,
- runs **L4 build/link** and **L7 functional** for **curl** and **OpenSSH**
  against the canonical split pair — **success**.

The uploaded artifact retains the pair, its identity manifest, and the
regenerated downstream atlases.

## E. L4/L7 scope

- **Measured at this candidate:** curl and OpenSSH, L4 build/link and L7
  functional, against the canonical split pair.
- **Carried forward, not measured here:** every other family (nginx, HAProxy,
  Redis, …). Their atlas rows are the committed rows carried forward and are
  recorded with `candidate_identity_match=false`; they are not evidence at this
  candidate. This is `SPLIT-FUNCTIONAL-COHORT` = **PARTIAL**.

## F. Non-claims

- **Not whole-corpus.** Two families at one candidate are not the cohort.
- **Not `SAFE_COMPATIBLE`.** A green L4/L7 run is compatibility evidence, not a
  safety or cryptographic result (`AGENTS.md` §7, §8); no family graduates here.
- The split link still carries `--allow-multiple-definition` (the shell/archive
  panic-handler collision); this change does **not** close
  `SPLIT-LINK-NO-MULTIPLE-DEFINITION`. The flag is required by the proven
  recipe, and the 0-duplicate artifact check is what proves it masks no libcrypto
  duplication.
- The tracked `artifacts/split/libssl.so.3` was not regenerated; its digest is
  not the new split libssl identity.
- `SPLIT-PAIR-CONTRACT` remains OPEN: the required libcrypto export is still a
  probe-time (load-time) discovery, not yet a build assertion.

## NOT_RUN (relative to this receipt)

- No local Rust build, `fmt`/`clippy`/test, court, Docker or refreeze by this
  documentation subagent; the receipt records the two external CI runs above.
- L4/L7 for any family other than curl and OpenSSH at this candidate.
- Regeneration of the tracked `artifacts/split/libssl.so.3` and
  `artifacts/split/IDENTITY.json`.
- The full 1000-family corpus and any `SAFE_COMPATIBLE` adjudication.
