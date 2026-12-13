# Release 0.0.67 — prepared, not yet cut

## What this release would carry

Measured on `staging` at the time of writing (source tree after `ad304b713`):

- **Fused CIOS P-256 field multiply** (`mulx`/`adcx`), used **only** for public
  operands. Secret operations (signing, keygen, ECDH) stay on the generic arm.
  Publicness is established at the ECDSA verify boundary
  (`try_verify_double_scalar_mul`), not from the call shape.
- **RSA-2048 verify** bit-granular Montgomery path.
- **AES-256-GCM** scheduling/VAES improvements.
- **Constant-time matrix** with AES-GCM default and forced-portable rows, and a
  named justified SKIP for the fused P-256 row.
- **Population-wide consumer-closure instrument** with the accounting invariant
  and `read_set_reconciled` as a sixth graduation condition.
- **Corrected graduation record**: no consumer is `SAFE_COMPATIBLE`; the earlier
  milestone is refuted and every document points at the refutation.

## Measured performance (same-host A/B vs v0.0.66)

Run `49052904935`, `avx512-vaes`, six samples per subject:

| operation | candidate/release |
|---|---:|
| ECDSA P-256 verify | **1.978** |
| RSA-2048 verify | **1.623** |
| AES-256-GCM | **1.329** |
| ECDSA P-256 sign | 1.001 |
| RSA-2048 sign | 1.000 |
| SHA-256 | 0.996 |

Signing returned to parity when the fused arm was restricted to public operands.
That is the intended trade-off. These are ratios against the release, not parity
with OpenSSL/BoringSSL/AWS-LC, and not a same-binary attribution to one kernel.
They were measured on the previous release profile, not on the canonical
`debug = 2` stripped binary, and must not be transferred to it (see
**Outstanding evidence** below).

## What 0.0.67 must not claim

- **Not** `SAFE_COMPATIBLE` for OpenSSH or curl: both closures are `ACCEPTED`,
  with **10 failing** population-wide rows (10 / 2,510) as the **last confirmed
  measured** value, and `read_set_reconciled` still false. Six further rows have
  fixes in staging that have **not yet been measured** in a completed closure
  run (re-runs 49173241014 / 49173246272 were dispatched on
  `ci/proof-1312a`); no lower count is claimed until those complete.
- **Not** whole-library memory safety, reachability completeness
  (`completeness_proven: false`), or constant-time for the fused P-256 arm
  (named SKIP; the arm is public-operands-only).
- **Not** performance parity with the established libraries.

## Evidence identity — canonical build and the obligation before cutting

**Decision (reviewed 2026-12-13).** The release is no longer equated with a
separately compiled `debug = 0` binary. `forensics/tools/build_phase2.sh` now
always builds at `debug = 2`, splits the DWARF with
`evidence/frc4/split_strip.py`, and **ships the stripped DSO**. The unstripped
same-link file and `.debug` sidecar are retained under
`artifacts/phase2/split/`, and each split report records the shipped digest,
the sidecar digest, the build-id and an executable-section set digest.

CT and consumer closures must therefore both name the **shipped stripped** DSO
of one build. This is the same-build view `build_equivalence.py` now proves
equivalent.

### New identity (current `staging` HEAD `bf113e671`, source digest `76fb5e03…`)

These are a **local** build through a `header-only` authority in `bwrap`, not
the pinned court (see §Infrastructure below).

| artefact | SHA-256 | build-id |
|---|---|---|
| libcrypto shipped (stripped) | `5424bfd717686b32277347bfcf041bfbe8ff02a731fdfbd1794f515a2c221fbb` | `54bca4c6…` |
| libcrypto unstripped | `c7cee99b0e53f1f6d2fc6d5d1b71405f6f21c7ecd2781b84dd97191b34e84e6b` | `54bca4c6…` |
| libcrypto `.debug` sidecar | `5aecdfe5dcf9c6bfa6daa8107a9362668bae17235f3c2e42a2507d09274fc83c` | `54bca4c6…` |
| libssl shipped (stripped) | `9b52169a0e0c0c3044210061c855b047cfa529422c7fe8aa540616d6c57e15a0` | `c4ee513a…` |
| libssl unstripped | `26c353543f46a1185bfb48fe9b7786fff8ea0584842a556ac1f0607a749110e8` | `c4ee513a…` |
| libssl `.debug` sidecar | `3fb6dc7b3abc47c48f64b82df271676616804f555fe05587caa5b690b1c438bc` | `c4ee513a…` |

`build_equivalence.py` returns **EQUIVALENT** for both same-build pairs
(libcrypto: `.init`, `.plt`, `.plt.got`, `.text`, `.fini`; libssl: `.init`,
`.plt`, `.text`, `.fini`), with **0 differing bytes** in every section and an
emitted witness. Full record: `docs/RELEASE-BINARY-EQUIVALENCE-2026-12-13.md`
§§10–13.

### What is now historical

The `0.0.66` pair — release `ecc96ff1…` and debug-split `1a9ced35…` — was
refused by the equivalence tool (`.text` differed in 5,178,231 bytes). That
result remains valid **at those digests only**; it is not evidence about, and
must not be combined with, the new identity.

### Remaining obligations before cutting

1. **Court re-run.** Build and split in the pinned court with a built authority
   at the frozen commit; the digests above are local (`header-only` authority).
2. **Freeze.** Commit the new build tooling, then regenerate the freeze,
   claims and evidence graph so the witness's source identity covers it.
3. **One subject.** Regenerate CT and the consumer closures against the shipped
   stripped DSO at that frozen identity; do not mix profiles.
4. Keep `claim_consistency --check`, `docs_consistency` and the release gate as
   in the cut checklist below.

### Outstanding evidence (not yet satisfied)

1. **`debug = 2` code-generation cost.** The canonical release binary is built at
   `debug = 2` and shipped stripped, but the performance ratios above were
   measured on the previous release profile and must not be transferred to it.
   The equivalence record shows 5,178,231 of the release profile's 5,360,910
   `.text` bytes differ from the `debug = 2` build, so the canonical binary is a
   **different program**. A same-run A/B of the canonical stripped `debug = 2`
   binary against the previous release profile is required to quantify the
   cost; no such same-run measurement exists yet.
2. **CT witnesses at the canonical digest.** Constant-time witnesses must be
   recorded against the canonical libcrypto digest. They may not be carried over
   from an earlier build.
3. **One canonical artifact.** Closure, CT and compatibility must be measured
   against one canonical artifact. A result obtained on a different subject does
   not carry over.

### Cost (indicative, not a performance claim)

Clean builds: `debug = 0` 21.94 s / 45,575,936 B archive; `debug = 2` 26.09 s /
167,194,248 B archive. The shipped stripped DSO is 12,553,120 B (smaller than a
17,392,824 B `debug = 0` link from the same source); the cost is the retained
DWARF (71,769,952 B unstripped + 62,245,568 B sidecar per library). A 4 KiB
SHA-256 microbench measured ratio 1.002 between the two DSOs, consistent with a
layout-only difference.

### Infrastructure

Built outside the pinned court (`bwrap`, header-only authority, pinned Rust
1.98.1, `systemd-run` caps 8G/4G). `build_phase2.sh` finished the artefacts and
install tree, then exited 1 at the Phase-2 courts because the header-only
authority has no `lib/libcrypto`. The court build is therefore still required
before release.

## Cut checklist

- [ ] bump `Cargo.toml`/`Cargo.lock` to `0.0.67`
- [ ] court build + split at the frozen commit (`build_phase2.sh`)
- [ ] refreeze (`etp6` → `t9` → `t12` → A13), `pin_resolvability --strict`
- [ ] `release-evidence.yml` at the release commit
- [ ] CT gate at the **shipped stripped** DSO digest; witnesses for that digest
- [ ] closure at the same shipped stripped identity (one subject, not two)
- [ ] `claim_consistency --check` (a single admissible receipt per claim)
- [ ] `docs_consistency` 0 FAIL, instrument controls 0 new
- [ ] publish (a separate, irreversible step; not performed here)
