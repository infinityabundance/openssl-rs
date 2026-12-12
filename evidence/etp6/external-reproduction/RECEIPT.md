# External-reproduction package (ETP-6) — candidate `71c477487`

This directory records a built ETP-6 external-reproduction package. It is an
**input-reproduction package**, not a claim of independent reproduction.

**The archive itself is not stored in git.** It is 75 MB and stale by
construction (it bundles committed HEAD, which carries the standing refusals).
The identity table below fixes its digest so an external reproducer can
regenerate it from the recorded command and compare byte-for-byte; a stored
copy would only bloat clones without adding evidence.

## Identity

| field | value |
|---|---|
| archive | `openssl-rs-etp6-71c477487.tar.gz` |
| archive SHA-256 | `c0558d43717e38fc91d7297380eae5012a0b38babbd4682d4774eb0706b43edd` |
| candidate commit | `71c477487ec01484bcb15ed77fa62e36f87a8229` (`staging`) |
| candidate tree | `9a41ca12aa57ac454e4f9f682d5f3f7160b76e95` |
| inputs | 2190 |
| frozen source | `9372bb28b2fbe2f71cf2aa2ab501414d45e87d42` |
| object store | 91 objects, 9,244,201 bytes, `c7692ad598853e79bdd9a0a622766680c3a5fbf2cfd29e4938b969b0e286514e` |
| worktree tracked-dirty at build | 7 paths |

## How it was produced

```bash
python3 forensics/tools/etp6_package.py \
  --out <dir> --commit 71c477487ec01484bcb15ed77fa62e36f87a8229
```

The archive contains `MANIFEST.json` (every input by path and SHA-256), the
pinned toolchain (`TOOLCHAIN.json`, `rust-toolchain.toml`), the exact build and
verification commands (`verification_steps`), a `freeze-git/` object store at
the frozen source, and `verify.sh`.

## Verification transcript

`bash verify.sh` (and `verify.sh --only digests|claims|instruments|docs`) was
run at build time:

```
RESULT: FAIL (1/5 required steps PASS)
  not PASS: digests     -> 1 cited digest unresolved
  not PASS: claims      -> etp_claims.py validate exited 1
  not PASS: instruments -> register refused (6 failure(s))
  not PASS: docs        -> docs_consistency.py exited 1
```

This is expected and faithful: the package bundles the **committed** blobs at
`71c477487`, which themselves carry the standing refusals. In particular the
committed `evidence/etp/claims.json` records `879f91aa…` for the E-identity
`CAMPAIGN-STATUS.json` while the committed file hashes to `a730196a…`
(`RG_CLAIMS_INVALID`); the instrument register records a court compiler the
host does not provide (`RG_INSTRUMENT`); and the package selection predates
`evidence/etp-t15/` reconciliation records.

## What this establishes and what it does not

- **Establishes**: an external reproducer can obtain the exact sources,
  toolchain pin, build command, expected digests and a verification script for
  candidate `71c477487`, and can reproduce the same refusal at that identity.
- **Does not establish**: independent reproduction, a passing gate, or any
  safety/compatibility/cryptographic result.

## Not wired into `release_gate.py`

The checker has no default package path and a failing package would add
`RG_PACKAGE` refusals, so this archive is deliberately **not** wired in.
`RG_PACKAGE_MISSING` remains until a committed refreeze produces a package whose
`verify.sh` passes (which requires a new candidate `S'`, forbidden in this
no-commit task).
