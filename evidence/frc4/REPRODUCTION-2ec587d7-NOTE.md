# Reproduction note for candidate `2ec587d7` — two attempts, and what differed

The candidate's reproduction slot was filled by a second identical build from a
**separate source tree** (a `git clone --local` of `d6b0c395`), a separate target
tree and a separate output tree. Two attempts were needed; both are recorded here
because the first one disagreed, and the disagreement is about the *input
manifest*, not the artifact.

## Attempt 1 — fresh clone only (`u1d6b0b`): artifacts identical, manifest DIFFER

The second build was run from a fresh clone with no further materialisation.

| identity check | result |
|---|---|
| candidate / archive / rlib / unstripped / DWARF / stripped digests | identical |
| build-id `9ec9249d…` | identical |
| executable-section hashes | identical |
| source commit `d6b0c395`, tree `f6cf959b` | identical |
| split verdict `VERIFIED` | identical |
| **manifest_root** | **differed** |
| **input_families** | **differed (source family 911 vs 923)** |

Tool verdict: `DIFFER`, **10 checks, 2 mismatches**, and the build exited 1 (so no
`FRC_BUILD_OK`). All five artifact digests, the build-id and every executable
section were byte-identical: the 12 missing inputs do **not** affect the build
output.

Cause: 12 files under `forensics/authorities/src/openssl-3.6.4/test/` are
gitignored (`.gitignore:20 /forensics/authorities/src/`) but are declared
source-family inputs:

```
forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evpkdf_argon2.txt
forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_1024_decap.txt
forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_1024_encap.txt
forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_1024_keygen.txt
forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_512_decap.txt
forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_512_encap.txt
forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_512_keygen.txt
forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_768_decap.txt
forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_768_encap.txt
forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_768_keygen.txt
forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_encap_decap.txt
forensics/authorities/src/openssl-3.6.4/test/slh_dsa.inc
```

A fresh clone has 911 declared source inputs; the frozen checkout has 923. The
12 absent entries are authority test/source material, not crate sources.

## Attempt 2 — clone plus the declared inputs (`u1d6b0c`): IDENTICAL

Exactly the 12 declared inputs above were copied into the same separate source
tree (they are declared inputs, so an identical reproduction must see them), the
recorded receipt was restored, and the build was rerun with fresh target and
output trees.

- captured build inputs: 923 source, root `24857a21…`, manifest root `7e9228d2…`
- tool verdict: **`IDENTICAL`, 10 checks, 0 mismatches**
- `FRC_BUILD_OK`, `.frc-build-complete` written
- `REPRODUCTION-2ec587d7.json` is this attempt's record

## What this does and does not establish

- It establishes that the artifact is reproducible from a **separate source
  tree** at a separate host path, given the same declared input set.
- It does **not** establish that a bare `git clone` is a complete source tree for
  this build: it is not (911 of 923 declared inputs). The authority material is
  a declared, gitignored input family member that must be materialised.
- The two source trees share one host; this is not an external-host reproduction
  (`MEASUREMENTS-2ec587d7.json` records that as NOT_RUN).
