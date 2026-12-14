# Constant-time gate certification — 2026-12-12, run `48987077321`

**Status: the mandatory matrix was executed and reported `PASS_WITH_SKIP` at an
exact identity, with one instrument-limited SKIP. This is a certified outcome for
the listed entry points only — not a whole-library constant-time proof, and not a
measurement of the fused P-256 arm under this instrument.**

This record is separate from the closure evidence
(`docs/CLOSURE-OPENSSH-RUN-48983022084.md`). Compatibility, safety and
cryptographic/timing evidence are distinct axes and are not merged here.

## Run identity

The digests below are transcribed from the run's `report.json`
(`court/tmp/ct-release-gate/runs/119f8d49a9b0e605/report.json`, uploaded in
artifact `16622123459`), not from a prior candidate.

| field | value |
|---|---|
| run | `48987077321` (workflow `ct-release-gate`, `workflow_dispatch`) |
| dispatched source | `staging` @ `c3ae24c50` (`c3ae24c506cd07cfcdb8a96975ca71996ff09862`) |
| conclusion / gate exit | **success** / `0` |
| gate verdict | **`PASS_WITH_SKIP`** |
| gate identity | `119f8d49a9b0e605` |
| artifact | `16622123459` (`ct-release-gate-c3ae24c5…`) |
| subject `libcrypto.so.3` | `3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc` |
| subject `libssl.so.3` | `f52a352879ae515452c528f7c7e87bdc1b62a2ed1f4db99f97e2efab0ec83a9a` |
| canary `.so` | `ab7e7fb5b1e5d846dde427b8cf1a146f4e282c6e9df074a12cff07a754c72997` |
| `required_entries` | 17 (16 ran and `PASS`ed; 1 `SKIP`ped) |

The committed witness table at `c3ae24c50` was written for this frozen-source
build (`run 48985688257`, DSO `3ebd9303…`); this run is the re-execution of that
table in CI, and the subject digest matches.

## Matrix — observed rows and counts

Columns are the gate's own fields: `errors`, `ctx` (`contexts`), `carrier`,
`recomb`, `unclass` (`len(unclassified_contexts)`), `decap`, `residue`
(`sum(classified.values())`). Transcript:

| entry point | kind | errors | ctx | carrier | recomb | unclass | decap | residue | verdict |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `bn-modexp` | entry | 0 | 0 | 0 | 0 | 0 | 0 | 0 | **PASS** |
| `rsa-crt` | entry | 4 | 4 | 0 | 0 | 0 | 0 | 4 | **PASS** |
| `rsa-crt-exp` | entry | 4 | 4 | 0 | 0 | 0 | 0 | 4 | **PASS** |
| `rsa-crt-primes` | entry | 4 | 4 | 0 | 0 | 0 | 0 | 4 | **PASS** |
| `rsa-crt-dec` | entry | 1 | 1 | 0 | 0 | 0 | 0 | 1 | **PASS** |
| `rsa-crt-blind` | entry | 4 | 4 | 0 | 0 | 0 | 0 | 4 | **PASS** |
| `rsa-crt-dec-blind` | entry | 1 | 1 | 0 | 0 | 0 | 0 | 1 | **PASS** |
| `rsa-noncrt` | entry | 3 | 3 | 0 | 0 | 0 | 0 | 3 | **PASS** |
| `rsa-noncrt-blind` | entry | 3 | 3 | 0 | 0 | 0 | 0 | 3 | **PASS** |
| `ecdsa-sign` | entry | 9 | 6 | 0 | 0 | 0 | 0 | 6 | **PASS** |
| `p256-fused-mul` | entry | 0 | 0 | 0 | 0 | 0 | 0 | 0 | **SKIP** |
| `p256-fused-mul-generic` | entry | 9 | 6 | 0 | 0 | 0 | 0 | 6 | **PASS** |
| `aes-gcm` | entry | 0 | 0 | 0 | 0 | 0 | 0 | 0 | **PASS** |
| `aes-gcm-portable` | entry | 0 | 0 | 0 | 0 | 0 | 0 | 0 | **PASS** |
| `mlkem-decap-512` | entry | 1271 | 3 | 0 | 0 | 0 | 0 | 3 | **PASS** |
| `mlkem-decap-768` | entry | 2895 | 3 | 0 | 0 | 0 | 0 | 3 | **PASS** |
| `mlkem-decap-1024` | entry | 4990 | 3 | 0 | 0 | 0 | 0 | 3 | **PASS** |
| `control-bn-cmpcmp` | control | 0 | 0 | 0 | 0 | 0 | 0 | 0 | **PASS** |
| `control-bn-cmpnaive` | control | 4096 | 1 | 0 | 0 | 0 | 0 | 1 | **FIRED** |
| `control-length-taint` | control | 5 | 5 | 0 | 0 | 0 | 0 | 5 | **PASS** |
| `control-recomb` | control | 1 | 1 | 0 | 0 | 0 | 0 | 1 | **SILENT** |
| `control-canary-B` | control | 1273 | 5 | 2 | 0 | 0 | 2 | 3 | **FIRED** |

Every entry row has `unclass = 0` and `carrier = 0`. The known-bad controls fire
(`control-bn-cmpnaive`, `control-canary-B`); the negative control is silent
(`control-bn-cmpcmp`); the recombination control is silent, which is the expected
result for a context that does not reach `BN_sub`/`BN_mul` — it is not treated as
a detector miss.

The gate's own closing line:

> `ct-release-gate: PASS WITH SKIP -- required matrix attempted; no
> carrier/recombination context in the rows that ran; SKIPPED (NOT measured, NOT
> a CT pass): p256-fused-mul (instrument_cpu_lacks_bmi2_adx)`

## The SKIP is not a pass

`p256-fused-mul` did not run. Its recorded `skip_reason` is
`instrument_cpu_lacks_bmi2_adx`: the measurement host could not enable the fused
CIOS path this row exercises. Its all-zero row is therefore **not** a clean
measurement; it means no data was collected. `p256-fused-mul-generic` (fused CIOS
forced off) **did** run and **PASS**ed at 6 contexts, but it exercises the generic
kernel, not the fused one.

**Policy (2026-12-12): the fused arm is public-only.** The fused CIOS kernel is
selected only for public operands (ECDSA verification); signing, keygen and ECDH
are Secret and take the generic schedule. No secret operand reaches the fused
arm, so **no constant-time requirement attaches to `p256-fused-mul` while this
policy holds**, and no CT pass is claimed for it. This run predates the
re-pointing: its `ecdsa-fused` driver still drove signing, and its reason string
named only the instrument. The updated row drives ECDSA verification and its SKIP
reason is `public_operands_only+instrument_cpu_lacks_bmi2_adx`, recording both
the policy and the instrument limit. If the fused arm is ever extended to secret
operands, a native CT gate entry becomes mandatory first — a newer instrument
whose guest CPUID exposes BMI2/ADX, or a binary branch/address audit plus dudect
on real hardware. The mandatory `p256-fused-mul-generic` row (secret signing,
generic arm) is unaffected and cannot be skipped.

## Scope — exactly what is certified

- **One runner.** GitHub-hosted `ubuntu-26.04` (runner image
  `ubuntu26/20261129.15`), host tuple `x86_64-unknown-linux-gnu`.
- **One profile.** A single `release` build of the distribution pair
  (`Finished release profile [optimized]`), measured with the gate's
  valgrind-based secret-dependence instrument.
- **These entry points only**, at the digests in §1: `bn-modexp`, the eight RSA
  CRT/non-CRT rows, `ecdsa-sign`, `p256-fused-mul-generic`, `aes-gcm`,
  `aes-gcm-portable`, and `mlkem-decap-512/768/1024`, plus the five controls.
- **Not a whole-library constant-time proof.** Code outside the matrix is not
  measured. The gate reports accounted residue; it does not certify that residue
  clean.
- **The fused P-256 arm is not measured under this instrument.** No constant-time
  claim is made for `p256-fused-mul` at this identity (or any identity) on the
  strength of this run. The fused arm is public-only by policy (2026-12-12), so
  no constant-time requirement attaches to it while that policy holds; extending
  it to secret operands would require a native CT gate entry first.
- **Not a compatibility, memory-safety, or functional result.** Those are
  separate evidence axes.

## Historical evidence at the earlier digest

The 13-entry `PASS` recorded in `docs/CT-CERTIFICATION-2026-12-11.md` (run
`48738555165`, `staging` @ `5dea0d177`, subject `libcrypto f5f99035…` /
`libssl f52a3528…` / canary `3e9e2868…`) remains historical evidence **for that
identity only**. It does not transfer to `libcrypto 3ebd9303…`; this run is the
certification at the later digest.

## Relationship to the session TODO

- `docs/SESSION-TODO-2026-12-12.md` **G5** — checked against this run
  (`PASS_WITH_SKIP`, 17 required entries, 16 `PASS`, 1 instrument-limited
  `SKIP`; the SKIP is not counted as a pass).
- `docs/SESSION-TODO-2026-12-12.md` **G10** — checked against this run:
  `aes-gcm-portable` `PASS` (exit 0) with AES-NI/VAES cleared, and `aes-gcm`
  `PASS`. The gate at this source refuses to record a portable CT result unless
  the driver proves the cleared arm from both load bases, so the PASS is the
  proven-portable outcome; the dedicated negative-control tests are in-tree from
  `2f181aa1a`, though this run does not execute the gate's unit tests.
