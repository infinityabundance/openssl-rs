# Performance frontier run `48989897717` — 2026-12-12

**Same-run, same-host A/B microbenchmark of candidate `012886e87` against
release `v0.0.66`.** This is an experimental `perf-frontier` measurement, not a
compatibility, safety or release-qualification result. All absolute numbers
below come from one run on one CPU; they must not be compared with another run
on a different CPU model.

- Recorded: 2026-12-12. Repository branch `staging`, HEAD `012886e87`
  (= the measured candidate). Nothing here is committed by the adjudicator.
- Run: `48989897717`, workflow `perf-frontier (experimental)`, event
  `workflow_dispatch`, created `2026-12-12T15:11:40Z`, completed
  `2026-12-12T15:25:09Z`, conclusion **success**, job `150681793817`.
- Candidate: commit `012886e875ee24411b54fd74b617f6b9503e0dd5`.
- Release column: tag `v0.0.66`.
- A/B order: ABBA per round, 3 rounds, 6 samples per subject; order seed
  `48989897717`; every subject pinned to CPU 0.
- The candidate `libcrypto.so.3` digest is `3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc`.
  This is **not** the curl-closure candidate digest (`3b8c497c…`): the closure
  ran at `a34bc679b`, this benchmark at `012886e87`. Do not mix the two
  identities.

## 1. CPU identity

| field | value |
|---|---|
| model | `INTEL(R) XEON(R) PLATINUM 8573C` |
| vendor | `GenuineIntel` |
| `cpu_class` | **`avx512-vaes`** |
| logical CPUs / `nproc` | 4 / 4 |
| affinity | CPU 0 for every subject |
| flags | `aes=1 pclmulqdq=1 sha_ni=1 avx2=1 bmi2=1 vaes=1 vpclmulqdq=1 avx512f=1 avx512vl=1 avx512bw=1` |

Only one CPU class was measured. The AES-256-GCM ratio is therefore reported for
`avx512-vaes` only; nothing is claimed for another class.

## 2. Median ops/s (same run, medians over each subject's samples)

| operation | candidate `012886e87` | release `v0.0.66` | **cand/rel** | system OpenSSL 3.5.5 | BoringSSL `e03ce002` | AWS-LC `0438d589` |
|---|---:|---:|---:|---:|---:|---:|
| `sha256_8k` | 181,126 | 180,153 | **1.005** (+0.54%) | 202,992 | 210,546 | 206,166 |
| `aes256gcm_8k` | 260,857 | 181,268 | **1.439** (+43.91%) | 757,309 | 792,098 | 722,809 |
| `ecdsa_p256_sign` | 5,633 | 4,876 | **1.155** (+15.51%) | 47,014 | 54,438 | 61,615 |
| `ecdsa_p256_verify` | 2,270 | 1,165 | **1.949** (+94.85%) | 15,220 | 18,865 | 18,495 |
| `rsa2048_sign` | 1,015 | 1,018 | **0.997** (−0.25%) | 3,645 | 1,915 | 3,630 |
| `rsa2048_verify` | 29,607 | 18,088 | **1.637** (+63.68%) | 56,854 | 68,164 | 66,334 |

Sample counts differ by column: candidate and release have 6 samples each (3
ABBA rounds × 2); system OpenSSL, BoringSSL and AWS-LC produced 3 runs each in
this job. The ratios are candidate/release only; the other columns are context,
not part of the A/B.

Against the distro OpenSSL the candidate is still well behind on the asymmetric
operations and on AES: cand/system is ≈ 0.12× (`ecdsa_p256_sign`), ≈ 0.15×
(`ecdsa_p256_verify`), ≈ 0.34× (`aes256gcm_8k`), ≈ 0.52× (`rsa2048_verify`), and
≈ 0.89× (`sha256_8k`). Those are absolute cross-implementation figures from this
host, not a same-code A/B.

### AES-256-GCM ratio by CPU class

| CPU class | candidate ops/s | release ops/s | cand/release |
|---|---:|---:|---:|
| `avx512-vaes` | 260,857 | 181,268 | **1.439** |

No second CPU class was measured, so no other row exists.

## 3. Peak RSS per operation (KiB, `VmHWM` at operation end)

| operation | candidate | release | system OpenSSL | BoringSSL | AWS-LC |
|---|---:|---:|---:|---:|---:|
| `sha256_8k` | 10,056 | 9,628 | 7,304 | 5,500 | 4,352 |
| `aes256gcm_8k` | 10,056 | 9,628 | 7,752 | 5,500 | 5,056 |
| `ecdsa_p256_sign` | 10,132 | 9,776 | 7,824 | 5,628 | 5,248 |
| `ecdsa_p256_verify` | 10,132 | 9,776 | 7,824 | 5,628 | 5,248 |
| `rsa2048_sign` | 10,212 | 9,788 | 7,840 | 5,632 | 5,264 |
| `rsa2048_verify` | 10,212 | 9,788 | 7,840 | 5,632 | 5,264 |

The candidate is ≈ 0.4–0.5 MiB above the release across these operations, and
≈ 2.4–2.8 MiB above the distro OpenSSL; all figures are small and this is a
single-process microbenchmark (`VmHWM`), not a service memory measurement.

## 4. Loaded-library identity

The workflow stages each subject's `libcrypto`, records its sha256 as the
expected digest, and after the run re-hashes the DSO actually loaded by the
benchmark; the job fails on a mismatch. Log lines from this run:

| subject | loaded path | sha256 | status |
|---|---|---|---|
| candidate `012886e87` | `/home/runner/work/_temp/rs-candidate/lib/libcrypto.so.3` | `3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc` | **job-verified**, `self-consistency: PASS` |
| release `v0.0.66` | `/home/runner/work/_temp/rs-release/lib/libcrypto.so.3` | `c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b` | **job-verified**, `self-consistency: PASS` |
| system OpenSSL | `/usr/lib/x86_64-linux-gnu/libcrypto.so.3` | — | path recorded; no digest in the artifact |
| BoringSSL `e03ce00244c9e38f60a52245d3c8a4e4669780ea` | `/home/runner/work/_temp/boringssl/build/libcrypto.so` | — | path recorded; no digest in the artifact |
| AWS-LC `0438d589070365794b6e6c70a7f5fbc6c0fc8748` | `/home/runner/work/_temp/aws-lc/build/crypto/libcrypto.so` | — | path recorded; no digest in the artifact |

`self-consistency: PASS (84 signature lines; cpu_class=['avx512-vaes'])` means
one host class and well-formed signature lengths across all columns. The two
`openssl-rs` DSOs were **not retained** in the artifact, so the digests above are
the job's verified values, not digests this adjudicator re-derived from the
bytes. The system/BoringSSL/AWS-LC columns have no recorded digest to check.

## 5. Fused-CIOS effect in ECDSA sign/verify

The candidate contains `3e071f8d8` ("perf(p256): fused CIOS Montgomery multiply
via mulx/adcx"), an ancestor of `012886e87`. In this same-run A/B the whole
candidate is faster than `v0.0.66` on both ECDSA operations:

| operation | candidate | release | ratio | delta |
|---|---:|---:|---:|---:|
| `ecdsa_p256_sign` | 5,633 | 4,876 | 1.155 | **+15.51%** |
| `ecdsa_p256_verify` | 2,270 | 1,165 | 1.949 | **+94.85%** |

So the fused-CIOS-era gain **does appear in both ECDSA sign and verify in this
run**. Two cautions, both material:

1. **This is not an isolated attribution.** The A/B compares the entire
   candidate at `012886e87` with `v0.0.66`; it has no fused-on/fused-off arm. The
   observed deltas are attributable to the whole commit range, of which fused
   CIOS is one part. `docs/P256-FUSED-CIOS-2026-12-12.md` reports a host
   microbenchmark of **−31.7% multiply time** and **−17.1% fixed-base `k·G`
   time**; the sign delta here (+15.5%) is the same order as that `k·G` figure,
   but the run does not prove the kernel caused it.
2. **The verify delta is much larger than the kernel's measured scope.** A
   +94.9% verify improvement cannot be attributed to the CIOS multiply alone;
   other changes between `v0.0.66` and `012886e87` contribute, and the run does
   not separate them. The honest statement is: both operations improved, the
   sign magnitude is consistent with the pre-registered kernel measurement, and
   the verify magnitude is not evidence that the kernel alone produced it.

The pre-registered bar and its controls (100,000 canonical pairs, KATs, forced
fallback) are in `docs/P256-FUSED-CIOS-2026-12-12.md`; the CT gate for the fused
arm remains `SKIP`/`NOT_RUN` under the current valgrind instrument and is **not**
claimed here.

## 6. What this run is — and is not

**It is** one same-host, same-run, interleaved A/B of candidate `012886e87`
against `v0.0.66`, with the loaded candidate/release DSO digests checked by the
job, a single CPU class (`avx512-vaes`), and the same pinned BoringSSL/AWS-LC
revisions for context. Within this run, candidate/release is 1.005 for SHA-256,
1.439 for AES-256-GCM, 1.155 for ECDSA sign, 1.949 for ECDSA verify, 0.997 for
RSA sign and 1.637 for RSA verify.

**It is not** a compatibility court, a memory-safety result, a cryptographic
correctness result, a constant-time result or a release qualification. It does
not establish that the candidate is faster than system OpenSSL (it is slower on
every operation in this table), and it does not isolate any single commit. The
BoringSSL/AWS-LC columns are pinned-revision context, not a like-for-like A/B
(the workflow pins `e03ce00244c9e38f60a52245d3c8a4e4669780ea` and
`0438d589070365794b6e6c70a7f5fbc6c0fc8748`); their DSO digests are not in the
artifact.

**Cross-run caution.** These absolute ops/s values are for one Xeon Platinum
8573C host with 4 logical CPUs under GitHub Actions. Do not compare them with
`docs/PERFORMANCE-FRONTIER-RUN-2026-12-10.md`, `docs/PERFORMANCE-PROVISIONAL-2026-12-10.md`
or any other run without first establishing the same CPU model and class; a
different CPU invalidates absolute comparison. The only ratios used above are
the same-run cand/release A/B.

## 7. Validation performed for this record

No Rust build, test or benchmark was run locally. `gh` and `jq` (plus
`sha256sum` for the closure record) were the only tools; `docker/` was not
touched.

- `gh run download 48989897717 -D /var/tmp/perf-48989897717` — success;
  `comparison.json`, `comparison.md`, `cpu-identity.json`, the five
  `results-*.txt` files and the subject/expected identity files present.
- `jq` extraction of `median_ops_per_sec`, `aes256gcm_ratio_by_cpu_class`,
  `peak_rss_kb`, `cpu_identity` and `affinity_cpu`; ratios recomputed from the
  medians (e.g. `2269.73 / 1164.85 = 1.9485`).
- `gh run view --job 150681793817 --log` for the loaded-DSO digest lines and
  `self-consistency: PASS`.
- The candidate/release DSOs are not in the artifact; their digests are the
  job's verified values, not locally re-hashed. No local benchmark was run, so
  no memory cap applied to this record beyond the read-only artifact handling.
- `git status --short` at the end of the recording: only the documentation
  files named in this session.
