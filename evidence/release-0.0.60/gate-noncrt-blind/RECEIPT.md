# CT gate — `rsa-noncrt` / `rsa-noncrt-blind` — PASS receipt

Date 2026-12-05. Source `staging @ f2f41f28f60cebd68bba47d01383cd59ea6e76ad`.
No commit, push, tag or publish. Supersedes the earlier STOP receipt in this
directory (kept in history; the STOP's identity refusal stands, the mechanism
was re-adjudicated in `ADJUDICATION.md`).

## Candidate
- `libcrypto.so.3` `cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5`
- `libssl.so.3` `c1732ac28824dd750545d34b7c0ad7f2e593f315234971ed425c21d24461ea70`
- canary `e0faf078dc2dd7cd15ccd0eda371eb0b081590810eb8baf822417a1b4de98cc6`
- gate identity `f9e1809ce7e51a07`; exit **0**, verdict **PASS**.

## Witness table (re-bound, 42 records)
- `witnesses-cdf26521.json`: 39 `cdf26521` + 3 canary `e0faf078`.
- `witnesses-superseded.json`: six `rsa_noncrt` length/bounds contexts with no
  observed context, and all nine previous records retained; nothing deleted.
- Bound into `ct_release_gate.py` `WITNESSES`. Matrix entries and the detector
  were not changed.

## Rows (13/13)
`bn-modexp` 0; `rsa-crt` 4; `rsa-crt-exp` 4; `rsa-crt-primes` 4; `rsa-crt-dec` 1;
`rsa-crt-blind` 4; `rsa-crt-dec-blind` 1; `rsa-noncrt` 3; `rsa-noncrt-blind` 3;
`ecdsa-sign` 6; `mlkem-decap-512/768/1024` 3 each. 0 carrier, 0 recombination,
0 unclassified.

## Controls (verdict)
`control-bn-cmpcmp` **PASS** (silent); `control-bn-cmpnaive` **FIRED**;
`control-length-taint` **PASS** (fires); `control-recomb` **SILENT**;
`control-canary-B` **FIRED**.

## Memory
`available` 26 GiB; cap 4g; tools court `memory.peak` 4294967296 B,
`oom 0`/`oom_kill 0`. No build was run in this batch.

## Not established
Not a constant-time certificate; dudect/physical timing `NOT_RUN`; the six
superseded records are identified by class/count, not per-offset correspondence.

## Retained
`report-pass.json`, `runs-pass/f9e1809ce7e51a07/`, `witnesses-cdf26521.json`,
`witnesses-superseded.json`, `witnesses-9420135f.json`, `runs-pre/`.
