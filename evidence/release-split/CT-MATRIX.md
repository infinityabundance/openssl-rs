# CT release-gate matrix — libcrypto 147b7b72

Date: 2026-12-06. Run as an **authorised bounded experiment** (AGENTS.md §6.1
first-measurement clause): the workload compiles small C drivers and runs them
under valgrind, not the Rust crate; its peak was unmeasured.

## Source and artefacts (frozen candidate `S`)

- source HEAD: `a86024f45fd2f58d1836528b32848b61a162e0d6` (branch `staging`)
- `artifacts/phase2/libcrypto.so.3`
  `147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4` (matches expected)
- `artifacts/phase2/libssl.so.3`
  `0b1f22b8728c232fff0a27b0dd15a4256946e3032692daa139613c42ee893ee1` (identity metadata only)
- canary `court/ctgate-dc301132/canary-b/distribution/libcrypto.so.3`
  `9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86`
- RSA fixture `courts/phase18/timing/fixtures/rsa2048.der`

Working-tree cleanliness at start: no modified paths other than `M artifacts/`
(already excluded from this record).

## Resource admission (§6.1 / §24)

- host `available` before: **22 GiB** (first run), **21 GiB** (second run);
  ≥ 16 GiB floor (4 GiB cap + 12 GiB reserve) on both.
- container `openssl-rs-court-58-tools`, image `openssl-rs-court-tools:1`
  (valgrind 3.19.0, Python 3.11.2); cgroup cap **4 GiB**
  (`memory.max=4294967296`).
- observed peak (sampled `memory.current`, 2 s): **198,721,536 B (~190 MiB)**
  first run, **205,242,368 B (~196 MiB)** second run.
- cgroup `memory.peak`: **4,294,967,296 B** — pinned at the cap by 42 h of prior
  container use; the file is read-only here so it cannot be reset and is **not**
  attributable to this run.
- per-run cap-hit signal: cgroup `memory.events max` **118533 → 118533 (Δ0)**;
  `oom 0`, `oom_kill 0` before and after both runs.
- host reserve: `available − cap` ≈ **18 GiB** (first) / **17 GiB** (second).
- one heavy command at a time; `/proc/pressure/io` `some avg10=0.00`,
  `full avg10=0.00`; the sibling `openssl-rs-court` was idle.

## Run 1 — fresh digest, no witnesses

`python3 forensics/tools/ct_release_gate.py … --timeout 3600`, outer
`timeout 3600`; retained identity **`a35dec2a7bb3d5c0`**
(`forensics/ct-release-gate/runs/a35dec2a7bb3d5c0/`), witness-table digest
`adbac702…`.

**exit code 3 = UNCLASSIFIED** (`RG_CT_UNCLASSIFIED_CONTEXT`); did not time out.
Expected: the witness table is keyed on the DSO digest and `147b7b72…` is new, so
every secret-bearing context is unclassified.

| entry | ctx | carrier | recomb | unclass | residue | verdict |
|---|---:|---:|---:|---:|---:|---|
| bn-modexp | 0 | 0 | 0 | 0 | 0 | PASS |
| rsa-crt | 4 | 0 | 0 | 4 | 0 | UNCLASSIFIED |
| rsa-crt-exp | 4 | 0 | 0 | 4 | 0 | UNCLASSIFIED |
| rsa-crt-primes | 4 | 0 | 0 | 4 | 0 | UNCLASSIFIED |
| rsa-crt-dec | 1 | 0 | 0 | 1 | 0 | UNCLASSIFIED |
| rsa-crt-blind | 4 | 0 | 0 | 4 | 0 | UNCLASSIFIED |
| rsa-crt-dec-blind | 1 | 0 | 0 | 1 | 0 | UNCLASSIFIED |
| rsa-noncrt | 3 | 0 | 0 | 3 | 0 | UNCLASSIFIED |
| rsa-noncrt-blind | 3 | 0 | 0 | 3 | 0 | UNCLASSIFIED |
| ecdsa-sign | 6 | 0 | 0 | 6 | 0 | UNCLASSIFIED |
| mlkem-decap-512 | 3 | 0 | 0 | 3 | 0 | UNCLASSIFIED |
| mlkem-decap-768 | 3 | 0 | 0 | 3 | 0 | UNCLASSIFIED |
| mlkem-decap-1024 | 3 | 0 | 0 | 3 | 0 | UNCLASSIFIED |
| control-bn-cmpcmp | 0 | 0 | 0 | 0 | 0 | PASS |
| control-bn-cmpnaive | 1 | 0 | 0 | 1 | 0 | UNCLASSIFIED |
| control-length-taint | 5 | 0 | 0 | 5 | 0 | UNCLASSIFIED |
| control-recomb | 1 | 0 | 0 | 1 | 0 | UNCLASSIFIED |
| control-canary-B | 5 | 2 | 0 | 0 | 3 | FIRED |

## Witness recording (data-only append)

`python3 forensics/tools/ct_witness_record.py --run
forensics/ct-release-gate/runs/a35dec2a7bb3d5c0 --out
evidence/release-split/runs/witnesses-147b7b72.json --python`

- 42 Witness records: **39** on `147b7b72…`, **3** on canary `9905dc99…`.
- categories by record: 24 authorised-boundary, 11 inherent-fault-decision,
  7 known-and-attributed-residue (subject); canary 1 inherent + 2 residue.
  (Record count ≠ context count: distinct witness keys are de-duplicated.)
- the tool prints the `WITNESSES` literal; it was appended verbatim (data only)
  to `WITNESSES` in `forensics/tools/ct_release_gate.py`. **No** pattern,
  category, attribution, threshold, regex or acceptance logic was changed;
  `py_compile` passes; record total 797 → 839 (39 subject + 3 canary, +0
  removed).

## Run 2 — after recording witnesses

Retained identity **`2029c25a6ad2fc85`**
(`forensics/ct-release-gate/runs/2029c25a6ad2fc85/`), witness-table digest
`e5d64709…`. **exit code 0 = PASS**; did not time out; no carrier or
recombination context; every context classified; canary fired.

| entry | ctx | carrier | recomb | unclass | residue | verdict |
|---|---:|---:|---:|---:|---:|---|
| bn-modexp | 0 | 0 | 0 | 0 | 0 | PASS |
| rsa-crt | 4 | 0 | 0 | 0 | 4 | PASS |
| rsa-crt-exp | 4 | 0 | 0 | 0 | 4 | PASS |
| rsa-crt-primes | 4 | 0 | 0 | 0 | 4 | PASS |
| rsa-crt-dec | 1 | 0 | 0 | 0 | 1 | PASS |
| rsa-crt-blind | 4 | 0 | 0 | 0 | 4 | PASS |
| rsa-crt-dec-blind | 1 | 0 | 0 | 0 | 1 | PASS |
| rsa-noncrt | 3 | 0 | 0 | 0 | 3 | PASS |
| rsa-noncrt-blind | 3 | 0 | 0 | 0 | 3 | PASS |
| ecdsa-sign | 6 | 0 | 0 | 0 | 6 | PASS |
| mlkem-decap-512 | 3 | 0 | 0 | 0 | 3 | PASS |
| mlkem-decap-768 | 3 | 0 | 0 | 0 | 3 | PASS |
| mlkem-decap-1024 | 3 | 0 | 0 | 0 | 3 | PASS |
| control-bn-cmpcmp | 0 | 0 | 0 | 0 | 0 | PASS |
| control-bn-cmpnaive | 1 | 0 | 0 | 0 | 1 | FIRED |
| control-length-taint | 5 | 0 | 0 | 0 | 5 | PASS |
| control-recomb | 1 | 0 | 0 | 0 | 1 | SILENT |
| control-canary-B | 5 | 2 | 0 | 0 | 3 | FIRED |

### Counts

- total contexts 51 = 39 entry + 12 control.
- 13 required entries: contexts 39, **carrier 0, recombination 0,
  unclassified 0**, residue/classified 39
  (authorised-boundary 18, inherent-fault-decision 9,
  known-and-attributed-residue 12).
- controls: contexts 12, carrier 2 (canary only), recombination 0,
  decap 2 (canary only), unclassified 0, residue/classified 10
  (authorised-boundary 6, inherent-fault-decision 2,
  known-and-attributed-residue 2).
- **prohibited (carrier + recombination) on the 13 entries: 0.**
  Unclassified: **0**. Carrier contexts exist only in `control-canary-B`, which
  must fire.

### Sensitivity controls

- `control-bn-cmpcmp` (negative, CRYPTO_memcmp): PASS, silent, 0 contexts.
- `control-bn-cmpnaive` (positive, leaky comparator): FIRED, 4096 errors,
  1 authorised-boundary context (the control's own sink).
- `control-length-taint` (length taint): PASS, 5 errors, 5 authorised-boundary
  contexts, no carrier.
- `control-recomb` (BN_sub/BN_mul must be absent): SILENT, 0 recombination.
- `control-canary-B` (memory-borne canary): FIRED, carrier 2, decap 2, residue 3.

## Classification table (entry, mechanism, category)

Categories are the gate's registry assignment (`SYMBOL_REGISTRY`), not chosen
here; the mechanism is the registry attribution recorded by the witness tool.

| entry | mechanism | category (count) |
|---|---|---|
| bn-modexp | exponent contents tainted; no secret-tainted context observed | — (0) |
| rsa-crt, rsa-crt-exp, rsa-crt-primes, rsa-crt-blind | RSA CRT mod-exp fixed-width `(vrfy−I) mod n` OR-fold fault decision; public-signature export `BN_bn2binpad` fixed-width encoding | inherent-fault-decision (1); authorised-boundary (3) |
| rsa-crt-dec, rsa-crt-dec-blind | RSA CRT decryption fixed-width fault decision | inherent-fault-decision (1) |
| rsa-noncrt, rsa-noncrt-blind | public-signature export `BN_bn2binpad` fixed-width encoding | authorised-boundary (3) |
| ecdsa-sign | ECDSA nonce derivation (`ossl_bn_gen_dsa_nonce_fixed_top_be32`), nonce import (`bignum::from_bytes`), nonce setup (`ecdsa_sign_setup`), fixed-base multiplication (`typed_base_mul_x`), signature assembly (`sign_sig_impl`) | known-and-attributed-residue (6, recorded/PFP-7 baseline) |
| mlkem-decap-512/768/1024 | matrix expansion from the imported seed (`matrix_expand`); pairwise-consistency fault decision (`ml_kem_pairwise_test`) | known-and-attributed-residue (2); inherent-fault-decision (1) |
| control-bn-cmpcmp | negative control sink | — (0) |
| control-bn-cmpnaive | deliberately leaky comparator's own sink | authorised-boundary (1) |
| control-length-taint | fixed-width staging copy of the exponent length | authorised-boundary (5) |
| control-recomb | fixed-width `(vrfy−I) mod n` fault decision; no BN_sub/BN_mul | inherent-fault-decision (1) |
| control-canary-B | memory-borne canary carriers | carrier (2), known-residue (2), inherent (1) |

No classified context matches the carrier class (`run_mont_ladder`,
`select_window_digit`, `mont_mul_*`, `ml_kem::key::decap`) or the recombination
class. The ECDSA and ML-KEM `known-and-attributed-residue` classes are
secret-tainted branches recorded under the gate's residue taxonomy; they are
**not** certified clean (see non-claims) and are flagged for cryptographic
review, but they are not the prohibited (carrier/recombination) class.

## Explicit non-claims

- Context/verdict counts are **not** timing evidence. ctgrind/memcheck is a
  taint instrument; a PASS is not a constant-time proof.
- A PASS is **not** a whole-library constant-time claim: only the 13 named entry
  points and the declared controls were measured.
- Residue is reported, not certified clean; the gate's own PASS message says so.
- Witnesses are bound to digest `147b7b72…`; a different build derives no
  benefit and must be re-measured.
- `memory.peak` is historical and capped; the peak figure is the sampled
  `memory.current`, an observation, not a bounded requirement.
- The `IDENTITY.txt` records `source_commit a86024f45…`, but the second run used
  a working tree whose only change is the data-only `WITNESSES` append; the
  measured DSO digest is unchanged.
