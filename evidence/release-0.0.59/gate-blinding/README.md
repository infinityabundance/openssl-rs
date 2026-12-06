# Release gate: blinding-on RSA matrix (CT-GATE-BLINDING-MATRIX)

Closes the 0.0.59 gap where the release gate ran RSA with blinding disabled and
therefore could not see `BN_BLINDING_invert_ex` at all. This record is about
**gate coverage**, not a new fix.

## Identity

- Candidate: libcrypto `a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d`,
  libssl `5aa91bf6609ab9acb54d7fcbe5be4c83697ab340a14f6257904ac22276defc72`.
- Canary: `290f39c273fb55c3b012d8e455a00e666e48435f8f640068be01323356ee13ef`.
- Pre-append gate identity `16c70440aacb766f`; post-append gate identity is in
  `gate-runs-post/`.
- Court: existing `openssl-rs-court-58-tools` (`openssl-rs-court-tools:1`,
  valgrind). Host `available` 28–29 GiB before each heavy command; cap
  `min(4g, available-8g) = 4g`; one heavy command at a time; cgroup OOM counters
  were not consulted beyond the run (no OOM observed; runs completed normally).

## Entries added and wiring

`forensics/tools/ct_release_gate.py`:

- `REQUIRED_ENTRIES` now includes `rsa-crt-blind` and `rsa-crt-dec-blind`; the
  matrix cannot shrink past them (`RG_CT_MATRIX_INCOMPLETE`).
- Two `run_subject()` entries run the existing `ct_rsa.c` modes `crt_blind` and
  `crt_dec_blind` (blinding left on; same taint set `p,q,d,dmp1,dmq1`) under the
  new `rsa_blind` profile. No existing entry was altered.
- `SYMBOL_REGISTRY["rsa_blind"]` names the two expected classes
  (`BN_bn2binpad` authorised export, `rsa_ossl_mod_exp` inherent fault
  decision); acceptance is still only by `Witness`.
- Five witnesses for the candidate digest were appended, insertions only:
  3 `BN_bn2binpad` + 1 `rsa_ossl_mod_exp` for `crt_blind`, and 1
  `rsa_ossl_mod_exp` for `crt_dec_blind`.

## Pre-append delta (before any witness was appended)

`delta-before-append.txt`, from `pre-append-report.json` (exit 3):

- Baseline witness table: **40** records (37 candidate + 3 canary); existing
  matrix entries unchanged, **0 added / 0 removed**.
- `rsa-crt-blind`: **4** contexts, all UNCLASSIFIED — 3 `BN_bn2binpad`
  (0x4f2d49 / 0x4f2d76 / 0x4f2d94) + 1 `rsa_ossl_mod_exp` (0x35128f).
- `rsa-crt-dec-blind`: **1** context, UNCLASSIFIED — 1 `rsa_ossl_mod_exp`
  (0x35128f).
- **No** `BN_mod_mul_montgomery` / `limbs::normalise` top frame. These are the
  fixed-candidate counts (4 and 1), not the pre-fix 5 and 2.
- `ct_witness_record` against the same run: 45 records now vs 40 baseline,
  removed 0, moved 0, chains 0 (5 records; the tool's key-level "added: 2" is
  the two distinct profile/pattern/category keys).

## Post-append gate

`post-append-report.json`, `gate-runs-post/`:

- Verdict **PASS, exit 0**; `required_entries` = 12.
- All entry rows: **0 carrier, 0 recombination, 0 unclassified**.
- Controls: `control-bn-cmpcmp` PASS (silent), `control-bn-cmpnaive` FIRED,
  `control-length-taint` PASS, `control-recomb` SILENT, `control-canary-B`
  FIRED (its 2 `key::decap` carrier contexts are the intended firing signal;
  the "0 carrier" above is about the entry rows).

## Control: the new entries can fail

`forensics/tools/ct_blinding_gate_control.py` is a separate, explicitly-invoked
control. It does **not** change a normal gate run and does not make the gate
require a second DSO.

```
python3 forensics/tools/ct_blinding_gate_control.py \
  --pre-fix-dso court/ctrsa-work/before/libcrypto.so.3 \
  --json evidence/release-0.0.59/gate-blinding/control/control.json
```

It verifies the preserved pre-fix DSO digest
`0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d`, compiles
the same `ct_rsa.c` driver, and runs `crt_blind` / `crt_dec_blind` with the
gate's exact valgrind flags. Observed (`control/control.txt`):

```
crt_blind: contexts=5 (expected 5), normalise_top=1, control_witnesses=4 (fixed 4),
  unclassified=['0x51a006: BN_mod_mul_montgomery ...'], verdict=UNCLASSIFIED -> FIRED
crt_dec_blind: contexts=2 (expected 2), normalise_top=1, control_witnesses=1 (fixed 1),
  unclassified=['0x51a006: BN_mod_mul_montgomery ...'], verdict=UNCLASSIFIED -> FIRED
control FIRED
```

Each pre-fix mode has exactly one extra context whose top frame is
`BN_mod_mul_montgomery`; every other context is witnessed, so the gate's own
classifier leaves precisely that context UNCLASSIFIED — the exit-3 class the
new mandatory entries treat as a failure. The control therefore proves the new
entries fire, while the fixed candidate passes them.

## Not established

- This is ctgrind context coverage, not statistical timing evidence; dudect is
  still `NOT_RUN`.
- The control needs the preserved pre-fix DSO (or the committed raw logs under
  `forensics/ct-rsa-blinding/raw/`). That binary is a scratch artefact, not a
  tracked input; the digest is pinned in the control and the README.
- The blinding-path residue (`BN_BLINDING_update` / `convert_ex`) and the
  `noncrt` residue are unchanged by this batch.
