# CT-RELEASE-GATE — artefact-level ctgrind as a release gate

Status: **IMPLEMENTED AND NEGATIVE-CONTROLLED**. `forensics/tools/ct_release_gate.py`
turns the 2026-12-03 `run_mont_ladder` catch into a release step. It passed on
the post-fix DSO `d848e173…` (exit 0) and failed on the pre-fix DSO `708eea8c…`
(exit 1) with the canary firing in both runs. No source changed in this batch.

**2026-12-03 hardening (see §8):** the required matrix now includes ML-KEM
512/768/1024 and RSA `crt_dec`; every non-carrier context must be classified or
the gate exits **3**; a recombination-specific `BN_sub`/`BN_mul` control was
added; and raw output is retained by identity. The current candidate
`a64e009e…` PASSes, the pre-fix recombination DSO `67371d71…` fails `RECOMB`,
and the legacy `708eea8c…` now exits 3 as `UNCLASSIFIED` while its carrier rows
still fire.

**Current-digest re-run (2026-12-03, HEAD `dc301132…`, §7):** a fresh pair and
memory-borne canary rebuilt after the RSA CRT fixed-width change give a
**PASS** at `libcrypto` `75d1740c…` / `libssl` `80018665…` / canary `9905dc99…`
with **0 carriers** and the canary firing 2 `key::decap` contexts. That binding
supersedes the earlier one; the `708eea8c…` binding is superseded as a candidate
and remains only the historical negative control.

**2026-12-04 witness hardening (see §9):** acceptance is no longer a top-frame
symbol match. Every accepted context must match a `Witness` keyed by DSO digest,
instruction address range and caller frames. A new secret-bearing context
inside an already-accepted function is `UNCLASSIFIED` (exit 3). The current
candidate still PASSes; the pre-fix recombination DSO still fails `RECOMB`; the
legacy DSO still exits 3; and a scratch build with an extra branch inside
`BN_bn2binpad` exits 3. No existing rule was relaxed.

**2026-12-12 P-256 fused-CIOS subject declared:** the mandatory matrix gains
`p256-fused-mul` and `p256-fused-mul-generic`, both driving
`courts/phase18/timing/ecdsa_ct.c`. The fused row requires the BMI2/ADX
predicate (`cios=1`); the forced-off row clears logical-vector-1 bits 8 and 19
with `OPENSSL_ia32cap=:~0x80100:::` and requires `cios=0`. Neither row has a
witness, and none was fabricated: the first measured execution is expected to
be `UNCLASSIFIED` (exit 3) for its digest, after which
`ct_witness_record.py` derives the delta from the retained run and a reviewed
table is committed. **Status: `NOT_RUN`** locally (no `valgrind`); the next
CT-gate CI run is the first measurement. No CT pass is claimed.

**2026-12-12 first CI run — instrument inability to select the fused arm.** Run
`48966411011` (head `ab4469779`) failed `RG_CT_VALGRIND_EXIT` with
`ecdsa_ct ecdsa-fused exited 2`. That exit was the driver's fail-closed
"fused arm not selectable" path, not a CT finding. valgrind 3.19's
`VG_(machine_get_hwcaps)` (`coregrind/m_machine.c`) models BMI1 and AVX2 but
neither BMI2 nor ADX, so its guest CPUID clears logical-vector-1 bits 8 and 19
on **every** runner; the crate's `has_bmi2()`/`has_adx()` read that same
virtualised CPUID, so the fused arm cannot be selected under this instrument
regardless of the physical CPU. A hard `cios=1` requirement is therefore
unsatisfiable here. `ecdsa-fused` now exits **77** with a named
`cios_unavailable reason=instrument_cpu_lacks_bmi2_adx` marker; the gate
verifies it and records the row as `SKIP` (never `PASS`) and the run as
`PASS_WITH_SKIP`, while `p256-fused-mul-generic` still runs and is still
required. A clearing inherited `OPENSSL_ia32cap` is still a fail-closed exit 2,
so a stray override cannot silently downgrade the row. The fused arm has **no
ctgrind evidence** until the instrument (or a hardware run) exposes BMI2/ADX;
the next CI run must show `p256-fused-mul` as `SKIP` with that reason, not as a
failure, and no witness should be recorded for a skipped row.

## 1. Interface

```
python3 forensics/tools/ct_release_gate.py \
  --libcrypto <path> --libcrypto-sha256 <sha256> \
  --libssl    <path> --libssl-sha256    <sha256> \
  --canary-dso <path> --canary-sha256   <sha256> \
  [--rsa-key <der>] [--include <dir>] [--workdir <dir>] [--json <path>]
```

Every digest is required; there is no implicit "current build". A path whose
file does not hash to the supplied digest is refused before any driver runs.
`libssl` is an identity input only: none of the four entry points loads it, and
the gate does not exercise TLS. The ctgrind claim is about the supplied
`libcrypto` digest.

## 2. Drivers reused (no new instrument)

| entry point | driver | mode(s) |
|---|---|---|
| BN exponentiation | `courts/phase18/timing/ct_bn.c` | `modexp` (plus `cmpcmp`, `cmpnaive`, `modexp_len`) |
| RSA CRT | `courts/phase18/timing/ct_rsa.c` | `crt`, `crt_exp`, `crt_primes`, `noncrt` |
| ML-KEM decapsulation | `evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c` | `--mode taint --param 512` |
| ECDSA signing | `courts/phase18/timing/ecdsa_ct.c` | `ecdsa` |
| memory-borne canary | `pfp31_mlkem.c` on `forensics/mlkem-ct/build_canary.sh NAME memory` | `--mode taint` |

The canary is mandatory. A run in which it does not produce a `key::decap`
context is a failure, not a pass.

## 3. Fatal class and exit codes

A memcheck error whose **top frame** names `run_mont_ladder`,
`select_window_digit`, `mont_mul_*` or `ml_kem::key::decap` is a carrier
context. Everything else is printed as `residue` and is not certified clean.

| code | meaning |
|---|---|
| `0` | PASS — all entry points ran, 0 carrier contexts, canary fired, controls behaved |
| `1` | FAIL — carrier context, canary silent, control failure, or driver incomplete |
| `2` | REFUSED — missing path, digest not supplied/mismatched, wrong venue/tooling |

## 4. Negative control (the gate run against two recorded DSOs)

Venue: `openssl-rs-court-tools:1`, cgroup `memory.max=4 GiB`, valgrind 3.19.0,
cc `Debian 12.2.0-14+deb12u1`. Court `memory.peak` 110,272,512 B (105 MiB),
`memory.events` `oom=0 oom_kill=0`; host `available` 18 GiB before the runs.
Canary `1d919706…`; libssl identity `b98a8ef1…`.

### Post-fix `d848e173…` — PASS, exit 0

| entry point | errors | ctx | carrier | decap | residue | verdict |
|---|---:|---:|---:|---:|---:|---|
| bn-modexp | 0 | 0 | 0 | 0 | 0 | PASS |
| rsa-crt | 49,226 | 241 | 0 | 0 | 241 | PASS |
| rsa-crt-exp | 49,203 | 220 | 0 | 0 | 220 | PASS |
| rsa-crt-primes | 49,226 | 241 | 0 | 0 | 241 | PASS |
| rsa-noncrt | 263 | 9 | 0 | 0 | 9 | PASS |
| ecdsa-sign | 9 | 6 | 0 | 0 | 6 | PASS |
| mlkem-decap | 1,271 | 3 | 0 | 0 | 3 | PASS |
| control-bn-cmpcmp | 0 | 0 | 0 | 0 | 0 | PASS |
| control-bn-cmpnaive | 4,096 | 1 | 0 | 0 | 1 | FIRED |
| control-length-taint | 5 | 5 | 0 | 0 | 5 | PASS |
| control-canary-B | 1,273 | 5 | 2 | 2 | 3 | FIRED |

### Pre-fix `708eea8c…` — FAIL, exit 1

| entry point | errors | ctx | carrier | decap | residue | verdict |
|---|---:|---:|---:|---:|---:|---|
| bn-modexp | 1,024 | 1 | **1** | 0 | 0 | CARRIER |
| rsa-crt | 62,314 | 242 | **1** | 0 | 241 | CARRIER |
| rsa-crt-exp | 13,088 | 1 | **1** | 0 | 0 | CARRIER |
| rsa-crt-primes | 49,226 | 241 | 0 | 0 | 241 | PASS |
| rsa-noncrt | 13,096 | 1 | **1** | 0 | 0 | CARRIER |
| ecdsa-sign | 9 | 6 | 0 | 0 | 6 | PASS |
| mlkem-decap | 1,271 | 3 | 0 | 0 | 3 | PASS |
| control-bn-cmpcmp | 0 | 0 | 0 | 0 | 0 | PASS |
| control-bn-cmpnaive | 4,096 | 1 | 0 | 0 | 1 | FIRED |
| control-length-taint | 1,029 | 6 | **1** | 0 | 5 | CARRIER |
| control-canary-B | 1,273 | 5 | 2 | 2 | 3 | FIRED |

The pre-fix carrier top frame is `openssl_rs::bn::arith::run_mont_ladder`, the
same `+0x1076` transfer recorded in `forensics/ct-current-digest/RECEIPT.md`.
`rsa-crt-primes` is clean at the pre-fix digest because the branch is reached
from the exponent path, not from the primes alone — the same attribution the
`CT-RSA-CRT-DSO` receipt records.

The post-fix residue is not a pass claim. In particular `ecdsa-sign`'s six
contexts are in `ecdsa_sign_setup` / `fixed_base::typed_base_mul_x` /
`sign_sig_impl` / nonce derivation, and the RSA/ML-KEM residue is the known
PFP-7 / PFP-31 baseline. The gate's positive claim is the carrier class only.

## 5. CI

Not wired into `.github/workflows/ci.yml`. It needs the tools image (valgrind
is absent from `openssl-rs-court:1`), an already-linked distribution pair, and
the canary DSO; the existing court job has none of those. Documented as a
separate release step in `docs/RELEASE_GATES.md` §8a and `docs/CI.md`.

## 6. Files

* `forensics/tools/ct_release_gate.py`
* `forensics/tools/ct_witness_record.py`
* `forensics/tools/tests/test_ct_release_gate.py`
* `docs/RELEASE_GATES.md` (§8a and the release sequence step 0b)
* `docs/CI.md` (why CI is unchanged)
* logs and JSON reports from the two runs: `court/tmp/ctgate-post/`,
  `court/tmp/ctgate-pre/` (court scratch; not committed)


## 7. Current-digest re-run (2026-12-03, HEAD `dc301132`)

Fresh rebuild after the RSA CRT fixed-width change
(`dc30113231754b0b5a9743e0fcefd37c08639d49`, *"rsa: make CRT recombination
fixed-width so private values stop shaping control flow"*). Both DSOs and the
memory-borne canary were rebuilt from that digest, and the gate ran against the
same pair the curl hybrid court used. `artifacts/phase2/**` was not written.

| identity | value |
|---|---|
| source / HEAD | `dc30113231754b0b5a9743e0fcefd37c08639d49` |
| `libcrypto.so.3` | `75d1740cbc34a52fa1c5d13576f2d02cd2be7504732eb5f6beb1db0be081ecd8` (17,299,856 B) |
| `libssl.so.3` | `800186650c7c8f4645e1daa524661742949b3439bf359f891bde5872c5404542` (17,012,928 B) |
| canary-B (memory) | `9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86` (17,292,696 B); source `dc301132`; `ml_kem/key.rs` `178e2420…` |
| include | `court/curl-hybrid/install/include` (authority 3.6.4 headers) |
| RSA fixture | `e21dc604…` (default; unchanged) |
| venue | `openssl-rs-court-tools:1`, container `openssl-rs-ctgate`; cgroup cap **4 GiB**, `RLIMIT_DATA` 4 GiB, `memory.peak` 4,294,967,296 B, `memory.events` `oom=0 oom_kill=0`; host `available` 28 GiB |
| workdir | `court/ctgate-dc301132/gate` (untracked) |

**Verdict: PASS, exit 0 — 0 carrier contexts in every entry point.**

| entry point | errors | ctx | carrier | decap | residue | verdict |
|---|---:|---:|---:|---:|---:|---|
| bn-modexp | 0 | 0 | 0 | 0 | 0 | PASS |
| rsa-crt | 48,906 | 180 | 0 | 0 | 180 | PASS |
| rsa-crt-exp | 48,883 | 162 | 0 | 0 | 162 | PASS |
| rsa-crt-primes | 48,906 | 180 | 0 | 0 | 180 | PASS |
| rsa-noncrt | 263 | 9 | 0 | 0 | 9 | PASS |
| ecdsa-sign | 9 | 6 | 0 | 0 | 6 | PASS |
| mlkem-decap | 1,271 | 3 | 0 | 0 | 3 | PASS |
| control-bn-cmpcmp | 0 | 0 | 0 | 0 | 0 | PASS |
| control-bn-cmpnaive | 4,096 | 1 | 0 | 0 | 1 | FIRED |
| control-length-taint | 5 | 5 | 0 | 0 | 5 | PASS |
| control-canary-B | 1,273 | 5 | **2** | **2** | 3 | FIRED |

The canary produced **2 `key::decap` contexts** (5 contexts total), so the
instrument was live. The RSA rows carry fewer contexts than at `d848e173…`
(180/162 vs 241/220) because the fixed-width CRT recombination changed the
residue; the carrier count, which is the gate's claim, is 0. Non-carrier
residue is reported above and is not certified clean.

**Identity supersession.** This run supersedes the earlier candidate binding:
`d848e173…` is no longer the current subject, and the earlier `708eea8c…`
binding is superseded as a candidate by `75d1740c…`. The `708eea8c…` FAIL table
in §4 is retained only as the historical negative control (the gate must still
fail on that DSO); it is not a statement about `dc301132`.

## 8. Hardening: mandatory matrix, classification refusal, recombination
control, raw-output retention (2026-12-03)

This section supersedes the *interface and the verdict set* in §1–§7; the
historical runs stay as recorded. No shipped C instrument changed: `ct_rsa.c`
already had `crt_dec`, and `pfp31_mlkem.c` already accepted `--param 512`,
`768` and `1024`.

### 8.1 Mandatory matrix

`REQUIRED_ENTRIES` is now asserted, and a missing entry fails with
`RG_CT_MATRIX_INCOMPLETE`. ML-KEM is measured at **all three** parameter sets,
and RSA `crt_dec` (`RSA_private_decrypt`, secret plaintext) is a required
entry alongside `crt`, `crt_exp`, `crt_primes` and `noncrt`.

### 8.2 Classification and the refusal class

Every context is classified as `authorised-boundary`,
`inherent-fault-decision`, `known-and-attributed-residue`, `carrier` or
`recombination`. A context matching none exits **3** (`UNCLASSIFIED`,
`RG_CT_UNCLASSIFIED_CONTEXT`). This takes precedence over the carrier verdict
when both are present, while the carrier/recombination rows remain fatal. The
registry is per measurement profile; it is deliberately tight rather than a
broad residue class.

### 8.3 Recombination-specific control

`control-recomb` runs the existing `ct_rsa.c crt_dec` taint mode and is fatal
when a `BN_sub`/`BN_mul` (or limb-helper) top frame is reached through
`rsa_crt_recombine_smooth` / `rsa_ossl_mod_exp`. This is the
`F-CT-RSA-CRT-RECOMB` mechanism: the old gate printed those contexts as
residue, so a regression there would have passed.

### 8.4 Raw-output retention

Default root `forensics/ct-release-gate/runs/<identity>/`, containing
`IDENTITY.txt` (source commit, `src` fingerprint, both DSO digests, canary
digest), `summary.txt`, `report.json` and `logs/<row>.{log,stdout}`. An
existing identity is refused with `RG_CT_RETAIN_EXISTS` (exit 2); records are
never overwritten. `--no-retain` is the explicit ad-hoc escape.

### 8.5 Validation (three retained identities)

| subject | source | verdict | exit | detail |
|---|---|---|---:|---|
| `a64e009e…` current | `282f21615` | **PASS** | 0 | 0 carrier, 0 recombination, 0 unclassified; `crt`/`crt_exp`/`crt_primes` 4 (3 export + 1 fault decision), `crt_dec` 1, ML-KEM 512/768/1024 3 each; canary 2 decap |
| `67371d71…` pre-fix recombination | `76f49e5c8` | **FAIL / RECOMB** | 1 | 0 ladder carriers; `crt`, `crt_exp`, `crt_primes`, `crt_dec` and `control-recomb` each 8 recombination contexts |
| `708eea8c…` legacy pre-fix | `1decab43` | **UNCLASSIFIED** | 3 | carrier rows still fire; 147 contexts per RSA row outside the current registry |

Identity directories (original seven-run set): `882c534a9241677a` (current),
`205e285b2c11ba64` (recombination control), `e1dbfb249051c6dd` (legacy). The
test control is `forensics/tools/tests/test_ct_release_gate.py` (host-only).

## 9. Witness-keyed acceptance (2026-12-04)

§8 accepted a context when its **top-frame symbol** matched a per-profile
pattern. A new secret-bearing context inside an already-accepted function would
inherit that verdict. Acceptance is now a `Witness`, and a symbol match alone is
**not** acceptance.

### 9.1 Witness format and key

> Superseded by §12: `lo`/`hi` are now load-image-relative offsets and each
> entry also records its section and per-frame image. The shape below is the
> historical absolute-address form.

```
Witness(dso_sha256, profile, symbol_pattern,
        lo, hi, callers=((caller_pattern, lo, hi), ...))
```

* `dso_sha256` — the SHA-256 of the exact DSO the witness was measured on.
* `symbol_pattern` — the top-frame symbol (the old catalogue pattern).
* `lo`/`hi` — the instruction address range (`lo == hi` for a single
  instruction); the context's valgrind client address must fall inside it.
* `callers` — the ordered caller chain, each frame's symbol pattern and
  instruction address range.

A context is accepted only when **all** of the following hold: the symbol
matches; the run's `libcrypto` digest equals `dso_sha256`; the instruction is in
`[lo, hi]`; and every recorded caller frame matches in order. Otherwise it is
`UNCLASSIFIED` (exit 3). The table is keyed by `(dso_sha256, profile)` and the
digest is an acceptance condition, not metadata: a different build has no
witnesses and cannot reuse this candidate's verdict. The address is the valgrind
client address, verified reproducible for the same DSO and pinned court; the
digest is the primary guard against a rebuilt DSO of a different size.

The table is generated from a retained run by `ct_witness_record.py`, which
only proposes entries. `WITNESSES` is in `ct_release_gate.py`; the run identity
also records `gate_sha256` and `witness_table_sha256`.

### 9.2 Controls (new retained identities)

| artefact | source | identity | verdict | exit |
|---|---|---|---|---:|
| current `a64e009e…` | `282f21615` | `bcbefedce12a52e3` | **PASS** | 0 |
| pre-fix recombination `67371d71…` | `76f49e5c8` | `19e5bec57e9655cf` | **RECOMB** | 1 |
| legacy `708eea8c…` | `1decab43` | `9895212d538fbf30` | **UNCLASSIFIED** | 3 |
| moved-context scratch `b05452de…` | worktree `5ed3f63d` + branch | `6e08a5723e5864c1` | **UNCLASSIFIED** | 3 |

* **(a) current candidate.** Every accepted context matched a witness. The
  canary row is measured against the canary DSO digest and has its own witnesses.
* **(b) moved context.** A git worktree at `target/ct-witness-scratch-src`
  (never shipped) adds a secret-dependent conditional inside `BN_bn2binpad`.
  `rsa-crt` reports 5 contexts instead of 4; the new `BN_bn2binpad` context at
  `0x49fb9fb` matches the symbol but has no witness on the scratch digest, so
  the gate exits 3. The direct unit control
  (`test_address_outside_range_is_unclassified`) also shows the same digest and
  symbol one instruction past the range is refused.
* **(c) pre-fix / legacy.** The pre-fix recombination DSO has its own recorded
  export witnesses, so the `RECOMB` class is what fails it (exit 1), not an
  artefact-identity miss. The legacy DSO is deliberately left unwitnessed and
  still exits 3, with its carrier rows still firing.

No existing rule was relaxed: the mandatory matrix, carrier class,
recombination class, canary, controls, digest refusal, and retention refusal are
unchanged. Acceptance is strictly narrower.

## 10. Inlined-marker witnesses and re-binding at the current digest (2026-12-04)

The EC-fix working tree (`HEAD 440355272` plus the uncommitted `solinas`/`ecdh`
changes; `src` fingerprint `c7d2a7ee…`) builds `libcrypto d90996fa…`. At that
build valgrind attributes the accepted export/residue instructions to inlined
frames (`UnknownInlinedFun (library/core/src/slice/iter/macros.rs:315/407)`,
`padded_bytes`, `get<u64>`, `sample_scalar`, …), so the attributed symbol sits
in the same-address inline prefix, not the top frame. The old recorder looked
only at the top frame and refused (`unattributed context`), which pinned the
gate to `67371d71…`.

### 10.1 Marker witness

For such a context the recorder now records (addresses are relative offsets
from §12 in the current table):

* `pattern` = the exact top-frame text, file:line preserved (`re.escape`, no
  `\b`), e.g. `UnknownInlinedFun\ \(library/core/src/slice/iter/macros\.rs:407\)`,
  with `inline_top=True`;
* `lo == hi` = the same top instruction address (the extent is unchanged);
* `callers` = the full inline prefix and outer caller chain, each frame's exact
  text (a DSO path is still stripped as `(in /path)`; `file:line` is kept) and
  instruction address.

Attribution (category) is taken from the first registry symbol in the chain,
and that frame must share the top instruction address — an outer caller is
refused, not accepted. `Witness.key()` now includes `inline_top`, so the two
shapes are distinct evidence.

### 10.2 Why it is not weaker

Acceptance still requires all of: the run's `libcrypto` digest equals
`dso_sha256`; the top text matches the exact marker; the instruction equals the
recorded address; and every recorded prefix/caller frame matches in order with
its address. A new branch inside the same inlined function is a different
instruction address and stays `UNCLASSIFIED`; a moved context changes the
address or the chain. The recorded chain is longer than the old one (the inline
prefix is included), so acceptance is strictly narrower, not looser.

### 10.3 Re-recorded identity and controls

| item | value |
|---|---|
| source | `440355272` + working-tree EC fixes; `src` `c7d2a7ee…` |
| `libcrypto` | `d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a` |
| `libssl` | `85ca5d012d041a25ee2027bd4ca81c74331a4b8ad531ca8f5fc075aaaa3ec0c8` |
| canary | `9905dc99…` (fires 2 `key::decap`) |
| run identity | `6ba0f75e81e449a4` (gate `357c8c78…`, witness table `24260806…`) |

| control | artefact | verdict | exit |
|---|---|---|---:|
| current | `d90996fa…` | **PASS** (bn-modexp 0 contexts; ecdsa-sign 6 residue) | 0 |
| extra/moved context | scratch `b05452de…` (branch in `BN_bn2binpad`; `rsa-crt` 5 vs 4) | **UNCLASSIFIED** | 3 |
| pre-fix recombination | `67371d71…` | **RECOMB** (`crt`, `crt_exp`, `crt_primes`, `crt_dec`, `control-recomb`) | 1 |

The moved-context control is also re-proved at one digest by
`test_new_branch_inside_inlined_region_is_unclassified` and
`test_moved_inlined_context_is_unclassified`: the same marker, symbol and
caller chain one instruction past the recorded extent (inside the same
inlined region) is refused.

## 11. Residue-class occurrence rank (annotation, 2026-12-04)

The `known-and-attributed-residue` class was flat: six accepted classes sat in
one bucket with no indication that one occurs hundreds of times per operation
and another is structurally unreachable. This section adds a per-class
occurrence estimate and orders the residue list. It changes no acceptance,
mandatory-matrix, exit-code, canary, control or PASS/FAIL rule. The rank is by
the highest-frequency supported configuration (P-521 for curve-generic EC
classes, P-256 for P-256-only classes, all ML-KEM parameter sets); the
gate-measured P-256 value is shown where it differs.

**Binding.** Run `6ba0f75e81e449a4`; `libcrypto d90996fa…`, `libssl
85ca5d01…`, canary `9905dc99…`, gate `357c8c78…`, witness table `24260806…`.
The raw `runs/6ba0f75e81e449a4/report.json` is unchanged. This annotation is
bound to the candidate digest; the portable-table re-run `e1b4a8ac9c5b9d0d`
reproduces the same classification table (§12). The annotation is
`forensics/ct-release-gate/RESIDUE-RANKING.json`; the human table is
`RESIDUE-RANKING.md`; the derived report is
`evidence/ct-residue-ranking/report.annotated.json`.

| rank | residue class | observed | non-default event | estimate/op | arithmetic |
|---:|---|---:|---|---|---|
| 1 | ML-KEM matrix expansion | 2 per parameter set; 6 entry + 2 canary | draw rejected (`d >= 3329`) | **≈ 1** (hundreds) | `767/4096 = 0.187255859375` per draw; `256·767/3329 = 58.9823` per scalar; `rank²` scalars → **235.93 / 530.84 / 943.72** per 512/768/1024 expansion |
| 2 | ECDSA nonce import | 1 | zero top limb | **2^-16** (P-521; gate 2^-64) | P-521 66-byte import (528 bits) top limb 16 bits → `2^-16`; after truncation the 521-bit value's 9-bit top limb → `2^-9`. P-256 gate: 4 limbs, top limb 64 bits → `2^-64`; P-384: 6 limbs, top limb 64 bits → `2^-64` |
| 3 | ECDSA nonce derivation | 1 | candidate `>= n` (redraw) | **2^-32** (2.3283e-10) | `(2^256 − n)/2^256 = 2.3283e-10`; leading term `(2^32−1)·2^192` → `≈ 2^-32` |
| 4 | ECDSA signature assembly | 1 | zero low limb in `BN_is_zero` | **2^-64** (5.4210e-20) | scan from limb 0 → `2^-64`; `s == 0` retry `2^-256`; published-`s` store: P-384 `2^-64`, P-521 `2^-9` |
| 5 | ECDSA nonce setup | 2 | `k == 0` or `r == 0` | **2^-255** (1.727e-77) | `2/n` for P-256; P-384 `≈ 2^-383`; P-521 `≈ 2^-520` |
| 6 | ECDSA fixed-base multiplication | 1 | `affine.infinity != 0` | **0** (upper bound 2^-63) | `k == 0` rejected before the call (`ecdsa_ossl.rs:615`); if the instruction is the inlined affine export, `2·2^-64 = 2^-63` at P-256 |

**A probability annotation is not a severity claim.** A rare event can still be
decisive if an attacker can repeat it. The rank only prevents a frequent
residue from hiding beside a structurally unreachable one. The estimates assume
a uniform input (hash output, RNG draw or uniform scalar) and the stated curve
width; a non-uniform input changes the probability. The P-384/P-521 column is
the same arithmetic at another width: P-384 is exactly 6 limbs (`2^-64` for a
zero top limb); P-521 is 8 full limbs plus 9 bits (`2^-9`, about once per 512
coordinates). None of the six classes is `UNESTIMATED`: each has a
public-geometry or source-guard estimate. The fixed-base class is `0` on the
measured branch, with `2^-63` as the explicit upper bound if the recorded
instruction is the inlined affine export rather than the infinity test.

**Re-run with the annotation present.** `openssl-rs-ctgate`, current candidate
`d90996fa…`, `--no-retain`: verdict **PASS**, exit **0**, identical table
(`ecdsa-sign` 6 residue; ML-KEM 512/768/1024 each 2 matrix-expansion residue;
0 carrier, 0 recombination, 0 unclassified; canary fired). The annotation is
data beside the report; no pass/fail path reads it.

## 12. Portable witness offsets (P1, 2026-12-04)

**Defect.** Through §11 a witness stored the valgrind *client address*, which
is a runtime virtual address. It was reproducible only in the same execution
environment: a different ASLR state or mmap layout moved the DSO and the witness
stopped matching even though the DSO digest was unchanged.

**Representation.** Every witness instruction and caller is now a
**load-image-relative offset**: the client address minus the load base of the
image that contains the frame (the candidate/canary DSO, or the driver
executable for a driver frame). The witness also stores the containing ELF
section (`.text`) or `PT_LOAD#n` segment. The relative virtual address is used
rather than a file offset because the client address lives in the load image:
subtracting the base lands directly in ELF `sh_addr` space, so the section
lookup is exact, whereas a file offset would need a `p_vaddr`/`p_offset`
translation valid only where those are page-congruent.

**Mechanism.** `ct_bn.c`, `ct_rsa.c`, `ecdsa_ct.c` and `pfp31_mlkem.c` now
print both `*.base=` (candidate/canary) and `*.exe_base=` (driver).
`ct_release_gate.py` converts each frame before comparison, attributes it to the
DSO or the driver by testing the reported bases, and fails closed with
`RG_CT_LOAD_BASE_MISSING` when a base is absent; a frame outside both images is
`frame-outside-known-images`. `ct_witness_record.py` emits the relative form
and refuses such frames. Acceptance is unchanged and additive: digest, exact
top text, relative offset, section, ordered caller chain (image + offset +
section) and classification are all required. A witness with the wrong section
is `section-does-not-match-witness`.

The table was regenerated from retained/fresh runs for the seven subject
digests and both canary digests (261 entries: 37 per subject, 33 for the
pre-fix recombination DSO, 3 per canary). The canary
digest `9905dc99…` collapsed from 9 absolute entries to 3 relative entries —
the same three contexts had been recorded once per environment at different
absolute addresses, which is the defect in miniature.

**Venue (OOM record).** `free -g` reported `available` 13 GiB; the build floor
for a 4 GiB cap is 16 GiB, so the existing capped tools court
`openssl-rs-ctgate` was reused under the §24.4 reuse rule (declared peak below
half of `available`). The court's `memory.max` is 4,294,967,296 B and
`memory.peak` is 4,294,967,296 B, with `oom_kill 0`; one heavy command ran at a
time.

**Two-environment proof.** The same DSO `d90996fa…`, the same table
(`6f963732…`), two client layouts:

| run | layout | `ctrsa.base` | top absolute | relative | verdict |
|---|---|---:|---:|---:|---|
| `e1b4a8ac9c5b9d0d` | ordinary | `0x4852000` | `0x4d511a7` | `0x4ff1a7` | PASS (0) |
| `6f16529d84089351` | `LD_PRELOAD` no-op DSO | `0x4857000` | `0x4d561a7` | `0x4ff1a7` | PASS (0) |

The caller chain behaves the same: `rsa_ossl_private_encrypt` `0x4d53ef7` vs
`0x4d58ef7`, both `0x501ef7`; the driver's `run_crt` is `0x1c1d` relative to
the executable in both. `setarch -R` was not permitted in the court (seccomp),
so the layout change was made by preloading a shared object with no
constructors or intercepted symbols (`forensics/ct-release-gate/mmapshift.c`);
the current working directory and argv were confirmed not to move the valgrind
client base. The preload does not alter the measured path.

**Controls re-proved under the portable table.**

| control | artefact | identity | verdict | exit |
|---|---|---|---|---:|
| current | `d90996fa…` | `e1b4a8ac9c5b9d0d` | PASS | 0 |
| current, shifted layout | `d90996fa…` | `6f16529d84089351` | PASS | 0 |
| extra branch in accepted region | scratch `b05452de…` | `90130bbe85b64af4` | UNCLASSIFIED | 3 |
| pre-fix recombination | `67371d71…` | `322031836f013de2` | RECOMB | 1 |

The scratch DSO has no witness for its digest; the unit controls additionally
prove that the same digest and symbol one instruction past the recorded relative
offset is `UNCLASSIFIED`. The pre-fix DSO has its own export witnesses, so the
`RECOMB` class — not an identity miss — is what fails it.

**Remaining limit.** A *different build* still needs a re-record. The relative
offset makes a witness portable across environments with the same DSO; the
SHA-256 digest remains the binding, and a digest with no witnesses is
`UNCLASSIFIED` (as the legacy control shows). Relative offsets do not license
carrying a verdict to a rebuilt DSO.
