# CT-CURRENT-DIGEST — ctgrind re-run at the current release DSO

**Status: FINDING.** A secret-dependent conditional transfer is measured in the
current release `libcrypto.so.3` where the recorded evidence at older digests
said there was none. No source change was made. The measurement is at one
digest, `708eea8c…`, and transfers to no other digest.

This receipt covers the population named in `docs/CT-AUDIT-SCOPE.md` and
`docs/KERNEL-VERIFICATION.md` §3 whose ctgrind evidence was at an older digest:
DH width policy, BN exponentiation (window ladder), and RSA CRT.

## 1. Identity

| item | value |
|---|---|
| source commit (`git rev-parse HEAD`) | `1decab43ee3833329edfef027a61a1e7a850adfa` |
| `src` tree fingerprint (901 `.rs`, `LC_ALL=C sort`) | `650116e46bfa6e685527df768147efdee4f0205f3dd9f3b385a356aafa5ba643` |
| source diff (`src Cargo.toml Cargo.lock build.rs`) | empty (`e3b0c442…`), tracked dirty lines 0 |
| `src/bn/arith.rs` | `d4a575cbc854e2c8debbc0c5a5216c3c9871a360366663d6e93fc4e3eea695e0` |
| `src/dh/key.rs` | `567f119c8ee0ba3f5290f0385e7030f1f7dab9b32fd314fac8e8ca030e74de11` |
| `src/rsa/ossl.rs` | `efaf986c308494d2aa6153eb6814dba47dab30b36a1b3f0289c52ee58cceeeac` |
| rustc / cargo | `1.98.1 (48a229cea 2026-09-01)` / `1.98.1 (797e8a9bc 2026-08-05)` |
| cc | `Debian 12.2.0-14+deb12u1` |
| target / profile | `x86_64-unknown-linux-gnu`; `cargo build --release --lib --offline`; `[profile.release]` = `overflow-checks=true`, panic `unwind` |
| **distribution DSO** | **`708eea8c300d826b5797617f88dbd3004e03ab928b4b4b053527d13aa807aa3c`** (17,269,952 B) |
| build-id | `e4f905633ffe97a6c41c49af874a1388818cd95b` |
| `libopenssl_rs.a` | `e86161f943a9c7408e270eb406ef023c701274e131b4ddda470c781f7ef92620` |

The DSO digest equals the `libcrypto` identity named by `DS-CURL-HYBRID`
(`docs/TODO-LEDGER.md`, `forensics/downstream/curl-hybrid/DS-CURL-HYBRID.md`)
for the current candidate, so this is the current candidate artefact, not a
private rebuild.

**Venue / OOM.** Build in `openssl-rs-court:1` (cgroup `memory.max=8589934592`,
8 GiB; `RLIMIT_DATA` 6 GiB; `CARGO_BUILD_JOBS=4`, one heavy command at a time);
run in `openssl-rs-court-tools:1` (8 GiB, valgrind 3.19.0), because the minimal
image does not carry valgrind. Host `available` 29–30 GiB before each heavy
command. Build-court cgroup `memory.peak` `4636114944` B (unchanged by this
build and therefore an upper bound for it); run-court `memory.peak`
`217104384` B; `memory.events` `oom=0 oom_kill=0`. The release profile's
measured peaks in this repository are 2.69–3.56 GiB at a 4 GiB cap.

## 2. Instruments reused (nothing new)

| purpose | harness | binding |
|---|---|---|
| DSO-level BN exponentiation | `courts/phase18/timing/ct_bn.c` (`modexp`, `modexp_len`, `cmpcmp`, `cmpnaive`) | ARTEFACT (`708eea8c…` loaded via `LD_LIBRARY_PATH`; `ldd` and the loaded path were checked) |
| window ladder / width policy | `bn::arith::tests::ctgrind_secret_exponent_{window,policy_width}` (PFP-5 / PFP-8) | SOURCE (debug test binary `da9a385e…`, not the DSO) |
| RSA CRT | `rsa::ossl::tests::ctgrind_rsa_crt_secret_exponents` (PFP-7) | SOURCE (same test binary) |
| memory-borne canary | `evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c` on canary-B `1d919706…` (`forensics/mlkem-ct/build_canary.sh`, memory mode) | canary artefact (instrument control only; the canary was reused, not rebuilt at HEAD) |

The test binary is compiled from the same commit but is a **debug** build. Its
clean readings below do not transfer to the release DSO: the optimiser is the
subject here, and at `-O0` the masked select stays branch-free.

## 3. FINDING — `select_window_digit` lowered to a secret branch

DSO-bound, exponent contents tainted (`ct_bn.c` `mark_secret`, origin confirmed
with `--track-origins=yes`):

```
at 0x4DAD216: openssl_rs::bn::arith::run_mont_ladder
  by mod_exp_core_consttime_staged
  by mod_exp_core_consttime_from_parts_prepared
  by BN_mod_exp_mont_consttime
Uninitialised value was created by a client request
  at mark_secret (ct_bn.c:49)
ERROR SUMMARY: 1024 errors from 1 contexts
```

The instruction is `run_mont_ladder+0x1076` (`0x55b216`):

```
55b213: cmp %rcx,%rbx          ; rbx = window digit built from exponent bits
55b216: jne 55b1c5             ; j != digit -> skip the row
55b218: cmpq $0x4,0x88(%rsp)
...
55b230: movups ...(%r8,...)    ; table row
55b242: orps ...               ; out |= row          <- the masked select body
```

`rbx` is accumulated from `bt`/`setb` on the staged exponent (`55b0e1`–`55b0f0`),
so it is the secret window digit. The compiler has lowered
`select_window_digit`'s `constant_time_eq_s(digit, j)` mask into a branch on
`j == digit`; the OR body executes only on the secret-equality path. With
`w=4`, `entries=16`, `windows=64`, the branch executes `16 × 64 = 1024` times,
which is the observed error count.

The source comment at `src/bn/arith.rs:2918-2926` already states that the source
shape is not the evidence and that the clean reading was bound to DSO
`842efa27`; a toolchain or source change invalidates it. That is what happened.
The recorded evidence at `842efa27`/`66138460` (0 secret-derived, source-bound
ctgrind 0/0) does **not** transfer to `708eea8c`.

Reachability of the same carrier in this DSO (direct calls, resolved from the
symbol table): `dh_bn_mod_exp` (`0x3b4a20`) → `bn_mod_exp_mont_impl`
(`0x5589a0`) → `mod_exp_core_consttime_staged` (`0x55eb60`) → `run_mont_ladder`
(`0x55a1a0`, the leaking function); `BN_mod_exp_mont_consttime` reaches the same
staged/ladder path (the ctgrind stack above). `rsa_ossl_mod_exp` dispatches its
modular exponentiation through the RSA method pointer; the PFP-7 audit records
that driver as the same `100/18/2` carrier. The measured leak is therefore on
the DH and BN public paths, and is shared by the RSA CRT path; only the latter
is not measured at this digest.

Controls in the same run: `cmpcmp` 0 errors (silent negative), `cmpnaive` 4096
errors / 1 context (positive control fires). The instrument is live.

## 4. Per-kernel results

| kernel | taint | digest / binding | contexts | errors | canary | verdict |
|---|---|---|---|---:|---|---|
| `bn-window-ladder` | exponent contents | `708eea8c…` ARTEFACT (DSO `BN_mod_exp_mont_consttime`) | **1** (`run_mont_ladder+0x1076`) | 1024 | fires (§5) | **FAIL — secret branch** |
| `bn-cias-mont` | exponent contents | same DSO run (shared ladder + select) | **1** | 1024 | fires | **FAIL — secret branch** |
| `bn-cias-fixed` | exponent contents | same DSO run (shared ladder + select) | **1** | 1024 | fires | **FAIL — secret branch** |
| `bn-mont-sos` | exponent contents | same DSO run (select is schedule-independent) | **1** | 1024 | fires | **FAIL — secret branch** |
| `dh-width-policy` | exponent contents | same DSO run; policy-width test also run | **1** at DSO; 0 source-bound | 1024 at DSO; 0 at source | fires | **FAIL at `708eea8c`; the policy-width 0/0 is debug-only and does not cover the release** |
| `rsa-crt` | `d`, `dmp1`, `dmq1`, `p`, `q` | SOURCE only (`da9a385e…`); no artefact-level RSA ctgrind harness exists | 117 total, **0** in `run_mont_ladder`/`select_window_digit`/`mont_mul_*` | 96056 | fires | **NOT_RUN at `708eea8c`** (no DSO-level RSA harness); the shared select is measured leaky in the same DSO, so the release RSA path is implicated by the carrier but not measured |

In-crate controls: `window_control` and `policy_control` each 4 errors / 1
context (they fire). `rsa_exp_control` 97051/111 versus taint 96056/117: the
RSA baseline is noisy and the control's marginal context delta is not positive
in this run; the clean sensitivity evidence is the window/policy controls and
the canary, not the RSA total. This limitation is the same one PFP-7 recorded.

`modexp_len` (length also tainted) gives 1029 errors / 6 contexts: five at
`mod_exp_core_consttime_from_parts_prepared` (the stored-length copy) and the
same `run_mont_ladder` context. That copy is the expected location for a
length-dependent path; it does not remove the carrier finding.

## 5. Mandatory canary — the instrument fires on the memory-borne class

Canary-B (a `static mut` mask loaded volatile, then `je`), DSO `1d919706…`,
PFP-31 harness, ML-KEM-512:

| case | errors | contexts | `key::decap` contexts |
|---|---:|---:|---:|
| control (nothing tainted) | 0 | 0 | 0 |
| taint (64-byte FIPS-203 seed) | 1273 | 5 | **2** |

The two `key::decap` contexts are at `0x52ADCE0` (`0x52adce0 − 0x473ce0 =
0x4e3a000`, the canary branch through the DSO load base), matching
`forensics/mlkem-ct/RECEIPT.md`. **The instrument is demonstrated live on the
memory-borne class.** Without this the clean/debug readings would establish
nothing; with it, the DSO `run_mont_ladder` context is a real report.

## 6. What is established / NOT established

**Established at `708eea8c…`**

* The release DSO has a secret-dependent conditional transfer in
  `run_mont_ladder` (`select_window_digit` inlined) on the secret exponent
  digit; the instrument's taint origin is the marked exponent and the controls
  fire.
* The shared carrier means the recorded "0 secret-derived / 0 contexts" holds
  for no kernel that uses this ladder at this digest.
* The source-bound debug test reads 0/0 for the same source, which is exactly
  why `docs/KERNEL-VERIFICATION.md` §5.1 keeps source-bound taint separate from
  artefact evidence.

**NOT established / NOT_RUN**

* BINSEC `-checkct` relational verdict at this digest — `NOT_RUN` (the ML-KEM
  receipt's static-executable/solver blocker applies; not re-attempted).
* dudect / statistical timing — `NOT_RUN`; the magnitude and exploitability of
  the branch are not measured.
* Physical/microarchitectural channels — not modelled by memcheck.
* Artefact-level RSA CRT ctgrind — `NOT_RUN`; no DSO-level RSA harness exists
  and writing one was out of scope. The shared carrier is implicated, not
  measured.
* The non-carrier RSA contexts (117) are not classified here; they are the
  pre-existing `limbs`/`mont_set`/result-check residue PFP-7 records.
* The exact commit that introduced the lowering — not bisected. The most recent
  `src/bn/arith.rs` change is `15c4551e0` (350 lines, "division is value-based"),
  a candidate cause, not a conclusion.
* The P-256 rows (`p256-field-mont`, `p256-fixed-comb`, `p256-order-inverse`)
  were not re-run: their ctgrind evidence is bound to their own artefact
  digests and they were outside this task's named population.

## 7. Files

* `forensics/ct-current-digest/build_candidate.sh`, `build_test.sh`,
  `run_ctgrind.sh` (reuse of the existing harnesses; no new instrument)
* `forensics/ct-current-digest/targets-rml.json`
* `forensics/ct-current-digest/raw/build-inputs.txt`, `test-identity.txt`,
  `dso-harness-identity.txt`, `canary-identity.txt`, `run-meta.txt`
* `forensics/ct-current-digest/raw/dso-*.{log,stdout}`, `dso-summary.tsv`
* `forensics/ct-current-digest/raw/test-*.{log,stdout}`, `test-summary.tsv`
* `forensics/ct-current-digest/raw/canary-*.{log,stdout}`, `canary-summary.tsv`
* `forensics/ct-current-digest/raw/origins-modexp.log` (`--track-origins=yes`)
* `forensics/ct-current-digest/raw/branch-audit-rml.txt` (existing
  `binary_branch_audit.py`; inventory only, not a taint result)
