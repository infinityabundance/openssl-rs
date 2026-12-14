# Release Gates

Status: **constitution** (Phase 0).

## 1. Conservation strata (dependency-ordered phases)

Work proceeds in this order. Nothing is permitted to masquerade as complete
before its evidence exists.

| Phase | Conservation stratum |
|---|---|
| 0 | Constitution, authorities, claim algebra |
| 1 | Complete archaeology / API / ABI atlas |
| 2 | Distribution / ABI shell |
| 3 | Core runtime (allocation, threads, ERR, refcounts, ex_data, stacks, objects) |
| 4 | BIO + CONF + object database |
| 5 | BN + ASN.1 + DER/PEM |
| 6 | `OSSL_LIB_CTX` + provider core |
| 7 | EVP framework |
| 8 | Native cryptographic primitives |
| 9 | RAND / DRBG + entropy |
| 10 | Key formats + PKCS + STORE |
| 11 | X.509 + verification |
| 12 | CMS / OCSP / CMP / CT / TS and remaining `libcrypto` families |
| 13 | Legacy / deprecated compatibility |
| 14 | TLS / DTLS (`libssl`) |
| 15 | QUIC / ECH and modern SSL surface |
| 16 | CLI / config / filesystem contract |
| 17 | Downstream replacement court |
| 18 | Hostile fuzz / security / side-channel hardening |
| 19 | Performance / CPU dispatch |
| 20 | 3.6.4 custodian seal |
| 21 | Maintenance delta machinery |
| 22 | Authority exhaustiveness / whole-program compatibility atlas |
| 23 | Multitrack authority compatibility and OpenSSL lineage |
| 24 | Downstream-1000 replacement atlas and empirical drop-in corpus |
| 25 | Memory-safety atlas, unsafe trusted-computing-base census and historical CVE extinction court |

**Phase 25 is dependency-ordered after the downstream-1000 stratum, not after the highest
number.** It is admitted once Phase 24 is complete, and because Phase 24 requires Phase 23 (which
requires Phase 21, which requires Phase 22) the single edge transitively requires the multitrack
authority lineage, the maintenance-delta machinery and the authority archaeology; its crosswalks
additionally read Phase-18 hostile-fuzz evidence and Phase-22 whole-program reachability evidence,
so it depends on Phases 18, 22, 23 and 24. No existing phase is renumbered. The dependency is
declared rather than read off the numbers (`forensics/tools/phase_state.py`'s `REQUIRES`;
`docs/PHASE-25-MEMORY-SAFETY-SUBPHASES.md` section 0).

**Phase 24 is dependency-ordered after the multitrack authority stratum, not after the highest
number.** It is admitted once Phase 23 is complete, and because Phase 23 requires Phase 21 (which
requires Phase 22) the single edge transitively requires the authority archaeology, the
maintenance-delta machinery and the multitrack authority lineage; no existing phase is renumbered.
The dependency is declared rather than read off the numbers (`forensics/tools/phase_state.py`'s
`REQUIRES`; `docs/PHASE-24-DOWNSTREAM-1000-SUBPHASES.md` section 0).

**Phase 23 is dependency-ordered after the authority archaeology and the maintenance-delta
machinery, not after the highest number.** It is admitted once Phase 21 is complete, and because
Phase 21 requires Phase 22 the edge covers both; no existing phase is renumbered. The dependency
is declared rather than read off the numbers (`forensics/tools/phase_state.py`'s `REQUIRES`;
`docs/PHASE-23-MULTITRACK-SUBPHASES.md` section 0).

**Phase 22 is dependency-ordered out of number order.** Its evidence is the whole-program
archaeology every later implementation stratum leans on -- the X.509 verification engine most of
all -- so it must exist *before* Phase 11 finishes even though it is numbered 22. The dependency is
declared as a DAG rather than read off the numbers (`forensics/tools/phase_state.py`'s `REQUIRES`;
`docs/PHASE-22-SUBPHASES.md` section 8):

    0 -> 1 -> ... -> 10 -> 22 -> 11 -> 12 -> ... -> 21

Phase numbers remain historical names; the dependency is represented by the dependency.

**Not** the start: AES, SHA, RSA, TLS. That feels productive and works against
the architecture.

## 2. Phase exit rule

A phase does **not** end on implementation presence. Each phase ends with:

```
1  authority identity
2  obligation inventory
3  court manifests
4  raw captures
5  residual set
6  mutation / sensitivity evidence
7  resolution runs
8  FRF receipts
9  generated parity projection
10 Gemel checkpoint
```

Any open residual intersecting the claim scope **blocks** the claim.

## 3. Maturity levels

Evidence-backed, machine-enforced exit criteria. These are not marketing names.

```
L0  archaeology complete
L1  source / API shell
L2  ABI-load compatible
L3  libcrypto core semantic parity
L4  provider / EVP parity
L5  complete libcrypto claimed surface
L6  libssl protocol parity
L7  CLI / distribution parity
L8  downstream custodian court
L9  high-assurance custodian seal
```

## 4. Court taxonomy

Stable court families. A court observes **only** dimensions it can actually
detect, and is challenged with seeded mutations:

```
API-HEADER  ABI-SYMBOL  ABI-VERSION  ABI-LAYOUT  ABI-LINK  ABI-LOAD
MEM-OWNERSHIP  ERR-QUEUE  THREAD-STATE  BIO-STATE  CONF  OBJ-NID
BN  ASN1  DER  PEM  PARAM  LIBCTX  PROVIDER-LOAD  PROVIDER-DISPATCH
FETCH-PROPERTY  EVP-DIGEST  EVP-CIPHER  EVP-MAC  EVP-KDF  EVP-RAND
EVP-KEYMGMT  EVP-SIGNATURE  EVP-KEX  EVP-KEM  ENCODER  DECODER  STORE
X509  X509-PATH  PKCS  CMS  OCSP  CMP  SSL-STATE  SSL-WIRE  SSL-CALLBACK
DTLS  QUIC  CONFIG  CLI  DOWNSTREAM  BUILD-MATRIX
libcrypto-contamination
```

## 5. Priority order when the project becomes large

1. fix evidence infrastructure if it cannot observe the required behaviour;
2. fix architectural residuals;
3. fix ownership / error / state / concurrency residuals;
4. complete missing foundational machinery;
5. complete dependent API families;
6. expand hostile cases;
7. expand downstream coverage;
8. optimise.

Trivial APIs are never chosen merely to improve a completion percentage.

## 6. Safety testing

Continuously run appropriate combinations of `Miri`, address/thread/UB sanitizers,
fuzzing, property tests, stress tests and model tests. The **authority may
contain C undefined behaviour; the candidate must not reproduce it** merely
because one observed run yielded a certain result. Such cases are recorded as
compatibility boundaries.

No Rust panic may unwind through a C ABI boundary. Every exported FFI function
establishes an unwind boundary or otherwise guarantees non-unwinding behaviour.

## 7. Security review gates

Before promoting cryptographic families, review for: integer overflow; length
conversions; bounds; parser recursion; secret-dependent behaviour; panic
reachability across FFI; use-after-free; double free; refcount overflow; null
handling; allocator mismatch; unchecked pointer arithmetic; concurrency;
invalid state-machine transitions; provider unload races.

## 8. Future version policy

Seal one authority before moving. For later 3.6.x:

```
admit new authority -> regenerate atlas -> oracle/oracle differential
-> identify added/removed/changed obligations -> implement delta
-> re-run affected courts -> re-run selected global downstream courts
-> emit new receipts
```

OpenSSL 4.x is a major-family transition and gets a **new compatibility
profile**. An OpenSSL 3 receipt is never silently reinterpreted as evidence for
OpenSSL 4.

### Cutting a release of this crate

A release is a **sequence**, and one step of it is not optional: the crate version
is an input to generated evidence. Written down here because the first 0.0.10
attempt skipped step 3 and the `static gates` job's
`gen_frf_courts.py --check` is what caught it — the gate working, and a reminder
that a gate is not a procedure.

Step 0 is `python3 forensics/tools/release_gate.py --candidate "$(git rev-parse
HEAD)" --require-clean --require-docs-inputs --package <etp6-unpacked>` in the
court venue. A refusal
stops the sequence; the output is retained. The later steps make the candidate
green on its own account; they do not substitute for the gate.

Step 0b is the constant-time artefact gate (§8a). It takes the **built**
`libcrypto.so.3`/`libssl.so.3` pair and their digests, runs the existing
ctgrind drivers in the tools court, and refuses if a ladder/masked-select
carrier appears or if the memory-borne canary does not fire. It is separate
from the ETP-7 gate because it measures object code, not source or claims.
Its output table and logs are retained with the release record.

1. Land the stratum on `main` with the pipeline green (`court/pipeline.sh`, or the
   two CI jobs, which run the same steps).
2. Bump `version` in `Cargo.toml` **and** regenerate `Cargo.lock`, which records the
   crate's own version. `cargo publish --dry-run` refuses a dirty tree, which is how
   the second file was found.
3. Re-run every generator whose output carries the version:
   `python3 forensics/tools/gen_frf_courts.py`. Each court's `version_or_commit` comes
   from `Cargo.toml` through this tool, deliberately — the alternative is 143 YAML
   files edited by hand at every release, and the tool's `--check` is the guard that
   makes skipping it a failure rather than a silent lie. `grep -rl "$(cargo metadata
   --format-version 1 --no-deps | python3 -c 'import json,sys;
   print(json.load(sys.stdin)["packages"][0]["version"])')" .` lists the carriers.
4. `python3 forensics/tools/gen_frf_courts.py --check`,
   `python3 forensics/tools/render_docs.py --check` and `cargo fmt --all --
   --check` locally, so the release commit is green on its own account rather than
   on the strength of CI.
5. Push, and let `main` go green. A red `main` is not a state this project keeps, and since
   D138 it cannot be reached: `main` requires the three CI jobs, requires the branch to be up to
   date, requires a pull request, and enforces that for admins too. So a release lands by opening
   a pull request from the release branch and merging it once the three jobs report.
6. `cargo publish --dry-run`, then `cargo publish`, with `CARGO_TARGET_DIR` outside
   the repository so the packaging target directory does not collide with the
   crate's own.

OpenSSL 4.x is a major-family transition and gets a **new compatibility
profile**. An OpenSSL 3 receipt is never silently reinterpreted as evidence for
OpenSSL 4.

## The release gate (ETP-7)

`forensics/tools/release_gate.py` is the one machine decision a release is
required to pass. It is standard-library Python and refuses by default: an item
whose checker cannot run, whose package was not supplied, or whose evidence does
not exist is a refusal with a named rule, never a skip.

A release candidate passes only when all eleven items pass:

1. **candidate identity** — `HEAD` is the commit named by `--candidate`, and
   under `--require-clean` the worktree has no uncommitted tracked or untracked
   path (ignored paths excluded), because `cargo publish` packages the working
   tree;
2. **claim set** — `evidence/etp/claims.json` validates under the claim algebra
   and no claim is `CONTRADICTED`, `REFUTED`, or `WITHDRAWN`; no claim is
   `NOT_ESTABLISHED` while a graduation is requested; and no positive verdict
   rests on evidence whose declared state is `WITHDRAWN`, `REFUTED` or
   `NOT_ESTABLISHED`; and no current claim requires evidence that the identity
   triage marks `UNCERTIFIABLE` (`RG_CLAIM_UNCERTIFIABLE_EVIDENCE`) or
   `HISTORICAL` (`RG_CLAIM_HISTORICAL_EVIDENCE`). Both rules name the artefact;
   a `PARTIAL` claim is a current assertion and is included, while a claim
   already refused by its verdict is named once. A `RISK_ACCEPTED` claim (an
   authorised principal decision to proceed with named unresolved obligations)
   is recorded but does not satisfy the claim set as a positive result; a
   `SAFE_COMPATIBLE` verdict without the §7 closure is still refused by the
   algebra (`EG_GRADUATED_WITH_OPEN_OBLIGATION`,
   `EG_GRADUATED_WITHOUT_CLOSURE`), and a reconciliation may not raise a
   contradicted claim to it (`EG_RECONCILIATION_PROMOTION`);
2b. **identity triage** — `evidence/etp-t9/IDENTITY-TRIAGE.json` is present and
   bound to the committed dependency registry. An absent triage is
   `RG_TRIAGE_MISSING`; one bound to another registry, with a class outside the
   closed set, or with counts that disagree with its records is
   `RG_TRIAGE_STALE`. The triage's derivation and residual are described in
   `evidence/etp-t9/IDENTITY-TRIAGE.md` and `docs/EVIDENCE-FRESHNESS.md` §7;
3. **interop receipts** — `courts/phase18/interop/check_receipts.py` holds over
   the evidence (rules R1–R5);
4. **instrument register** — `forensics/tools/instrument_qualify.py check`
   validates the register and every executable control passes in the venue that
   ran it;
5. **external package** — a built ETP-6 package is present and its own
   `verify.sh` (or `etp6_verify.py`) passes; `--package` accepts the unpacked
   root or the `.tar.gz`, and an absent package is `RG_PACKAGE_MISSING` rather
   than "not applicable";
6. **documentation consistency** — `forensics/tools/docs_consistency.py` holds.
   A required build input that is absent (a gitignored `artifacts/` pair, an
   unbuilt authority source) is reported as `UNAVAILABLE`, never as a pass: the
   default run exits 0 for it so a clean checkout can run the portable gates, and
   release qualification must run `python3 forensics/tools/docs_consistency.py
   --require-inputs`, which fails closed on any `UNAVAILABLE`. A present-but-wrong
   input remains a `FAIL` in both modes. The admission gate takes that mode by
   `--require-docs-inputs` (and only then appends `--require-inputs`); without it
   the gate's own item 6 is the portable default, which reports but tolerates
   `UNAVAILABLE`.
7. **role authorisation** — the `release` action is `AUTHORISED` under
   `forensics/tools/authorisation.py` over its role record and action policy; a
   refused or not-run decision is `RG_AUTHORISATION_REFUSED`.
8. **thresholds** — the `release` threshold is `MET` over distinct established
   trust domains; an unmet, unreachable or not-run threshold is
   `RG_THRESHOLD_UNMET`.
9. **release policy** — the pinned A20 policy is `ADMIT`; a `DENY` decision is
   `RG_POLICY_DENIED`.
10. **transparency** — `forensics/tools/continuous_enforcement.py check` holds;
    an absent tool or record is `RG_TRANSPARENCY_TOOL_MISSING` or a
    `CE_REFUSED_*` refusal, never a skip.
11. **branch audit** — a recorded binary branch-audit result bound to the
    candidate's source and DSO is present, every secret-bearing path the project
    claims audited has a target in the record, and no audited target retains a
    secret-derived conditional transfer or secret-derived memory address. The
    record is read, not regenerated. An unresolved `jcc` is
    `RG_AUDIT_SECRET_BRANCH`; a secret-derived `setcc` consumed arithmetically is
    not a transfer; a secret-derived `cmov` is accepted only with register or
    fixed-address operands and a fixed condition address
    (`RG_AUDIT_CMOV_UNQUALIFIED`, `RG_AUDIT_SECRET_ADDRESS`); a path with no
    target is `RG_AUDIT_UNCOVERED_PATH`; a result measured at another DSO is
    `RG_AUDIT_IDENTITY_MISMATCH`; and an absent or unbound record is
    `RG_AUDIT_RECORD_MISSING`, `RG_AUDIT_RECORD_INVALID` or
    `RG_AUDIT_STALE_BINDING`, never a skip.

```bash
python3 forensics/tools/release_gate.py \
  --candidate "$(git rev-parse HEAD)" --require-clean --require-docs-inputs \
  --package /tmp/etp6-unpacked --json > release-gate.json
```

The command exits `0` only when nothing is refused. Otherwise it prints one line
per refused item naming the rule and the artefact, and exits `1`:

```
REFUSED RG_CLAIM_CONTRADICTED ETP0-CLM-004: verdict CONTRADICTED -- <basis>
REFUSED RG_CLAIM_UNCERTIFIABLE_EVIDENCE ETP0-CLM-034/artifacts/phase25/summary.json: ...
REFUSED RG_CLAIM_HISTORICAL_EVIDENCE ETP0-CLM-029/forensics/.../CLOSURE.md: ...
REFUSED RG_PACKAGE_MISSING -: no --package was supplied; ...
```

The gate's real output on the tree that introduced it is recorded verbatim in
`evidence/etp7/RECEIPT.md` §3; that run, at `8a697aa7e`, refused four
`RG_CLAIM_CONTRADICTED` items because the claim set then conjoined to
`CONTRADICTED`. It is history. At candidate `2d31a23fb` the same claim set
conjoins to `SUPERSEDED` (33 blocked members, 37 open obligations) and the gate
refuses 31 items: 19 `RG_CLAIM_UNCERTIFIABLE_EVIDENCE`, 11
`RG_CLAIM_HISTORICAL_EVIDENCE` and `RG_PACKAGE_MISSING`. The current refusal is
about the identity of the evidence the claims cite, not about a contradicted
claim, and `evidence/etp/claims.json` is unchanged between the two runs. Both
runs are recorded verbatim in that receipt (§3 at `8a697aa7e`, §9 at
`2d31a23fb`). Either way the refusal is the gate working, not a defect in it,
and neither run is a pass.

**Currency at the current head (2026-11-25).** The `2d31a23fb` run is history
too: that commit is on no branch and is not an ancestor of the current head
`f5d9515cf` (merge-base `6eb619dfb`). The full gate is `NOT_RUN` at
`f5d9515cf`; `evidence/etp7/RECEIPT.md` §10 records the provenance, the
unchanged claim-set digest (`2968ffd…`), the current `conjoin` scalars
(`SUPERSEDED`, 33 blocked members, 37 open obligations) and the exact commands
that would regenerate the gate. No reader should take §3 or §9 as a result at
this head.

`--self-test` proves the gate refuses each failure class it claims to cover: a
contradicted claim, a positive verdict over withdrawn evidence, an uncertifiable
dependency, a historical dependency, a missing triage, a stale triage, a failing
receipt, an invalid register, a missing package, a failing package verifier, a
documentation inconsistency, an unresolved secret-derived branch in the
branch-audit record, a record measured at another DSO, an uncovered
secret-bearing path, a secret-derived `cmov` without recorded operands and a
secret-derived memory address, plus positive controls for a derived dependency,
the real documentation checker and the repaired branch-audit record. The
self-test calls the real checkers on constructed fixtures; it does not assert
against the current evidence state.

### Release policy

> **A release published without a passing `release_gate.py` run is a policy
> violation.** The gate's output — the identity line, the recorded checks and
> every `REFUSED` line — is retained with the release record (`--json` for the
> machine-readable form). A green CI run is not a release gate; CI is not a
> release and this gate is not a test suite.
>
> The gate is run in the qualified court venue. Its instrument item is
> venue-bound and fails closed elsewhere; running it on a bare host does not
> produce a weaker pass, it produces a refusal.

### Known gap: no automatic enforcement

There is no release script and no tag-triggered `cargo publish` path in this
repository, so the gate is a documented, mandatory **manual** step in the
release sequence above. Nothing in automation currently prevents a maintainer from
publishing without it. The change that would close the gap is a tag-triggered
workflow that (a) runs `release_gate.py` in the qualified court image, (b)
requires the ETP-6 package as an uploaded artefact, and (c) protects the release
tag on the gate's check. That is CI/infrastructure work with its own
justification, and it is recorded here rather than implied to exist.

Because no release workflow exists, the strict documentation command is the one
the operator runs: the Step 0 invocation above carries `--require-docs-inputs`,
which makes item 6 fail closed on an `UNAVAILABLE` input. When the tag-triggered
workflow is created it must pass the same flag. Strict mode must **not** be added
to `qualification.yml`'s `static` job: that job stands the authority source tree
down before its static steps, so `generated-obj-table` is `UNAVAILABLE` there by
design and the strict flag would refuse on an intentional absence rather than a
defect.

## 8a. Constant-time artefact gate (`ct_release_gate.py`)

`forensics/tools/ct_release_gate.py` is a second fail-closed release gate. It
exists because the 2026-12-03 ctgrind catch — a secret-dependent transfer in
`run_mont_ladder` (`cmp %rcx,%rbx; jne`) — appeared **only in the optimised
DSO**, so no source test could have covered it. The measurement has to bind to
the released object code.

### Interface and refusal

The gate takes an **already-built** pair and the digests it is told to expect:

```bash
python3 forensics/tools/ct_release_gate.py \
  --libcrypto artifacts/phase2/install/lib/libcrypto.so.3 \
  --libcrypto-sha256 <sha256> \
  --libssl    artifacts/phase2/install/lib/libssl.so.3 \
  --libssl-sha256 <sha256> \
  --canary-dso <canary-B libcrypto.so.3> \
  --canary-sha256 <sha256> \
  [--include <dir>] [--rsa-key <der>] [--json <report.json>] \
  [--retain-root <durable-dir>] [--no-retain] \
  [--source-commit <rev>] [--src-fingerprint <sha256>]
```

There is **no implicit current build**: every digest is required, and a
mismatch is `RG_CT_LIBCRYPTO_DIGEST` / `RG_CT_LIBSSL_DIGEST` /
`RG_CT_CANARY_DIGEST` with exit **2**. It also refuses outside the court
(`RG_CT_NOT_IN_COURT`) and without `valgrind`, `cc` or `ldd`; the runners must
be the `openssl-rs-court-tools:1` image. Refusal is never a pass.

`--retain-root` defaults to `forensics/ct-release-gate/runs`. The complete raw
output (every per-entry memcheck log and stdout, the summary table and the JSON
report) is written to `runs/<identity>/` with an `IDENTITY.txt` recording the
source commit, the 901-file `src` fingerprint, both DSO digests and the canary
digest. An identity that already exists is refused (`RG_CT_RETAIN_EXISTS`,
exit **2**), never overwritten. `--no-retain` is for ad-hoc runs only.
`--source-commit` / `--src-fingerprint` record the build identity when the DSO
was built from a different commit than the checkout running the gate.

### Mandatory matrix

The required set is not advisory; a run that omits any of it fails with
`RG_CT_MATRIX_INCOMPLETE`. The current set is: `bn-modexp`; RSA `crt`,
`crt_exp`, `crt_primes`, **`crt_dec`** and `noncrt`; ECDSA signing; the two
P-256 fused-CIOS rows (`p256-fused-mul`, a public-operand verification selection
proof, and its mandatory forced-off `p256-fused-mul-generic` signing fallback);
`aes-gcm` and its forced-off `aes-gcm-portable` fallback; and ML-KEM
decapsulation at **512, 768 and 1024** (`MLKEM_PARAMS` in the script).

`aes-gcm` is the bulk-symmetric path a fused VAES kernel will optimise. It
must have its own gate entry and its own fallback measurement before such a
kernel ships: `aesgcm_ct.c` encrypts a fixed 256-byte plaintext with a fixed
IV under a tainted AES-256 key through `EVP_EncryptInit_ex` /
`EVP_EncryptUpdate` / `EVP_EncryptFinal_ex`. The `aes-gcm-portable` row runs
the same driver with `OPENSSL_ia32cap=~0x0200000000000000`, clearing the
AES-NI bit (logical vector 0, bit 57) that `src/runtime/cpu.rs` honours; the
dispatcher gates VAES on `has_aes()` as well, so the hardware path is fully
off. The driver reads the same bit back and exits non-zero if the override is
not in force. The literal alone is not proof that the shipped DSO honoured it,
so the driver also queries the library's own `has_aes()` predicate through
`EVP_aes_128_cbc_hmac_sha1()` (NULL exactly when the bit is off), prints
`path=portable`, and exits 2 with `portable_path_not_proven` if the hardware
arm is still selectable. The gate accepts the portable row only on that
selected-path marker, never on the shared `returned=1` line alone, so the
fallback cannot be silently measured on the hardware path. The row's driver is
new (`courts/phase18/timing/aesgcm_ct.c`); the other rows reuse their drivers
unchanged.

### Drivers used

| entry point | driver | taint |
|---|---|---|
| BN exponentiation | `courts/phase18/timing/ct_bn.c` (`modexp`) | exponent contents |
| RSA CRT | `courts/phase18/timing/ct_rsa.c` (`crt`, `crt_exp`, `crt_primes`, `crt_dec`, `noncrt`) | the five taint modes |
| ML-KEM decapsulation | `evidence/performance-frontier/campaigns/PFP-31/pfp31_mlkem.c` (`--mode taint --param 512|768|1024`) | FIPS 203 seed |
| ECDSA signing | `courts/phase18/timing/ecdsa_ct.c` (`ecdsa`) | message digest |
| P-256 fused CIOS (`p256-fused-mul`, `p256-fused-mul-generic`) | `courts/phase18/timing/ecdsa_ct.c` (`ecdsa-fused` = verification selection, `ecdsa-generic` = secret signing) | none (public verification) / message digest (secret signing) |
| AES-256-GCM (`aes-gcm`, `aes-gcm-portable`) | `courts/phase18/timing/aesgcm_ct.c` (`gcm`, `gcm-portable`) | AES key (plaintext/IV public) |

On its first measured execution the new AES-GCM rows have no witnesses and no
residue attribution. Both arms are expected to be silent: the AES-NI/VAES arms
are branch- and address-independent of the key, and the shipped portable arm is
the constant-pattern fixed-slice circuit (`src/aes/portable.rs`), not a
secret-indexed S-box/T-table. Silence does not prove which arm ran, so the
`gcm-portable` row is accepted only when its driver prints the selected-path
marker backed by the library's own `has_aes()` observable. If a context does
surface, it has no classification yet and the run fails closed as
`UNCLASSIFIED` (exit 3). That is the correct first result. The witness-delta
step must then run `forensics/tools/ct_witness_record.py` over the retained run,
add the measured classes to `SYMBOL_REGISTRY` (they are deliberately empty in
the script until then), record `WITNESSES`, and re-run. No witness is
fabricated before that measurement.

The P-256 fused-CIOS rows have opposite subjects. `p256-fused-mul` drives ECDSA
**verification** (`ECDSA_do_verify`) through the double-scalar `u1·G + u2·Q`
multiply — the only production caller that passes `OperandClass::Public`. The
operands are public, so nothing is tainted and the row proves *selection*, not
secret-dependence: the driver prints
`returned=1 cios=1 public_operands_only=1 workload=verify`, backed by the
`cios::supported()` predicate (`has_bmi2() && has_adx()`, logical vector 1 bits 8
and 19), and the gate refuses a signing-driven line. `p256-fused-mul-generic`
drives the secret **signing** workload with `OPENSSL_ia32cap=:~0x80100:::`,
clearing those bits so `Mont<FieldDomain>` takes the generic Montgomery
schedule; the driver reads the mask back and exits non-zero if the override is
not in force. This row is mandatory and cannot be skipped.

Both rows have distinct profiles and initially no witnesses. The `p256_fused`
registry is empty because the verification row taints no secret (a signing
context there would mean the wrong workload ran); the `p256_generic` registry
repeats the recorded ECDSA signing-path residues. The fused kernel itself has no
attribution, so a context from it is `UNCLASSIFIED`. On the first measured
execution a context-free row needs no witness; any context must be derived from
the retained run with `ct_witness_record.py` and re-reviewed before the row can
pass. No witness is fabricated. The Rust forced-off control is
`ec::p256::cios::tests::cios_forced_fallback_matches`.

**The fused arm is public-only (2026-12-12).** Because the fused row's operands
are public and the policy keeps them so, **no constant-time requirement attaches
to `p256-fused-mul` while the policy holds**, and no CT pass is claimed for it.
If the fused arm is ever extended to secret operands, a native CT gate entry is
mandatory before it ships: a newer instrument whose guest CPUID exposes BMI2/ADX,
or a binary branch/address audit plus dudect on real hardware.

**Instrument capability versus host capability (2026-12-12).** The fused
predicate is evaluated against the *instrument's* CPUID, not the physical host.
valgrind 3.19 models neither BMI2 nor ADX
(`coregrind/m_machine.c::VG_(machine_get_hwcaps)` knows BMI1 and AVX2 only), so
under this gate's ctgrind run both bits read 0 on any runner and the fused arm
cannot be selected or executed. A hard `cios=1` requirement there is
unsatisfiable and reads as a CT failure when it is not one. `ecdsa-fused`
therefore exits **77** with a named
`cios_unavailable reason=public_operands_only+instrument_cpu_lacks_bmi2_adx`
marker that records both the public-operand policy and the instrument limit; the
gate verifies the marker and records the row as **`SKIP`** (never `PASS`), still
running the mandatory forced-off generic row. The run verdict becomes
`PASS_WITH_SKIP`. It still exits 2 if the CPU has both bits but the inherited
`OPENSSL_ia32cap` clears one, so a stray override cannot silently downgrade the
row, and it exits 2 for any fused row that runs on a capable instrument without
the `cios=1 public_operands_only=1 workload=verify` marker. No CT evidence is
claimed for the fused arm while it is skipped.

The gate also runs the drivers' own controls (`cmpcmp` must be silent,
`cmpnaive` must fire, `modexp_len` must fire without a carrier), a
**recombination sensitivity control** (`crt_dec` with `p,q,d,dmp1,dmq1`
tainted; it must be silent on a fixed-width recombination and fires when
`BN_sub`/`BN_mul` reappear on that path), and the **memory-borne canary** from
`forensics/mlkem-ct/build_canary.sh NAME memory`. A run in which the canary
does not produce a `key::decap` context is a **failure**, not a pass: without a
firing memory-borne control, a zero on the candidate establishes nothing about
the class that was missed before.

### Fatal classes, classification and exit codes

The gate fails when a memcheck error's **top frame** is one of the BN ladder or
masked-selection carriers (`run_mont_ladder`, `select_window_digit`,
`mont_mul_*`) or the ML-KEM implicit-rejection carrier (`ml_kem::key::decap`).
It separately fails the **recombination class**: a variable-time `BN_sub`,
`BN_mul` or limb helper reached through `rsa_crt_recombine_smooth` /
`rsa_ossl_mod_exp` (the F-CT-RSA-CRT-RECOMB mechanism).

### Witness-keyed classification (symbol is necessary, not sufficient)

The gate no longer accepts a context because its **top-frame symbol** matches a
profile pattern. Acceptance is a `Witness` record, and every element is
required:

```
(dso_sha256, profile, top-frame text,
 load-image-relative offset range, containing section/segment,
 caller frames, inline_top)
```

`WITNESSES` in `ct_release_gate.py` is the table. Each entry records the exact
instruction as a `[lo, hi]` range of **load-image-relative offsets** and the
section (or `PT_LOAD#n` segment) that contains it, **together with the SHA-256
of the DSO it was measured on**. An offset is the valgrind client address minus
the load base of the image that contains the frame: the candidate/canary DSO,
or the driver executable for a driver frame. The drivers print both bases
(`*.base=` and `*.exe_base=`); a missing base is a hard failure
(`RG_CT_LOAD_BASE_MISSING`), never a comparison against absolute addresses. The
ordered caller chain stores, per frame, its image, relative offset and section.
The table is generated from a retained run by
`forensics/tools/ct_witness_record.py`; the recorder only *proposes* entries, it
never accepts a context.

The relative virtual address is used rather than a file offset because the
valgrind client address lives in the load image, so subtracting the base yields
exactly the ELF `sh_addr` space and the section lookup is direct. A file offset
would additionally require a `p_vaddr`/`p_offset` translation that is only
valid where those are page-congruent. The relative offset is invariant under
ASLR and mmap-layout changes; the SHA-256 digest, not the address, binds the
artefact.

A context must match the symbol **and** fall inside the relative offset range
**and** in the recorded section **and** carry the recorded caller frames (each
with its image, relative offset and section) **and** the run's `libcrypto`
digest must equal `dso_sha256`. A context that matches the symbol but sits
outside the range is `UNCLASSIFIED` (exit 3), not accepted. A different build
has a different digest and has no witnesses, so it cannot silently inherit
this candidate's verdict: it is `UNCLASSIFIED` until its own witnesses are
recorded. **A different build still needs a re-record**: the relative offset is
portable across environments, not across builds, because the digest remains
the binding.

Every remaining context is accepted only through such a witness and is tagged
as exactly one of:

* **authorised-boundary** — an explicitly authorised declassification or
  fixed-width export (e.g. `BN_bn2binpad` for a public signature);
* **inherent-fault-decision** — a one-bit decision inherent to fault handling
  (e.g. the fixed-width `(vrfy - I) mod n` OR-fold, or the ML-KEM pairwise
  consistency check);
* **known-and-attributed-residue** — a recorded non-carrier class with its
  attribution (e.g. the ECDSA nonce setup, ML-KEM matrix expansion).

A context that matches none of these, or matches a symbol without its witness,
is **`UNCLASSIFIED`**. That is a failure, with the distinct exit code **3**, so
a newly appearing secret-bearing context inside an already-accepted function
cannot pass silently. `UNCLASSIFIED` takes precedence over the carrier verdict
when both appear: the gate can no longer claim its residue taxonomy is complete,
while the carrier/recombination rows are still recorded as fatal.

| code | meaning |
|---|---|
| `0` | PASS — required matrix complete, zero carrier/recombination contexts, every context classified, canary fired, controls behaved |
| `1` | FAIL — a carrier or recombination context appeared, the canary did not fire, a control misbehaved, a driver did not complete, or the required matrix was incomplete |
| `2` | REFUSED — missing path, digest not supplied/mismatched, no court/tooling, fixture identity changed, or the retained identity already exists |
| `3` | UNCLASSIFIED — a secret-bearing context matches no authorised class; the gate fails closed |

### Residue-class occurrence rank (annotation, not a pass/fail rule)

`known-and-attributed-residue` is a container, not one class. The gate now
annotates every accepted residue context with an estimate of how often its
non-default (leak-relevant) event occurs per operation, and orders the residue
list by that estimate. The annotation changes no acceptance, mandatory-matrix,
exit-code, canary, control or PASS/FAIL rule. It is bound to the candidate
digest `d90996fa…`, first recorded at run `6ba0f75e81e449a4`; the portable-table
re-run `e1b4a8ac9c5b9d0d` reproduces the same classification table. It is
written to `forensics/ct-release-gate/RESIDUE-RANKING.json` (human table:
`RESIDUE-RANKING.md`; derived report:
`evidence/ct-residue-ranking/report.annotated.json`). The rank is by the
**highest-frequency supported configuration** (P-521 for curve-generic EC
classes, P-256 for P-256-only classes, all ML-KEM parameter sets); the
gate-measured P-256 value is shown where it differs, so a P-521 leak is not
hidden under a P-256 measurement.

| rank | residue class (profile) | observed | non-default event | estimate/op | arithmetic |
|---:|---|---:|---|---|---|
| 1 | ML-KEM matrix expansion (`mlkem`) | 2 per parameter set; 6 entry + 2 canary | 12-bit draw rejected (`d >= 3329`) | **≈ 1** (hundreds) | `767/4096 = 0.187255859375` per draw; `256·767/3329 = 58.9823` per scalar; `rank²` scalars → **235.93 / 530.84 / 943.72** per 512/768/1024 expansion |
| 2 | ECDSA nonce import (`ecdsa`) | 1 | zero top limb in the imported value | **2^-16** (P-521; gate 2^-64) | P-521: 66-byte import = 528 bits, top limb 16 bits → `2^-16`; after the 7-bit truncation the 521-bit value has a 9-bit top limb → `2^-9`. P-256 gate: 4 limbs, top limb 64 bits → `2^-64` (5.4210e-20). P-384: 6 limbs, top limb 64 bits → `2^-64` |
| 3 | ECDSA nonce derivation (`ecdsa`) | 1 | candidate `>= n` (redraw) | **2^-32** (2.3283e-10) | `(2^256 − n)/2^256 = 2.3283e-10`; leading term `(2^32−1)·2^192`, so `≈ 2^-32` |
| 4 | ECDSA signature assembly (`ecdsa`) | 1 | zero low limb in the `BN_is_zero` scan | **2^-64** (5.4210e-20) | `limbs::is_zero` scans from limb 0; first zero limb → `2^-64`; `s == 0` retry `1/n ≈ 2^-256`. The published-`s` normalising store is a separate sub-event: P-384 `2^-64`; P-521 9-bit top limb → `2^-9` |
| 5 | ECDSA nonce setup (`ecdsa`) | 2 | `k == 0` or `r == 0` (redraw) | **2^-255** (1.727e-77) | `P(k=0) ≈ 2^-256`; `P(r=0) ≈ 2^-256`; two tests → `≈ 2^-255` for P-256. P-384 `≈ 2^-383`; P-521 `≈ 2^-520` |
| 6 | ECDSA fixed-base multiplication (`ecdsa`) | 1 | `affine.infinity != 0` | **0** (upper bound 2^-63) | `k == 0` is rejected before the call (`ecdsa_ossl.rs:615`), so the recorded branch is unreachable. If the instruction is instead the inlined affine export, two coordinates give at most `2·2^-64 = 2^-63` at P-256 |

**A probability annotation is not a severity claim.** A rare event can still be
decisive if an attacker can repeat it. The rank only prevents a frequent
residue from hiding beside a structurally unreachable one. The estimates assume
a uniform input (hash output, RNG draw or uniform scalar) and the stated curve
width; a non-uniform input changes the probability.

The curve sensitivity is the same arithmetic at another width: a P-384
coordinate is exactly 6 limbs, so a zero top limb is `2^-64`; a P-521 coordinate
is 8 full limbs plus 9 bits, so its top limb is zero about `2^-9` — roughly once
per 512 coordinates, several times per scalar multiplication across ~521 steps
if several coordinates are canonicalised per step.

None of the six classes is `UNESTIMATED`: each has a public-geometry or
source-guard estimate. The fixed-base class is `0` on the measured branch, with
`2^-63` as the explicit upper bound if the recorded instruction is the inlined
affine export rather than the infinity test.

The symbol catalogue is per measurement profile and tight to the recorded
candidate. A broad pattern that could absorb an unrelated mechanism is a defect
in the gate, not a convenience. The catalogue does not decide acceptance; only
the witness table does.

### Negative controls (recorded)

The gate was run against four recorded artefacts. All four runs are retained
under `forensics/ct-release-gate/runs/` and were re-run under the witness table:

* current re-bound candidate DSO `d90996fa…` (source `440355272` + EC fixes,
  canary `9905dc99…`), portable witness run identity `e1b4a8ac9c5b9d0d`:
  **PASS**, exit **0**; see receipt §10–§12 and the residue-class ranking above.
  `6ba0f75e81e449a4` is the earlier record of the same DSO under the
  absolute-address table; it is retained as history, not re-read under the
  portable table. The `a64e009e…` run below is the earlier candidate and
  remains a retained control.
* earlier candidate DSO `a64e009e…` (source `282f21615`, canary `9905dc99…`),
  witness run identity `bcbefedce12a52e3`: **PASS**, exit **0**. The witness
table contains entries for this digest. `crt`/`crt_exp`/`crt_primes` each
  report 4 contexts (3 `BN_bn2binpad` authorised-boundary, 1
  `rsa_ossl_mod_exp` inherent-fault-decision); `crt_dec` reports 1 (the same
  fault decision); `noncrt` 9 authorised-boundary; ECDSA 6 known residue;
  ML-KEM 512/768/1024 each 3 (2 matrix-expansion residue, 1 pairwise fault
  decision); 0 carriers, 0 recombination, 0 unclassified. The canary fires 2
  `key::decap` contexts. Every accepted context matched its recorded instruction
  address and caller chain.
* pre-fix recombination DSO `67371d71…` (source `76f49e5c8`), witness run
  identity `19e5bec57e9655cf`, which has **zero ladder carriers**: **FAIL**,
  exit **1**, verdict `RECOMB`. Its authorised export contexts have their own
  recorded witnesses, so the recombination class — not an artefact-identity
  miss — is what fails it: `crt`, `crt_exp`, `crt_primes` and `crt_dec` each
  carry 8 recombination contexts, and `control-recomb` fires.
* legacy pre-fix DSO `708eea8c…` (source `1decab43`), witness run identity
  `9895212d538fbf30`: **UNCLASSIFIED**, exit **3**. No witness table exists for
  this digest, so its `BN_bn2binpad`/ECDSA/ML-KEM contexts are unclassified as
  well as its carrier rows (`bn-modexp`, `crt`, `crt_exp`, `crt_dec`, `noncrt`,
  length control) firing. The distinct exit shows the fail-closed acceptance
  check; the carrier rule itself is unchanged.
* **moved-context control**, scratch DSO `b05452de…` (built from a git worktree
  at `target/ct-witness-scratch-src`, never shipped source), witness run
  identity `6e08a5723e5864c1`: **UNCLASSIFIED**, exit **3**. An extra
  secret-dependent conditional was inserted inside the accepted
  `BN_bn2binpad` export. `rsa-crt` reports 5 contexts instead of 4 (three
  `BN_bn2binpad` contexts plus the new one at `0x49fb9fb`), and none is covered
  by a witness for the scratch digest. This is the control that a new
  secret-bearing branch inside an already-accepted function cannot inherit the
  function's verdict.

### Portability control: relative offsets (P1, 2026-12-04)

The same candidate `d90996fa…` was measured twice under different client mmap
layouts. Run `e1b4a8ac9c5b9d0d` is the ordinary layout; run
`6f16529d84089351` preloads `court/tmp/ctportable/libmmapshift.so`, a no-op
shared object that only moves the mapped base. Both use the same witness table
(`6f963732…`) and both are **PASS**, exit **0**. The absolute addresses differ
while the witness offsets are identical:

| frame | run A absolute | run B absolute | both relative |
|---|---:|---:|---:|
| `rsa_ossl_mod_exp` | `0x4d511a7` | `0x4d561a7` | `0x4ff1a7` |
| `rsa_ossl_private_encrypt` | `0x4d53ef7` | `0x4d58ef7` | `0x501ef7` |
| `run_crt` (driver) | `0x109c1d` | `0x109c1d` | `0x1c1d` (exe-relative) |

`ctrsa.base` moved `0x4852000 → 0x4857000`; the DSO-relative offsets did not.
The scratch DSO `b05452de…` remains **UNCLASSIFIED** (run
`90130bbe85b64af4`, exit 3) and the pre-fix recombination DSO `67371d71…`
remains **FAIL/RECOMB** (run `322031836f013de2`, exit 1). The acceptance rule is
unchanged: digest, exact top text, relative offset, section, ordered caller
chain and classification are all still required.

A cheap witness control lives in
`forensics/tools/tests/test_ct_release_gate.py`: it drives `witness_for` with an
 exact witness, the same symbol one instruction past the range, the same context
 on a different digest, and a changed caller chain, and checks the mandatory
matrix. The address-past-range case is the direct unit proof that symbol match
 alone does not accept.

### Retention layout

```
forensics/ct-release-gate/runs/<identity>/
  IDENTITY.txt      source commit, src fingerprint, both DSO digests, canary,
                    gate_sha256, witness_table_sha256, ld_preload (layout
                    control; "none" for an ordinary run)
  summary.txt       verdict, exit code, identity, summary table
  report.json       machine report with per-row classification and the witness
                    table / witness hits used
  logs/<row>.log    raw valgrind log for every entry point and control
  logs/<row>.stdout raw driver stdout
```

The gate refuses to write a second record for the same identity
(`RG_CT_RETAIN_EXISTS`, exit 2).

### CI

The gate is wired as a **separate** workflow, `.github/workflows/ct-gate.yml`,
scoped to pushes to `release/**` and to `workflow_dispatch`. It is **not** part
of `.github/workflows/ci.yml` and is **not** a required check. It needs the
tools image (valgrind is absent from the minimal court image), a built
production authority (for the public headers the drivers compile against), an
already-linked distribution pair, and a canary DSO; that is a heavy job, and the
workflow names it as such rather than adding it to the push path. It uploads
the retained run directory. A candidate whose exact DSO and canary digests have
no recorded witness fails closed with exit 3 (`UNCLASSIFIED`); recording
witnesses with `forensics/tools/ct_witness_record.py` remains a deliberate,
reviewed step and is not performed by CI. See `docs/CI.md`.

## 9. Definition of success

The project is successful when, for explicitly stated authority versions, build
profiles and platforms, all of `docs/CUSTODIAN_CONTRACT.md` §6 holds, including
binary substitution where the ABI contract allows, and FRF can compile the parity
claim from immutable receipts. Nothing less is a custodian seal.

When behaviour remains unknown, say `UNKNOWN` with precision. Unknown is a
research result. It is never traded for confidence theatre.

## 10. Earned-trust constitution gate (ETP-T14)

`docs/EARNED-TRUST.md` states the standing commitments this project makes about
claims, one article each. This section wires the constitution into release
policy.

**A release is admissible only when every article whose scope the release enters
is satisfied, and only the gate items below may evidence that satisfaction.** An
article is *covered* by a gate item when that item refuses a condition the
article names in its `Refused when` field, for a release artefact. An article is
not covered by an item that merely mentions the same subject.

| gate item | articles it evidences | what the item refuses |
|---|---|---|
| `gate-1` — candidate identity (`release_gate.py` item 1) | Article 2 | `HEAD` is not the commit named by `--candidate` (`RG_CANDIDATE_UNRESOLVED`, `RG_CANDIDATE_NOT_CHECKED_OUT`), or the worktree is dirty under `--require-clean` (`RG_CANDIDATE_DIRTY`) |
| `gate-2` — claim set (`release_gate.py` item 2) | Article 1, Article 2, Article 3, Article 4, Article 10, Article 11 | the claim set fails its schema or laws (`RG_CLAIMS_INVALID`); a claim is contradicted, refuted or withdrawn (`RG_CLAIM_CONTRADICTED`, `RG_CLAIM_REFUTED`, `RG_CLAIM_WITHDRAWN`); a graduation is requested over `NOT_ESTABLISHED` (`RG_CLAIM_NOT_ESTABLISHED`); a positive verdict rests on withdrawn, uncertifiable or historical evidence (`RG_CLAIM_WITHDRAWN_EVIDENCE`, `RG_CLAIM_UNCERTIFIABLE_EVIDENCE`, `RG_CLAIM_HISTORICAL_EVIDENCE`); the validator also refuses an outrunning verdict, a graduation with an open obligation, a blocked aggregate cell, an unbound or failing `SAFE_COMPATIBLE` closure, a self-declared policy and an unresolved contradiction |
| `gate-2b` — identity triage (`release_gate.py` item 2b) | Article 2, Article 10 | the triage is absent (`RG_TRIAGE_MISSING`) or bound to another registry, with an out-of-set class or counts that disagree with its records (`RG_TRIAGE_STALE`) |
| `gate-3` — interop receipts (`release_gate.py` item 3) | Article 4 | a receipt fails rules R1–R5 (`RG_RECEIPT`): a withdrawal that names no successor, a live receipt marked withdrawn, a non-zero harness exit with no failed-script record, a manifest log that is absent or digest-mismatched, or a count the manifest did not derive |
| `gate-4` — instrument register (`release_gate.py` item 4) | Article 3, Article 8 | the register is absent or invalid (`RG_INSTRUMENT_REGISTRY_MISSING`, `RG_INSTRUMENT`); an executable control fails; a `RECORDED` control is presented as a pass; an instrument entry states no soundness limits, scope, failure modes or disclaimer |
| `gate-5` — external package (`release_gate.py` item 5) | Article 2 | no package was supplied (`RG_PACKAGE_MISSING`), the package cannot be unpacked or verified (`RG_PACKAGE_INVALID`), or its own `verify.sh` fails (`RG_PACKAGE`) |
| `gate-6` — documentation consistency (`release_gate.py` item 6) | none | a hand-written document contradicts generated evidence (`RG_DOCS`), and — through `forensics/tools/docs_consistency.py` — a constitution that cites an article that does not exist, an article with no enforcement and no declaration of that, a rule identifier absent from the tool it credits, or a gate section that does not name every uncovered article (`ET_*` rules) |
| `gate-7` — role authorisation (`release_gate.py` item 7) | Article 5 | the release action is refused, not run, or signed by too few distinct signers (`RG_AUTHORISATION_REFUSED`), which is how a release whose adjudicator is the author's party where the class requires separation is refused |
| `gate-8` — thresholds (`release_gate.py` item 8) | Article 5 | the release threshold is unmet or unreachable over distinct trust domains (`RG_THRESHOLD_UNMET`), which is how a threshold met by two aliases of one party is refused |
| `gate-9` — release policy (`release_gate.py` item 9) | Article 11 | the pinned policy denies the release or cannot be evaluated (`RG_POLICY_DENIED`), including a policy a candidate supplies for itself or a self-waiver, so a record cannot declare its own acceptance rule |
| `gate-10` — transparency enforcement (`release_gate.py` item 10) | Article 1 | a claim asserts publication or admission the B4 record does not support (`CE_REFUSED_PUBLICATION_CLAIM`, `CE_REFUSED_PROFILE_NOT_ADMITTED`), or the checker or its record is absent (`RG_TRANSPARENCY_TOOL_MISSING`, `RG_TRANSPARENCY_ERROR`), so the claim exceeds its evidence |
| `gate-11` — branch audit (`release_gate.py` item 11) | Article 2, Article 3, Article 4 | no recorded branch-audit result is bound to the candidate (`RG_AUDIT_RECORD_MISSING`, `RG_AUDIT_RECORD_INVALID`, `RG_AUDIT_STALE_BINDING`) or the result was measured at another source or DSO (`RG_AUDIT_IDENTITY_MISMATCH`); a secret-bearing path the project claims audited has no target in the record (`RG_AUDIT_UNCOVERED_PATH`), so an omission is not a pass; an audited target retains a secret-derived conditional transfer (`RG_AUDIT_SECRET_BRANCH`) or a secret-derived memory address (`RG_AUDIT_SECRET_ADDRESS`), and a secret-derived `cmov` is refused unless the record states register or fixed-address operands (`RG_AUDIT_CMOV_UNQUALIFIED`) |

`gate-6` is the meta-item: it refuses a broken or miscited mapping. It does not
evidence any article's substance, so it covers no article.

**Articles no gate item covers: 6, 7, 9.** For those, the release gate
evidences nothing. The tools those articles name — `independence.py`,
`spec_guard.py`, `binary_assurance.py`, `hazard_register.py` and
`side_channel_erasure.py` — must be run and their outputs retained with the
release record, but that run is not a release-gate item today. A release whose
claim scope enters one of those articles is therefore **not admissible on the
gate's authority alone**, and closing that gap means adding the tool as a gate
item, not relaxing the article.

The limits stated in the third column are part of each item's scope. An item
listed above evidences its articles only in the respect it states; where an
article names a condition an item does not refuse, the article is enforced by the
tool it names and not by this gate.

### Reviewing a rebind: read the delta, not the table

A rebind requires a human-reviewed `ct_witness_record.py` run, and automating
that would let a build accept itself. But a reviewer asked to re-read a
261-entry table by the third release is rubber-stamping, not reviewing.

So the recorder takes `--baseline <previous.json>` and prints only the change:

```
witness delta: 3 now, 2 in the baseline
  unchanged: 1
  added:     1
  removed:   0
  chains:    1 (caller chain changed -- review these)
  moved:     2 (address ranges shifted -- expected on a new build)
  ADDED   ec/residue ladder 0x30..0x30
  CHAIN   rsa/inherent BN_sub
            was: recomb
            now: recomb2
```

Review attention goes to `ADDED`, `REMOVED` and `CHAIN` lines. Address-only
moves are counted, because every context moves on a new build and listing
them would bury the signal.

A **category change is treated as an addition and a removal**, so a context
cannot keep its symbol and quietly change classification. Controls:
`forensics/tools/tests/test_ct_witness_delta.py` (6 cases).
