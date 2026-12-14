# CI and the regression gate

`.github/workflows/ci.yml` runs on **every push to every branch** and on every
pull request. The rule it enforces is cumulative:

> **A commit may not undo an earlier commit's evidence.**

A green "build + unit tests" check does not enforce that. If a commit deletes an
implementation, weakens a probe, or reopens an obligation, nothing *fails* — there
is simply less evidence than before. So the gate is not a test suite; it is a
comparison against a committed baseline.

## The FAST tier (every push)

`ci.yml` runs on every push to every branch and on every pull request. The FAST
items from `AGENTS.md` section 6 are mapped to jobs as follows. There is no
single job because the Rust and Python gates need different toolchains, and no
step is optional: a missing prerequisite fails the job.

| tier item | job | exact command |
|---|---|---|
| formatting | `lint` | `cargo fmt --all -- --check` |
| lints / `SAFETY:` contracts | `lint` | `cargo clippy --all-targets -- -D warnings` (the crate denies `unsafe_op_in_unsafe_fn`, `undocumented_unsafe_blocks` and `missing_safety_doc`) |
| library tests, tier thread count | `static` | `cargo test --lib -- --test-threads=4`, after the authoritative serial run |
| claim algebra | `assurance` | `python3 forensics/tools/etp_claims.py validate`; the conjunction is recorded, not release-gating |
| interop receipts | `assurance` | `python3 courts/phase18/interop/check_receipts.py` |
| documentation consistency | `assurance` | `python3 forensics/tools/docs_consistency.py` and `--self-test` |
| benchmark reconstruction | `assurance` | `python3 forensics/tools/tests/test_analyse_bench_api.py` |
| claim-algebra controls | `assurance` | `python3 forensics/tools/tests/test_etp_claims.py` |
| release-gate self-test | `assurance` | `python3 forensics/tools/release_gate.py --self-test` |
| structural (lint attributes only) | `assurance` | the inline `Cargo.toml` / `src/lib.rs` assertion |

The conjunction is printed on every push and is expected to read
`CONTRADICTED` while the ETP-T15 contradictions are open. That is a recorded
fact, not a green signal, and the `assurance` job does not fail on it: the
**release gate** refuses it, which is where a positive verdict would be
misleading.

### What the FAST tier does not run, and why

- **The instrument register (`instrument_qualify.py validate`/`check`).** The
  register is venue-bound: every version probe and executable control must run
  in the qualified toolkit (`openssl-rs-court-tools:1`). On a bare runner both
  commands fail closed with `IQ_VERSION_COMMAND` (for example `binsec: command
  not found`), so a workflow claiming to run them there would be false. The
  check runs in the release gate, which is executed in the court. Closing the CI
  half needs the tools image provisioned for CI — infrastructure work, named as
  a gap rather than approximated.
- **The full section 6 structural guards.** `cargo clippy` is the authority for
  a `SAFETY:` contract on every unsafe op, and the inline assertion keeps the
  enabling lint attributes from being weakened. There is no FAST-frequency
  standalone tool for the allocator seam, `#[repr(C)]` layouts or exported
  symbols: the authoritative checks are the seal-tier `ownership_audit.py`,
  `prototype_court.py` and the Phase-2 ABI courts, which need the authority and
  a built artefact. Their absence from FAST is recorded here, not implied to be
  covered.
- **The release gate itself.** It refuses the current tree by design (see
  `docs/RELEASE_GATES.md`), so running it as a push gate would make every push
  red without adding information. It is a release step and its output is
  retained.

## The regression guard

`forensics/tools/regression_guard.py` reads the derived evidence and the committed
baseline (`forensics/regression-baseline.json`) and fails on any movement in the
wrong direction:

| signal | direction | why it is a regression |
|---|---|---|
| implemented symbols per library | non-decreasing | dropping one is a lost implementation |
| open obligations per ledger | non-increasing | a newly unbuilt symbol is lost ground |
| court verdict | `pass` must stay `pass` | a passing court is the strongest claim held |
| observations per court | non-decreasing | a weakened probe silently loses coverage |
| phase state | non-decreasing | `complete` may not become `in-progress` |

A **deferred** count is recorded and reported but is not directional: a symbol may
legitimately move from *open* to *deferred* when the stratum owning its dependency
is identified. The guard prints such movement so it is visible rather than silent.

The observation-count rule is the one that is easy to miss and worth the most: a
probe that is narrowed to avoid a difficult case still passes, and without this
rule the loss would be invisible.

`--update` rewrites the baseline. That is a deliberate, reviewable act: the diff of
`forensics/regression-baseline.json` is the statement "the evidence moved, and here
is where", and it is reviewed like any other change.

Every figure in this section is in `forensics/regression-baseline.json`, which is
**authoritative and generated**, and this document types none of them. It used to: the
sentence below carried an implemented-symbol count, an open-obligation count, a court count
and an observation count. A hand-written number that a generator can move cannot keep up —
and this one is worse than the seals' case (D205), because the regression guard **rewrites the
baseline at the end of every run**, so a typed snapshot is stale by construction rather than
merely late. Read the file.

## The jobs

### `lint` — a required gate

`cargo fmt --all -- --check` and `cargo clippy --all-targets -- -D warnings`.
Clippy carried `continue-on-error: true`
while the Phase 4 BIO and CONF modules did not satisfy it (201 diagnostics, all of the
form "`unsafe` function's docs are missing a `# Safety` section" or "`unsafe` block
missing a safety comment"). The debt was paid, the line was removed, and it is now a
hard gate. Suppressing the lint with an `allow` was rejected along the way and stays
rejected: the `docs/UNSAFE.md` policy is real, and an `allow` with no written reason is
exactly what this project treats as a defect.

### `assurance` — the Python FAST gates

Runs the claim algebra, the interop receipt checker, documentation consistency,
the benchmark-reconstruction analyser's controls, the claim algebra's controls,
the release gate's self-test, and the lint-attribute structural assertion. All
read committed evidence; none builds the authority. See the table above for the
exact commands and the list of checks this job deliberately does not run.

### `static` — no authority required

Formatting, build, unit tests, the forbidden-dependency gate, a check that the
crate still declares no dependencies, **evidence determinism**, **evidence
portability**, and the regression guard over the committed court results.

**Regenerate the derived evidence before pushing, not just before merging.** Evidence
determinism regenerates every derived artefact and requires the committed bytes back, so
a commit whose code moved the implemented surface while its `implemented-surface.json`
still recorded the previous count fails this gate — correctly, and on the first push.
That happened on the Phase 5.3 staging branch: the `phase5-asn1` commit `b1149f7` failed
only this step, while the court job beside it passed.

The generators are cheap and need no authority, so the rule for a staging commit is the
same as for a merge: run `forensics/tools/implemented_surface.py`, the
`phase*_obligations.py` ledgers, `ownership_audit.py`, `prototype_court.py`,
`phase_state.py`, `render_seal_census.py` and `render_status.py` (or just
`evidence_determinism.py`, which runs them in dependency order), then commit what they
wrote. The phase generators are **discovered** from
`forensics/tools/phase<N>_obligations.py`, so a new stratum does not have to be
remembered here. What a staging commit may legitimately leave stale
is the *court* evidence, because running the courts is the expensive part and an
uncourted transcript is honestly labelled by the ledger — not the derived counts, which
the gate can settle in seconds.

**The single pre-commit command is `forensics/tools/regen_all.sh`**, run inside the
court container (it needs the admitted authority and a built crate, exactly as the
`courts` job has before its own re-derivation step):

```bash
PATH=/usr/local/cargo/bin:$PATH sh docker/openssl-rs-court.sh exec bash forensics/tools/regen_all.sh
```

**Two environment facts that cost the first command of a build window** (record
them before starting anything):

- the court needs `PATH=/usr/local/cargo/bin:$PATH`, because `cargo` is not on
  the default container `PATH` and every build/test step fails with `cargo: not
  found` otherwise;
- `docker/openssl-rs-court.sh` is **not** executable. Invoke it through the
  shell — `sh docker/openssl-rs-court.sh ...` — never as
  `./docker/openssl-rs-court.sh`, which fails with `Permission denied`.

It regenerates the authority-derived prerequisite atlases first — the four files the
`courts` job's "Re-derive the prerequisite atlases" step compares with `git diff
--exit-code`, which is the step that fails when a source change moves
`transcription-edges.json` — and then every other derived artefact in dependency order
through `evidence_determinism.py --keep`, which is also this job's determinism gate.
Running it before committing is what makes that freshness check pass.

`render_docs.py` is **not** in `regen_all.sh` and was previously in neither that script nor
the CI job, so the `README.md` / `STATUS-2026-10-20.md` generated blocks could drift while
every byte-compared artefact was clean. Follow the regeneration with:

```bash
python3 forensics/tools/render_docs.py --write
python3 forensics/tools/render_docs.py --check
```

Evidence determinism is the load-bearing step: every generated artefact is
regenerated by `forensics/tools/evidence_determinism.py` and compared against the
committed copy — `symbol-ownership.json`, `implemented-surface.json`,
`ownership-audit.json`, `prototype-court.json`, every `phase<N>-obligations.json`,
`phase-state.json`, `phase-state.md`, `docs/SEAL-CENSUS.md` and `STATUS.md`. If a
committed artefact is stale relative to its generator, every claim built on it is
unverifiable, so staleness is a hard failure rather than a warning. The list is
authoritative in the tool's `COMPARED` table, not here; this paragraph said "the two
obligation ledgers" until D79, and then named three until D97. Seals cite
`docs/SEAL-CENSUS.md` rather than restating its arithmetic, because a seal's prose does
not regenerate and a census typed into prose goes stale in the document that is
supposed to be the record.

The comparison is *not* a plain `git diff`, and the reason matters. Two fields
record the **build product** rather than a committed input:

| field | why it is a build product |
|---|---|
| `inputs[name=crate-archive\|extra-object].sha256` | a Rust static archive is not byte-reproducible across build environments |
| `internal_symbols.compiler_emitted_count` | most of the archive's symbols are LLVM-internalised anonymous data (`anon.<hash>.<n>.llvm.<hash>`) whose names change per build |

Those two are normalised, and the tool **prints exactly which of them it
normalised** so the exception is visible rather than silent. Everything else —
every count, every symbol name, every phase state, every obligation — is compared
exactly. The `internal_symbols.c_style` subset (the 520 plain C identifiers a
consumer's own symbols could collide with, recorded as `internal_symbols.c_style`
in `forensics/atlas/implemented-surface.json`) *is* compared exactly; only the
compiler-emitted population is not, which is why it is recorded as a count and not
as names.

Symbol tables are read by `forensics/tools/elf_symbols.py`, not by `nm`. A host's
`nm` reads Rust's LLVM bitcode through a plugin whose availability varies, so the
same archive yielded 39 C-identifier internals in the court and 260 on the CI
runner. The native `.symtab` is the thing the shell must reason about and it is a
function of the archive alone. See `docs/DECISIONS.md` D30 and D33.

### Evidence portability

Determinism cannot catch a generator that depends on the host's binutils: on any
one machine both sides use whatever `nm` that machine has and agree. So
`check_evidence_portability.py` stubs `nm`, `objdump`, `readelf`, `ar` and `file`
out of `PATH`, re-runs the whole generator chain, and requires every artefact in
that tool's `COMPARED` set to be byte-identical anyway.

The gate then tests itself, along both axes on which it can fail: it runs a seeded
generator that *does* call `nm`, and a seeded generator that *does* edit an
evidence field, and fails unless both are reported. A check that cannot detect the
defect class it claims to cover is not evidence.

Comparison reuses `evidence_determinism.artefact_differences`, so the fields that
tool declares as build products are excluded here too. That is not a weakening:
the question this gate asks is whether the *evidence* changes when the host tools
vanish, and a build-product field is by definition not evidence. It is also what
lets the gate run on a CI runner, whose look of the crate archive legitimately
differs from the court's — the exact difference that made the first version of
this gate fail on the runner.

### `courts` — the authority-backed behavioural gate

Builds the court image, starts the container with its resource caps, verifies it
has no `openssl` CLI, then acquires and builds the pinned authority **inside the
container** (hash-checked against `forensics/authorities/AUTHORITIES.json`), and
re-runs every court from scratch. Inside the container the build and test steps
need `PATH=/usr/local/cargo/bin:$PATH`; the stage script `docker/openssl-rs-
court.sh` is not executable and must be invoked as `sh docker/openssl-rs-
court.sh ...` (see the note above).

1. `build_phase2.sh` — builds the crate, re-derives the implemented surface,
   regenerates the ABI shell, links `libcrypto.so.3`, `libssl.so.3`, both static
   archives, the provider module and the CLI, and runs all **11 ABI courts**
   (symbol type/binding/version, layout, dynamic contract, link, load, constants,
   the four-way header×library matrix, binary substitution, install layout and
   contamination).
2. the active strata's court scripts, in numeric order, **discovered** by
   `run_courts.py` from `forensics/phase-state.json` rather than named here: today
   `phase3_courts.py` through `phase7_courts.py`, the runtime differential courts of
   strata 3-7 (the core runtime; BIO, CONF and the compression API; BN/ASN.1/PEM; the
   library context, provider core and DSO; and the EVP framework). D94 records why
   the list is derived: it was a workflow step list nobody owned, and Phase 5's
   courts were never re-run by any green CI job while their committed `COURTS.json`
   was read as evidence.
3. `regression_guard.py` — run again over the **freshly derived** results.

Step 3 is what makes the gate behavioural rather than a claim about a file: the
committed numbers are not trusted, they are reproduced. If a court passes on a
developer's machine and fails in CI, CI is right and the commit is not.

### `ct-release-gate` — heavy, `release/**` and manual only, **not required**

`forensics/tools/ct_release_gate.py` (documented in
`docs/RELEASE_GATES.md` §8a) takes an already-built
`libcrypto.so.3`/`libssl.so.3` pair and their SHA-256 digests, reuses the
existing ctgrind drivers over BN exponentiation, the five RSA CRT taint modes
(including `crt_dec`), ML-KEM decapsulation at **512/768/1024**, ECDSA
signing, and the P-256 fused-CIOS field multiply with its forced-off generic
fallback, and requires the memory-borne canary to fire. The matrix is mandatory:
a missing entry is `RG_CT_MATRIX_INCOMPLETE`. Every non-carrier context must be
classified as authorised-boundary, inherent fault decision or
known-and-attributed residue; anything else exits **3** (`UNCLASSIFIED`), so a
new secret-bearing context cannot pass silently. Exit 1 is a carrier,
recombination (`BN_sub`/`BN_mul`) or control failure; exit 2 is a refusal
(missing/mismatched digest, wrong venue, or an already-retained identity). The
gate retains every per-entry log, the summary and `IDENTITY.txt` under its
retain root and refuses to overwrite an identity.

It cannot run cheaply in the existing `courts` step. That job uses the minimal
`openssl-rs-court:1` image, which has no `valgrind`; it builds the authority,
not a distribution pair; and the gate needs a canary DSO as an explicit input.
It is therefore wired as a **separate workflow**, `.github/workflows/ct-gate.yml`,
not as a job in `ci.yml`. It triggers on pushes to `release/**` and on
`workflow_dispatch` only, and it is explicitly **not a required check**: branch
protection must not list it, and the required jobs in `ci.yml` are unchanged.

What the workflow does:

1. derives a court memory cap from the runner's live `MemAvailable` and starts
the `openssl-rs-court-tools:1` container with it (§6.1/§24.4);
2. acquires and builds the pinned production authority, because the gate
compiles its drivers against the authority's public headers;
3. runs `forensics/tools/build_phase2.sh`, which builds the distribution pair
and the install tree from the checkout. That canonical build also re-runs the
Phase-2 ABI courts, so a failure there fails this step;
4. builds the memory-borne canary with
`forensics/mlkem-ct/build_canary.sh ci memory` from a scratch `git archive
HEAD`;
5. runs `forensics/tools/ci_ct_release_gate.sh`, which checks every
prerequisite **by path**, computes both DSO digests and the canary digest, and
invokes the gate with its mandatory matrix, controls and canary. Exit 0/1/2/3
are reported with their documented meanings; a missing prerequisite is exit 76
(`NOT_RUN`), a canary build failure exit 77 — neither is a skip;
6. uploads the whole retained run directory and `report.json` as an artifact,
whether the gate passed or failed.

**What it does not cover.** It does **not** record witnesses. `WITNESSES` in
`ct_release_gate.py` is bound to the exact DSO and canary digests, so a
candidate the gate has never measured exits **3** (`UNCLASSIFIED`) and the job
fails closed with that diagnosis. The retained run is then the input to
`forensics/tools/ct_witness_record.py`, which remains a deliberate,
reviewed step; a gate that wrote its own acceptance table would certify
nothing. The workflow is also not a parity, memory-safety or
cryptographic-assurance result: it is one Linux x86-64 runner, one release build
profile, and only the listed entry points, and a green run is not a proof of
constant time (`AGENTS.md` §5, §8, §11). It does not gate publishing. If the
authority, pair or canary build fails, the gate does not run and the job fails
at that step with the missing prerequisite named, never silently skipped.

The workflow is wired but has **not yet executed on a runner**. Until it does,
its status is `NOT_RUN`: its YAML syntax and path references were checked
locally, and nothing else about it is evidence. The dominant execution risk is
the timing-tools image build; if that does not fit a hosted runner, the job
fails in that step and needs the qualified venue, not a cheaper approximation.

### `downstream-corpus` — opt-in producer for the Phase-17 registers, not required

The courts `RT-DOWNSTREAM-CORPUS` and `RT-SUBSTITUTION-WITNESS` read
`forensics/atlas/downstream-corpus.json` and
`courts/phase17/downstream/<program>/result.json`. Only
`courts/phase17/downstream/run_all.sh` writes them; the split-build L4/L7 lane
writes a different pair of atlases and cannot refresh them. This lane is a
separate workflow, `.github/workflows/downstream-corpus.yml`, not a job in
`ci.yml`. It triggers on `workflow_dispatch` only (never on push or a pull
request) and is explicitly **not a required check**.

What the workflow does:

1. builds the court image and starts the memory-capped container, then acquires
   and builds the pinned authority (the L4/L7 probes drive it);
2. builds the canonical split pair with the same
   `forensics/tools/build_phase2.sh` invocation split-build uses, so the Phase-2
   ABI courts run as a precondition;
3. runs `run_all.sh --build --candidate-prefix artifacts/phase2/install`, which
   builds each downstream program against that pair, captures its harness
   transcript and writes the per-program `result.json`, the aggregate corpus and
   the generated `EVIDENCE.md`/`README.md` prose;
4. uploads exactly those register paths as artifact
   `downstream-corpus-<run_id>` with 14-day retention, and never commits them.
   A separate, reviewed step ingests them.

**A green run is a bounded L4/L7 corpus result, not a compatibility or safety
claim.** The driver has no family selector: `families` is validated against the
fixed set (`curl,git,haproxy,nginx,openssh,python`; there is no `redis`) and
recorded, but every harness runs. The driver is invoked with
`--candidate-prefix artifacts/phase2/install`, so every downstream program is
built and probed against the pair this run built. `record.py` stamps each
record's `candidate` from the **measured** pair — the libcrypto DSO's SHA-256
plus the source commit in the prefix's identity manifest, or the git HEAD
labelled `git-head` when the manifest records none — and never from
`Cargo.toml`; `build_corpus.py` records the same prefix and digest at the corpus
top level under `candidate_identity`. Omitting `--candidate-prefix` selects the
historical frozen prefix and preserves the legacy `Cargo.toml` candidate
byte-for-byte. Ingesting the uploaded registers — and teaching
`RT-DOWNSTREAM-CORPUS` and `RT-SUBSTITUTION-WITNESS` to accept the measured
`candidate` — remains a separate, reviewed step.

## Consumer-closure artifact retention

`split-build.yml`'s consumer-closure lane uploads artifact
`consumer-closure-<run_id>`. The analysed consumer must be retained **as bytes**,
not only as a recorded digest, so an external reviewer can hash the exact binary
the receipt analysed.

Retention per family, after the 2026-12-12 fix:

| family | consumer binary | retained path in the artifact | note |
|---|---|---|---|
| `openssh` | `install/bin/ssh` | `tmp/openssh-closure/<tag>/install/bin/ssh` | Non-hidden path, so it was already retained. A `court/closure/RETENTION-openssh-<run_id>.json` record (uploaded as `RETENTION-openssh-<run_id>.json`) binds the receipt path, the receipt digest, the recomputed digest, the resolved path and the size. |
| `curl` | `lib/.libs/libcurl.so.4.8.0` | `tmp/curl-closure/<tag>/curl-8.10.1/lib/.libs/libcurl.so.4.8.0` | **Now retained.** The DSO is built under the *hidden* directory `lib/.libs/`; `actions/upload-artifact@v4` excludes hidden files by default, so runs 48986416926 and 48994948946 kept only `build-record.json` and dropped the binary. The upload step sets `include-hidden-files: true`. A `court/closure/RETENTION-curl-<run_id>.json` record (uploaded as `RETENTION-curl-<run_id>.json`) binds the receipt path, the receipt digest, the recomputed digest, the resolved path and the size. |

Build layout, traced from the drivers (not guessed):

- `forensics/tools/build_curl_closure.sh` runs with `WORK=/work/court/tmp/curl-closure`
  (the checkout is mounted at `/work`), sets `ROOT=$WORK/$TAG`,
  `SRC=$ROOT/curl-8.10.1`, `ARTIFACT=$SRC/lib/.libs/libcurl.so.4.8.0`. With
  `TAG=closure-<run_id>` the checkout-relative path is
  `court/tmp/curl-closure/closure-<run_id>/curl-8.10.1/lib/.libs/libcurl.so.4.8.0`.
  The upload glob `court/tmp/curl-closure/*/curl-8.10.1/lib/.libs/libcurl.so.4.8.0`
  matches it, with the run tag as the only wildcard segment.
- `forensics/tools/build_openssh_closure.sh` runs with
  `WORK=/work/court/tmp/openssh-closure`, `ROOT=$WORK/$TAG`, `PREFIX=$ROOT/install`,
  so `ssh` is at `court/tmp/openssh-closure/closure-<run_id>/install/bin/ssh`; the
  glob matches and the path has no hidden component, which is why `ssh` was
  already retained.

Guard: a dedicated step derives the exact consumer path and digest from the
current closure receipt, never from a wildcard. It requires **exactly one**
current, non-derived receipt (`court/closure/<family>-closure.json` or
`<family>-split-debug-closure.json`; `read-set-trace-closure.json` is excluded
because it is marked `not_a_closure_receipt`) whose `artifact_identity.path`
lies under `court/tmp/<family>-closure/closure-<run_id>/`, then reads
`artifact_identity.path` and `artifact_identity.sha256` from it and:

1. refuses if the wildcard form of that exact path
   (`court/tmp/<family>-closure/*/...`) matches more than one candidate, or if
   the single match is not the receipted artifact — a stale historical build
   directory cannot be retained silently;
2. `test -f`'s the exact path (dereferencing symlinks) and refuses if it is
   absent or resolves outside the current run's build tree;
3. recomputes `sha256sum` and fails closed, printing **both** digests, unless it
   equals the receipt's digest.

It writes `court/closure/RETENTION-<family>-<run_id>.json` with the receipt
path, the receipt digest, the recomputed digest, the run id, the resolved
checkout-relative and absolute paths, the size, and the wildcard pattern. A
missing receipt, a malformed receipt, a stale receipt, an ambiguous wildcard,
an escaping path and a digest mismatch are all hard failures (`::error::…;
exit 1`), so retention can never pass as a warning.

The record is written under `court/closure/`, **not** beside the build tree
inside `court/tmp/<family>-closure/<tag>/`: that directory is created by the
court container as root and is not writable by the host user, so writing there
failed with `PermissionError: [Errno 13]` (run 49033307252) *after* the closure
had already succeeded, failing the job and skipping the upload. `court/closure/`
is created by the host and is writable; the step still fails closed, with a clear
message naming the directory, if it is ever not writable.

**A retained binary is not a safety or compatibility result.** It only makes the
receipt's `artifact_identity.sha256` independently checkable. The two curl runs on
record predate the fix and their binaries remain unretained; the **next closure
run** (curl and/or openssh) is the proof that retention works.

## Independent read-set trace (strace > Python audit hook > NOT_RUN)

The consumer-closure lane's "independent read-set trace" step challenges the
witness (`precision.analysis_read_set.read_set`) with a second, independent
observation of file access. Three channels are defined, in a strict order; the
step uses the first that produces a usable trace and records which one it used
in the receipt's `read_set.trace.trace_kind`.

1. **`strace` — syscall level, including subprocesses (strongest).**
   `strace -f -y -e trace=openat,open` wraps the representative
   `consumer_closure.py` invocation. `-f` follows descendants, so an input a
   subprocess opens is part of the observed set; the comparison's
   `out_of_scope` list is correspondingly larger (the whole process tree opens
   far more system files than the interpreter alone). The default is the cheap
   element-7-only run; `READ_SET_TRACE_FULL=1` traces the full closure. The
   court image deliberately ships no `strace`, so before this channel the step
   attempts a **best-effort in-container install**: it detects the running
   container's package manager (`apt-get` on the Debian court image, and
   `apk`/`dnf` if the image ever changes), installs `strace`, and re-detects.
   A missing package manager, no network, or no permission is swallowed — it
   is a fallback, never a job failure. Installing the binary is not the same as
   being allowed to trace: the court runs under Docker's default seccomp
   profile and without `CAP_SYS_PTRACE`, so `ptrace` may be denied; when the
   captured trace contains no opens the step records the audit-hook fallback
   rather than failing. strace writes
   `court/closure/read-set-trace.raw.strace`; the step then prepends a
   `# trace_kind=strace syscalls=openat,open follow=1 ...` header (and drops
   strace's per-child `+++ exited` / `--- signal ---` lines) into
   `court/closure/read-set-trace.raw`, so the parser records
   `trace_kind: "strace"`.
2. **Python audit hook — interpreter level (fallback).** Used when `strace` is
   absent, cannot be installed, or produced no usable trace.
   `forensics/tools/audit_trace_runner.py` installs `sys.addaudithook` before
   the analysis and records every `open`/`os.open` audit event as
   `open("<path>", <FLAGS>) = 0` — one event per line, each naming exactly one
   path — after a
   `# trace_kind=python-audit-hook interpreter=... argv=[...]` header. It then
   executes `forensics/tools/consumer_closure.py` in the same interpreter via
   `runpy.run_path(..., run_name="__main__")`, forwarding `sys.argv` and
   preserving its exit code. Only the element-7-only invocation is traced this
   way; the full trace remains strace-only.

   The trace file is opened (and its header written) *before* the hook is
   installed, so it never records itself; the step writes it to
   `court/closure/read-set-trace.raw`, outside the receipt's declared input
   roots. If the trace cannot be written the runner refuses (exit 3) before
   running the analysis.
3. **`NOT_RUN` — no usable trace (never a pass).** If neither channel produces
   a usable trace, the receipt is annotated `traced: false` with
   `TRACE_NOT_RUN` and the exact reason; `read_set_reconciled` stays false.

All channels produce input for `forensics/tools/read_set_trace.py`; the scope
rules and exit codes are shared. On a usable capture the report and the
receipt's `read_set.trace` carry `traced: true` and a `trace_kind` of
`"strace"` or `"python-audit-hook"`. `traced: false` with `TRACE_NOT_RUN` is
recorded only when neither channel produced a usable trace (strace absent and
the audit runner wrote no trace, or the representative invocation produced no
output). `NOT_RUN`/`UNREADABLE` are never a pass.

### Audit-hook scope (precise)

The hook observes **interpreter-level `open`/`os.open` calls made in the same
process**. It does not observe:

- subprocess syscalls (`subprocess`, `os.system`) or anything in another
  process — unlike `strace -f`;
- `pread`/`read`/`mmap` on an fd that was already open when the hook was
  installed, or that a C library opened without raising a Python `open` event;
- `dlopen`/C-level file access that bypasses Python's file objects;
- kernel or hardware activity outside the interpreter.

It is independent of the read-set recorder's own bookkeeping — it observes the
interpreter rather than the analysis's claim about itself — but it is **not a
syscall-level proof**. A `TRACE_MATCHES` result from either channel means the
observed opens agree with the recorded inputs inside the declared roots; it
does not prove the read set is universally complete.

### Declared install headers

The read set now declares the install-prefix headers the analysis reads. The
layout/ABI witnesses read `<install>/include/openssl/*.h`, so `build_receipt`
enumerates that directory deterministically, hashes each file once (streamed,
cached by path) and adds `{path,size,sha256}` to both `inputs[]` and
`expected[]`. An absent or empty include tree refuses; it is never declared as
an empty set. `libssl.so.3` remains a recorded whole-file input, not only a
`candidate_binding` digest.

The independent trace is unchanged and remains the check: a non-header under
the candidate prefix that no declaration names is still
`TRACE_UNDECLARED_ROOT`, and a declared input the trace never opens is still
`TRACE_NOT_OPENED`. The scope is `include/openssl` (what the analysis reads),
not the whole `include` tree. The next closure run is the proof that the trace
reports `TRACE_MATCHES`; the declaration change alone is not a clean-trace
result.

## Workflow concurrency — a queued dispatch survives pushes

The heavy workflows key their runs to a concurrency group and set
`cancel-in-progress: false`, so a superseded run's digests or transcripts remain
evidence and a newer run queues rather than discarding the one in flight. GitHub
keeps at most **one pending run per group**, however, and evicts that pending run
when a third arrives. A group shared between a push (or pull request) and a
`workflow_dispatch` therefore lets an ordinary push evict a deliberately started
closure or qualification run before it ever starts; runs 48949598201 and
48946062340 were lost that way after tens of minutes of work.

The rule: **a `workflow_dispatch` run must never share a concurrency group with a
push or pull-request run.** Workflows that can start either way split the group by
event, keeping `cancel-in-progress: false`:

```yaml
concurrency:
  group: ${{ github.event_name == 'workflow_dispatch' && format('split-build-dispatch-{0}', github.ref) || format('split-build-{0}', github.ref) }}
  cancel-in-progress: false
```

This preserves serialisation *within* the push/PR runs and *within* the dispatch
runs, while a push can no longer evict a queued dispatch.
`.github/workflows/split-build.yml` and `.github/workflows/ct-gate.yml` apply it
to `github.ref`; `.github/workflows/qualification.yml` keeps its candidate-commit
key and adds the same event split. `.github/workflows/downstream-corpus.yml` and
`.github/workflows/perf-frontier.yml` are dispatch-only and need no split, and
`.github/workflows/container.yml` / `.github/workflows/release-evidence.yml` have
no concurrency block at all. `.github/workflows/ci.yml` intentionally keeps
`cancel-in-progress: true` over a single group: it is the cheap every-push FAST
gate, where a newer push is meant to supersede an older run.

## What this gate does not prove

- It does not prove parity. A court that passes means the candidate matched the
  authority for the observations that probe makes, and nothing else
  (`docs/PARITY_MODEL.md`).
- It does not run the FRF courts or produce new FRF receipts and claims. Those
  remain separate, explicitly invoked steps.
- It covers one platform (Linux x86-64) and one build profile. A green CI run says
  nothing about any other.
- It does not gate publishing. Publishing is a deliberate, manual act; this gate
  exists so that every pushed commit is at least not a step backwards. The
  release decision is `forensics/tools/release_gate.py`, documented in
  `docs/RELEASE_GATES.md`; CI does not run it, and no tag or `cargo publish`
  path invokes it automatically. That is a named gap: a release can still be
  published without a green gate, and the change that closes it is a
  tag-triggered workflow in the qualified venue plus protection on the tag.

## Container start-up

The `courts` job starts the court container on the runner itself, so the resource
caps have to fit the runner. GitHub's `ubuntu-latest` has 4 CPUs, and docker
rejects a `--cpus` above the machine's count
(`range of CPUs is from 0.01 to 4.00, as there are only 4 CPUs available`), which
made the job fail at `Start court container` rather than in a court. The cap is
therefore clamped to `nproc` when the machine is smaller than the requested 8, and
the clamp is announced. See `docs/DECISIONS.md` D31.

### Host sessions

The court container is capped by its launcher, but a session that runs Python or
Rust on the host is not. Every host, VM or image where sessions execute must run
`forensics/tools/memguard/install.sh` and observe the
`MEMGUARD_FLOOR=999999` refusal there; see `docs/MEMORY-PROTECTION.md`. On the
2026-12-08 host the installer had **not** been applied, so PATH `cargo`/`rustc`/
`python3` were uncapped; fail-closed was verified only through the repository
wrapper, not through an installation.

## Unapplied workflow patch (ETP-7)

The `assurance` job described above is tracked as
`forensics/etp7/ci-assurance-job.patch` and is **not** present in
`.github/workflows/ci.yml`: the credential that pushed it is an OAuth app without
the `workflow` scope, and GitHub refuses a workflow update from such a token.
Apply the patch with a credential that has that scope, then run the workflow once
and record the first execution. Until then the Python assurance gates on this page
run only when invoked by hand.
