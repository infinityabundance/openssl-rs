# Reachability completeness scope — 2026-12-12

Status: scope statement. Adds no claim and withdraws none.

## 1. What this records

`closure_discipline.residual_site_index` now establishes **exact set equality**
between the receipt's residual-site shards and the population *the analysis
derived*: the receipt's reachable-function ledger (`graph.closure.reachable_functions`,
digest-checked) joined to the edge-record sidecar (`edge_provenance.records_path`,
digest-checked). An external review asked us to distinguish that equality from
independent proof that the *reachability analysis* is complete. This document
records the distinction, and the receipt now carries it as machine-readable
fields rather than leaving it to prose.

The marker is emitted in two places, both derived from one definition
(`closure_discipline.residual_site_index_scope`):

- `edge_provenance.residual_site_index` — the index object itself, via
  `consumer_closure.ResidualSiteIndexWriter.summary`;
- `precision.residual_site_index` — beside the population counts, via
  `consumer_closure.build_receipt`.

The verifier's own result (`residual_site_index(...)`) also carries the same
fields. The emitted fields are:

| field | value | meaning |
|---|---|---|
| `population_scope` | `"analysis-derived"` | the population the equality is against |
| `completeness_proven` | `false` | the analysis is **not** shown to be complete |
| `completeness_evidence` | list of `{axis, established, statement}` | what is and is not established |
| `completeness_evidence[].established` | `true` for the equality axes, `false` for the completeness axes | — |

No existing field is renamed; the marker is additive.

`completeness_proven` is a constant `false`. A unit test asserts it with
`assertIs(..., False)` (and again with `assertFalse`) on both the producer's
summary and the verifier's result, so a silent promotion fails the suite.

## 2. What the verifier proves

Within the population the analysis derived, `residual_site_index` establishes:

- **Represented exactly once.** Every reachable residual site in the derived
  population has exactly one shard record. A duplicate identity, an omitted
  identity, and an unexpected identity each refuse; a malformed record is a
  refusal, never a skip (no silent `continue`).
- **Well-formed.** Every shard and sidecar record carries a module, a function
  and a call site, each an `0x` hex address.
- **Digest-bound.** The shard files re-hash to the recorded ordered digest chain
  root (`sha256-ordered-digest-chain/v1`), so the shard content and order are
  bound to the receipt without embedding the shards.
- **Candidate-bound.** The receipt names a non-empty `candidate_identity` module
  digest map; every record carries an explicit artifact digest equal to the
  receipt's digest for its module. A record identified by a module name alone is
  refused, and so is an absent receipt digest.
- **Ledger-bound.** `graph.closure.reachable_functions_sha256` must equal the
  digest of the embedded newline-terminated ledger, so the reachable-function
  set the population is drawn from is checked, not assumed.

These are properties of the *index against the analysis's own output*.

## 3. What it does not prove

It does **not** prove that the analysis derived the complete set of call edges,
and therefore does **not** prove that the derived population is the true
reachable population. The check answers "does the index cover the analysis's
population?", not "is the analysis's population the true population?".

The failure mode is structural, not hypothetical. Consider a `call *%rax` whose
target the analysis never resolved:

- if the containing function is reachable, the call site is recorded in the
  sidecar as `UNRESOLVED` and appears in the derived population — but the
  *target* it reaches is not admitted, because no static, consumer-supplied or
  bounded value pins it;
- if a target function is reachable only through that unresolved transfer, that
  function (and every site inside it) is absent from the reachable-function
  ledger. It is therefore absent from the sidecar population *and* absent from
  the shards. Both sides of the equality omit the same member, so exact set
  equality still holds while the true reachable population is larger.

The equality is reproduced from the analysis's own derivation. An omission
inside that derivation is inherited, not detected.

Two declared non-claims are relevant and are not softened here:

- **LIMIT-0003** (residual may-bound): the residual bound is a may-bound. It
  over-approximates *within its admitted target set* and so cannot hide a
  reachable target that the bound admits. It is not a completeness proof.
- **LIMIT-0004** (analysis-input-completeness): the analysis's input derivation
  is not a proof of input completeness. A derivation that starts reading a new
  section must extend the enumeration, and two candidates with identical
  enumerated inputs but a different unenumerated fact would collide. This limit
  is deliberately **not** a declared non-claim in the closed registry; it is
  closable only by real work.

Coverage truncation (`COV-0001`) is likewise closable only by real work and is
not declared as a non-claim.

## 4. Independent evidence that would be required

Either of the following would raise the claim from "equality with the derived
set" to evidence about the true reachable set. Both are independent of the
equality the verifier establishes today.

1. **A sound whole-binary call-graph construction** with a stated soundness
   argument: every indirect transfer is either resolved to a closed target set
   or bounded by an argument that provably over-approximates the true target
   set, including transfers the current resolver never resolves. The soundness
   argument is the load-bearing artefact; a larger target set alone is not one.

2. **A dynamic trace of indirect calls** over a corpus that reaches them,
   reconciled with the static set. The reconciliation must account for
   **both directions**: a statically claimed edge that never executes, and a
   dynamically observed edge absent from the static set. A trace alone proves
   execution, not unreachability; the reconciliation, not the trace, is the
   evidence.

### What exists today — exact

- **Sound whole-binary call-graph construction: does not exist.** The engine
  builds a conservative static graph over the candidate DSOs with per-site
  evidence classes (`got_or_table`, `table`, `switch`, `field`, `materialised`)
  and admits an explicit `UNRESOLVED` disposition when no evidence class pins a
  site. That is an over-approximation *given its inputs*, not a soundness-proven
  enumeration of every call edge. The input-completeness limit (LIMIT-0004) is
  an open limitation, not a discharged obligation.
- **Reconciled dynamic trace: does not exist as completeness evidence.** A
  dynamic trace can be supplied and is recorded as *observed execution only*;
  it never narrows the graph and is not reconciled to establish that the static
  set is complete. Its presence in a receipt is not a completeness claim.
- The only completeness-like evidence today is the set equality against the
  analysis-derived population described in §2. It is **not** whole-binary
  completeness evidence, and `completeness_proven` therefore remains `false`.

### Read-set trace channels (input completeness, not reachability)

LIMIT-0004 is about the analysis's *input* derivation. The independent
read-set trace is the instrument for that axis: it compares what the derivation
opened against the read set it recorded, and it is consumed by
`forensics/tools/read_set_trace.py`. Three channels exist, in strict order; the
first that yields a usable trace is recorded as the receipt's
`read_set.trace.trace_kind`.

1. **`strace -f -y -e trace=openat,open`** (syscall level, strongest). Follows
   descendants, so a declared input opened by a subprocess is part of the
   observed set and the comparison's `out_of_scope` list is larger (the whole
   process tree opens system files). The court image ships no `strace`, so the
   CI step first attempts a best-effort in-container install
   (`apt-get`/`apk`/`dnf`); a failure is a fallback, never a job failure. The
   binary being installable does not establish that `ptrace` is permitted (the
   court's seccomp profile may deny it); an unusable trace falls back to the
   audit hook. The capture is given a `# trace_kind=strace ...` header so the
   parser records the channel.
2. **Python audit hook** (`forensics/tools/audit_trace_runner.py`, fallback
   when `strace` is absent, uninstallable, or produced no usable trace). It
   installs `sys.addaudithook` before the analysis and records every
   `open`/`os.open` audit event as `open("<path>", <FLAGS>) = 0` after a
   `# trace_kind=python-audit-hook interpreter=... argv=[...]` header, then
   runs `consumer_closure.py` in the same interpreter via
   `runpy.run_path(..., run_name="__main__")`. The trace is written outside the
   declared input roots and opened before the hook, so the witness never
   records itself.
3. **`TRACE_NOT_RUN`** when neither channel produces a usable trace. It is
   `traced: false`, never a pass.

The audit hook observes **interpreter-level `open`/`os.open` calls in this
process** only. It does not see subprocess syscalls, `pread`/`read`/`mmap` on
an already-open fd, C-level `dlopen`/file access with no Python `open` event,
or anything outside the interpreter. It is independent of the read-set
recorder's bookkeeping but **not a syscall-level proof**. The `strace` channel
does not share those limits (it sees the whole traced process tree), but it is
still not a proof of channels outside that tree. A `TRACE_MATCHES` result from
either channel is scoped to the declared roots and never a completeness claim;
`traced: false` (`TRACE_NOT_RUN`) is never a pass.

### Declared install headers (2026-12-12)

The layout/ABI witnesses read the admitted public headers: `_header_texts`
globs `include/openssl/*.h` for the callback/declaration checks. Those opens
are genuine analysis inputs. The independent trace therefore observed them and
correctly reported `TRACE_UNDECLARED_ROOT` while the read set declared only its
six or seven whole-file inputs.

The honest fix is to declare them, not to suppress the finding. `build_receipt`
now enumerates `<install>/include/openssl/*.h` deterministically, hashes each
file once through `ReadSetRecorder` (streamed, cached by path), and adds the
`{path,size,sha256}` entries to both `inputs[]` and `expected[]`
(`consumer_closure.install_header_inputs` / `declare_install_headers`). The
include tree must be present, non-empty and bounded (1–4096 files); an absent
or empty tree refuses (`INSTALL_HEADERS_ABSENT` / `INSTALL_HEADERS_EMPTY`)
rather than silently declaring an empty set. `libssl.so.3` remains a recorded
whole-file input — it is in `inputs[]`, not only in `candidate_binding`.

The trace remains the independent check, not a mirror of the recorder: a
non-header under the candidate prefix that no declaration names is still
`TRACE_UNDECLARED_ROOT`, and a declared input the trace never opens is still
`TRACE_NOT_OPENED`. The declaration scope is `include/openssl` (what the
analysis reads), not the whole `include` tree, so a packaged
`PROVENANCE-NOTICE.h` is not over-declared and cannot manufacture a
`TRACE_NOT_OPENED`.

The next closure run is the proof: on the retained curl run the trace reported
142 undeclared `include/openssl/*.h` paths; with the headers declared, those
opens classify as declared. Until a run reports `TRACE_MATCHES`, this is a
declaration change, not a clean trace.

## 5. References

- Verifier and scope definition:
  `forensics/tools/closure_discipline.py` — `residual_site_index` docstring
  (Scope paragraph), `residual_site_index_scope`, `RESIDUAL_SITE_POPULATION_SCOPE`.
- Producer emission:
  `forensics/tools/consumer_closure.py` — `residual_site_index_scope`,
  `ResidualSiteIndexWriter.summary`, `build_receipt` (`precision.residual_site_index`).
- Controls:
  `forensics/tools/tests/test_closure_discipline.py` —
  `ResidualSiteIndexControls.test_the_index_summary_emits_the_analysis_derived_scope_marker`,
  `test_the_verifier_result_keeps_completeness_unproven`,
  `test_the_producer_and_verifier_share_one_scope_statement`;
  `InstalledHeaderReadSetControls` (include tree declared, provenance notice not
  over-declared, absent/empty/unbounded tree refuses);
  `forensics/tools/tests/test_read_set_trace.py` —
  `InstalledHeaderTraceControls` (declared headers match, a new header matches,
  an undeclared non-header still fails).
- Standing standard: `AGENTS.md` §§2, 7, 19 (claims never exceed evidence;
  deferred is never pass; a model or count is not a completeness proof).
