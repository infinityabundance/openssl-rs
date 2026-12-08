# Prerequisite gate — identity-aware reference lens (repair receipt)

2026-12-08, `staging` HEAD `447fd2eed`, tree clean before. Nothing committed or
pushed; `docker/` untouched. Files: `forensics/tools/prerequisite_gate.py`
(fixed), new `forensics/tools/tests/test_prerequisite_gate.py`, this receipt.
No Rust build, no court, no authority tree.

## 1. Reproduction (scratch, `--no-write`)

`free -g` before: `available=43`. Cap §24.4 `min(4, 43-8)=4 GiB` via
`systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0`; one heavy
command at a time; no OOM. Peak `VmHWM 120,424 kB` (117.6 MiB). (`ru_maxrss` is
unusable here: 14,024,248 reported for a 1 GiB allocation whose `VmHWM` was
1,058,800 kB.) Baseline `python3 forensics/tools/prerequisite_gate.py
--no-write` printed `845 finding(s): undefined_prerequisite,
unwired_function_in_the_current_stratum`, the undefined name being `has` (exit 1).

## 2. Root cause

Check A built its reference set as every identifier in the module
(`refs[module] = set(_IDENT.findall(strip_rust(text)))`, `:305`), then failed any
`universe` name not built or recorded (`:452-473`). A spelling is not a reference.
`src/runtime/constant_time.rs:841` has

```rust
let has = |needle: &str, mont: bool| { disassembly.keys().any(...) };
```

and `macro-owners.json` records `has` (`kind: macro`, `defined_in:
include/internal/safe_math.h`). The binding and its calls are local uses, but the
lexical scan could not distinguish them from the C macro's identity.

## 3. Fix (identity-aware, check A only)

* `local_binding_shadowing()` models a simple `let` as shadowing the spelling
  from the end of its statement to the end of the enclosing block (`let x = x+1`
  keeps the initialiser outside the range). Other patterns are unfiltered, which
  can only make the set more inclusive.
* `_authority_references()` counts a name only if it is not a binding site or in
  a shadow range; a macro name counts only in macro position (`NAME!`) or as a
  qualified path (`::NAME`) — a bare identifier cannot reach the macro namespace.
* `macro_names` subtracts names also declared as internal function, export or
  typedef, preserving a dual-identity name's value-namespace identity. `crate_source()`
  gained optional `root`, `macro_names`, `authority_out`; the no-argument form used
  by `plan_reconciliation.py` is unchanged.
* Check A emits only from `authority_refs`. `referenced`/`observed` stay the full
  lexical set, so divergence coverage is unchanged; suppressed spellings are
  visible as `census spelling_without_a_reference`. B/C still use the lexical
  set, so their 844 findings are unchanged.

## 4. Controls (8 tests, all pass)

`python3 -m unittest forensics.tools.tests.test_prerequisite_gate` →
`Ran 8 tests ... OK`. Genuine detection remains: synthetic `ossl_canary_gap()` →
`undefined_prerequisite` and **exit 1**; `OSSL_CANARY_MACRO!(1)` is a reference;
a block-scoped `let` does not hide an outer use. Closure control: `let has =
|..| ..; has(..)` alone → **exit 0**, `spelling_without_a_reference: 1`.
Combined control: exit 1, naming only `ossl_canary_gap`, never `has`.

## 5. Counts before / after (same scratch command)

| | undefined_prerequisite | unwired_function | total | exit |
|---|---:|---:|---:|---:|
| before | 1 (`has`) | 844 | **845** | 1 |
| after | 0 | 844 | **844** | 1 |

Residual genuine findings: **844** `unwired_function_in_the_current_stratum`
(in-progress strata), unchanged. Committed
`forensics/atlas/prerequisite-gate.json` was **not** rewritten; `git status`
shows only the tool and the new test.

## 6. CI implication / limits

`ci.yml:310` and `qualification.yml:280` run the gate; it **remains red** at exit
1 for the 844 genuine findings. This removes only the false `has` finding; no
divergence row was added, no detector weakened, and a seal regeneration will
record the new census key. No Rust build, no court, no corpus regeneration; the
seal and the unrelated `phase24_frf` 24.11 finding remain `NOT_RUN`.
