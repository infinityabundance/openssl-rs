# FRC-6 — consumer composition, OpenSSH first

## What was attempted

A static direct-call graph over the shipped DSO (`6188dbdc…`, build-id
`929a451c…`) was built from `objdump -d`, with symbols from `nm` (versioned
names stripped, PLT stubs aliased to their targets, fall-through edges kept
within function boundaries). From each of OpenSSH's 179 imported OpenSSL
symbols, a breadth-first search looked for a path to each of the five FRC-5
kernels.

## Result

| witness level | count |
|---|---|
| `LINKED` (static direct-call path) | **0** |
| `NO_PATH` | **179** |
| `UNRESOLVED` (import not defined in the DSO) | **0** |

The graph itself is sound: from `run_mont_ladder` the walk reaches
`mont_mul_fallible` at depth 86 and `mont_mul_ladder_into` at depth 470, so the
search finds paths that exist.

## The structural finding

**OpenSSH does not reach these kernels through direct calls.** Its imports are
high-level (`EVP_PKEY_sign`, 60 `EVP_*`, `BN_bin2bn`, `BN_div`, …) and the EVP and
provider layers dispatch through function pointers. A direct-call graph cannot
follow those, so it cannot produce a FRC-6 witness.

This is **not** a claim that the kernels are unreachable from OpenSSH — only that
this method cannot show they are. FRC-6 therefore requires one of:

* indirect-call resolution (a points-to analysis over the dispatch tables), or
* an executed-binary trace (the loaded binary's digest plus the observed call
  path), which is what the acceptance actually asks for.

## Witness level

`LINKED` is the best this method can produce, and it produced none. The
acceptance requires `EXECUTED`; `WITNESSES.json` records
`executed_witness: ABSENT` and the reason.

## Reproduction

```
python3 forensics/tools/frc_consumer.py --write --family family:openssh
python3 forensics/tools/frc_consumer.py --check
```

`--check` re-derives the graph and refuses if the recorded witnesses disagree.
