# LIMIT-0001 — DWARF `DW_AT_specification` attribution (2026-12-12)

## Defect

The debug-split OpenSSH closure run attributed 333,715 of 408,775 inlined
instances and refused 75,060 with `unresolvable_file_index`. The label was
already wrong: no file index existed. Every one of the 75,060 DIEs had
`DW_AT_ranges`, and every contributing unit had a file table; the abstract
origin simply had **no `DW_AT_decl_file`**, while its `DW_AT_specification`
did. `consumer_closure.py` resolved the file only on the origin DIE, so a
one-hop specification walk was the whole gap.

Class split of the 75,060 (observed before the fix):

| class | count |
|---|---|
| non-crate file (`library/std`, `library/core`, …) | 61,706 |
| crate `src/…` | 13,354 |

## Fix

`_decl_file_through_specification()` walks the `DW_AT_specification` chain with
a depth bound of 4 and a seen-set cycle guard, returning `(file_index,
carrying_die_index)`. `inlined_range_side_table()` tries the abstract origin's
chain first, then the instance's own chain, and only then refuses.

Labels are now distinct:

- `unresolvable_decl_file` — no `DW_AT_decl_file` anywhere on the chain
  (a genuine refusal);
- `unresolvable_file_index` — a file index exists but names no entry in the
  carrying unit's line table.

`resolve_file_index` is given the carrying DIE, which is what makes the index
meaningful: a file index is relative to its own unit's line table.

## Controls (`forensics/tools/tests/test_closure_discipline.py`)

Five, all passing:

1. one specification hop that carries a file → attributed to it;
2. multi-hop chain → first file found;
3. no file anywhere on the chain → `unresolvable_decl_file` refusal;
4. out-of-range index keeps its own `unresolvable_file_index` label;
5. cyclic chain terminates and refuses (no hang).

`Ran 123 tests … OK` for the full discipline module; the targeted control class
is 5/5.

## Real-binary re-derivation

Retained sidecar (no rebuild):
`/var/tmp/prev-closure/consumer-closure-48941130828/closure/split/libcrypto.so.3.debug`,
sha256 `6618031b63167028dd57e4f3cb4a4e76b88764df8d9fbd3d69b7945fab257c69`,
build-id `087c79918b1cc8285ef104f96d14cc51fc178a27`.

| tree | instances | attributed | unattributed |
|---|---|---|---|
| HEAD before fix | 408,775 | 333,715 | 75,060 |
| fixed | 408,775 | **408,775** | **0** |

The recovered 13,354 crate `src/…` instances are the ones `LIMIT-0001` needs:
the attribution row is now a measurement, not a deferral.

## Scope of the claim

This proves the 75,060-instance attribution blocker is gone on the exact
retained debug sidecar. It is **not** an OpenSSH closure run and does **not**
pass `LIMIT-0001` by itself: the closure must be executed with the fixed tool,
with its candidate identity and install gates recorded, before the row is
called passed.

A pre-existing, unrelated failure is visible in `test_binary_branch_audit`
(`caller 'caller_body' is ambiguous in the shipped DSO`, 19 tests, 2 failures);
that module has no import edge to `consumer_closure` and was not modified here.
It is recorded, not fixed, and not attributed to this change.
