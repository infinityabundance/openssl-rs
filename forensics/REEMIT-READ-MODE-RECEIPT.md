# Re-emission read-mode receipt (2026-12-08)

Source identity: branch `staging`, HEAD `e614bef6d`. Working-tree change only;
no commit or push was made by this verification subagent.

## Modes assigned

| generator | read_mode | reason |
|---|---|---|
| A21 | `overlay` | Reads A20's `DECISION` from the snapshot working tree (including an A20 overlaid earlier in the pass) and requires `candidate.commit == --source-commit`; the overlay satisfies that check. It does not freeze A20's committed blobs. |
| A19, A20, A16, A11, all others | `clean` (default) | Bind inputs to `--identity`'s committed blobs or to a population that must agree with that identity, so an upstream working-tree-only re-emission is invisible. |

`read_mode` is a `Generator` field, validated by `_check_order` against
`{"clean", "overlay"}`. The dependency-order check is unchanged.

## Selection behaviour (real registry)

Allowed: `A20,A21` (overlay pair); `A19,A21` (A21 is overlay, A20 is not
selected); `B8,A19` (independent); every single generator.

Refused (unchanged message, naming the pair/chain and the commit-first remedy):
`A19,A20` (A20 clean w.r.t. A19); `A19,A20,A21` (same edge); `A16,A11` (A11
clean w.r.t. A16); `B8,A16` (A16 clean w.r.t. B8); `B8,A16,A11`.

## Tests

`python3 -m unittest forensics.tools.tests.test_freeze_reemit -v`

Ran **16** tests, **0** failures, **0** errors (`OK`). New controls:

* overlay pair `O,N` installs both and N copies the overlaid `O.json`
  (`{"o": 2}`), proving the consumer read the new bytes, not the committed
  `{"o": 1}`;
* clean pair `O,Q` is refused before any snapshot, naming `Q depends on O`;
* real-registry mixed chain: `A20,A21` allowed, `A19,A21` allowed,
  `A19,A20,A21` refused on `A20 depends on A19`;
* single and independent selections remain allowed.

## Next step (exact command)

With `S1` the commit that carries the committed A19 re-emission:

```sh
python3 forensics/tools/freeze_all.py --reemit --identity "$S1" --only A20,A21
```

Then commit `evidence/a20` and `evidence/a21` together as `S2`, and continue
with A16 then A11 (see `docs/RE-FREEZE-PLAN.md` §"Exact ordered re-emission").

## Files changed

* `forensics/tools/freeze_all.py` — `read_mode`, overlay exemption, docs.
* `forensics/tools/tests/test_freeze_reemit.py` — 3 new tests, 1 updated.
* `docs/RE-FREEZE-PLAN.md` — corrected phase shape; A20+A21 one pass.
* `forensics/REEMIT-READ-MODE-RECEIPT.md` — this receipt.

No tracked `evidence/**` record was modified. `test_freeze_order` still fails on
its `A21 -> A20` stale exemptions; a detached worktree at HEAD `e614bef6d`
fails identically, so that failure pre-exists and is unrelated to this change.
