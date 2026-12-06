# Runtime witness verdicts — release 0.0.63

Bound to the released pair, re-read from the tree at this candidate:

- `libcrypto.so.3` sha256 `745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219`
- `libssl.so.3`    sha256 `f34f6bf20685d5d9e69d8a43da802fe9ed22e51150ca99dc2d50c453ab89137a`

All seven programs compile with `gcc -O0 -g ... -ldl` and exit 0. Each `.c`
digest header and every `st_value` offset in `forensics/rt-split/` was updated to
this pair; the raw outputs are the `*.txt` files in this directory, produced by
`run-witnesses.sh`.

| State class | Witness | Verdict |
|---|---|---|
| error queue | `runtime-witness.c` | SHARED — v2 `0x400004d2`, v3 `0x4000162e`, v5 `0x0a0000c3` cross-visible |
| allocator | `allocator-witness.c` | SHARED (conditional) — default and install modes route to one table; `is_shared()=1` |
| OBJ/NID | `obj-witness.c` | SHARED — NID 1501 cross-visible; counter 1502→1503 successor |
| interposition | `interposition-probe.c` | SHARED survives `LD_PRELOAD` — triple all-sibling=1, queue shared=1 |
| RNG/DRBG | `rng-witness.c` | SHARED — primary/public/private equal; status agrees |
| provider | `provider-witness.c` | SHARED — store_equal=1, second_load_same_object=1 |
| init/thread | `init-thread-witness.c` | SHARED / no re-init after cleanup — same thread-event register; post-cleanup init returns 0 |

Not covered: fork behaviour and provider-thread-stop ordering (see the candidate
document's non-claims).
