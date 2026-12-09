# CT-LENGTH-TAINT-INSTRUMENT / CT-EC-PUBLIC-WIDTH-SCALAR — stored-length-word taint

## Identity

- Base `staging@376bd5499` + a working-tree edit **only** to `src/ec/ecdsa_ossl.rs`
  (test harness; no production code).
- `prefix-bin2` = base with `b73caaff2`'s `src/ec/mult.rs` hunk reversed (pre-fix)
  `sha256 e31c0f79a11e6dfd7113b0ae1309d8239168cc1b5a52e9b864fa02b4cc5f06c7`.
- `postfix-bin2` = base HEAD (b73caaff2 applied)
  `sha256 18453b20777a6f5a75e834546f6c85575686ec220e47209faf293aaad682d380`.
- Combined-mode pair: `prefix bff04221…`, `postfix 8b3817a8…`.
- Court `openssl-rs-ctdh` reused (cap 4 GiB), host `available` 11 GiB,
  `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_BUILD_JOBS=4`, rustc 1.98.1, valgrind 3.19.0.
  cgroup `memory.peak` 4.0 GiB (at cap), `oom 0`, `oom_kill 0`; observed peak RSS
  not separately sampled (`NOT_MEASURED`). No incident.

## Harness change

`taint_magnitude` marks the `Vec<Limb>` **stored-length word** (via
`component_len_word` / `vec_len_word_offset`) with `VALGRIND_MAKE_MEM_UNDEFINED`
in addition to the limbs; `untaint_magnitude` restores both before the harness'
own comparisons and teardown. `CTGRIND_TAINT=limbs|length` isolates the source
(default: both).

## Control — NEGATIVE (the decisive result)

P-384 k*G, same binary pair, unique valgrind contexts:

| taint source | pre-fix | b73caaff2 |
|---|---:|---:|
| limbs only | 9 | 9 |
| stored length only | 28 | 36 |

Limbs-only is byte-for-byte identical (add_fixed_width 4, bit_len 2, ladder 1,
`is_zero` 1): the four `add_fixed_width` contexts are **limb-value masking**, not
length reads, exactly as `b73caaff2`'s own message states. Under length-only,
`add_fixed_width` is 1/1 (persists) and **no class is removed**; the post-fix
**adds 8** — `zero_extend_storage_mut` 1, `grow_cleansed` 1, `Vec::extend_with`
4, `reserve`+1, `resize`+1. The staging boundary must read `dst.d.len()` and
`width - len` to extend. **The pre-fix build does not report any read the
post-fix removed; the required control fails.**

## Re-measure (limbs + length), pre-fix → b73caaff2

| case | contexts | errors |
|---|---|---|
| P-384 k*G | 35 → 43 | 72 → 87 |
| P-384 sign (d + derived nonce) | 55 → 55 | 182 → 182 |
| P-384 ECDH | 35 → 43 | 72 → 87 |

Sign is unchanged because its ladder input is not the staged copy.

## Disposition

- `CT-LENGTH-TAINT-INSTRUMENT`: harness changed and **effective** — length-only
  reveals reads limbs-only cannot (`memmove` 8, `bit_len` 4, `pad_to` /
  `padded_bytes` on the sign path). Stays **OPEN** until a fix passes the control.
- `CT-EC-PUBLIC-WIDTH-SCALAR`: **REOPEN (keep OPEN)**. `b73caaff2` removes no
  stored-length read and adds the boundary read; a post-copy `zero_extend`
  cannot avoid reading the input length. The prescribed repair remains a
  **public-width scalar type at the API boundary**, so the input arrives with a
  public-length word.

## Verification

Four P-384 ctgrind cases pass under and outside valgrind; `cargo fmt --all --
--check` clean. Full library suite `NOT_RUN` (measurement batch). Raw memcheck
logs: `forensics/ct-length-taint/raw/`.
