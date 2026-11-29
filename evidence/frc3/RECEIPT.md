# FRC-3 receipt — first slice: valgrind runs on the venue; memcheck over a secret path and the released CLI

## 1. Identity and venue

| field | value |
|---|---|
| item | FRC-3 of `docs/FRC-TODO.md` (relational timing safety) |
| programme | `docs/FORMAL-REFINEMENT-CERTIFICATION.md` |
| branch | `staging` (working tree; nothing committed or pushed) |
| base commit (HEAD) | `125beefb` |
| venue | development host, valgrind; one heavy command at a time |
| `free -g` before the run | `Mem: 45 22 18 0 4 23` → available **23 GiB**; `Swap: 45 28 17` → Swap free **17 GiB** |
| memory gate | no compile was needed (existing binaries used); the numbers are reported for completeness |

## 2. Tool versions

| command | result |
|---|---|
| `valgrind --version` | `valgrind-3.25.1` |
| `valgrind --tool=lackey --version` | `valgrind-3.25.1` (the `lackey` tool is present) |
| `command -v ctgrind` | `ctgrind NOT FOUND` |

## 3. Runs and results

### 3.1 Released executable — benign subcommand (clean baseline)

    valgrind --error-exitcode=1 --leak-check=full artifacts/phase2/openssl version

- exit code: **0**
- output line: `OpenSSL 3.6.4 25 Aug 2026 (Library: OpenSSL 3.6.4 25 Aug 2026)`
- memcheck summary: `ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)`
- leak summary: `definitely lost: 0`, `indirectly lost: 0`, `possibly lost: 0`,
  `still reachable: 544 bytes in 1 blocks`
- subject digest: `sha256(artifacts/phase2/openssl) =
  0f9acc5caecbb56df3dd9934bbe8ce75d426b8af76aa2f8dc522d946ea7bc050`

### 3.2 Secret path — debug test binary (memory-correctness on a masked select/cswap)

    valgrind --error-exitcode=1 --leak-check=full target/debug/deps/openssl_rs-26ef47f6d2f77d0a --exact ec::p256::tests::select_and_cswap_are_masked --test-threads=1

- exit code: **1** (via `--error-exitcode=1`, because one `possibly lost` block was reported)
- test result: `test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2665 filtered out; finished in 0.05s`
- memcheck summary: `ERROR SUMMARY: 1 errors from 1 contexts (suppressed: 0 from 0)`
- the single error: `48 bytes in 1 blocks are possibly lost`, attributed to
  `std::sync::mpmc::context::Context` in the Rust std test harness
  (`test::console::run_tests_console` → `<Channel<test::event::CompletedTest>>::recv`),
  **not** in the `ec::p256` subject code
- leak summary: `definitely lost: 0`, `indirectly lost: 0`, `possibly lost: 48 bytes
  in 1 blocks`, `still reachable: 544 bytes in 1 blocks`
- subject digest: `sha256(target/debug/deps/openssl_rs-26ef47f6d2f77d0a) =
  1f5a7eafb910bd11efe9dedc6d925c2c49e8ce154f6d8ea84e1db0881edeac15`
- the prebuilt debug test binary was **not rebuilt** in this slice; its digest is
  recorded as-is, and it is a debug-profile artifact, not the released DSO.

## 4. What memcheck does **not** establish about timing

memcheck is a memory error detector (invalid reads/writes, use-after-free, leaks).
It is **not** a leakage model and **not** a constant-time instrument. It does not
observe secret-dependent branches, memory addresses, cache state, speculation, or
latency, and it reports nothing about the relational timing property FRC-3 names.
A zero-error (or one-harness-artifact) memcheck run says **nothing** about whether
the `ec::p256` select/cswap is constant-time. ctgrind (lackey-based) and dudect are
the instruments that would be needed for the timing axis, and **ctgrind is NOT
FOUND** on this venue. No leakage model was stated and no ±timing control was run.

## 5. Verdict

`PARTIAL` first slice. valgrind 3.25.1 **runs on the venue** and reports
`ERROR SUMMARY: 0 errors from 0 contexts` for the released `openssl version`
subcommand, and the secret-path test `ec::p256::tests::select_and_cswap_are_masked`
runs `ok` under memcheck with no definite/indirect leaks (its single `possibly lost`
block is the Rust std test-harness thread-local). This establishes the memory-error
axis only; it establishes **nothing** about FRC-3's relational timing property, and
the timing instruments (ctgrind, dudect) remain absent.

## 6. `NOT_RUN`

- leakage model (each channel in/out) — not stated.
- ctgrind / dudect — absent.
- ± timing controls and residual-channel naming — `NOT_RUN`.
- a memcheck run over the released DSO's secret paths (keygen/sign/scalar-mult) —
  `NOT_RUN` (only `version` and one debug test ran).
