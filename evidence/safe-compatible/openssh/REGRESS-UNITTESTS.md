# OpenSSH 10.5p1 — regress unit suite at the frozen candidate

**Row:** `GAP-openssh.md` #5. **Claim scope:** functional/compatibility evidence
only. This is not safety evidence and does not move any mechanism toward
`SAFETY_DISCHARGED` or OpenSSH toward `SAFE_COMPATIBLE` (AGENTS.md §7/§8).

Machine-readable twin: [`REGRESS-UNITTESTS.json`](REGRESS-UNITTESTS.json).
Raw logs: [`regress/candidate/`](regress/candidate/), [`regress/authority/`](regress/authority/).

## 1. Arms

Both arms are the same released tarball
(`openssh-10.5p1.tar.gz`, sha256
`d44d28a839ea9daf969cc69150fde59910b2b39361dad81a3bd6cbd19218db11`), built by
`courts/phase17/downstream/openssh/build.sh` with only `--with-ssl-dir` (and
the explicit rpath) differing.

| | candidate | authority |
|---|---|---|
| libcrypto sha256 | `2ec587d7…d38a933bb` | `611e511d…18ec0efd2` |
| libcrypto build-id | `9ec9249d…d39aa0` | `5b4871ce…3ad804` |
| prefix | `/work/artifacts/install-2ec587d7-adc238f3` | `/work/forensics/authorities/prefix/openssl-3.6.4-production` |
| source tree | `/court/openssh/openssh-10.5p1` | `/court/openssh-authority/openssh-10.5p1` |

`ldd regress/unittests/{sshkey,crypto}/test_*` resolves each arm's own
`libcrypto.so.3` (recorded in the JSON; no libssl, as for the consumer).

## 2. Build

The unit binaries are built from the **unmodified** tree by the upstream
`regress-unit-binaries` target — the same binaries `make unit` would run. The
suite's own `sshtest.sh` driver is not used; each binary is run in its own
process by [`regress/run-unittests.sh`](regress/run-unittests.sh), so one abort
cannot hide the rest.

```sh
# inside the court, per arm
cd <arm source tree>
make -j4 regress-unit-binaries
```

| arm | rc | sampled cgroup peak | note |
|---|---|---|---|
| candidate | 0 | 166,096,896 B | binaries already present (2026-12-01 07:08) and up to date; `ssh`/`sshd`/`ssh-keygen` hashes unchanged |
| authority | 0 | 321,449,984 B | compiled here; `ssh`/`sshd`/`ssh-keygen` hashes unchanged |

Memory gate (AGENTS.md §6.1/§24): `available` 13 GiB →
`cap = min(4 GiB, 13 − 8) = 4 GiB`, floor met, host reserve 9 GiB. Court
`memory.max` 4,294,967,296 B; `RLIMIT_DATA` 4,194,304 KiB. One heavy command at
a time; the other running courts were idle (0 % CPU, <26 MiB).

## 3. Run

```sh
bash docker/openssl-rs-court.sh exec \
  env CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  sh /work/evidence/safe-compatible/openssh/regress/run-unittests.sh
# with SRC=<arm source tree> LOG=<log dir>; 180 s timeout per binary
```

## 4. Results

| unit | candidate | authority | tests ok (each arm) |
|---|---|---|---|
| sshbuf | PASS | PASS | 121 |
| sshkey | PASS | PASS | 101 |
| kex | PASS | PASS | 332 |
| hostkeys | PASS | PASS | 18 |
| crypto | PASS | PASS | 18 |
| sshsig | PASS | PASS | 8 |
| authopt | PASS | PASS | 146 |
| bitmap | PASS | PASS | 2 |
| conversion | PASS | PASS | 1 |
| match | PASS | PASS | 7 |
| misc | PASS | PASS | 108 |
| servconf | PASS | PASS | 6 |
| utf8 | **FAIL (rc 134)** | **FAIL (rc 134)** | — (aborts in test #1) |

**Totals:** 12/13 binaries pass on each arm; **868 tests ok** on each arm
(identical set and counts). **Differing outcomes between arms: 0.**
**Tests skipped: 0** (the tree's `test_helper` has no skip path here, and none
was excluded); **tests excluded: none.**

## 5. The one failure, classified

`utf8` aborts identically on **both** arms:

```
regress/unittests/utf8/tests.c:63 test #1 "utf8_setlocale"
ASSERT_PTR_NE(loc, NULL) failed:
         loc = (nil)
```

The court image provides only `C`, `C.utf8` and `POSIX`; the test
`setlocale()`s `en_US.UTF-8`. `localedef` is present but
`/usr/share/i18n/locales/en_US` is absent, so the locale cannot be generated in
this image.

**Classification: shared environmental property, not a candidate defect.**
It is not a pass; it is recorded as the suite's only failure, reproduced
identically by the authority-linked arm. It is not excluded from the run.

## 6. What this establishes, and what it does not

**Establishes** that at libcrypto `2ec587d7`, the same OpenSSH 10.5p1 unit
binaries that pass against the authority also pass against the candidate, with
identical per-unit test counts and no arm-dependent outcome; the only failure
is a locale-environmental abort shared by both arms.

**Does not establish** safety, any `SAFETY_DISCHARGED` mechanism, or
`SAFE_COMPATIBLE`; the unit suite is functional evidence over the parts of
OpenSSH that link libcrypto, not the full network regress suite, and it is not
a standards-vector or constant-time result.
