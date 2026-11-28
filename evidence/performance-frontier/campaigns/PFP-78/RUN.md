# PFP-78 — re-measure the downstream corpus at one identity (status: COMPLETE)

```yaml
task:            PFP-78
subject:         downstream consumer corpus (runtime-functional-atlas)
verdict:         COMPLETE — all 307 recipe-backed families were re-measured at one identity.
                 The committed 207 L7 figure is CORRECTED DOWN to 142.
source_identity: HEAD 123417ee24035a3405bbff735d21770c9e9cd9fa (branch staging)
candidate_install:
  libcrypto.so.3: 6188dbdcdcb6d6883a258d53347a9615ca37954d15e808f00cdc5a11269dad52
  libssl.so.3:    b98a8ef11b072f91d1de0c555fde6d407085569552ddcfbac64e9c13f23ecf1f
date:            2026-11-28
```

## 1. What was measured

Every recipe-backed family (307/307) was built, linked, loaded and exercised against
the fresh candidate install at `artifacts/phase2/install` (libcrypto `6188dbdc…`, libssl
`b98a8ef1…`) and against the pinned authority `openssl-3.6.4-production`. The run was
batched (Safe-33 cohort first, then the remaining 274 families in recipe order) because
the harness has no scratch-output flag and no resume support; after the final batch the
atlas carries **zero** carried-forward rows and `candidate_identity_match = true`, so the
result is a clean single-identity measurement, not a mixture.

## 2. Command per batch

The harness writes only to the committed `forensics/downstream/runtime-functional-atlas.json`,
so each batch ran with `--only` + `--reuse-committed` (and `--reuse-previous-candidate`, the
explicit escape hatch that never claims a match and records the superseded identity):

```
bash docker/openssl-rs-court.sh exec sh -c \
  'cd /work && timeout -s INT -k 30 2400 python3 forensics/tools/downstream_runtime.py \
     --measure --only <fam1,fam2,...> --reuse-committed --reuse-previous-candidate'
```

12 batches: `[33] + [25 ×10] + [24] = 307`. Batch 1 was the Safe-33 cohort; batches 2–12
were the remaining 274 families in recipe order. After each batch the atlas was copied to
`/tmp/pfp78-batches/batchNN.json` and per-family results appended to `/tmp/pfp78-results.jsonl`
(`family, build, link, load, l7, failure_reason`).

## 3. Memory figures (gate)

Start (before batch 1): `available = 31 GiB`, `Swap free = 21 GiB` → gate MET.
End (after batch 12):  `available = 33 GiB`, `Swap free = 18 GiB`.
Court cap: the running `openssl-rs-court` container was already at the required
`min(4g, available − 8g) = 4g` (cgroup memory + swap 4 GiB, 8 CPUs, pids 2048,
per-process RLIMIT_DATA 4 GiB). `/proc/pressure/io` avg10 = 0.02; the two `-tools`
containers were idle throughout. One heavy command at a time.

## 4. Counts

| metric | candidate | authority |
|---|---|---|
| recipe-backed families | 307 | 307 |
| attempted (re-measured at this identity) | 307 | 307 |
| **reached L7-functional (passed)** | **142** | **143** |
| reached L6-runtime | 1 | 1 |
| reached L5-loaded | 13 | 13 |
| reached L4-linked (no admitted workload) | 19 | 19 |
| failed | 72 | 71 |
| not-attempted (link/acquire below L4) | 65 | 65 |
| no recipe (never in scope) | 693 | 693 |
| candidate_reaches_baseline | 306 | — |
| candidate_below_baseline | 1 | — |

Recipe-backed candidate levels: L7 142, L6 1, L5 13, L4 86 (19 no-workload + 67
load-failure), L3 8, L2 21, L1 34, L0 2.

## 5. Safe-33 cohort result (measured first)

**33 / 33** Safe-33 families reached `L7-functional` at this identity. No Safe-33
family regressed below L7.

## 6. The 207 figure — CORRECTED DOWN

The committed atlas's `candidate functional = 207` did **not** survive. Re-measured at
`123417ee` / libcrypto `6188dbdc…`, the candidate reaches **142** L7 (authority 143, down
from the committed 209). The 207 was a carried-forward figure (`candidate_identity_match =
false`, superseded `26ba36ff… → 1c03ec0a89…`) and never described this candidate.

The drop is **not candidate-specific**: the authority dropped by the same amount
(209 → 143), and 67 of the 72 candidate failures are `load-failure` rows whose reasons are
byte-identical across both subjects. Two classes dominate:

1. **"the L7 workload harness did not compile"** (~37 families) — the admitted L7 harness
   C/C++ sources fail to compile/link in this venue (`collect2: error: ld returned 1 exit
   status`, or missing headers `apr.h` / `getdns` / `jose` / `tins`). This is a venue/toolchain
   failure, not a candidate regression.
2. **"the rebuilt pristine tree holds no program at <path>"** (~24 families) — the pristine
   build did not produce the expected binary (`httpd`, `check_http`, `dcmsign`, `gostsum`, …).

Both affect authority and candidate identically, so they are measurement-reproducibility
findings rather than a library regression; root-causing them (minimal `openssl-rs-court:1`
image vs. the `openssl-rs-court-expand:1` variant, or upstream build drift) is a follow-up.

## 7. Failure list (candidate, one-line reasons)

`load-failure` (67): the L7 workload harness did not compile (`asterisk-srtp`, `cjose`,
`fido2`, `getdns`, `jwt`, `libcjose0`, `libcoap`, `libesmtp`, `libevhtp`, `libgetdns10`,
`libjose`, `libnetconf2`, `liboauth2`, `libpaho-mqtt`, `librabbitmq`, `libssh`, `libstrophe`,
`libtins`, `libwebsockets`, `libzip`, `minizip-ng`, `neon`, `poco`, `python3-scrypt`,
`rabbitmq-c`, `srtp`, and the `apr-util`/`libaprutil1` harnesses);
the rebuilt pristine tree holds no program at the expected path (`apache2-bin`,
`apache2-http2`, `apache2-ssl`, `apache2-utils`, `appx-util`, `casync`, `dcmtk`, `encfs`,
`fastd`, `fdm`, `gostsum`, `h2o`, `h2o-evloop0.13`, `httest`, `httpd`, `kea`, `lastpass-cli`,
`libdcmtk17`, `libengine-gost-openssl`, `mumble-server`, `monitoring-plugins`,
`nagios-plugins-http`, `nagios-plugins-ldap`, `nagios-plugins-smtp`, `nagios-plugins-tcp`,
`nghttp2`, `osslsigncode`, `qpdf`, `s2n-tls`, `sipp`, `srt`, `sscg`, `ssldump`, `unbound`, `znc`);
the program did not start and report its version (`afflib`, `afftools`, `libafflib0v5`, `medusa`).

`runtime-failure` (3): `libshout` did not stream over TLS; `openssh-server` sshd did not
listen on its fixture port; `xilinx-bootgen` the consumer did not sign the fixture.

`functional-failure` (2): `perl-net-dns-sec` did not report dnssec_sign/verify/tamper-reject;
`proftpd` LIST over the PROT P data connection did not list the fixture.

## 8. Preserved reconnaissance identity findings (unchanged)

- **Runner:** `forensics/tools/downstream_runtime.py --measure [--only …]`. No `--out` /
  scratch flag; writes only the committed atlas. Venue: court container only
  (`PHASE24_CONTAINER`, image `openssl-rs-court:1`); fetches pristine sources from the network.
- **Recipe count:** `build-link-atlas.json` records `with_recipe: 307`, `no_recipe: 693`.
- **Identity drift the task closes:** the committed atlas recorded `candidate_identity`
  libcrypto `1c03ec0a89…` / libssl `d2165444b1…` with carried-forward rows pointing at
  superseded `26ba36ff…`; the prior reconnaissance pass also observed an on-disk install
  `fd25cc9e64…` that matched neither. The fresh install at `6188dbdc…` (built at HEAD
  `123417ee`) is what this run measured.

## 9. Validation

`python3 forensics/tools/downstream_runtime.py --check` over the committed atlas after the
run: `with_recipe=307 cand_loaded=156 cand_functional=142 reaches_baseline=306
findings=0 control honest=True`. Every one of the 12 batches returned exit 0, i.e. the
harness's own `runtime_findings` + `runtime_sensitivity_control` passed at each step.
Known pre-existing harness quirk (not run by `--measure`): `--self-test` flags `vsftpd`
and `postfix` for their intentional empty `launch` list (no version banner; workload-driven L7).
