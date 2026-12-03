# Downstream restore — OpenSSH and curl at 0.0.54 (2026-12-03)

Branch `campaign/b-openssh-curl`. No commit, no push, no `src/` edit. Both
consumer courts were rebuilt and run in the court against the canonical
distribution pair. **`SAFE_COMPATIBLE` is not restored for either family, and it
is not claimable.** What is restored is candidate-bound L7 functional evidence
plus a candidate-bound FRC-6 re-derivation. The graduation failure is a §7
obligation failure, not a lost court.

## 1. Records found, and why the count reads zero

| record | what it says now |
|---|---|
| `evidence/SAFE-COMPATIBLE-openssh-b85c.json` | live record is `RISK_ACCEPTED`, `safe_compatible_established: false`; it supersedes the original bytes (kept at `evidence/etp-t15/history/…`) whose `original_verdict` was `SAFE_COMPATIBLE` |
| `docs/ADJUDICATION-RECONCILIATION.md` §3.1–3.3 | the original graduation was reclassified because it contradicted its own evidence; cohort counter moved **1/33 → 0/33**, with OpenSSH recorded once under `risk_accepted` |
| `evidence/FREEZE-b85c.json` | `safe_compatible.value: false`; criterion 3 is `SAFETY_DISCHARGED` for 2 mechanisms under scoped claims (SSL_SESSION; RUNTIME_CONCURRENCY, schedule-bounded) and `NOT_ESTABLISHED` for 5 (EVP, X509, RAND, C_ABI_CONTRACT, BIO); L7 replay `not_graduated: true` |
| `evidence/closure-ssh-b88.json` | latest source-content-applicable OpenSSH closure: **REFUSED**, 288 obligations, 247 `DISCHARGED`, **41 `BLOCKED`**, 0 `UNKNOWN` |
| `evidence/closure-curl-049.json` | historical 0.0.49 closure: `ACCEPTED` 7/7 **in its own narrow scope**, and `safe_compatible: false`; it is not a current-candidate closure |
| `evidence/safe-compatible/GAP-SUMMARY.md`, `GAP-curl.md` | both families `SAFE_COMPATIBLE` **NOT MET** before this run |

The zero is therefore not a stale path or a lost court: the `SAFE_COMPATIBLE`
label was withdrawn because the record asserted more than its evidence
(AGENTS §7/§22, EARNED-TRUST article 1). `consumer_closure.py` never promotes —
`verdict.safe_compatible` is hard-coded `false` — so a closure acceptance is
receipt coverage, not graduation.

## 2. FRC-6 `NO_PATH` — genuine, not a stale binding

The recorded FRC-6 tool pins the shipped DSO (`6188dbdc…`). The candidate DSO is
`836b3675…`, so the **identity** was stale and has been re-bound correctly:
`evidence/frc6/run_frc6_836b3675.py` imports `forensics/tools/frc_consumer.py`
unchanged and overrides only the DSO path/digest and the imported-symbol source
(the exact rebuilt binaries). Result:

```
counts: {"NO_PATH": 187}      LINKED 0, UNRESOLVED 0
DSO 836b3675…; imports 187 (ssh 169, ssh-keygen 169, sshd 136)
executed_witness: ABSENT
```

This is identical to the `2ec587d7` re-run (187 `NO_PATH`): fixing the identity
does not change the finding. `NO_PATH` is **genuine** — a direct-call graph does
not follow the EVP/provider function-pointer dispatch. FRC-6's acceptance is an
`EXECUTED` per-kernel witness; none exists, and none was fabricated. The real
execution we do have is the functional court below, which is a different axis.

## 3. Artifact identity

| item | sha256 |
|---|---|
| `artifacts/phase2/install/lib/libcrypto.so.3` | `836b367539246e4b30e62d97859a2db4b72c5805718a62d5d57818075aa7b6c7` |
| `artifacts/phase2/install/lib/libssl.so.3` | `11ec312106d0dc9ea221fae4224acf18ed01463fb2b20a1eddb54f56f817be36` |
| rebuilt `curl` 8.22.0 | `a1e58f40629b8e08652b2c03d0c773786ce94255d4d63465682579856374e4da` |
| rebuilt `ssh` 10.5p1 | `e396d2d092f0fb9dd0a3084f4a2f5bb92e18d037fa92d390d2f2160616ecb17e` |
| rebuilt `sshd` 10.5p1 | `0b0230542ec8da8ff50249793f14ec73c45cf414c1ed06894684f9cf8bea9078` |
| rebuilt `ssh-keygen` 10.5p1 | `c7a3490afb25bf9787e4324e15789192e30459e89ea6e2bd38672cdf40a11463` |

Source: `0.0.54`; `src/`, `Cargo.toml`, `Cargo.lock`, `build.rs` are byte-identical
between HEAD `4b6ab231f` and the b88 closure source `9e5b7df63` (measured), and
`forensics/tools/consumer_closure.py` is unchanged between them. Consumers were
built from the cached, unmodified release tarballs (OpenSSH
`d44d28a8…`, curl `d54dd598…`) with `CANDIDATE=/work/artifacts/phase2/install`.

## 4. Court results (actual execution witness)

**curl** — `live_tls_probe.sh`, exit 0:

```
SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / [blank] / UNDEF
http_code=200  ssl_verify_result=0
negative CA: neg_http_code=000  neg_ssl_verify_result=20  curl_negative_exit=60
concurrent_200s=16/16
live_tls_probe.sh: OK
```

Runtime loader witness (`LD_DEBUG=libs`): `calling init:
/work/artifacts/phase2/install/lib/libcrypto.so.3` and `…/libssl.so.3`; `ldd`
resolves both from the candidate prefix.

**OpenSSH** — `probe.sh`, `SUMMARY: 31 pass, 0 fail`:

```
[PASS] default-negotiated: kex=mlkem768x25519-sha256 hostkey=ssh-ed25519 …
[PASS] ecdsa-hostkey: hostkey=ecdsa-sha2-nistp256 …
[PASS] rsa-hostkey/rsa-sha2-512: hostkey=rsa-sha2-512 …
[PASS] dh-group14/16/18/gex, ecdh-nistp256/384/521, aes-gcm/ctr, chacha20-poly1305
[PASS] sntrup761x25519-sha512, mlkem768x25519-sha256
[PASS] ssh-keygen Ed25519/ECDSA/RSA sign+verify; agent login
concurrent_logins=16/16
```

(The `EXPECT FAIL: key parse defect` labels are stale text: both cases now PASS;
the defect was fixed at `52b61567`.) Runtime loader witness: `calling init:
/work/artifacts/phase2/install/lib/libcrypto.so.3`; no libssl is linked.

Localhost is required (both use loopback servers); the curl court also uses the
admitted authority's `openssl s_server` as the TLS peer. No external network was
needed for the consumer builds (tarballs cached in `/court`).

## 5. Why `SAFE_COMPATIBLE` is still not claimable — exact outstanding count

| obligation | count | status |
|---|---:|---|
| FRC-5 call-site inventory (`evidence/frc/FRC5-RESOLVER.md`; 99 sites at `642d3e74`) | **63 BLOCKED**, 36 EXCLUDED, **0 DISCHARGED** | not re-derived at `836b3675`; FRC-1/FRC-2 remain PARTIAL, so no site can discharge |
| OpenSSH closure (`closure-ssh-b88.json`) | **41 BLOCKED** of 288 | REFUSED |
| FRC-6 | **187 `NO_PATH`**, 0 LINKED, 0 UNRESOLVED, `EXECUTED` ABSENT | acceptance not met |
| §7 criterion-3 mechanisms (`FREEZE-b85c.json`) | **5 NOT_ESTABLISHED** (EVP, X509, RAND, C_ABI_CONTRACT, BIO); 2 scoped | not graduated |
| curl current-candidate closure | **NOT_RUN**; historical 0.0.49 = 7/7 with `safe_compatible:false` | plus the whole-archive identity gap: handshake/verification crypto executes libssl's embedded copy, not the `836b3675` DSO |

Therefore: **`SAFE_COMPATIBLE` for OpenSSH = NO; for curl = NO.** The minimum
restorable claims are the L7 functional results and the FRC-6 re-binding above.

## 6. DS-COUNT-200 — unchanged

The P1000 `DROP_IN_PASS 203/226 measurable` is not the L7 count. The L7-functional
ladder is **184/1000** (authority 185); the `167` figure was stale. The seal is
open at 223/226 baseline with 3 genuine failures (nmh/partclone transient at L7,
xilinx-bootgen consumer private-layout UB). No 200 claim was made, and this
batch does not change the atlas.

## 7. Reproduction

```
sh docker/openssl-rs-court.sh exec sh -c \
  'env CANDIDATE=/work/artifacts/phase2/install WORK=/court/curl \
       sh /work/courts/phase17/downstream/curl/build.sh'
sh docker/openssl-rs-court.sh exec sh -c \
  'env CANDIDATE=/work/artifacts/phase2/install WORK=/court/curl \
       sh /work/courts/phase17/downstream/curl/live_tls_probe.sh'
sh docker/openssl-rs-court.sh exec sh -c \
  'env CANDIDATE=/work/artifacts/phase2/install WORK=/court/openssh \
       sh /work/courts/phase17/downstream/openssh/build.sh'
sh docker/openssl-rs-court.sh exec sh -c \
  'env CANDIDATE=/work/artifacts/phase2/install WORK=/court/openssh \
       SRC=/court/openssh/openssh-10.5p1 INSTALL=/court/openssh/install \
       sh /work/courts/phase17/downstream/openssh/probe.sh'
sh docker/openssl-rs-court.sh exec \
  python3 /work/evidence/frc6/run_frc6_836b3675.py
```

Logs: `downstream-restore-{curl,openssh}-{build,court}.txt`,
`downstream-restore-hashes.txt`, `downstream-restore-negotiation.txt`,
`downstream-restore-frc6.txt`.

Court: the running `openssl-rs-court` (4 GiB cgroup cap, `RLIMIT_DATA` 4 GiB;
host `available` 21–22 GiB before and after). No new OOM: cgroup
`memory.events` stayed `oom=3 oom_kill=2` across the batch (those two predate
this batch and are recorded by `status`, not attributed here). `memory.current`
at the end was 494 MB; peak RSS/cgroup peak were not separately sampled for
these short consumer builds. One heavy command at a time.
