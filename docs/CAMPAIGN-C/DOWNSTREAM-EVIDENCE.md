# CAMPAIGN-C — Downstream consumer evidence (openssh / curl, PQ and hybrid)

Status: **documentary audit only**. No consumer was built or run for this
document. Every runtime property is `NOT_RUN` unless a committed receipt in
this repository records it; where a receipt exists, only what it literally
records is marked `RECORDED`. A successful request is **not** evidence that a
post-quantum algorithm executed.

Source identity `S`: `b480c49b9127cca29dd9c545ad85efafe7c2c8d0`.
This file is evidence commit `E` about `S`.

---

## 1. Files that actually contain consumer evidence

Searched with `grep -ril` over `docs/` and `evidence/` for `openssh`, `ssh`,
`curl`, and the hybrid identifiers. The consumer-relevant, artifact-bound
files are:

| artifact | what it is | relevant content |
|---|---|---|
| `courts/phase17/downstream/curl/result.json` | generated consumer record, curl **8.22.0**, candidate `0.0.54`, authority `openssl-rt-3.6.4-r2` | functional: "TLS 1.3 verified fetch of the authority s_server (HTTP 200) with an unrelated CA rejected"; `http_code=200`; `curl_negative_exit=60`; links `libssl.so.3` + `libcrypto.so.3` |
| `courts/phase17/downstream/curl/EVIDENCE.md` | generated prose from that record | same fields; no negotiated group, no signature scheme, no PQ identifier |
| `courts/phase17/downstream/curl/live_tls_probe.sh` | the probe source | starts `s_server -tls1_3 -www`; requests `-w 'http_code=... ssl_verify_result=...'`; **does not print the negotiated group or sigalg** |
| `courts/phase17/downstream/openssh/result.json` | generated consumer record, OpenSSH **10.5p1**, candidate `0.0.54` | build/link: "libcrypto-only consumer", `libcrypto.so.3 -> ...` (**no libssl**); functional: "probe SUMMARY: 31 pass, 0 fail", regress 12 pass/1 fail, 16/16 concurrent logins |
| `courts/phase17/downstream/openssh/EVIDENCE.md` | generated prose from that record | same; no KEX name, no PQ/hybrid line |
| `courts/phase17/downstream/openssh/probe.sh` | the probe source | line 209 runs `sntrup761x25519-sha512`; line 210 runs `mlkem768x25519-sha256(PQ)`; lines 20-21 describe these as covered |
| `forensics/downstream/runtime-functional-atlas.json` | the runtime-functional atlas | four authority transcripts record `Negotiated TLS1.3 group: X25519MLKEM768` (see §2) |
| `docs/PHASE-17-DOWNSTREAM-SEAL.md` | seal narrative | line 20 lists the consumer families; lines 325-333 record the candidate's reduced TLS 1.3 flight, explicitly "no hybrid `X25519MLKEM768` key share" |
| `docs/OPENSSH-COHORT.md` | cohort binding doc | OpenSSH 9.9p1 primary, 10.5p1 separate; records which claim each cohort backs |
| `docs/SEAL-CENSUS.md` | census/disposition | line 835 records an **identity disagreement**: the carried `curl`/`openssh` rows disagree with the committed 24.7 row they cite |

### 1.1 Identity caveat (applies to every row below)

The **atlas** rows and the **phase17** consumer records are not the same
specimens:

- curl: atlas `specimen:curl:8.10.1` (`runtime-functional-atlas.json:29631+`);
  phase17 `result.json` is curl **8.22.0**.
- OpenSSH: atlas `specimen:openssh:9.9p1`
  (`runtime-functional-atlas.json:135491+`); phase17 `result.json` is
  OpenSSH **10.5p1**.

`docs/SEAL-CENSUS.md:835` states this directly for curl, haproxy, openssh and
others: "the carried row disagrees with the committed 24.7 row it cites".
Consequently no runtime property may be transferred from one artifact to the
other. Each row below names its own artifact.

---

## 2. What the committed receipts actually record

### 2.1 curl — `courts/phase17/downstream/curl/`

`result.json` records a **successful classical-looking TLS 1.3 fetch**:

- `"detail": "TLS 1.3 verified fetch of the authority s_server (HTTP 200) with an unrelated CA rejected"` (`result.json:13`);
- `http_code=200`, `curl_negative_exit=60` (`result.json:15-16`);
- link is `libssl.so.3 -> /work/artifacts/install-2ec587d7-adc238f3/lib/libssl.so.3` (`result.json:37-40`).

It records **no** negotiated TLS group, **no** signature scheme, **no** PQ or
hybrid identifier, and **no** rekey or resumption event. The probe writes only
`http_code` and `ssl_verify_result` (`live_tls_probe.sh:82,99,116`).

The atlas curl transcript is equally silent on group/sigalg
(`runtime-functional-atlas.json:29631-29675`): launch banner, `http_code=200`,
`ssl_verify_result=0`, unrelated-CA `exit=60`, and the server-side unknown-CA
alert.

### 2.2 OpenSSH — `courts/phase17/downstream/openssh/`

`result.json` records:

- build/link: "OpenSSH 10.5p1 (portable), **libcrypto-only consumer**";
  `libcrypto.so.3 -> ...` and **`"libs": ["libcrypto.so.3"]`** — no libssl
  (`result.json:4-7,33-40`; `EVIDENCE.md:15-16`);
- functional: "live sshd+ssh login, the forced kex/cipher/MAC/host-key matrix
  including RSA/ECDSA, ssh-keygen RSA/ECDSA/Ed25519 sign+verify, and the
  regress unit suite"; evidence lines `probe SUMMARY: 31 pass, 0 fail`
  (`result.json:11-18`).

The probe **source** contains a PQ hybrid case:

- `run_case "sntrup761x25519-sha512" -o KexAlgorithms=sntrup761x25519-sha512`
  (`probe.sh:209`);
- `run_case "mlkem768x25519-sha256(PQ)" -o KexAlgorithms=mlkem768x25519-sha256`
  (`probe.sh:210`).

But the committed `result.json` aggregates to a single "31 pass" line and does
not commit the per-case transcript, the kex actually negotiated, or any
candidate stack frame. The probe header's claim that these are covered
(`probe.sh:19-21`) is the harness plan, not an observed result for a named
case.

The atlas OpenSSH rows are a different workload entirely: `ssh-keygen`
Ed25519 sign/verify over libcrypto
(`runtime-functional-atlas.json:135491-135540`, `:135629-135680`), with no KEX
and no PQ identifier.

### 2.3 Where a hybrid group is actually recorded — authority only

`forensics/downstream/runtime-functional-atlas.json` has exactly four
`Negotiated TLS1.3 group: X25519MLKEM768` lines, all in rows whose
`"subject"` is `"authority"`:

| line | row | subject |
|---|---|---|
| `52539` | `run:runtime:authority:fossil` | authority |
| `73901` | `run:runtime:authority:haproxy` | authority |
| `128884` | `run:runtime:authority:nginx` | authority |
| `149627` | `run:runtime:authority:redis` | authority |

No `"subject": "candidate"` row in the atlas records a hybrid group. This is
consistent with `docs/PHASE-17-DOWNSTREAM-SEAL.md:325-333`, which records the
candidate's reduced ClientHello: "**no hybrid `X25519MLKEM768` key share, so it
sends a 38-byte `X25519` share where the authority sends 1258 bytes**".

That authority transcript is evidence about the **authority binary**, not about
this crate. It must not be read as evidence that the candidate executed a
hybrid KEM.

---

## 3. Runtime-property matrix

Legend: `RECORDED` = a committed receipt literally shows the observation for
the named subject **and** artifact; `NOT_RUN` = no committed receipt shows it.
No property is inferred from source structure here.

| property | curl | openssh | artifact |
|---|---|---|---|
| consumer builds and links | `RECORDED` (8.22.0, `result.json:4-10,33-44`) | `RECORDED` (10.5p1, `result.json:4-10,33-44`) | phase17 result files |
| TLS/SSH session succeeds | `RECORDED` (HTTP 200, `result.json:13-17`) | `RECORDED` (31 pass aggregate, `result.json:11-18`) | phase17 result files |
| **hybrid/PQ group negotiated by the candidate** | `NOT_RUN` | `NOT_RUN` | no receipt names the group |
| **PQ signature scheme negotiated** | `NOT_RUN` | `NOT_RUN` | no receipt names the scheme |
| **PQ key establishment executed on the candidate's code path** | `NOT_RUN` | `NOT_RUN` | no receipt, no symbol/frame binding |
| **rekey / key update** | `NOT_RUN` | `NOT_RUN` | no receipt |
| **TLS resumption / session ticket** | `NOT_RUN` | `NOT_RUN` | no receipt; `PHASE-17-DOWNSTREAM-SEAL.md:334-340` records TLS 1.3 resumption unavailable in the candidate |
| authority negotiates `X25519MLKEM768` | n/a (authority row does not print group) | n/a | authority rows for fossil/haproxy/nginx/redis only |
| candidate negotiates `X25519MLKEM768` | `NOT_RUN` | `NOT_RUN` | `PHASE-17-DOWNSTREAM-SEAL.md:329` records the opposite structure |

### 3.1 The caveat, stated explicitly

`http_code=200` and "31 pass" are **request/aggregate outcomes**. They show
that a TLS or SSH session completed against a harness. They do **not** show
that a post-quantum algorithm, hybrid KEM, or PQ signature executed:

- curl's probe records neither group nor sigalg
  (`courts/phase17/downstream/curl/live_tls_probe.sh:82-99`);
- OpenSSH is linked against libcrypto only, has no libssl, and the committed
  aggregate does not name the `mlkem768x25519-sha256` case
  (`courts/phase17/downstream/openssh/result.json:4-18`);
- the only committed `X25519MLKEM768` negotiation lines are authority rows
  (`runtime-functional-atlas.json:52539,73901,128884,149627`).

---

## 4. Gap register input

| id | item | state | evidence |
|---|---|---|---|
| D-01 | curl consumer build/link/functional record exists | `RECORDED`-equivalent `PARTIAL` | `courts/phase17/downstream/curl/result.json:4-44` |
| D-02 | curl hybrid group negotiation | `NOT_RUN` | no group line in result/probe/atlas row |
| D-03 | curl PQ signature negotiation | `NOT_RUN` | no sigalg line |
| D-04 | curl rekey | `NOT_RUN` | no receipt |
| D-05 | curl resumption | `NOT_RUN` | no receipt |
| D-06 | OpenSSH consumer record exists (libcrypto-only) | `PARTIAL` | `courts/phase17/downstream/openssh/result.json:4-18` |
| D-07 | OpenSSH PQ hybrid KEX observed on candidate code path | `NOT_RUN` | `probe.sh:210` is harness source; no per-case transcript |
| D-08 | OpenSSH rekey | `NOT_RUN` | no receipt |
| D-09 | OpenSSH resumption | `NOT_RUN` | no receipt |
| D-10 | authority records `X25519MLKEM768` | `PARTIAL` (authority only) | `forensics/downstream/runtime-functional-atlas.json:52539,73901,128884,149627` |
| D-11 | candidate records `X25519MLKEM768` | `NOT_RUN` | no candidate row; `docs/PHASE-17-DOWNSTREAM-SEAL.md:329` |
| D-12 | consumer evidence identity (specimen vs cited row) | `UNVERIFIED` | `docs/SEAL-CENSUS.md:835`; atlas 8.10.1/9.9p1 vs phase17 8.22.0/10.5p1 |

---

## 5. Non-claims

- Not claimed: that curl or OpenSSH exercised a PQ algorithm in any committed
  run.
- Not claimed: that `mlkem768x25519-sha256` succeeded in
  `courts/phase17/downstream/openssh/` — the aggregate does not name it.
- Not claimed: that an HTTP 200, a login, or a passing matrix row implies
  hybrid key establishment.
- Not claimed: that the authority atlas rows describe the candidate binary.
