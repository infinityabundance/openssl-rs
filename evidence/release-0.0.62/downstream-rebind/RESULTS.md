# 0.0.62 downstream rebind — results

All courts run in the main court (`openssl-rs-court`, image `openssl-rs-court:1`,
`memory.max=4294967296`), one heavy command at a time. Raw logs beside this file.

## OpenSSH — `courts/phase17/downstream/openssh/probe.sh`

| arm | pass | fail | concurrent | log |
|---|---|---|---|---|
| candidate (`WORK=/court/openssh-cand`) | 31 | 0 | 16/16 | `openssh-cand.log` |
| authority (`WORK=/court/openssh-auth`) | 31 | 0 | 16/16 | `openssh-auth.log` |

Default-negotiated: `kex=mlkem768x25519-sha256 hostkey=ssh-ed25519 cipher/mac=chacha20-poly1305@openssh.com`.
Kex matrix covers ECDH nistp256/384/521, finite-field DH group14/16/18/gex,
sntrup761x25519-sha512, mlkem768x25519-sha256 (PQ); advertised `kex=16 key=16
cipher=10 mac=16 sig=11`. Candidate and authority summaries are identical
(differential equal). `ssh-keygen` sign/verify (Ed25519/ECDSA/RSA) and the
ssh-agent login pass.

## curl hybrid — `forensics/downstream/curl-hybrid/hybrid_probe.sh`

| group | result | exit | HTTP | verify | body bytes |
|---|---|---|---|---|---|
| X25519MLKEM768 | PASS | 0 | 200 | 0 | 4874 |
| SecP256r1MLKEM768 | PASS | 0 | 200 | 0 | 4886 |
| SecP384r1MLKEM1024 | PASS | 0 | 200 | 0 | 4890 |

Peer ServerHello `NamedGroup` matches each group. Refusal control (peer
`curveSM2MLKEM768` only, curl `--curves X25519MLKEM768`): **PASS**,
`neg_curl_exit=35`, `neg_body_bytes=0`, `no suitable key share`.
`SUMMARY failures=0`. Log `curl-hybrid.log`.

## curl live TLS — `courts/phase17/downstream/curl/live_tls_probe.sh`

Run with documented `WORK=/court/curl-live-062` / `CURL=…/curl-8.22.0/src/curl`
overrides (reuses the verified unmodified curl `06e787f5…`).

- Functional fetch: HTTP 200, `ssl_verify_result=0`, body intact (4603 bytes);
  `live_tls_probe.sh: OK`.
- Unrelated-CA control: `curl_negative_exit=60`, `neg_ssl_verify_result=20`
  (`unable to get local issuer certificate`) — verification correctly rejected.
- Concurrency: `concurrent_200s=16/16`. Log `curl-live-tls.log`.

## Loader check — `nm -D --undefined-only` / `ldd -r`

- `libssl.so.3` and `libcrypto.so.3` (installed pair): `ldd -r` reports **no
  undefined symbol errors**.
- `libcrypto.so.3` defines `openssl_rs_err_raise_with@@OPENSSL_3.0.0`; `libssl`
  localizes its copy via its version script and imports nothing new.
- Consumer binaries (`sshd`, `ssh`, `ssh-keygen`, `ssh-agent`, `ssh-add`, curl):
  `ldd -r` reports **no undefined symbol errors** each. Log `loader-check.log`.
