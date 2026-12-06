# 0.0.63 downstream rebind — results

Source `S = f9c48c2988d8f9a1bad5af222e6d17495d02b981`; DSO digests MATCH
(`libcrypto 745f72da…`, `libssl f34f6bf2…`). Raw logs are in this directory.

## 1. OpenSSH — PASS

`courts/phase17/downstream/openssh/probe.sh` (candidate arm, same harness):

- **31 pass / 0 fail**; **16/16** concurrent logins.
- Default negotiated kex **`mlkem768x25519-sha256`**; advertised kex **16**
  (`key 16, cipher 10, mac 16, sig 11`).
- `sshd` server log: no errors/crashes.
- Log: `openssh-cand.log`.

## 2. curl hybrid — FAIL (functional regression)

`forensics/downstream/curl-hybrid/hybrid_probe.sh`:

| group | curl exit | ssl_verify | HTTP | peer NamedGroup witness | result |
|---|---|---|---|---|---|
| X25519MLKEM768 | 60 | 68 | 000 | `X25519MLKEM768 (4588)` | FAIL |
| SecP256r1MLKEM768 | 60 | 68 | 000 | `SecP256r1MLKEM768 (4587)` | FAIL |
| SecP384r1MLKEM1024 | 60 | 68 | 000 | `SecP384r1MLKEM1024 (4589)` | FAIL |

All three handshakes reached the intended hybrid group (the peer's ServerHello
`NamedGroup` matches and curl reports the group), but certificate verification
fails with **`CA signature digest algorithm too weak (68)`**; no HTTP body.

Refusal control: **PASS** — exit **35**, **0 bytes**, `no suitable key share`.
`SUMMARY failures=3`. Log: `curl-hybrid.log`.

## 3. curl live TLS — FAIL

`courts/phase17/downstream/curl/live_tls_probe.sh` (authority 3.6.4 `s_server`):

- `curl_exit=60`, `ssl_verify_result=68`
  (`CA signature digest algorithm too weak`), `http_code=000`.
- Unrelated-CA control: **PASS** (rejected, exit 60 / verify 20).
- Concurrent verified fetches: **0/16** succeeded.
- Log: `curl-live-tls.log`.

### Differential basis for calling this a 0.0.63 regression

The generated CA and leaf are `sha256WithRSAEncryption`; the authority's
`openssl verify -CAfile ca.crt server.crt` says `OK`, and the **candidate's own**
`openssl verify` (built at S) also says `OK`. The same harness, court, peer
bundle and unchanged consumer binaries passed at 0.0.62
(`evidence/release-0.0.62/downstream-rebind/curl-live-tls.log`: verify 0,
HTTP 200, 16/16). The only changed input is the candidate DSO pair, and the
failure is confined to the libssl verification path used by curl. This evidence
does not identify the defective expression; it locates the regression.

## 4. Loader check — CLEAN

- `libcrypto.so.3` defines all four `openssl_rs_thread_*` symbols (above).
- `libssl.so.3` has `DT_NEEDED libcrypto.so.3`, but its four
  `openssl_rs_thread_*` symbols are `LOCAL`, with **no** dynamic undefined
  entries (see IDENTITY.md).
- `nm -D --undefined-only` on `sshd`, `ssh`, `ssh-keygen`, `ssh-agent`,
  `ssh-add`, `curl`: no `openssl_rs_*` references (none expected).
- `ldd -r` on `libcrypto.so.3`, `libssl.so.3`, `sshd`, `ssh`, `ssh-keygen`,
  `ssh-agent`, `ssh-add`, `curl`: **no undefined symbol** or `not found` lines.
- Log: `loader-check.log`.

## 5. Build

`forensics/tools/build_phase2.sh` at S: ten Phase-2 courts `all_pass=True`.
Log: `build-S.log`.

## 6. Memory

Before build `free -g` available **32 GiB**. Cap `min(4g, available-8g)=4g`.
Repro court `memory.max=4294967296`, `memory.peak=2755489792` B (2.57 GiB),
`oom=0 oom_kill=0`. One heavy command at a time; `CARGO_BUILD_JOBS=4`.

## 7. What this does NOT establish

- **No `SAFE_COMPATIBLE` graduation**; both ledger rows remain `OPEN`. No safety
  result, and §7 closure is unchanged.
- The hybrid refusal control passing does not rescue the three group failures.
- Hybrid/OpenSSH negotiation does **not** prove OpenSSL-RS's ML-KEM executed;
  the peer and libssl's embedded crate copy are not instrumented.
- The security-assurance identities (FRC-5/6, closure, Wycheproof/ACVP, CT/timing,
  key-format/regress suite) remain at their earlier candidate identities.
- The loader check proves symbol resolution, not behavioural correctness; the
  0.0.63 libssl functional failure above is unresolved.
- The evidence does not identify the code defect causing verify error 68.
