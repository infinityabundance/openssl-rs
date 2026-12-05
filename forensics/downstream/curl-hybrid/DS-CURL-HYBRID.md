# DS-CURL-HYBRID — RFC 10024 hybrid TLS 1.3 through unmodified curl

- **Ledger item:** `DS-CURL-HYBRID`.
- **Date:** 2026-12-04.
- **Candidate:** this repository at `ac1dc33d006f0616845186a8937e3204f12a80aa`
  (HEAD, *"release: record the 0.0.57 publication"*), rebuilt into the untracked
  prefix `court/curl-hybrid/install/`. The rebuilt `libcrypto` digest is the
  published 0.0.57 release digest `3192f5f1…`, so the bytes exercised here are
  the distribution pair that ships.
- **Verdict:** **wire-interoperability PASS — 3/3 groups + 1/1 negative control.**
  This is a compatibility result only: it is **not** a safety result, not a
  `SAFE_COMPATIBLE` graduation, and not a downgrade-resistance proof. The
  `DS-SAFECOMPAT-CURL` closure obligations are unchanged.

## Peer identity (independent implementation)

The peer is the host distribution **OpenSSL 4.1.1**, run *inside the court* under
its bundled loader, reusing the method of `forensics/tls-hybrid/INTEROP.md` §2
(`court/hybrid-interop/peer-bundle/`):

| file | sha256 |
|---|---|
| `peer-bundle/bin/openssl` | `e999531cdf47ccc3ff0b690626dada1ce7db55aebea304f4e70fa3cdb4c47cb1` |
| `peer-bundle/lib/libssl.so.4` | `e5f2c573776d3edb5a5315a8aba58b5f6a940da7e7d21089848d5f0627ddecab` |
| `peer-bundle/lib/libcrypto.so.4` | `0948ce82b3096e9eaa070d02db18a306844c520e96f90d6d269bc9cf1d5c12df` |

`peer-bundle/ld.so --library-path peer-bundle/lib peer-bundle/bin/openssl version -a`
→ `OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)`. The bundle has a
different SONAME (`libssl.so.4`) from the candidate (`libssl.so.3`) and resolves
only its own libraries; independence is the same one established in `INTEROP.md`
§1. The peer was never executed on the host.

## Candidate and client build identity

Built at HEAD inside the reused court (`openssl-rs-court-tools:1`, container
`openssl-rs-ctgate`; cgroup cap **4 GiB**, `RLIMIT_DATA` 4 GiB; host
`available` = 9 GiB before and after; cgroup `memory.peak` =
4,294,967,296 B (4.00 GiB), `memory.events` `oom=0 oom_kill=0`; `memory.current`
after the runs 505 MB, so neither build nor courts raised the high-water mark):

| artifact | sha256 |
|---|---|
| `install/lib/libssl.so.3` | `4e2a0c14def0d80023d0ae044543b584c3795afab9cd3ace6a80eccf1a2107e4` |
| `install/lib/libcrypto.so.3` | `3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d` |
| curl `src/curl` | `06e787f568b360ccc6cffdb08d8aa7cf6b531980c5a6167ca722a89c4b2519e9` |

The pair is the published **0.0.57** pair recorded in
`docs/RELEASE-0.0.57-CANDIDATE.md`; the release note records those digests from
source `7ca409908`, and rebuilding the same machinery at HEAD `ac1dc33d0`
reproduced both exactly (the only build-relevant change between the two is the
package `version` bump, which no `src/**` or `build.rs` input reads).

**Identity supersession.** This run supersedes the 2026-12-03 binding
(`dc3011323`, `libssl` `80018665…` / `libcrypto` `75d1740c…`) and the earlier
ledger binding (`fefc23c26`, `f70b032a…` / `708eea8c…`). The current
`DS-CURL-HYBRID` candidate is the 0.0.57 release pair `4e2a0c14…` /
`3192f5f1…`; the older digests are retained only as historical receipts. The
reused 4 GiB cap is lower than the 8 GiB cap of some earlier runs, so container
`memory.peak` figures are not directly comparable across them.

- **curl 8.22.0**, unmodified upstream tarball
  `https://curl.se/download/curl-8.22.0.tar.gz`,
  sha256 `d54dd598bf05927a726deb38df31c6a255ba83ff1de57c5d1464dac3ed8f44a1`,
  built by the existing court recipe `courts/phase17/downstream/curl/build.sh`
  with `CANDIDATE=/work/court/curl-hybrid/install`.
- The curl build was bounded to 4 parallel jobs via a scratch `nproc` shim
  (the court reports 30 CPUs and the recipe calls `make -j$(nproc)`), keeping
  the C compile under the 4 GiB cgroup cap.
- `curl -V`: `curl 8.22.0 ... libcurl/8.22.0 OpenSSL/3.6.4 ...`
  (`SSL: enabled (OpenSSL)`, one backend).
- `ldd` resolves `libssl.so.3` and `libcrypto.so.3` to
  `court/curl-hybrid/install/lib/` — the candidate, not the authority and not the
  system.
- The candidate library was assembled from the HEAD crate archive plus the
  generated shell via `forensics/downstream/curl-hybrid/build_candidate.sh`
  (the `--emit-shell`/`--emit-version-scripts` paths of
  `forensics/tools/phase2_shell.py`). **`artifacts/phase2/**` was not read or
  written**, and no tracked file was regenerated.

## Method

The peer's `s_server` is configured with a **single** hybrid group (no classical
fallback) and a throwaway RSA-2048 certificate with `subjectAltName =
IP:127.0.0.1`. The unmodified candidate-linked curl is the client:

```
curl --cacert ca.crt --tlsv1.3 --tls-max 1.3 --curves <group> https://127.0.0.1:<port>/
```

curl 8.22.0 maps `--curves` to `SSL_CTX_set1_curves_list` (the alias control the
candidate implements) and reports the negotiated group itself through
`SSL_get0_group_name`; the peer independently witnesses the ServerHello
`NamedGroup` under `-trace`.

## Results

| group | curl exit | HTTP | verify | body bytes (= `size_download`) | curl-reported group | peer ServerHello `NamedGroup` |
|---|---|---|---|---|---|---|
| X25519MLKEM768 | 0 | 200 | 0 | 4874 | `X25519MLKEM768` | `X25519MLKEM768 (4588)` |
| SecP256r1MLKEM768 | 0 | 200 | 0 | 4886 | `SecP256r1MLKEM768` | `SecP256r1MLKEM768 (4587)` |
| SecP384r1MLKEM1024 | 0 | 200 | 0 | 4890 | `SecP384r1MLKEM1024` | `SecP384r1MLKEM1024 (4589)` |

For every group the response body passed an integrity check: it starts with
`<HTML><BODY BGCOLOR="#ffffff">`, ends with `</pre></BODY></HTML>`, and
`size_download` equals the bytes written (`wc -c`). Example curl self-witness:

```
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / UNDEF
```

### Functional court on the same prefix

The Phase 17 recipe `courts/phase17/downstream/curl/live_tls_probe.sh`, with the
same candidate prefix and the same unmodified curl, against the admitted
OpenSSL 3.6.4 authority `s_server`:

```
http_code=200
ssl_verify_result=0
curl_exit=0
neg_http_code=000
neg_ssl_verify_result=20
curl_negative_exit=60
concurrent_200s=16/16
live_tls_probe.sh: OK
```

### Drift against the superseded run

**No behavioural drift.** The per-group exit/HTTP/verify values, body sizes
(4874 / 4886 / 4890), curl-reported groups, peer ServerHello witnesses, the
control (exit 35, 0 bytes, `no suitable key share`) and the functional court
(200 / verify 0, unrelated CA 60 / verify 20, 16/16) are identical to the
2026-12-03 run. Only the candidate DSO identity changed, to the published
0.0.57 pair. Nothing was re-run to force agreement; these are the first
results of this run.

## Negative control

Peer `s_server -groups curveSM2MLKEM768` only (a hybrid the candidate's group
table does not implement); curl pinned to `--curves X25519MLKEM768`:

```
neg_curl_exit=35 neg_body_bytes=0
neg_curl_sent='NamedGroup: X25519MLKEM768 (4588)'      # curl really asked for the hybrid
neg_peer_error='error:0A000065:SSL routines:final_key_share:no suitable key share'
neg_curl_error='TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure'
http_code=000 size_download=0
```

Clean failure: no group negotiated, no application data, no silent fallback.

## What this establishes — and what it does not

**Established (this candidate, this peer, this topology):**

- An **unmodified** curl 8.22.0 linked against the candidate `libssl.so.3` /
  `libcrypto.so.3` completes a real TLS 1.3 handshake for each of the three
  RFC 10024 hybrids, with certificate verification succeeding against a
  throwaway CA.
- The negotiated group is the requested hybrid, confirmed by **both** curl's own
  accessor and the peer's `ServerHello`, with no classical fallback.
- The HTTP response body is delivered intact (`s_server -www`, HTTP 200).
- A peer that offers only `curveSM2MLKEM768` is rejected cleanly
  (`no suitable key share`).

**Not established:**

- Any memory-safety, cryptographic-security, FIPS or constant-time property.
- `SAFE_COMPATIBLE` for curl: the dependency-closure/FRC obligations in
  `DS-SAFECOMPAT-CURL` are untouched by this run.
- Downgrade resistance: each endpoint is configured with one group, so there is
  no negotiation choice and no active attacker.
- Resumption, HRR, 0-RTT, client authentication, ALPN, large/streaming bodies,
  other peers/versions, or other certificate/key types.
- That hybrids are default policy: `DEFAULT_GROUPS` is unchanged; they are
  selectable only when configured.

## Reproduction

Run from the repository root with the court up (`sh docker/openssl-rs-court.sh
exec ...`, `CARGO_BUILD_JOBS=4`). The recorded re-run **reused** the existing
4 GiB tools court (`openssl-rs-ctgate`) because host `available` was 9 GiB: a
new court's §24.4 cap would have been `min(4 GiB, 9−8 GiB) = 1 GiB`, below the
2 GiB floor, so no new court was created. Reuse is permitted because the
declared peak of this profile (3.56 GiB) is below half of `available`
(4.5 GiB).

```sh
# 1. candidate DSOs at HEAD into the untracked prefix court/curl-hybrid/install
sh docker/openssl-rs-court.sh exec env PATH=/usr/local/cargo/bin:/usr/local/bin:/usr/bin:/bin \
    CARGO_BUILD_JOBS=4 sh /work/forensics/downstream/curl-hybrid/build_candidate.sh

# 2. unmodified curl 8.22.0 against that prefix (existing court recipe)
sh docker/openssl-rs-court.sh exec env \
    WORK=/work/court/curl-hybrid/curl CANDIDATE=/work/court/curl-hybrid/install \
    sh /work/courts/phase17/downstream/curl/build.sh

# 3. three groups + negative control
sh docker/openssl-rs-court.sh exec sh /work/forensics/downstream/curl-hybrid/hybrid_probe.sh
# -> SUMMARY failures=0 ; hybrid_probe.sh: OK

# 4. curl functional court against the same prefix (HTTP 200 / verify 0)
sh docker/openssl-rs-court.sh exec env \
    CANDIDATE=/work/court/curl-hybrid/install \
    WORK=/work/court/curl-hybrid/curl \
    sh /work/courts/phase17/downstream/curl/live_tls_probe.sh
# -> http_code=200 ssl_verify_result=0 concurrent_200s=16/16
```

Captured transcript (the hybrid court): `forensics/downstream/curl-hybrid/transcript.txt`.
Machine record: `forensics/downstream/curl-hybrid/DS-CURL-HYBRID.json`.
