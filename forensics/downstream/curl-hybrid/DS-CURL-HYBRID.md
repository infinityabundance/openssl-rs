# DS-CURL-HYBRID — RFC 10024 hybrid TLS 1.3 through unmodified curl

- **Ledger item:** `DS-CURL-HYBRID`.
- **Date:** 2026-12-03.
- **Candidate:** this repository at `dc30113231754b0b5a9743e0fcefd37c08639d49`
  (HEAD, *"rsa: make CRT recombination fixed-width so private values stop
  shaping control flow"*), built into the untracked prefix
  `court/curl-hybrid/install/`.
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

Built at HEAD inside the court (`openssl-rs-court-tools:1`, container
`openssl-rs-ctgate`; cgroup cap **4 GiB**, `RLIMIT_DATA` 4 GiB; host
`available` = 28 GiB before the build; cgroup `memory.peak` after the runs =
4,294,967,296 B (4.00 GiB), `memory.events` `oom=0 oom_kill=0`; an 8 GiB court
was not created because the collective container budget was already fully
declared by sibling courts):

| artifact | sha256 |
|---|---|
| `install/lib/libssl.so.3` | `800186650c7c8f4645e1daa524661742949b3439bf359f891bde5872c5404542` |
| `install/lib/libcrypto.so.3` | `75d1740cbc34a52fa1c5d13576f2d02cd2be7504732eb5f6beb1db0be081ecd8` |
| curl `src/curl` | `06e787f568b360ccc6cffdb08d8aa7cf6b531980c5a6167ca722a89c4b2519e9` |

**Identity supersession.** This run supersedes the earlier candidate binding:
the previous `libssl` `f70b032a…` / `libcrypto` `708eea8c…` binding is
superseded by `80018665…` / `75d1740c…`. `708eea8c…` is no longer the curl
hybrid candidate; it is retained only as the pre-fix DSO in the constant-time
receipts. The 4 GiB cap here is lower than the 8 GiB used previously, so the
container `memory.peak` figures are not directly comparable.

- **curl 8.22.0**, unmodified upstream tarball
  `https://curl.se/download/curl-8.22.0.tar.gz`,
  sha256 `d54dd598bf05927a726deb38df31c6a255ba83ff1de57c5d1464dac3ed8f44a1`,
  built by the existing court recipe `courts/phase17/downstream/curl/build.sh`
  with `CANDIDATE=/work/court/curl-hybrid/install`.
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
exec ...`, `CARGO_BUILD_JOBS=4`; the recorded re-run used the 4 GiB tools court
because no larger court could be created within the collective budget; host
`available` was 28 GiB):

```sh
# 1. candidate DSOs at HEAD into the untracked prefix court/curl-hybrid/install
sh docker/openssl-rs-court.sh exec env PATH=/usr/local/cargo/bin:$PATH \
    CARGO_BUILD_JOBS=4 sh /work/forensics/downstream/curl-hybrid/build_candidate.sh

# 2. unmodified curl 8.22.0 against that prefix (existing court recipe)
sh docker/openssl-rs-court.sh exec env \
    WORK=/work/court/curl-hybrid/curl CANDIDATE=/work/court/curl-hybrid/install \
    sh /work/courts/phase17/downstream/curl/build.sh

# 3. three groups + negative control
sh docker/openssl-rs-court.sh exec sh /work/forensics/downstream/curl-hybrid/hybrid_probe.sh
# -> SUMMARY failures=0 ; hybrid_probe.sh: OK
```

Captured transcript: `forensics/downstream/curl-hybrid/transcript.txt`.
Machine record: `forensics/downstream/curl-hybrid/DS-CURL-HYBRID.json`.
