# RFC 10024 hybrid TLS 1.3 — external interoperability court

- **Ledger item:** `TLS-HYBRID-INTEROP` (interop increment; ordering was settled in
  `forensics/tls-hybrid/ORDER-RFC10024.md`).
- **Date:** 2026-12-03.
- **Candidate:** this repository at `b44f915441cfaace2ff25155f63c1c7ae969a723`;
  the rerun in §4 was built from that commit plus the uncommitted R1 repair
  (`src/ssl/{s3_lib,ssl_lib,t1_lib}.rs`, `src/provider/capabilities.rs`).
- **Peer:** the host's distribution OpenSSL **4.1.1**, an implementation entirely
  independent of this crate.
- **Verdict:** **interop DONE — 7/7** (three groups × two directions plus the
  negative control). R1 is repaired; the item stays `OPEN` only for
  downgrade/resumption tests.

## 1. Peer identity and independence check (Step 0)

```
$ command -v openssl           -> /usr/bin/openssl
$ openssl version -a           -> OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1)
                                  platform: linux-x86_64; OPENSSLDIR: "/etc/ssl"
                                  MODULESDIR: "/usr/lib/ossl-modules"
$ sha256sum /usr/bin/openssl   -> e999531cdf47ccc3ff0b690626dada1ce7db55aebea304f4e70fa3cdb4c47cb1
$ pacman -Qo /usr/lib/libssl.so.4
                               -> /usr/lib/libssl.so.4 is owned by openssl 4.1.1-1.1
```

`ldd` / `readelf -d` on `/usr/bin/openssl`:

```
libssl.so.4    => /usr/lib/libssl.so.4      sha256 e5f2c573776d3edb5a5315a8aba58b5f6a940da7e7d21089848d5f0627ddecab
libcrypto.so.4 => /usr/lib/libcrypto.so.4   sha256 0948ce82b3096e9eaa070d02db18a306844c520e96f90d6d269bc9cf1d5c12df
libc.so.6, libz.so.1, libbrotli{enc,dec,common}.so.1, libzstd.so.1, libm.so.6  -> /usr/lib/*
NEEDED: libssl.so.4, libcrypto.so.4, libc.so.6   (no RPATH/RUNPATH)
LD_LIBRARY_PATH: unset
```

**Independence: PASS.** Both resolved libraries are real files in `/usr/lib` (not
symlinks into this repository). This repo's artifacts are `libssl.so.3` /
`libcrypto.so.3` (a different SONAME), and none is on the peer's search path.
The peer does not link, load or otherwise depend on this crate.

## 2. Running the peer inside the court (Step 1)

The court image `openssl-rs-court:1` has **no** `openssl`, and is Debian 12 /
glibc **2.36**; the peer needs **GLIBC_2.38** (`objdump -T` on the binary) and
`libssl.so.4`/`libcrypto.so.4`. Copying only the binary or only the OpenSSL
libraries therefore cannot work. Instead the peer's full non-system closure —
including the host glibc 2.44 loader — was bundled and is invoked with the
bundled loader, so the peer runs *inside the court* under its cgroup cap:

```
court/hybrid-interop/peer-bundle/
  ld.so                              5a3438f526790d257a668769bda6c1ce46d094d2ed68da0541ac5600c47270c4
  bin/openssl                        e999531cdf47ccc3ff0b690626dada1ce7db55aebea304f4e70fa3cdb4c47cb1
  lib/{libssl.so.4,libcrypto.so.4,libc.so.6,libm.so.6,libz.so.1,
       libbrotlienc.so.1,libbrotlidec.so.1,libbrotlicommon.so.1,libzstd.so.1}

$ ld.so --library-path lib bin/openssl version -a          # inside the court
  OpenSSL 4.1.1 1 Dec 2026 ...
$ ld.so --library-path lib bin/openssl list -tls-groups | grep MLKEM
  ...MLKEM512:MLKEM768:MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024:curveSM2MLKEM768
$ ld.so --list --library-path lib bin/openssl              # all deps resolve inside the bundle
$ command -v openssl                                       # -> none (no system openssl in the court)
```

The peer was never executed on the host for any TLS run; only `ldd`/`version`
identity checks were read on the host.

## 3. Candidate identity and build (Step 2)

Built inside the court (`openssl-rs-hybrid`, cgroup `--memory=8g --memory-swap=8g`,
`RLIMIT_DATA=8 GiB`; host `available` ≈ 30 GiB before the build):

```
sh docker/openssl-rs-court.sh exec env CARGO_BUILD_JOBS=4 OPENSSL_RS_SUBAGENT=1 \
    bash forensics/tools/build_phase2.sh
```

The build and all Phase 2 courts passed (`artifacts/phase2/COURTS.json
all_pass=True`). Candidate binaries (gitignored build outputs):

| binary | sha256 |
|---|---|
| `artifacts/phase2/install/lib/libssl.so.3` | `3f7dddff829c4da490645eaf863a21ce615e06ce3bf534df5040ec029affc7ba` |
| `artifacts/phase2/install/lib/libcrypto.so.3` | `ae1b7152db5e406c979e952c92d0f9442fdc0cf3be1590a234c961ff5d3ab004` |
| `artifacts/phase2/install/bin/openssl` | `3f915974cf753b131c6929fb1dd8b5d156cb746298476908edd735b97266b45e` |
| harness `court/hybrid-interop/tls_peer` | `0c2cb970c62520f4b8104603f29469eef378e8d285a0f87ac6b81d69cf890d21` |

The CLI's `s_server`/`s_client` bodies are **not landed** (`src/apps/s_server.rs`,
`s_client.rs` return a Phase-16 "not landed" refusal), so the CLI cannot drive a
handshake. Interop therefore uses the crate's `libssl.so.3` through a small C
harness, not the CLI. This is not evidence about the CLI surface.

### Harness

- `forensics/tls-hybrid/tls_peer.c` — a copy of
  `courts/phase17/rt_tls13_matrix_peer.c` (the established matrix peer), with three
  additions: an optional colon-separated group list passed to
  `SSL_CTX_set1_groups_list`; reporting of `SSL_get_negotiated_group` /
  `SSL_get0_group_name`; and a standard `WANT_READ`/`WANT_WRITE` retry loop around
  `SSL_connect`/`SSL_accept` (the phase-17 peer assumes a blocking socket; Python's
  `create_connection(timeout=…)` leaves the fd non-blocking, so the driver restores
  blocking mode with `settimeout(None)` and the loop is correct-caller behaviour,
  not a candidate defect). Everything else — socket BIO, blocking handshake, one
  fixed 15-byte application record, `key=value` transcript — is unchanged.
- `forensics/tls-hybrid/run_interop.py` — the TCP driver. Each side is configured
  with a **single** group list, so no classical fallback is available; one fixed
  15-byte record round-trips in both directions.

The harness links the candidate DSOs (`ldd`: `libssl.so.3`, `libcrypto.so.3` from
`artifacts/phase2/install/lib`; `-rpath` set to it).

## 4. Interop results

All runs: TLS 1.3, cipher `TLS_AES_256_GCM_SHA384`, 15-byte application record
matched byte-for-byte in both directions.

| group | direction | candidate handshake | candidate app | peer confirmed group | peer received app |
|---|---|---|---|---|---|
| X25519MLKEM768 (0x11EC) | candidate client ← peer `s_server` | `ret=1` | `app.match=1` | ServerHello `NamedGroup: X25519MLKEM768 (4588)` | yes |
| X25519MLKEM768 | candidate server ← peer `s_client` | `ret=1` | `app.match=1` | `Negotiated TLS1.3 group: X25519MLKEM768` | yes |
| SecP256r1MLKEM768 (0x11EB) | candidate client ← peer `s_server` | `ret=1` | `app.match=1` | ServerHello `NamedGroup: SecP256r1MLKEM768 (4587)` | yes |
| SecP256r1MLKEM768 | candidate server ← peer `s_client` | `ret=1` | `app.match=1` | `Negotiated TLS1.3 group: SecP256r1MLKEM768` | yes |
| SecP384r1MLKEM1024 (0x11ED) | candidate client ← peer `s_server` | `ret=1` | `app.match=1` | ServerHello `NamedGroup: SecP384r1MLKEM1024 (4589)` | yes |
| SecP384r1MLKEM1024 | candidate server ← peer `s_client` | `ret=1` | `app.match=1` | `Negotiated TLS1.3 group: SecP384r1MLKEM1024` | yes |

The "peer confirmed group" column is the **independent** witness: it is the peer's
own parse of the ServerHello (`s_server -trace` for the client direction) or the
peer's own `Negotiated TLS1.3 group` line (`s_client` for the server direction).

**Negative control.** Candidate server configured to `X25519MLKEM768`; peer
`s_client -groups curveSM2MLKEM768` (a hybrid the candidate's group table does
not implement):

```
candidate: handshake.ret=-1  err.0=error:0A000065:SSL routines::no suitable key share
           app.exchanged=0
peer:      TLS alert handshake failure, SSL alert number 40
```

Clean failure, no application data, no silently negotiated group — not a silent
success or fallback.

### The candidate's own group accessors (R1 — repaired)

The original run recorded `handshake.group_id=0` and an empty
`handshake.group_name`. That was compatibility gap R1, not a handshake failure:
`SSL_get0_group_name` was reduced to `tls1_group_id2name((*s).ctx, 0)` (always
group id 0) and `SSL_ctrl` had no `SSL_CTRL_GET_NEGOTIATED_GROUP` (134) arm.

R1 is now repaired at the root. One resolution,
`src/ssl/t1_lib.rs::negotiated_group_id`, is shared by the `SSL_ctrl` arm and both
name accessors. It follows the authority's `ssl/s3_lib.c` rule: a TLS 1.3
connection reports its current `group_id` once key exchange has completed
(`did_kex`, reduced to the installed handshake write key); a session's
`kex_group` is preferred when present; otherwise the current connection's group
is used. Names come from the provider capability rows that would populate the
authority's group table, so they match the cached IANA group-name list. Ids
without a NID are reported as `TLSEXT_nid_unknown | id`, as documented.

The rebuild and rerun (`court/hybrid-interop/results-r1b`) is 7/7, with
`candidate_reports_group` among the asserted checks. Every
successful case now carries a self-witness that matches the peer's independent
observation:

| case | candidate `handshake.group_id` | candidate `handshake.group_name` |
|---|---|---|
| X25519MLKEM768 (client and server) | `16781804` (`0x010011EC`) | `X25519MLKEM768` |
| SecP256r1MLKEM768 (both) | `16781803` (`0x010011EB`) | `SecP256r1MLKEM768` |
| SecP384r1MLKEM1024 (both) | `16781805` (`0x010011ED`) | `SecP384r1MLKEM1024` |
| negative `curveSM2MLKEM768` (no group negotiated) | `0` | (empty, NULL) |

`run_interop.py`'s `candidate_negotiated_group_api.reports_group` is now `true`
for all six successful cases and the negative control still reports 0/NULL.
In-crate coverage: `tls13_completed_connection_reports_x25519`,
`tls13_completed_connection_reports_x25519mlkem768`,
`tls12_completed_connection_reports_secp256r1`,
`no_handshake_returns_sentinel_and_null` and
`group_table_ids_resolve_to_the_cached_names`, all under
`ssl::statem::statem_srvr::tls12_group_tests::negotiated_group_accessors`.

## 5. What this establishes — and what it does not

**Established (for this candidate and this peer):**

- TLS 1.3 handshakes complete in **both directions** for all three RFC 10024
  groups with an independent implementation.
- The negotiated group is the requested hybrid, confirmed by the peer itself; no
  classical fallback occurs when only the hybrid is configured.
- A 15-byte application record round-trips intact in both directions.
- Agreement on the hybrid shared secret (Finished/AEAD verification succeeds)
  requires matching component **order and lengths**; a wrong RFC 10024 layout
  would yield a different secret and fail. The interop therefore corroborates the
  order pinned in `ORDER-RFC10024.md` against a foreign implementation.
- A peer offering `curveSM2MLKEM768` is cleanly refused (`no suitable key share`),
  not silently accepted.

**Not established:**

- **Downgrade resistance.** Both endpoints are configured with a single group, which
  removes the negotiation choice; this is not a test against an active attacker or
  a mixed group list. That test remains `TLS-HYBRID-INTEROP`'s open part, with
  resumption.
- **Resumption / PSK / HRR / 0-RTT** for hybrid groups — not exercised.
- Other parameter sets: `curveSM2MLKEM768` (peer-only), and standalone
  `MLKEM512/768/1024` are outside the candidate's TLS group table.
- Other peers/versions (only OpenSSL 4.1.1), other certificate/key types (only an
  RSA-2048 self-signed peer cert), client authentication, ALPN, large or streaming
  application data, concurrency, or timing.
- That hybrids are enabled by default: they are selectable only when configured;
  `DEFAULT_GROUPS` is unchanged, so default-policy interop is not shown.
- Any memory-safety, cryptographic-security, FIPS or constant-time property. This
  is one wire-interoperability topology, not a downgrade-resistance proof.

## 6. Reproduction

```
# court (8 GiB cap; host available must be >= 28 GiB)
OPENSSL_RS_COURT_NAME=openssl-rs-hybrid OPENSSL_RS_COURT_MEM=8g \
OPENSSL_RS_COURT_MEMSWAP=8g OPENSSL_RS_COURT_DATA=8388608 \
  sh docker/openssl-rs-court.sh up

# build candidate (also runs the Phase 2 courts)
OPENSSL_RS_COURT_NAME=openssl-rs-hybrid OPENSSL_RS_COURT_MEM=8g \
OPENSSL_RS_COURT_MEMSWAP=8g OPENSSL_RS_COURT_DATA=8388608 \
  sh docker/openssl-rs-court.sh exec env CARGO_BUILD_JOBS=4 OPENSSL_RS_SUBAGENT=1 \
  bash forensics/tools/build_phase2.sh

# in-court: peer identity
B=/work/court/hybrid-interop/peer-bundle
$B/ld.so --library-path $B/lib $B/bin/openssl version -a
$B/ld.so --library-path $B/lib $B/bin/openssl list -tls-groups | grep MLKEM

# in-court: generate a throwaway cert with the peer, compile the harness, run
$B/ld.so --library-path $B/lib $B/bin/openssl req -x509 -newkey rsa:2048 \
  -keyout /work/court/hybrid-interop/peer-key.pem \
  -out   /work/court/hybrid-interop/peer-cert.pem -days 2 -nodes -subj /CN=hybrid-interop
cc -O2 -Wall -Wextra -I /work/artifacts/phase2/install/include \
   -o /work/court/hybrid-interop/tls_peer /work/forensics/tls-hybrid/tls_peer.c \
   -L /work/artifacts/phase2/install/lib -lssl -lcrypto \
   -Wl,-rpath,/work/artifacts/phase2/install/lib
python3 /work/forensics/tls-hybrid/run_interop.py \
  --peer-bundle /work/court/hybrid-interop/peer-bundle \
  --candidate-peer /work/court/hybrid-interop/tls_peer \
  --candidate-lib /work/artifacts/phase2/install/lib \
  --cert /work/court/hybrid-interop/peer-cert.pem \
  --key  /work/court/hybrid-interop/peer-key.pem \
  --outdir /work/court/hybrid-interop/results-final
# -> SUMMARY total=7 pass=7 fail=0
```

Raw per-case transcripts (candidate and peer) are written under
`court/hybrid-interop/results-final/` (gitignored scratch; summary above).

## 7. Residual findings

- **R1 — REPAIRED.** `SSL_get_negotiated_group` (via the new
  `SSL_CTRL_GET_NEGOTIATED_GROUP` arm) and `SSL_get0_group_name` now report the
  negotiated group for classical and hybrid groups, through one shared
  resolution (`negotiated_group_id`). The rerun above shows the candidate
  witnessing its own group. Residual limits: the reduced TLS 1.3 key-share path
  now also builds shares for `secp256r1`/`secp384r1` (see §8 and
  `TLS13-ECDHE-SECP`), so those groups are covered over TLS 1.3 as well as TLS
  1.2; and the handshake does not copy the group into
  `session->kex_group`, so a resumed connection's `kex_group` is only populated
  for a caller-installed/deserialised session; a zero session value falls back
  to the connection's current group.
- **R2 — downgrade/resumption tests still missing.** The item remains `OPEN` for
  a mixed-group-list downgrade test and hybrid resumption/HRR coverage.
- **Scope.** One peer (OpenSSL 4.1.1), one topology, one cert type, one cipher,
  small application record, no client auth, no timing/safety claims.

## 8. Classical ECDHE TLS 1.3 interop (2026-12-03)

After `TLS13-ECDHE-SECP` extended the TLS 1.3 key-share path to `secp256r1`
(0x0017) and `secp384r1` (0x0018), the same driver was run with
`--groups secp256r1,secp384r1` against the same bundled OpenSSL 4.1.1 peer, from
a candidate rebuilt at the converted source (steps [1/4]-[3/4] of
`build_phase2.sh`, no Phase-2 courts; `tls_peer` relinked against the fresh
`install/lib`).

```
SUMMARY total=5 pass=5 fail=0
```

- `client-secp256r1`, `server-secp256r1`, `client-secp384r1`, `server-secp384r1`:
  TLS 1.3 handshake and 15-byte application round-trip complete in both
  directions; the candidate's accessors report `secp256r1` / `secp384r1`; the
  peer independently witnesses the group (ServerHello `NamedGroup: secp256r1
  (P-256) (23)`; `Peer Temp Key: ECDH, prime256v1, 256 bits` / `secp384r1`).
- `server-negative-curveSM2`: unchanged negative control, clean failure.

Harness change: `GROUP_IDS` now includes the two classical codepoints and the
`--groups` option defaults to the previous hybrid list, so the recorded 7/7
hybrid run is unchanged; the client-direction parser tolerates OpenSSL's
`NamedGroup: <name> (<alias>) (<id>)` form and the server direction accepts the
peer's `Peer Temp Key: ECDH, <curve>` witness for classical groups. These are
wire-interoperability results, not downgrade-resistance or timing claims.

Candidate identity at the run: source `2f619eac2` plus the `TLS13-ECDHE-SECP`
batch; rebuilt `libssl.so.3` sha256 `fadb2322f0879e494c07…`, `libcrypto.so.3`
sha256 `897eaf95dd5841609768…`, `tls_peer` sha256 `0c2cb970c62520f4b810…`. Raw
transcripts are under `court/hybrid-interop/results-ecdhe/` (gitignored).
```

## 9. x448 / secp521r1 harness support — NOT_RUN (2026-12-03)

The driver now knows the remaining two classical codepoints reachable through
`tls13_generate_key_share` (`x448` 0x001E, `secp521r1` 0x0019) and accepts
OpenSSL's `Peer Temp Key: X448` witness, so a run is a single `--groups
x448,secp521r1` invocation. It was **not run**: the only installed candidate at
`artifacts/phase2/install/lib` is `libssl.so.3` sha256 `11ec3121…`, which
predates the classical key-share batch. A rebuilt `tls_peer` linked against it
sends an **X25519** share for a `secp256r1`-only or `x448`-only configuration,
and the OpenSSL 4.1.1 peer rejects it (`extract_keyshares: bad key share`).
Rebuilding the distribution would regenerate the root-owned
`artifacts/phase2/**`, which this batch must not do. The in-crate x448 and
secp521r1 end-to-end and accessor tests (2735-test gate) are the evidence that
exists for these groups; the wire-interop claim for them is `NOT_RUN`, not
`PASS`.
