# CAMPAIGN-C — Hybrid TLS inventory (source-level)

Status: **source-visible structure only**. No build, no test, no handshake, no
interoperability run was performed for this document. Every statement below is
either a citation to a repository path/line or explicitly marked `UNVERIFIED`.
This file is evidence-axis **Compatibility (structural)** and **Safety
(contract review)**, never Cryptography or runtime.

Source identity `S`: `b480c49b9127cca29dd9c545ad85efafe7c2c8d0`
(`git rev-parse HEAD`, recorded 2026-12-01). This document is evidence commit
`E` about `S`; committing it does not change `S`.

> **Superseded 2026-12-03 (handshake consumption).** This document records the
> source at `S = b480c49b…` (2026-12-01) and must not be read as the current
> state. The TLS 1.3 handshake now negotiates and consumes the three RFC 10024
> groups that carry a TLS group id (ML-KEM-first for `X25519MLKEM768`,
> ECDHE-first for the two SecP groups); see `forensics/tls-hybrid/ORDER-RFC10024.md`
> and `forensics/tls-hybrid/INTEROP.md`. `X448MLKEM1024` still has no TLS group
> id. The historical statements below are preserved as the record of `S`.

---

## 1. Identifier search — what actually exists in `src/`

The four requested spellings were searched across `src/**/*.rs`. Hits:

| identifier | files with hits | character of the hit |
|---|---|---|
| `X25519MLKEM768` | `src/provider/kem.rs`, `src/provider/keymgmt.rs`, `src/provider/mlx_kem.rs`, `src/provider/mlx_kmgmt.rs`, `src/provider/capabilities.rs`, `src/ssl/t1_lib.rs` (comment only), `src/ssl/statem/extensions_clnt.rs` (comment only), `src/ssl/t1_trce.rs` | provider algorithm rows, TLS group metadata, trace names, **comments** in the TLS layer |
| `X448MLKEM1024` | `src/provider/kem.rs`, `src/provider/keymgmt.rs`, `src/provider/mlx_kem.rs`, `src/provider/mlx_kmgmt.rs` | provider algorithm rows only; **no** `src/ssl/` hit |
| `SecP256r1MLKEM768` | `src/provider/capabilities.rs`, `src/provider/kem.rs`, `src/provider/keymgmt.rs`, `src/provider/mlx_kem.rs`, `src/provider/mlx_kmgmt.rs`, `src/ssl/t1_trce.rs` | provider rows + TLS group metadata + trace name |
| `SecP384r1MLKEM1024` | same set as `SecP256r1MLKEM768` | same character |

Spelling variants searched: `MLKEM`, `ML-KEM`, `ml_kem`, `mlkem`. The provider
units use the concatenated spelling `MLKEM`; the primitive module is
`src/ml_kem/` with `ML-KEM-*` algorithm names (for example
`src/provider/keymgmt.rs:2051`). No other hybrid spelling was found in `src/`.

### 1.1 The decisive negative result

There is **no hybrid group id constant and no hybrid key-share construction in
`src/ssl/`**. The TLS layer's own group list is:

- `src/ssl/t1_lib.rs:915-925` — `DEFAULT_GROUPS: [u16; 7]` =
  `x25519, secp256r1, x448, secp384r1, secp521r1, ffdhe2048, ffdhe3072`.
  No `0x11EB`/`0x11EC`/`0x11ED`, no `X25519MLKEM768`.
- `src/ssl/t1_lib.rs:935-944` — `tls1_group_id2kex` maps only those seven
  classical groups; every other id returns `None`.
- `src/ssl/statem/extensions_clnt.rs:232-245` — `write_key_share` is generic,
  but its only caller writes `OSSL_TLS_GROUP_ID_x25519`
  (`extensions_clnt.rs:381`).
- `src/ssl/statem/extensions_srvr.rs:79-94,136` — the server share writer
  refuses `group != OSSL_TLS_GROUP_ID_x25519`.
- `src/ssl/statem/statem_clnt.rs:1269-1275,1411` — the ServerHello key-share
  reader is generic, but only `group == x25519 && len == 32` is installed.
- `src/ssl/statem/statem_srvr.rs:1801-1805,2624-2627` — the ClientHello
  key-share reader accepts only `x25519` with a 32-byte share.
- `grep -rn EVP_PKEY_encapsulate src/ssl/` returns **0** matches.
- `src/ssl/statem/extensions_srvr.rs:18-23` states the KEM arm of
  `tls_construct_stoc_key_share` is not built because it needs
  `ssl_encapsulate`/`ssl_gensecret`.
- `src/ssl/statem/extensions_clnt.rs:20-23` states the reduced
  `supported_groups` list drops the hybrid key share.

Therefore the hybrid identifiers that appear in `src/ssl/` are **names in a
trace table and prose comments**, not a wire path.

---

## 2. The four groups, grounded per layer

### 2.1 Group-id definitions

Only three hybrid TLS group ids are defined, all in the provider capability
metadata, not in the TLS stack:

| group | id | definition site |
|---|---|---|
| `SecP256r1MLKEM768` | `0x11EB` | `src/provider/capabilities.rs:227-228` |
| `X25519MLKEM768` | `0x11EC` | `src/provider/capabilities.rs:229-230` |
| `SecP384r1MLKEM1024` | `0x11ED` | `src/provider/capabilities.rs:231-232` |

`X448MLKEM1024` has **no** group-id constant in `src/` at all.

These constants are consumed by `GROUP_LIST` (`capabilities.rs:341-346`,
rows 38–43) and `PARAM_GROUP_LIST` (`capabilities.rs:424,444-445`). The
`X448MLKEM1024` name is absent from both lists.

### 2.2 Provider KEM and keymgmt rows

Each of the four names publishes two provider rows:

- `OSSL_OP_KEM`: `src/provider/kem.rs:87-110` — four `OsslAlgorithm` rows
  sharing `MLX_ASYM_KEM_FUNCTIONS`.
- `OSSL_OP_KEYMGMT`: `src/provider/keymgmt.rs:2071-2098` — four rows sharing
  the per-hybrid dispatch tables `MLX_X25519_KEM_KMGMT_FUNCTIONS`,
  `MLX_X448_KEM_KMGMT_FUNCTIONS`, `MLX_P256_KEM_KMGMT_FUNCTIONS`,
  `MLX_P384_KEM_KMGMT_FUNCTIONS`.

The KEM dispatch table itself is
`src/provider/mlx_kem.rs:558-598` (eight operation slots plus `END`), and the
keymgmt implementation is `src/provider/mlx_kmgmt.rs` (1840 lines).

> **Source/document inconsistency (flagged, not resolved).**
> `src/provider/keymgmt.rs:29-32` says the PQC units "are **not reachable** on
> this tree". The same file then declares the ML-KEM/MLX/SLH-DSA rows, e.g.
> `keymgmt.rs:1971-2183`, including the four hybrids at `:2071-2098`. Source
> structure says the rows are published; the module comment says they are not.
> Resolving which is true requires a build, which this task did not run.
> Recorded as `UNVERIFIED` in the gap register (`H-01`/`H-02`).

### 2.3 Component ordering (source-visible, provider layer)

Ordering is data, in `HYBRID_VTABLE`
(`src/provider/mlx_kmgmt.rs:173-209`), field `ml_kem_slot`:

| vtable row | `algorithm_name` / `group_name` | `pubkey_bytes` | `shsec_bytes` | `ml_kem_slot` | source |
|---|---|---|---|---|---|
| P-256 | `EC` / `P-256` | 65 | 32 | `1` | `mlx_kmgmt.rs:175-181` |
| P-384 | `EC` / `P-384` | 97 | 48 | `1` | `mlx_kmgmt.rs:184-190` |
| X25519 | `X25519` / NULL | 32 | 32 | `0` | `mlx_kmgmt.rs:192-199` |
| X448 | `X448` / NULL | 56 | 56 | `0` | `mlx_kmgmt.rs:201-208` |

`ml_kem_slot` is the index at which the **ML-KEM half** is placed; the
classical half occupies `1 - ml_kem_slot`.

- Public-key / private-key export ordering: `mlx_kmgmt.rs:757-780`
  (`export_sub`; `puboff`/`prvoff` computed from `slot` and `1 - ml_kem_slot`).
- Import / peer-key placement ordering: `mlx_kmgmt.rs:937-985`
  (`off = (1 - ml_kem_slot) * mbytes` at `:972`).

Consequences visible from source:

- `X25519MLKEM768` and `X448MLKEM1024`: ML-KEM public material first, classical
  second (`slot = 0`).
- `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`: classical EC public material
  first, ML-KEM second (`slot = 1`).

This matches the ordering the RFC mechanisms are expected to use, but **the RFC
texts were not fetched in this task**, so the mapping is `UNVERIFIED` at the
standards level (§3).

### 2.4 Shared-secret concatenation / derivation

The concatenation is performed inside the provider KEM, not in the TLS key
schedule.

`src/provider/mlx_kem.rs:254-422` (`mlx_kem_encapsulate`):

- buffer sizes: `encap_slen = ML_KEM_SHARED_SECRET_BYTES + xinfo.shsec_bytes`
  (`:272`);
- ML-KEM write: `sbuf = shsec.add(ml_kem_slot * xinfo.shsec_bytes)` (`:334`),
  ciphertext at `ctext.add(ml_kem_slot * xinfo.pubkey_bytes)` (`:333`);
- classical ECDHE write: ciphertext at
  `ctext.add((1 - ml_kem_slot) * minfo.ctext_bytes)` (`:364`), shared secret at
  `shsec.add((1 - ml_kem_slot) * ML_KEM_SHARED_SECRET_BYTES)` (`:393`).

`src/provider/mlx_kem.rs:433-555` (`mlx_kem_decapsulate`) mirrors it:
ML-KEM at `:491-492`, ECDH at `:514-515`.

So the concatenated secret layout is:

| group | concatenated shared secret (offset 0 first) | evidence |
|---|---|---|
| `X25519MLKEM768` | ML-KEM-768 secret ‖ X25519 secret | slot 0, `mlx_kem.rs:334,393` |
| `X448MLKEM1024` | ML-KEM-1024 secret ‖ X448 secret | slot 0, `mlx_kem.rs:334,393` |
| `SecP256r1MLKEM768` | P-256 ECDH secret ‖ ML-KEM-768 secret | slot 1, `mlx_kem.rs:334,393` |
| `SecP384r1MLKEM1024` | P-384 ECDH secret ‖ ML-KEM-1024 secret | slot 1, `mlx_kem.rs:334,393` |

No hybrid-specific TLS key-schedule step exists: the only TLS consumer of the
combined output would be an `ssl_gensecret`-style path, and the comment at
`extensions_srvr.rs:20-23` says that path is not built. `TLS 1.3` key
derivation in `src/ssl/tls13_enc.rs` (`ssl_gensecret`, `:515+`) has no
hybrid/KEM arm (`grep -rn encapsulate src/ssl/` = 0).

### 2.5 Failure handling

Provider-level failure handling is locatable:

- precondition checks and error raises: `src/provider/mlx_kem.rs:274-320`
  (buffer-null, size, `enckem`/`deckem` error sites `PROV_MLX_KEM_*`);
- output-length validation: `mlx_kem.rs:344-360` and `:524-537`;
- partial-secret cleanse on failure: `mlx_kem.rs:415-421` (encapsulate) and
  `:545-551` (decapsulate), `OPENSSL_cleanse(shsec, ML_KEM_SHARED_SECRET_BYTES + xinfo.shsec_bytes)`;
- size-query arms intentionally return **without** cleansing
  (`mlx_kem.rs:10-15`, `:286-292`, `:454-462`) — source-visible behaviour,
  recorded because it differs from the failure path.

TLS-level failure handling for a hybrid selection does **not** exist because no
hybrid selection can reach a handshake: the server rejects any non-X25519 share
(`extensions_srvr.rs:136`; `statem_srvr.rs:1801-1805`), and the client installs
a peer key only for 32-byte X25519 (`statem_clnt.rs:1411`).

---

## 3. Mapping to RFC 10024 / RFC 9954

`docs/CAMPAIGN-A/sources.json:114-122` records that `rfc10024`
("Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS
1.3") and `rfc9954` ("Hybrid Key Exchange in TLS 1.3") returned HTTP 200 and
their titles were verified. **Their normative text was not read in this task.**
Mapping is therefore by mechanism name and source structure only:

| group | RFC 10024 mechanism name | RFC 9954 architecture | source-visible status | standards verdict |
|---|---|---|---|---|
| `X25519MLKEM768` | named in RFC title/list per Campaign A source record; exact section **not read** | hybrid concatenation architecture consistent with `mlx_kem.rs` layout | provider rows + 3 TLS metadata rows; TLS handshake absent | `UNVERIFIED` for conformance; name present |
| `SecP256r1MLKEM768` | same | same | provider rows + TLS metadata; TLS handshake absent | `UNVERIFIED` |
| `SecP384r1MLKEM1024` | same | same | provider rows + TLS metadata; TLS handshake absent | `UNVERIFIED` |
| `X448MLKEM1024` | **not established** that RFC 10024 names it; not verified | provider concatenation exists | provider rows only; no TLS group id | `UNVERIFIED` (and RFC membership unconfirmed) |

No statement here is a conformance claim. In particular: the group code points
`0x11EB–0x11ED` are cited in source comments as coming from
`tlsgroups.h:62-64`; this task did not verify them against the RFC IANA
registry.

---

## 4. Implemented / partial / absent / unverified

### 4.1 Implemented (source structure)

- Four provider `OSSL_OP_KEM` rows: `src/provider/kem.rs:87-110`.
- Four provider `OSSL_OP_KEYMGMT` rows: `src/provider/keymgmt.rs:2071-2098`.
- Hybrid key container and slot ordering: `src/provider/mlx_kmgmt.rs:173-209`,
  import/export `:757-780`, `:937-985`.
- Provider-level encapsulation/decapsulation and concatenation:
  `src/provider/mlx_kem.rs:254-422`, `:433-555`.
- Provider-level failure cleansing: `mlx_kem.rs:415-421`, `:545-551`.
- TLS group metadata for three groups (not X448):
  `src/provider/capabilities.rs:227-232`, `:341-346`, `:424`, `:444-445`.
- Trace-name table for three groups: `src/ssl/t1_trce.rs:917-921`.
- TLS signature-scheme metadata for ML-DSA (adjacent, not a KEM):
  `src/ssl/t1_lib.rs:393-420`.

### 4.2 Partially implemented

Every hybrid that has a provider row but no TLS wire path:

- `X25519MLKEM768` — provider complete; TLS group id exists in capability
  metadata only; `DEFAULT_GROUPS` omits it (`t1_lib.rs:917-925`); key share is
  X25519-only (`extensions_clnt.rs:381`; `extensions_srvr.rs:136`;
  `statem_clnt.rs:1411`; `statem_srvr.rs:1801,2624`).
- `SecP256r1MLKEM768` — same shape.
- `SecP384r1MLKEM1024` — same shape.
- `X448MLKEM1024` — provider complete; **no** TLS group id constant, group
  list row, or trace name. It is the least complete of the four at the TLS
  layer.

### 4.3 Referenced but absent

- Any TLS `key_share` generation for a hybrid group.
- Any TLS `key_share` acceptance rule for a hybrid group.
- Any TLS call to `EVP_PKEY_encapsulate`/`EVP_PKEY_decapsulate`.
- Any hybrid entry in `DEFAULT_GROUPS`, `tls1_group_id2kex`, or the
  `X448MLKEM1024` group metadata.
- Any hybrid key-schedule (`ssl_gensecret`) arm.

### 4.4 Unverified

- Whether the provider rows are actually linked/reachable in the built DSO
  (see the `keymgmt.rs:29-32` contradiction).
- RFC 10024 and RFC 9954 conformance of the group ids, ordering and combiner.
- Any runtime negotiation, rekey, resumption or interoperability property.
- Whether `X448MLKEM1024` is a named RFC 10024 mechanism.

---

## 5. Gap table

| id | item | state | exact evidence |
|---|---|---|---|
| H-01 | Four hybrid `OSSL_OP_KEM` provider rows | `IMPLEMENTED` (source) | `src/provider/kem.rs:87-110` |
| H-02 | Four hybrid `OSSL_OP_KEYMGMT` provider rows | `IMPLEMENTED` (source) | `src/provider/keymgmt.rs:2071-2098` |
| H-03 | `X25519MLKEM768` TLS group metadata | `PARTIAL` | `src/provider/capabilities.rs:229-230,344,424`; absent `src/ssl/t1_lib.rs:915-944` |
| H-04 | `X25519MLKEM768` TLS key-share/negotiation | `ABSENT` | `src/ssl/statem/extensions_clnt.rs:381`; `extensions_srvr.rs:136`; `statem_clnt.rs:1411`; `statem_srvr.rs:1801,2624` |
| H-05 | `SecP256r1MLKEM768` TLS group metadata | `PARTIAL` | `src/provider/capabilities.rs:227-228,345,444` |
| H-06 | `SecP256r1MLKEM768` TLS key-share/negotiation | `ABSENT` | same TLS sites as H-04 |
| H-07 | `SecP384r1MLKEM1024` TLS group metadata | `PARTIAL` | `src/provider/capabilities.rs:231-232,346,445` |
| H-08 | `SecP384r1MLKEM1024` TLS key-share/negotiation | `ABSENT` | same TLS sites as H-04 |
| H-09 | `X448MLKEM1024` provider rows | `IMPLEMENTED` | `src/provider/kem.rs:93-98`; `keymgmt.rs:2078-2084` |
| H-10 | `X448MLKEM1024` TLS group id / key-share | `ABSENT` | no hit in `src/provider/capabilities.rs` group lists; no hit in `src/ssl/` |
| H-11 | Component ordering via `ml_kem_slot` | `IMPLEMENTED` | `src/provider/mlx_kmgmt.rs:173-209,757-780,937-985` |
| H-12 | Provider shared-secret concatenation | `IMPLEMENTED` | `src/provider/mlx_kem.rs:272,333-334,364,393,491-492,514-515` |
| H-13 | TLS key-schedule consumption of hybrid secret | `ABSENT` | `grep -rn EVP_PKEY_encapsulate src/ssl/` = 0; `src/ssl/statem/extensions_srvr.rs:18-23` |
| H-14 | Provider failure cleansing | `IMPLEMENTED` | `src/provider/mlx_kem.rs:415-421,545-551` |
| H-15 | TLS capability walker lists three hybrids | `IMPLEMENTED` | `src/provider/capabilities.rs:341-346,424,444-445` |
| H-16 | RFC 10024 mechanism conformance | `UNVERIFIED` | no RFC text read; source mapping only |
| H-17 | RFC 9954 architecture conformance | `UNVERIFIED` | `docs/CAMPAIGN-A/sources.json:114-122` only verifies title/HTTP 200 |
| H-18 | Provider-row reachability in built DSO | `UNVERIFIED` | contradiction between `src/provider/keymgmt.rs:29-32` and `:2071-2098`; needs build |
| H-19 | Runtime hybrid negotiation (any consumer) | `NOT_RUN` | no runtime run in this task |

---

## 6. Non-claims

- Not claimed: that any hybrid group negotiates in this crate's TLS stack.
- Not claimed: that `tests/` or docs exercise a hybrid path; no such runtime
  evidence is bound here.
- Not claimed: RFC 10024 or RFC 9954 conformance.
- Not claimed: that the provider rows are linked into a built library.
