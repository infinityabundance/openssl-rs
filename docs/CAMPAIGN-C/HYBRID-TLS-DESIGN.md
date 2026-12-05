# CAMPAIGN-C — Hybrid TLS consumption design (build-window-ready, not implementation)

Status: **design only.** No file under `src/` was modified. No build, no
`cargo`/`rustc`, no test, no handshake and no interoperability run was performed
for this document. Every statement is a citation to a repository path/line or an
explicit `UNVERIFIED`/`NOT_RUN` marker.

> **Implemented 2026-12-03 (except HRR).** This document is the design record at
> its observed HEAD. The non-HRR hybrid consumption it specifies is now
> implemented (`TLS-HYBRID-IMPL` DONE) and interoperates with OpenSSL 4.1.1
> (`forensics/tls-hybrid/INTEROP.md`); the component order is pinned in
> `forensics/tls-hybrid/ORDER-RFC10024.md`. The **HelloRetryRequest arm remains
> not built**, so `TLS-HYBRID-INTEROP` (downgrade/resumption) is still OPEN.
> The design text below is preserved as the record of its HEAD.

Evidence axes: **Compatibility (structural)** and **Safety (contract review)**.
No Cryptography-axis evidence is produced. §8 of `AGENTS.md`: a green structural
design is not a safety result and not a cryptographic result.

## 0. Identity and scope

- Observed working tree: `HEAD = aba1aafe8a5660a6bfbf463b1359712f76654d0f`
  (`git rev-parse HEAD`, 2026-12-01).
- Last commit that touched `src/` (`S`): `b587a5704222755ecf44a7e106a2d56636fab939`
  (`git log -1 --format=%H -- src`). `git status --porcelain -- src` is empty.
- The Campaign-C inventory was bound to `b480c49b9127cca29dd9c545ad85efafe7c2c8d0`.
  The line numbers below were **re-grepped at the observed tree**; the symbol
  names, not the numbers, are the stable witness if lines drift.
- Out of scope: `docker/`, provider primitive internals, any policy engine code.

## 1. Goal and the exact gap

Make the TLS 1.3 handshake actually **consume** the provider hybrid KEMs
`X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. The provider rows
already exist and already concatenate their two components:

- `OSSL_OP_KEM` rows: `src/provider/kem.rs:87-110`.
- `OSSL_OP_KEYMGMT` rows: `src/provider/keymgmt.rs:2071-2098`.
- Hybrid container and component order: `src/provider/mlx_kmgmt.rs:154-209`.
- Encapsulate/decapsulate and concatenation: `src/provider/mlx_kem.rs:254-422`,
  `:433-555`.

The TLS layer has **no hybrid wire path**:

- `DEFAULT_GROUPS` has seven classical groups only: `src/ssl/t1_lib.rs:917-925`.
- `tls1_group_id2kex` maps only those: `src/ssl/t1_lib.rs:935-944`.
- The client writes only an X25519 key share: `src/ssl/statem/extensions_clnt.rs:381`.
- The server refuses any non-X25519 share: `src/ssl/statem/extensions_srvr.rs:136`.
- The client installs a peer key only for `x25519 && len == 32`:
  `src/ssl/statem/statem_clnt.rs:1411-1418`.
- The server installs a peer key only for `x25519 && klen == 32`:
  `src/ssl/statem/statem_srvr.rs:2624-2640` (condition at `:2624-2626`).
- `grep -rn EVP_PKEY_encapsulate src/ssl/` = **0** hits.
- The KEM arm is explicitly unbuilt: `src/ssl/statem/extensions_srvr.rs:18-23`.

`X448MLKEM1024` has **no TLS group id** at all (absent from
`src/provider/capabilities.rs` group lists); it is out of this design's first
window and is named here only to keep it from being silently included.

## 2. Design model: KEM key_share, not ECDHE key_share

The provider's hybrid KEM exposes a **KEM interface**, not an ECDHE interface:

- Server side: `EVP_PKEY_encapsulate(ctx, ctext, &ctlen, secret, &slen)` returns
  both the ciphertext (which becomes the ServerHello `key_share` bytes) and the
  concatenated shared secret.
- Client side: `EVP_PKEY_decapsulate(ctx, secret, &slen, ctext, ctlen)` returns
  the same concatenated shared secret from the ServerHello ciphertext.

Therefore, for a hybrid group:

- The **ClientHello `key_share` `key_exchange`** is the client's **hybrid public
  key** (the composite public key exported by the keymgmt implementation).
- The **ServerHello `key_share` `key_exchange`** is the **ciphertext** produced by
  encapsulation (ML-KEM ciphertext plus the classical ephemeral public key, in
  the order the provider places them).
- The TLS layer MUST NOT concatenate the two component secrets itself. The
  provider already returns the concatenation. Double-concatenation would produce
  a different secret and break interop.

Provider entry points to use (crate-internal, already implemented):

- `EVP_PKEY_encapsulate` — `src/evp/kem.rs:979`.
- `EVP_PKEY_decapsulate` — `src/evp/kem.rs:1058`.
- `EVP_PKEY_CTX_new_from_pkey` — `src/evp/pkey_ctx.rs:884`.
- `EVP_PKEY_fromdata` (hydrate a peer hybrid public key from raw bytes) —
  `src/evp/pmeth_gn.rs:622`.
- `OSSL_PKEY_PARAM_PUB_KEY` — `src/evp/pkey.rs:2122`.
- `EVP_PKEY_get1_encoded_public_key` — `src/evp/pkey.rs:3905`.

## 3. Data flow, step by step (current site → change → provider call)

The order below is the wire order. "Current" is the observed code; "Change" is
the design intent, not an implemented patch.

### Step 0 — Group capability advertisement (`supported_groups`)

- **Current:** `DEFAULT_GROUPS` (`src/ssl/t1_lib.rs:917-925`), the encode list at
  `src/ssl/statem/extensions_clnt.rs:215-230`, the reader/selector
  `src/ssl/t1_lib.rs:974-996`, and name parsing `src/ssl/t1_lib.rs:1358-1378`.
- **Change:** add the three hybrid group ids and their `(algorithm, group)` pairs
  to `tls1_group_id2kex` (`src/ssl/t1_lib.rs:935-944`), to the name table
  (`:1358-1378`), and offer them in the client list. Reuse the provider capability
  metadata at `src/provider/capabilities.rs:227-232,341-346,424,444-445`.
- **Provider call:** none (metadata only).

### Step 1 — ClientHello `key_share` encode (client share)

- **Current:** `src/ssl/statem/extensions_clnt.rs:363-391` hard-codes
  `evp_pkey_keygen(..., c"X25519", ...)` at `:370`, exports the public key at
  `:375`, and writes group `OSSL_TLS_GROUP_ID_x25519` at `:381`; the writer is
  `write_key_share` at `:232-247`.
- **Change:** select the group from the negotiated group list; generate the key
  with `evp_pkey_keygen(libctx, <hybrid algorithm name>, ...)`; export the
  **composite** public key with `EVP_PKEY_get1_encoded_public_key` (the keymgmt
  export already concatenates both components:
  `src/provider/mlx_kmgmt.rs:757-780`, `:831`); write it with the hybrid group id.
- **Provider calls:** `EVP_PKEY_keygen` with `"X25519MLKEM768"` /
  `"SecP256r1MLKEM768"` / `"SecP384r1MLKEM1024"`;
  `EVP_PKEY_get1_encoded_public_key` (`src/evp/pkey.rs:3905`).

### Step 2 — Server parses the client share and selects the group

- **Current:** client-share acceptance is X25519-only with a 32-byte length:
  `src/ssl/statem/statem_srvr.rs:1774-1805` (condition `:1801-1802`), and the
  share is wrapped as a peer key at `:2624-2640` via
  `tls13_pkey_from_share` (`src/ssl/tls13_enc.rs:1310-1326`, which hard-codes
  `c"X25519"` at `:1324`). Group selection
  `tls12_choose_group` (`src/ssl/statem/statem_srvr.rs:3715-3724`) is TLS 1.2
  only.
- **Change:** accept the hybrid group, require the share length to equal the
  composite public-key length (`pubkey_bytes` of the classical component plus the
  ML-KEM public key; see `HYBRID_VTABLE`, `src/provider/mlx_kmgmt.rs:173-209`),
  and hydrate the peer key with `EVP_PKEY_fromdata` using the hybrid algorithm
  name and `OSSL_PKEY_PARAM_PUB_KEY` instead of `EVP_PKEY_new_raw_public_key_ex`.
  Add a TLS 1.3 group-selection rule that does not go through the ECDHE-only
  `tls1_group_id2kex` gate.
- **Provider calls:** `EVP_PKEY_fromdata` (`src/evp/pmeth_gn.rs:622`),
  `OSSL_PKEY_PARAM_PUB_KEY` (`src/evp/pkey.rs:2122`).

### Step 3 — ServerHello `key_share` encode (encapsulation)

- **Current:** `src/ssl/statem/extensions_srvr.rs:134-157` refuses
  `group != OSSL_TLS_GROUP_ID_x25519` at `:136`, generates an X25519 key at
  `:141`, exports its public key at `:146`, and writes it at `:152`
  (`write_key_share`, `:79-94`).
- **Change:** for a hybrid group the server **does not keygen**. It calls
  `EVP_PKEY_encapsulate` with the client's hydrated public key, writes the
  produced **ciphertext** as the ServerHello `key_exchange`, and retains the
  produced **shared secret** for the key schedule (Step 6).
- **Provider calls:** `EVP_PKEY_encapsulate` (`src/evp/kem.rs:979`). The provider
  implementation is `mlx_kem_encapsulate` (`src/provider/mlx_kem.rs:254-422`);
  its component placement is at `:333-334` (ML-KEM) and `:364,393` (classical).

### Step 4 — Client decodes the ServerHello `key_share`

- **Current:** `read_key_share` (`src/ssl/statem/statem_clnt.rs:1265-1282`),
  `read_tls13_server_hello_extensions` (`:1294-1321`), and the install rule
  `x25519 && len == 32` at `:1411-1418` via `tls13_pkey_from_share`.
- **Change:** accept the hybrid group and store the received **ciphertext bytes**
  (not a peer public key) for decapsulation. The provider's decrypt path is
  `mlx_kem_decapsulate` (`src/provider/mlx_kem.rs:433-555`), which reads the
  classical ephemeral public key from the ciphertext at `:514`.
- **Provider call:** none at decode time; the bytes are retained for Step 5.

### Step 5 — Client shared-secret derivation (decapsulation)

- **Current:** `client_derive_and_install` (`src/ssl/statem/statem_clnt.rs:1119-1140`)
  calls `tls13_derive_shared` (ECDH) at `:1125` into a
  `SecretArray::<64>` (`:1121`), then `tls13_generate_handshake_secret` at
  `:1138`. `tls13_derive_shared` is `EVP_PKEY_derive`-based
  (`src/ssl/tls13_enc.rs:1328-1369`, call at `:1359`).
- **Change:** branch on group class. For a KEM/hybrid group, call
  `EVP_PKEY_decapsulate` with the client's private hybrid key (`s->pkey`) and the
  retained ciphertext; the output is the concatenated secret. Do **not** call
  `EVP_PKEY_derive` for a hybrid group.
- **Provider call:** `EVP_PKEY_decapsulate` (`src/evp/kem.rs:1058`).

### Step 6 — Server shared-secret derivation and key-schedule entry

- **Current:** `tls13_server_post_server_hello` (`src/ssl/statem/statem_srvr.rs:3407-3426`)
  calls `tls13_derive_shared` at `:3413` into `SecretArray::<64>` (`:3409`), then
  `tls13_generate_handshake_secret` at `:3426`.
- **Change:** for a hybrid group, consume the secret produced by Step 3's
  encapsulation instead of re-deriving. The secret must persist from ServerHello
  construction to this point (see §4, state holding).
- **Provider call:** none here; the secret was produced by
  `EVP_PKEY_encapsulate` in Step 3.

### Step 7 — Where the secret enters the key schedule

Both peers converge on the same entry point:

- `tls13_generate_handshake_secret(s, pms)` —
  `src/ssl/tls13_enc.rs:515-558`, calling `tls13_generate_secret`
  (`:448-457`) / `tls13_generate_secret_md` (`:467`).
- Called by the client at `src/ssl/statem/statem_clnt.rs:1138` and the server at
  `src/ssl/statem/statem_srvr.rs:3426`.
- Traffic keys then follow the existing path
  (`tls13_derive_handshake_traffic`, `tls13_change_cipher_state`,
  `src/ssl/tls13_enc.rs:1204`).

For a hybrid group the `pms` bytes are exactly the provider's concatenated
output. No TLS-side reordering and no TLS-side concatenation.

### Step 8 — Transcript binding

`key_share` is inside the ClientHello and ServerHello, and those messages are
already hashed before/after the secret is derived:

- Client: `transcript_update` on the ServerHello at
  `src/ssl/statem/statem_clnt.rs:1408`, before `client_derive_and_install` runs.
- Server: `transcript_update` on the ClientHello at
  `src/ssl/statem/statem_srvr.rs:2609`, before the share is encapsulated.

The shared secret itself is never placed in the transcript; the handshake
messages bind the exchanged public material. This design does not add a new
transcript step.

## 4. State that must persist across the handshake (design constraint)

The current connection fields are the ECDHE ones: `pkey` (private ephemeral) and
`peer_tmp` (peer public) at `src/ssl/ssl_lib.rs:2183-2185`, with the key-schedule
buffers at `:2186-2189`.

Hybrid KEM needs two additional pieces of connection state, because the secret
spans two messages:

1. **Server:** the encapsulation secret from Step 3 until Step 6 (plus the
   ciphertext until ServerHello is written).
2. **Client:** the ServerHello ciphertext from Step 4 until Step 5.

`Ssl` is an opaque type (no exported symbol sizes it), so a layout change is
permitted only with the `AGENTS.md` §6 opacity check recorded with the change;
`#[repr(C)]` layouts reached by exported signatures must not change. The design
prefers a dedicated owned `SecretBuf` plus an owned ciphertext buffer over
overloading `peer_tmp`, because a KEM ciphertext is not a public key and must be
cleansed on drop.

### Secret-buffer size is a correctness constraint, not a tuning choice

The handshake-secret input buffer is `SecretArray::<64>` at
`src/ssl/statem/statem_clnt.rs:1121` and `src/ssl/statem/statem_srvr.rs:3409`.
`ML_KEM_SHARED_SECRET_BYTES = 32` (`src/ml_kem/mod.rs:61`) and the classical
shared-secret sizes are 32 (X25519, P-256) and 48 (P-384), from
`HYBRID_VTABLE` (`src/provider/mlx_kmgmt.rs:173-209`):

| group | concatenated length | fits `SecretArray::<64>`? |
|---|---|---|
| `X25519MLKEM768` | 32 + 32 = 64 | yes, exactly |
| `SecP256r1MLKEM768` | 32 + 32 = 64 | yes, exactly |
| `SecP384r1MLKEM1024` | 48 + 32 = 80 | **no** |

The design must size the buffer from the provider metadata (or a named
`MAX_HYBRID_SHARED_SECRET`), not from the current literal `64`. A silent
truncation to 64 bytes for `SecP384r1MLKEM1024` would derive a different secret
on each side and is a correctness defect, not a length-checked error. This is a
design finding, not a security-level claim.

## 5. Shared-secret concatenation order (source-visible; normative status UNVERIFIED)

The provider places components by `ml_kem_slot` (`src/provider/mlx_kmgmt.rs:173-209`;
export/import offsets `:757-780`, `:937-985`). The source-visible layout is:

| group | `ml_kem_slot` | concatenated shared secret (offset 0 first) | evidence |
|---|---|---|---|
| `X25519MLKEM768` | 0 | ML-KEM-768 secret ‖ X25519 secret | `mlx_kem.rs:334,393` |
| `X448MLKEM1024` | 0 | ML-KEM-1024 secret ‖ X448 secret | `mlx_kem.rs:334,393` (no TLS group id) |
| `SecP256r1MLKEM768` | 1 | P-256 ECDH secret ‖ ML-KEM-768 secret | `mlx_kem.rs:334,393` |
| `SecP384r1MLKEM1024` | 1 | P-384 ECDH secret ‖ ML-KEM-1024 secret | `mlx_kem.rs:334,393` |

This is **source structure**, not a conformance result. The RFC texts were not
read (see §8). The TLS layer must not assume the order; it consumes the
provider's output verbatim. Ordering is only observable through interoperability
and known-answer tests.

## 6. Failure and negative paths (fail closed, no fallback)

All paths below must abort the handshake with an alert; none may fall back to a
classical group.

1. **Invalid / malformed key_share.** Parse failure (`read_key_share` returns
   `None`, `src/ssl/statem/statem_clnt.rs:1269`; server parse at
   `src/ssl/statem/statem_srvr.rs:1774-1805`) → `decode_error` /
   `handshake_failure`. Truncated entries are already length-checked on the
   server (`:2344`, test `:9870`).
2. **Wrong length.** A hybrid share or ciphertext MUST equal the composite
   length from `HYBRID_VTABLE` (`pubkey_bytes` sum for a public share,
   `ctext_bytes + pubkey_bytes` for a ciphertext). Reject any other length before
   handing bytes to the provider. The provider itself rejects a wrong ciphertext
   size (`src/provider/mlx_kem.rs:478-484`).
3. **Component mismatch.** A share whose group implies one component set but whose
   length matches another is rejected by the same exact-length rule. A share that
   is the right length but has the components in the wrong order is **not
   detectable at runtime**; it silently yields a different secret. That is why
   §8 marks ordering `UNVERIFIED` and why interop/known-answer tests are
   mandatory before any conformance claim.
4. **Absent capability.** If `EVP_PKEY_keygen` / `encapsulate` / `decapsulate`
   fails because the provider row is absent or unreachable, abort. Do not retry
   with a classical group. Note the unresolved contradiction:
   `src/provider/keymgmt.rs:29-32` says the PQC units are "not reachable", while
   the same file publishes the rows at `:2071-2098`; a build window must resolve
   which is true before this path can be trusted.
5. **Iteration / downgrade attempt.** If policy requires a hybrid group and the
   peer selects a classical group (or a group whose components do not satisfy the
   policy), abort with `handshake_failure`. Selection of a weaker group must be
   an error, not a silent success. The policy rule itself is specified in
   `docs/CAMPAIGN-C/POLICY-DESIGN.md`.
6. **HelloRetryRequest.** The HRR arm is not built
   (`src/ssl/statem/extensions_srvr.rs:18-23`). A hybrid design must decide
   explicitly whether HRR is refused or implemented; it must never use HRR to
   steer a client from a hybrid group to a classical one.
7. **Type confusion.** A KEM ciphertext must never be handed to
   `EVP_PKEY_derive`, and an ECDHE public share must never be handed to
   `EVP_PKEY_decapsulate`. Dispatch on the negotiated group, not on message shape.

## 7. Acceptance-test matrix (for a future build window)

Every row is `NOT_RUN` today. `AGENTS.md` §6/§24 apply: no row may run without a
measured court cap. `HTTP 200` or "handshake succeeded" is **not** evidence that
the hybrid executed; every positive row requires a negotiated-group witness and
an execution witness.

| # | test | expected | required witness | gate |
|---|---|---|---|---|
| T1 | Our client ↔ pinned authority server, hybrid offered first | hybrid group selected; same shared secret | negotiated group + key-schedule trace + authority tool output | SEAL/interop |
| T2 | Pinned authority client ↔ our server | same | same, reverse direction | SEAL/interop |
| T3 | Our client ↔ independent peer (not the pinned authority) | interop or a named divergence | peer identity + transcript hash + negotiated group | SEAL/interop |
| T4 | Truncated / malformed key_share (each component boundary) | clean alert, no crash, no partial state | error code + no key installed | BOUNDARY |
| T5 | Wrong-length share / ciphertext | reject before provider call | error code; provider not entered | BOUNDARY |
| T6 | Forced selection (one hybrid group only) | that group or failure; never classical | negotiated group | BATCH |
| T7 | Downgrade refusal (initiator policy requires hybrid) | abort on classical selection | alert + policy decision record | BOUNDARY |
| T8 | Session resumption (PSK + key_share) | resumed handshake; hybrid still runs on a full handshake | binder + negotiated group; resumption semantics §8 UNVERIFIED | SEAL |
| T9 | Rekey / KeyUpdate | traffic keys rotate; no new KEM implied | key-schedule trace | BATCH |
| T10 | Exporter (`RFC 8446` exporters) | exporter keys derive from the same master secret | exporter output equality across peers | SEAL |
| T11 | Execution witness | encapsulate/decapsulate actually invoked | provider callback/trace, not just `HTTP 200` | SEAL |
| T12 | Negative control: classical-only peer | must not be recorded as hybrid | witness shows classical group | BOUNDARY |
| T13 | HRR behaviour | explicit: refused or handled per RFC | alert or completed HRR; §8 UNVERIFIED | BOUNDARY |

T11 is the anti-false-positive control: a build that never calls the KEM but
completes a classical handshake would pass a naive "handshake success" test. The
witness must name the group and the provider operation.

## 8. UNVERIFIED — details that depend on RFC 10024 / RFC 9954 text

The normative texts were **not retrieved**. `docs/CAMPAIGN-A/sources.json:106-122`
records only HTTP 200 and titles for `rfc9954` and `rfc10024`. Nothing below is a
conformance claim.

1. **Component ordering.** The provider's order (`ml_kem_slot`) matches the
   expected hybrid shape at the source level, but the normative order in RFC
   10024 / RFC 9954 was not read. `UNVERIFIED`.
2. **Exact `key_share` encoding and length prefixes.** The TLS `KeyShareEntry`
   carries a 2-byte group and a 2-byte `key_exchange` length (the existing
   `write_key_share`, `src/ssl/statem/extensions_clnt.rs:232-247`). Whether the
   hybrid `key_exchange` is one opaque concatenation or a structured
   encapsulation is `UNVERIFIED`. The provider export size is the only
   source-level length witness.
3. **Whether the ServerHello `key_exchange` is the full encapsulation
   (ML-KEM ciphertext plus classical ephemeral public key) in one opaque field.**
   `UNVERIFIED`.
4. **HelloRetryRequest behaviour for hybrid groups.** `UNVERIFIED`; the arm is
   not built (`extensions_srvr.rs:18-23`).
5. **Group code points** `0x11EB–0x11ED` (from `src/provider/capabilities.rs:227-232`).
   Not checked against the IANA registry. `UNVERIFIED`.
6. **Whether `X448MLKEM1024` is a named RFC 10024 mechanism.** `UNVERIFIED`; it
   also has no TLS group id in this tree.
7. **Session-resumption and exporter interaction with hybrid key_share.**
   `UNVERIFIED`.
8. **Whether the TLS hybrid interface is KEM-based or a hybrid ECDHE interface
   in the final text.** The design assumes the KEM interface because that is what
   the provider implements and what `extensions_srvr.rs:18-23` names
   (`ssl_encapsulate`/`ssl_gensecret`). `UNVERIFIED` at the standards level.

## 9. NON-CLAIMS

This document does **not** claim:

- that any implementation exists or was written;
- interoperability with any peer, including the pinned authority;
- RFC 10024 or RFC 9954 conformance, or any ordering/encoding correctness;
- any security proof, memory-safety result, constant-time property, or
  cryptographic assurance;
- that a successful handshake or `HTTP 200` proves the hybrid executed;
- that the provider rows are linked into a built library (see the
  `keymgmt.rs:29-32` contradiction).

It is a build-window plan with pinned change sites and deferred evidence.
