# Split pair — first functional result (L7)

Date 2026-12-06, source `c9eac5264` — the earliest branch commit whose tree
carries the committed gates and therefore produces the cited artifact. The run
itself was made at measurement point `7749baa8d`, whose build inputs (`src/`,
`build.rs`, `Cargo.toml`, `Cargo.lock`) are unchanged from `c9eac5264`. Read
with `SPLIT-MILESTONE.md`; this receipt covers only what was newly exercised.

## Configuration under test

| component | identity |
|---|---|
| split `libssl.so.3` | 6,999,760 B, `sha256 3dbc6e457d6ec10fde8e097f871583522a89543e91d864ef27191d1b2b74211a` |
| `libcrypto.so.3` | `artifacts/phase2/libcrypto.so.3`, `sha256 147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4` |
| client | curl 8.22.0, unmodified, `RUNPATH` pointing at the prefix |
| server | distribution OpenSSL 4.1.1 peer |

The split libssl was confirmed loaded by `LD_DEBUG=files` and by `ldd`
resolving both libraries in-prefix, and its digest was re-checked after
installation.

## Result — PASS 4/4, `SUMMARY failures=0`

- `RESULT X25519MLKEM768 PASS`
- `RESULT SecP256r1MLKEM768 PASS`
- `RESULT SecP384r1MLKEM1024 PASS`
- `RESULT negative PASS` (refusal control)

These are real RFC 10024 hybrid TLS 1.3 handshakes between an unmodified curl
and a distribution OpenSSL server, completed through a `libssl.so.3` that
defines no `SHA256`, `HMAC` or `HKDF` body and none of the 11 symbols that used
to be duplicated in it.

## Pairing finding — recorded because it constrains the claim

The first run failed at load:

```
symbol lookup error: .../libssl.so.3: undefined symbol:
openssl_rs_init_crypto, version OPENSSL_RS_INTERNAL_1.0
```

The prefix held the 0.0.65 candidate libcrypto (`012ffd77…`), which does **not**
export `openssl_rs_init_crypto`; the freshly built `artifacts/phase2`
libcrypto (`147b7b72…`) does. Swapping to the latter made the probe pass.

This was a pairing error, not a protocol failure and not a defect in the split
libssl. Its consequence is a real constraint: **a split libssl is only valid
with a libcrypto built from the same source identity.** The internal node is a
pair contract, so a split pair cannot be assembled from arbitrary candidates of
this project. That should become an explicit build assertion rather than a
discovery during a probe.

## What this establishes

L7 functional evidence for one named configuration: a real hybrid handshake
with a third-party client, against a split libssl that contains no
cryptographic implementation.

## What this does not establish

- **Not `SAFE_COMPATIBLE`.** That requires every applicable mechanism in the
  dependency closure to be `SAFETY_DISCHARGED` and compatibility confirmed
  against the exact converted implementation. Neither is claimed.
- **No evidence re-binding.** The constant-time matrix
  (`evidence/release-0.0.65/CT-MATRIX.md`) and the runtime witnesses in
  `forensics/rt-split/` are bound to the default monolithic pair's digests.
  None of them describes the split artifact's execution identity. The split
  libssl has **no** constant-time or ownership evidence of its own yet.

> **Superseding note 2026-12-06.** The ownership half of the non-claim above is
> now false: `SPLIT-OWNERSHIP.md` finds no independent owner in any of the seven
> witness classes on this split pair (error queue/runtime, allocator, OBJ/NID,
> RNG/DRBG, provider store, init-thread, allocator interposition). Six are
> shared; init-thread is bridged, and 25 assertions are `N/A by construction`.
> The constant-time half stands for the split artifact: no run has been made
> with the split libssl (the recorded run bound the shared libcrypto but paired
> the monolithic libssl), so split-configuration applicability remains inferred
> pending the split-pair run queued at `CANONICAL-SPLIT-PLAN.md` step 4. This L7
> receipt still establishes only functional behaviour, and nothing about safety.
- **Nothing about other consumers.** One curl configuration is not a cohort.
- **Nothing about safety.** Zero unresolved symbols and a passing handshake say
  nothing about whether any remaining unsafe operation has a valid contract.
