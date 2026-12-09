# CAMPAIGN-C — Conversion receipt (source-level gap analysis)

Template basis: `AGENTS.md` §14 (`forensics/memory-safety/campaign/safe-c33/RECEIPT.template.md`
shape), adapted because this batch is **analysis-only**.

> **Superseded 2026-12-03 (handshake consumption).** This receipt records
> `S = b480c49b…` (2026-12-01). The TLS 1.3 handshake now negotiates and
> consumes `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`; see
> `forensics/tls-hybrid/INTEROP.md`. The statements below about an absent TLS
> path are preserved as the record of `S`.

## 1. Identity

- **Source candidate `S`**: `b480c49b9127cca29dd9c545ad85efafe7c2c8d0`
  (`git rev-parse HEAD`, 2026-12-01).
- **Evidence commit `E`**: this `docs/CAMPAIGN-C/` set. It contains no
  build-relevant input; committing it does not move `S`.
- **Authority reference named by the source**: OpenSSL 3.6.4
  (`src/provider/mlx_kem.rs:56` cites
  `../../src/openssl-3.6.4/providers/implementations/kem/mlx_kem.c`).
- **Evidence axis**: Compatibility (structural) and Safety (contract review).
  No Cryptography axis evidence is produced.

## 2. Method

- Static source audit only: `grep`, `ls`, bounded `sed`/`read_file` windows.
- **No build, no `cargo`, no `rustc`, no test, no benchmark, no TLS/SSH run.**
- No file under `src/` was modified. No commit or push was made.
- Host memory observed once before starting: `free -g` reported
  `Mem: total 45, used 37, free 6, available 8; Swap: total 45, used 45, free 0`.
  No heavy command was run, so no court cap was needed.
- Bounded unit: five documents; the largest source file inspected was
  `src/provider/mlx_kmgmt.rs` (1840 lines, read by targeted windows only).

## 3. What this batch changes

- Ownership before/after: **not applicable** (no code change).
- Unsafe eliminated: 0. Relocated: 0. Introduced: 0.
- Boundary size: unchanged.
- Obligations discharged: 0. Retained: all existing. Newly introduced: 0.
- Compatibility delta: none (documentation only).

## 4. Established (source-visible, pinned to paths)

1. The four hybrid names exist as provider KEM and keymgmt rows:
   `src/provider/kem.rs:87-110`, `src/provider/keymgmt.rs:2071-2098`.
2. Component ordering is data-driven by `ml_kem_slot`:
   `src/provider/mlx_kmgmt.rs:173-209` (X25519/X448 slot 0, P-256/P-384
   slot 1), with export/import offsets at `:757-780` and `:937-985`.
3. Provider-level concatenation is in `mlx_kem_encapsulate`/
   `mlx_kem_decapsulate`: `src/provider/mlx_kem.rs:272,333-334,364,393` and
   `:491-492,514-515`; failure cleansing at `:415-421,545-551`.
4. TLS group metadata exists for three hybrids only, in the provider
   capability table: `src/provider/capabilities.rs:227-232,341-346,424,444-445`.
   `X448MLKEM1024` has no TLS group metadata.
5. The TLS stack cannot negotiate any hybrid: `DEFAULT_GROUPS`
   (`src/ssl/t1_lib.rs:915-925`), `tls1_group_id2kex` (`:935-944`), the
   X25519-only key-share paths (`extensions_clnt.rs:381`,
   `extensions_srvr.rs:136`, `statem_clnt.rs:1411`,
   `statem_srvr.rs:1801,2624`), zero `EVP_PKEY_encapsulate` hits in `src/ssl/`,
   and the explicit boundary at `extensions_srvr.rs:18-23`.
6. PKI encodings exist for ML-DSA (three OIDs), SLH-DSA (twelve OIDs) and
   ML-KEM (three OIDs), with `AlgorithmIdentifier` "no parameters" writers:
   `src/provider/der_ml_dsa_key.rs:42-100`,
   `src/provider/der_slh_dsa_key.rs:43-131`,
   `src/provider/ml_kem_codecs.rs:105-304`.
7. The generic X.509 verification path resolves PQ NIDs through
   `OBJ_find_sigid_algs` and `SIGOID_SRT` entries `(1457,0,1457)` …
   `(1471,0,1471)`: `src/asn1/a_verify.rs:285-453`,
   `src/runtime/obj_table.rs:14442-14508`.
8. Composite ML-DSA (RFC 10073) has no source presence: no composite OID or
   dual-signature code.
9. Downstream artifacts exist for curl and OpenSSH, but no committed receipt
   binds a candidate execution to a PQ group or signature:
   `courts/phase17/downstream/{curl,openssh}/{result.json,EVIDENCE.md}`.
10. The only committed `X25519MLKEM768` negotiations are authority rows:
    `forensics/downstream/runtime-functional-atlas.json:52539,73901,128884,149627`.

## 5. Unverified

- RFC 10024, RFC 9954, RFC 9909 and RFC 10073 conformance: the RFC texts were
  not read in this task; `docs/CAMPAIGN-A/sources.json` verifies titles/HTTP
  only.
- Reachability/linkage of the PQ provider rows in a built DSO, because
  `src/provider/keymgmt.rs:29-32` says the PQC units are "not reachable" while
  the same file publishes their rows at `:1971-2183`.
- Whether the hybrid group ids `0x11EB–0x11ED` match the RFC/IANA registry.
- Whether `X448MLKEM1024` is a named RFC 10024 mechanism.
- Consumer evidence identity: `docs/SEAL-CENSUS.md:835` records that carried
  atlas rows disagree with the committed 24.7 rows they cite; atlas specimens
  (curl 8.10.1, OpenSSH 9.9p1) differ from phase17 specimens (curl 8.22.0,
  OpenSSH 10.5p1).

## 6. Not run

- Any build or link.
- Any unit/integration test, differential court, sanitizer, Miri or Kani.
- Any TLS handshake, rekey, resumption, HTTP request or SSH login.
- Any certificate generation or signature verification.
- Any Wycheproof/ACVP vector replay, timing measurement or fuzzing.

## 7. Gap-register summary

`docs/CAMPAIGN-C/GAP-REGISTER.json` is valid JSON (`python3 -m json.tool`
exit 0) and contains **45** items:

| state | count |
|---|---|
| `IMPLEMENTED` | 14 |
| `PARTIAL` | 7 |
| `ABSENT` | 7 |
| `UNVERIFIED` | 7 |
| `NOT_RUN` | 10 |

By area:

- `HYBRID_TLS`: 19 items (H-01 … H-19).
- `PKI`: 14 items (P-01 … P-14).
- `DOWNSTREAM`: 12 items (D-01 … D-12).

The dominant structural gap is singular: **the hybrid KEM exists at the
provider layer and is concatenated there, but no TLS handshake path constructs,
parses or consumes it.** `X448MLKEM1024` is additionally absent from the TLS
group metadata.

## 8. Non-claims

This receipt does **not** claim:

- interoperability with any peer;
- that any PQ or hybrid algorithm executed at runtime;
- that any consumer (curl, OpenSSH, nginx, haproxy, redis, fossil) negotiated a
  PQ group or signature;
- RFC 10024 / 9954 / 9909 / 10073 conformance;
- that a successful HTTP 200 or SSH login is evidence of PQ execution;
- that provider rows are linked into a built library;
- any memory-safety or constant-time property.

## 9. Evidence files produced

- `docs/CAMPAIGN-C/HYBRID-TLS-INVENTORY.md`
- `docs/CAMPAIGN-C/PKI-ENCODER-INVENTORY.md`
- `docs/CAMPAIGN-C/DOWNSTREAM-EVIDENCE.md`
- `docs/CAMPAIGN-C/RECEIPT.md`
- `docs/CAMPAIGN-C/GAP-REGISTER.json`
