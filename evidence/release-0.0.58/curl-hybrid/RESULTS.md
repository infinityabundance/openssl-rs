# DS-CURL-HYBRID — 0.0.58 rebinding result

Date: 2026-12-04. Source HEAD `f4ccf80729d8051d59cb3141b0f7491b25446e3a`.
Bound candidate: `artifacts/phase2` libssl `b31be2f4…` / libcrypto `0d5bdb7e…`.

Harness reused verbatim: `forensics/downstream/curl-hybrid/hybrid_probe.sh`
(same source, controller, three groups, negative control). Raw transcript:
`hybrid-court.log`. Identity: `IDENTITY.txt`; machine record: `results.json`.

The unmodified curl 8.22.0 binary (`sha256 06e787f5…`) has
`RUNPATH=/work/court/curl-hybrid/install/lib` and needs only the SONAMEs
`libssl.so.3` / `libcrypto.so.3`, so it was **not relinked**: the verified 0.0.58
pair was placed in that prefix and `ldd` (inside the court, recorded in the raw
log) resolves both there. The previous 0.0.57 pair is retained as `*.0.0.57`.

## Per-group results

| group | curl exit | HTTP | ssl_verify | size_download | body bytes | curl reports | peer ServerHello | result |
|---|---|---|---|---|---|---|---|---|
| X25519MLKEM768 | 0 | 200 | 0 | 4874 | 4874 | `X25519MLKEM768` | `NamedGroup: X25519MLKEM768 (4588)` | PASS |
| SecP256r1MLKEM768 | 0 | 200 | 0 | 4886 | 4886 | `SecP256r1MLKEM768` | `NamedGroup: SecP256r1MLKEM768 (4587)` | PASS |
| SecP384r1MLKEM1024 | 0 | 200 | 0 | 4890 | 4890 | `SecP384r1MLKEM1024` | `NamedGroup: SecP384r1MLKEM1024 (4589)` | PASS |

Each body has both the start and end markers, so the body is intact.

## Negative control (incompatible group)

Peer offers `curveSM2MLKEM768` only; curl pins `--curves X25519MLKEM768`.
Observed: curl exit **35**, **0** body bytes, curl sent
`NamedGroup: X25519MLKEM768 (4588)`, peer reported
`final_key_share:no suitable key share`, curl saw `tls alert handshake failure`.
Result: **PASS** (clean refusal).

`SUMMARY failures=0` / `hybrid_probe.sh: OK`.

## Scope — what this does not establish

- This is wire interop of one client against one peer on three groups plus one
  control. It is **not** a `SAFE_COMPATIBLE` graduation and does not change
  `DS-SAFECOMPAT-CURL`.
- No authority differential beyond the court's own cases; no cryptographic
  (`Wycheproof`/ACVP) or constant-time evidence is added here.
- The functional `live_tls_probe.sh` court **was subsequently run** against the
  same 0.0.58 prefix (2026-12-04, separate from the hybrid court): HTTP 200,
  `ssl_verify_result=0`, unrelated-CA control rejected (curl exit 60 / verify 20),
  16/16 concurrent 200s. Raw log `functional.log` (`d9e17cca…`).
- OpenSSH is a separate, later batch and remains bound to its previous digest.
