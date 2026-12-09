# Release assets verified — `v0.0.65` split identity

Date: 2026-12-09. Branch `staging`, HEAD `8ce8ea1e4`; source candidate
`235afc6296203b7508b90e1b49622754dd2abc67` (`v0.0.65`). No commit/push; no build.
Verification ran from downloaded bytes only.

## Assets (GitHub release `v0.0.65`, published 2026-12-09T19:51:42Z)
Retrieved with `gh release download v0.0.65 -R infinityabundance/openssl-rs` to
`/var/tmp/ossl-release-0.0.65`.

| file | bytes | sha256 |
|---|---|---|
| `libcrypto-147b7b72….so.3` | 17,358,200 | `147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4` |
| `libssl-3dbc6e45….so.3` | 6,999,760 | `3dbc6e457d6ec10fde8e097f871583522a89543e91d864ef27191d1b2b74211a` |
| `split-pair-identity-3dbc6e45….json` | 1,222 | `d0eee451d5223212c79f736aad9e984f619c1517b4aa71e5c279e245c523571f` |
| `SHA256SUMS` | 445 | API digest `160a00137546cb645756459edbfd41a4359aa16cf91d02d4129002997ac49734` |

`sha256sum -c SHA256SUMS` → `OK` for all three listed files, rc 0. Each filename
digest equals the actual sha256. `SHA256SUMS` is not self-listed; its digest was
read from the release API.

## Provenance
- Split-build run: https://github.com/infinityabundance/openssl-rs/actions/runs/48390698009
  (`push` staging, `235afc629`, `success`; job 19:50:54–19:59:59Z). Artifact
  `split-pair`, 7,388,069 B, id 16330030410; its two DSOs are byte-identical to
  the attached assets.
- Release-assets run: https://github.com/infinityabundance/openssl-rs/actions/runs/48390805173
  (`push` tag `v0.0.65`, `235afc629`, `success`; split-build job 19:51:26–20:00:28Z).
- The attached identity names `source_commit` `235afc629…` and run 48390805173;
  the artifact identity names run 48390698009. The JSONs differ only in `run_url`.

## Checks on the retrieved pair (4 GiB cgroup cap, `MemorySwapMax=0`)

| check | result | rc |
|---|---|---|
| `split_artifact_check.py --scope split --identity artifacts/split/IDENTITY.json` | 5/5 PASS; identity sha256 matched; 603/603 authority symbols; 0 unresolved; 0 duplicates | 0 |
| `pair_contract_check.py` with both digests bound | PASS; 334/334 versioned imports provided; 9/9 `OPENSSL_RS_INTERNAL_1.0` | 0 |
| `abi_surface_fingerprint.py --check evidence/abi-surface/fingerprint.json` | PASS; 38 files, fingerprint `7169786f…` | 0 |

Cap 4 GiB; child max RSS 43,548 / 43,516 / 21,912 KiB; `available` 22 GiB; no OOM.
The fingerprint is source-level and does **not** bind the DSOs
(`SPLIT-ABI-SURFACE-FINGERPRINT` remains open). `--identity` uses the tracked
`artifacts/split/IDENTITY.json` schema (top-level `sha256`), whose digest
`3dbc6e45…` and provenance partner `147b7b72…` match these assets; the release
identity JSON has a different schema and was verified by filename and `SHA256SUMS`.

## Ledger changes
- `REL-09` PARTIAL → **DONE** for the split identity: exact bytes retained,
  retrieval reproduced every digest. Historical absent bytes remain absent.
- `PROMO-06` PARTIAL → **DONE**: the split-pair build venue is observed green and
  records both digests. L4/L7 consumer witnesses remain `REL-04`, not claimed.
- Summary counts 111/8 → **113 DONE / 6 PARTIAL**; `docs/STATUS-2026-12-08.md`
  §2.1/§7/§7.1 and `docs/CHECKPOINT.json` updated. The 0.0.65 CT claim is
  **unchanged** (`NOT_RECONSTRUCTIBLE_AT_HEAD`).

## Not claimed
No CT execution, no L4/L7, no functional, safety or `SAFE_COMPATIBLE` result; no green docs gate. Asset retrieval is not a CT result.

## Next step
Re-execute the CT gate against these retained DSOs in a build/court venue and bind the attached locator plus digest beside the CT witness (`REL-01`).
