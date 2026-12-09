# CHAIN-MANIFEST-A11 — 2026-12-08

**S** = `9dae64d4adaee9786fd453e1031092a6e107e62a` (`staging` HEAD; no commit/push here).

## A. Re-emission
- `freeze_all.py --reemit --identity <S> --only A11`, disk-backed `/var/tmp`
  snapshot base (btrfs), read-only via `unshare --user --mount`.
- rc=0; runs=[0, 0] deterministic=True; inputs=22f91b6a5901; overlay
  `d5a8986…a1227` entries=3; closure A11 dependencies=17 entries=136.
- Installed (3 changed): `evidence/a11/{SCAN,DIFFERENTIAL,CONTROLS}.json`;
  `git diff --stat evidence/a11`: 3 files, +20/-20.

## B. Population / verification
- Population FROZEN files=1288 members=1288; delta vs prior pin: 0 added,
  0 removed, 6 digests moved (a16/{CONTROLS,INVENTORY,PROFILE}, etp-t12/RUN,
  etp-t9/DEPENDENCIES, etp6/MANIFEST).
- Digests: 1288/1288 vs working tree; 1288/1288 vs S blobs; no absolute paths.
- `harden.py scan --frozen`: `PH_OK files=1288 examined=1109 strictOk=1109
  skippedSize=179 refused=0 newSinceRecord=0` (rc=0).

## C. Pin advanced to S
- `freeze_all.py` A11 `observed_at`/`declared_pin`; `pin_manifest.json` A11
  `declared`/`full`; `test_harden.py` `BASE_COMMIT` — all = S.

## Emitted identities
- SCAN.json `f28baf5cfbc8c447464122cbde776e5e83d7bc6961bf08724bc966b353a0bc66`
- DIFFERENTIAL.json `7ffb2ed241ef0de103293023fa2aa46f32e080d1efcd818209fab01e7db3a206`
- CONTROLS.json `16c6182b01c3b9ff5556b78f80710560721606de6da194d573f814699a069804`
- harden.py `f05d7fe9be3933332a69f43ee3fab26f7c764a8f20ce556d295683fea7824023`

## D. Tests (named; each rc=0)
- test_harden 71, test_sigstore_bundle 61, test_evidence_currency 37,
  test_record_identity 17, test_pin_resolvability 17, test_freeze_reemit 34,
  test_freeze_order 12, test_freeze_all 10 — total 259, all OK.
- Diff bounded: 6 files (evidence/a11 x3, freeze_all.py, pin_manifest.json,
  test_harden.py), +34/-35.
