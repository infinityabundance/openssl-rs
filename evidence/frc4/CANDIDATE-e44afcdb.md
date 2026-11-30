# FRC-4 candidate `e44afcdb` — machine-readable receipt

Machine record: `evidence/frc4/CANDIDATE-e44afcdb.json`. Every digest below was
recomputed from the bytes in this tree before it was written; the recorded values
in the build logs, the sweep identity and `evidence/frc3/ADJUDICATION-1d3aac93.md`
§12 were checked against those bytes and all matched.

```yaml
candidate:        stripped DSO sha256 e44afcdb80909da2a649272da5ea4e782b0cb2792d72ca0e7de61c8555681619
unstripped peer:  44ed26db2737f0b5d04ee9878e0a5f39b2b83dd8d65c26be7821ba5e12f00941
status:           CANONICAL (stripped deployment/measurement artifact of the 44ed26db build)
build-id:         7678ec50919585f93226e7dc43ed7bef680d5672
source:           eea6f810 = build HEAD 9d90f09f + five-file fixed-width ingress
baseline:         release debug=2
reproduction:     PASS — two rebuilds of the same 44ed26db build; this stripped digest reproduced
```

**This is not an independent candidate.** `e44afcdb` is the **stripped** form of
the same build whose unstripped form is `44ed26db`. Both have build-id
`7678ec50…` and byte-identical `.text`. The task labels `e44afcdb` as the
“allocation sweep rerun subject”; that is exactly what it is, and it is also the
artifact loaded by the 28-run ctgrind campaign and both KEYCLASS campaigns.
Calling it “sweep-only” would understate that the *deployment* DSO is this file.
The full build record is `CANDIDATE-44ed26db.json`; this receipt binds the
stripped digest and its measurements.

## 1. Source identity

Identical to `CANDIDATE-44ed26db` §1: build-time `HEAD`
`9d90f09fa8b95828621d99cd31480b4264352683` (tree `560ab814…`) plus five
modified `src/` files, committed as
`eea6f81071cf2a1c3d2176c0c2cdd77a54c10117` (tree `2fc9e74b…`).

| file | sha256 (from `eea6f810`) |
|---|---|
| `src/bn/bignum.rs` | `1ae5776cb99eeafd5b3d45909947915cbc4a1ad8d94e1553705958e75fd884db` |
| `src/ec/backend.rs` | `96dba08b7af7f7c82707fc4dab7c39e643946721e9da8d7304429e8ec66e4d51` |
| `src/ec/ecdsa_ossl.rs` | `bed89d04f7e7deb5624361fad235f356d748eba3ad0342821b38b6e868a2d3ad` |
| `src/ec/key.rs` | `f119100afcd4fd91c8c7e20abbfb87fad79d1dc96ba850ed8f9b013bb060e31a` |
| `src/ec/p256/fixed_base.rs` | `398bfc3cde3537954e794b636d23252585994bf4e544f504bb8784fc374d36b8` |

Build-input manifest root `750827b099702836b2b001d29b7a63e05c85185d7c0c9118354a2c59d7f10866`
(923 inputs: 917 files + 6 environment entries; 917/917 file inputs re-hashed,
0 mismatches). The six environment entries are the `<unset>` sentinel
`5a42f60a…`; the CC/AR wrapper contents are bound separately. The tracked atlas
manifest currently holds `5115e6d9…` (the `1d3aac93` build), not this one; the
build-time copy is `court/frc4/mech01fix/logs/mech01fix.build-inputs.json`.

## 2. Build configuration

Release, `CARGO_PROFILE_RELEASE_DEBUG=2`, `overflow-checks = true`,
`panic = unwind`, no features/dependencies, `RUSTFLAGS` remap
`/work → /build/src` and `court/frc4/mech01fix-target → /build/target`,
`LC_ALL=C.UTF-8`, `SOURCE_DATE_EPOCH=1609459200`, `CARGO_BUILD_JOBS=4`,
`--offline`. Toolchain `rustc 1.98.1`, `cargo 1.98.1`, `cc (Debian
12.2.0-14+deb12u1) 12.2.0`, GNU ld 2.40. Machinery
`court/frc4/canon2_build.sh`; shell regenerated (`libcrypto.ld` `75fb6eff…`,
shell object `4588ed8b…`).

## 3. Artifacts — all present and verified against bytes

| role | path | sha256 | size |
|---|---|---|---|
| archive | `court/frc4/mech01fix-target/release/libopenssl_rs.a` | `563817bc79acd667020eec428794b26a87ce6f0add358c660ccfbbb7d6292b92` | 170,341,366 B |
| rlib | `court/frc4/mech01fix-target/release/libopenssl_rs.rlib` (copy in `candidate/`) | `f3cf4df72f1b5a914b7f0c330645543e4da9274b2665f0b0dabd483fb2c00855` | 183,312,294 B |
| unstripped DSO | `court/frc4/mech01fix/candidate/libcrypto.so.3.unstripped` | `44ed26db2737f0b5d04ee9878e0a5f39b2b83dd8d65c26be7821ba5e12f00941` | 73,075,680 B |
| detached DWARF | `court/frc4/mech01fix/candidate/libcrypto.so.3.debug` | `c39aeb18dbde3bcb97c1da63983d815aef21d7890227ff22c3a1d80888954113` | 63,637,256 B |
| **stripped DSO** | `court/frc4/mech01fix/candidate/libcrypto.so.3.stripped` (deployment copy `court/frc4/mech01fix/lib/libcrypto.so.3`) | **`e44afcdb80909da2a649272da5ea4e782b0cb2792d72ca0e7de61c8555681619`** | 12,429,152 B |

GNU build-id `7678ec50919585f93226e7dc43ed7bef680d5672` in all three forms.
No copy is committed under `evidence/`; the bytes live in gitignored `court/`.

Executable sections are byte-identical between the stripped and unstripped
forms:

| section | size | sha256 |
|---|---:|---|
| `.init` | 23 | `1533f6ba956865bd0afc4e56c23125fee46ad17b309141b931fab27b5095d724` |
| `.plt` | 160 | `264e3ea937cc677edf1371d386b963efdec193de3bf4fb21ff81aaba40e1da67` |
| `.plt.got` | 88 | `44d371f086e195d4c880098f2d2312bd6729895a681af4d754e33fbaedbc46e9` |
| `.text` | 5,315,422 | `3f9f3883fa0ece27c4574b710b182c554277fe3be5a0b39f61d8e33c61087ff5` |
| `.fini` | 9 | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` |

Exactly the eight `.debug_*` sections were removed; `SPLIT_VERIFIED`
(`court/frc4/mech01fix/candidate/split-report.json`, verdict `VERIFIED`).

## 4. Reproduction

**PASS (2026-11-30).** This is the stripped sibling of the `44ed26db` build, not
an independent candidate. Two independent rebuilds of the same source
(`eea6f810`) reproduce the unstripped `44ed26db` digest, the detached DWARF
`c39aeb18…`, **this** stripped digest `e44afcdb…`, and the build-input root
`750827b0…`. The two-build record and memory measurements are in
`CANDIDATE-44ed26db` §5.

## 5. Measurements bound to this stripped artifact

| measurement | result | evidence |
|---|---|---|
| allocation-failure rerun | `sign` 20, `sign_setup` 26, `sign_buf` 24 allocations; stable; 73/73 rows `ok`, **0 aborts**; seven seam coordinates `same: true`; leak probe 0/0 | `evidence/frc3/alloc-failure/mech01fix/postfix-sweep.json` (`identity.sha256 = e44afcdb…`) |
| ctgrind | 28 runs, `rc=0`; P1 7/42, P1b **8/8**, P2 2/12, P2b 3/18, P3 15/90, probe **4/7**, cmpnaive 1/4096, cmpcmp 0/0 | `court/frc4/mech01fix/ctgrind/attribution.json` |
| KEYCLASS campaign 1 | `limb2` **1/20** (non-reproducible outlier), `len` 0/20, `negctl` 0/20 | `court/frc4/mech01fix/keyclass/summary.md` |
| KEYCLASS campaign 2 | `limb2` **0/20**, `len` 0/20, `negctl` 0/20 | `court/frc4/mech01fix/keyclass2/summary.md` |
| gate (source-bound) | fmt 0; clippy 0; **2647 passed / 0 failed / 56 ignored** | `ADJUDICATION-1d3aac93.md` §12.7 |

**Evidence inconsistency found.** `court/frc4/mech01fix/ctgrind/summary.json`
still carries the pre-fix counts (`P1b` 9/9, probe 5/8), while
`attribution.json` carries the post-fix counts (8/8, 4/7). The summary is stale;
reported, not silently reconciled.

## 6. Status and cross-references

* **Status: `CANONICAL`** — the stripped deployment/measurement artifact of the
  current candidate build; **not** an independent build.
* `CANDIDATE-44ed26db` — unstripped companion of this same build.
* `CANDIDATE-1d3aac93` — retained prior canonical candidate.
* `CANDIDATE-2d546e10` — retained debug=1 allocation-sweep build.
* `CANONICAL-BUILD.md` / `606b63c3` — retained committed frc3 deployment subject.

## 7. Digest chain

```
44ed26db  unstripped companion  73,075,680 B
e44afcdb  stripped deployment   12,429,152 B   build-id 7678ec50…   .text 3f9f3883… (5,315,422 B)
c39aeb18  detached DWARF        63,637,256 B
563817bc  archive              170,341,366 B
f3cf4df7  rlib                 183,312,294 B
source:   eea6f810 (build HEAD 9d90f09f + five-file fixed-width change)
```

## 8. Not determined / retained obligations

* Reproduction of the underlying build is `PASS` (two independent rebuilds,
  2026-11-30); this stripped artifact was not independently built on its own.
* The six environment inputs record the `<unset>` sentinel.
* The `ctgrind/summary.json` stale-count inconsistency (§5).
* The single `limb2` dudect fire in campaign 1 did not reproduce; it is not a
  pass.
* Miri, ASan, a full `strip --strip-unneeded`, and DSSE/Rekor attestation were
  not run.
* No exploitability is shown or claimed.
