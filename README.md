# openssl-rs

A native Rust reimplementation of OpenSSL 3.6.4 targeting source, ABI, and
observable behavioural compatibility.

`openssl-rs` reconstructs the OpenSSL distribution contract — `libcrypto`,
`libssl`, providers, public headers, static libraries, and the `openssl` CLI —
without using OpenSSL or another cryptographic library as its implementation
backend. It is not a wrapper around OpenSSL, `rustls`, AWS-LC, BoringSSL,
LibreSSL, or `ring`.

| | |
|---|---|
| OpenSSL authority | `openssl-3.6.4-production` (3.6.4) |
| Platform | `linux-x86_64` |
| Build profile | `linux-x86_64-default-shared-legacy-notests` |
| Implementation | one first-party Rust crate; zero runtime/build dependencies |

> **Status:** the implementation state is generated, not typed here. `IMPLEMENTED`
> (a symbol the crate's compiled output defines) and `SCAFFOLDED` (a shell-only
> abort) are counted in [`STATUS.md`](https://github.com/infinityabundance/openssl-rs/blob/main/forensics/STATUS.md)
> and [`SEAL-CENSUS.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/SEAL-CENSUS.md),
> which are authoritative; this page does not restate the counts. `IMPLEMENTED` is
> neither `PARITY_VERIFIED` nor a compatibility claim.

> **Version and publication status.** `Cargo.toml` on `staging` declares
> `0.0.66`, the first release built with the split pair as the default. **`0.0.66`
> is the newest published version**: crates.io serves it from 2026-12-10 with
> sha256 `82bffd933c7e9ce44033693386eff59326a155fea7d30099d398024971a89afc`
> (10,369,355 B / 1,391 files), packaged from source commit `8433fd45d`, and its
> payload identity is recorded in `atlas-refresh/publish-0.0.66.json`
> (see [`docs/RELEASE-0.0.66.md`](docs/RELEASE-0.0.66.md)). The previous release,
> **`0.0.65`**, was published 2026-12-09T19:51:05Z with sha256
> `a5f71935b664c7ea377e43ddaa249260a71cb9a2baf07927ef84fa3835902f31`, packaged
> from source commit `235afc629`. The annotated tag `v0.0.65` dereferences to
> `235afc629` (it supersedes the development tag at `3ac87e83e`), and the
> GitHub release is
> [`v0.0.65`](https://github.com/infinityabundance/openssl-rs/releases/tag/v0.0.65).
> The 2026-12-08 `cargo publish` attempt recorded `BLOCKED` with
> `error: no token found` remains a historical record
> ([`evidence/release-0.0.65/PUBLICATION.md`](evidence/release-0.0.65/PUBLICATION.md)).
> `PROMO-02` / `PROMO-08` are `DONE` for the publication step. Publication is a
> packaging fact, **not** a verification, gate-green, CT or `SAFE_COMPATIBLE`
> claim. The generated achievement block below is now rendered at `0.0.66`; any
> `0.0.54` row it retains is a measurement at that identity, not a publication
> statement. Candidate identity,
> scoped measurements and the `NOT_RUN` list:
> [`docs/STATUS-2026-12-08.md`](docs/STATUS-2026-12-08.md) and
> [`docs/CANDIDATE-2026-12-08.md`](docs/CANDIDATE-2026-12-08.md).

## What is achieved

Each row names its own machine-readable evidence and the identity that evidence
records. The block's first line names the candidate it was rendered against, but
carried-forward rows keep the older identity their evidence records; none of
them is a claim of completeness.

> **Measurement identity (2026-12-09).** The generated block below is a rendered
> measurement set at candidate `8433fd45d` / crate `0.0.66`: its first line names
> that candidate, the test row is the `235afc629` run, and the release and
> build-artefact rows are bound to the same source. Individual carried-forward
> rows may still keep an older identity their own evidence records, because a
> reused row is not re-measured. The block now reflects the current `0.0.66`
> tree and is produced by `forensics/tools/render_docs.py`, whose `--check`
> resolves the crate version `0.0.66`, finds `atlas-refresh/publish-0.0.66.json`,
> and exits 0. **Measurements are identity-scoped; not a release certification.**
> The `atlas-refresh/…` and `CAMPAIGN-STATUS.json` labels in the block are
> renderer-relative and resolve under
> `forensics/memory-safety/campaign/safe-c33/`. Scoped memory peaks are recorded
> in [`docs/CANDIDATE-2026-12-08.md`](docs/CANDIDATE-2026-12-08.md) §2.3 and the
> `NOT_RUN` list in §3; this page does not restate them. The recorded ledger and
> release-candidate figures that corroborate its test and L7 rows are stated
> immediately after the block.
> *Superseded: the block this paragraph previously described named candidate
> `235afc629` / crate `0.0.65`; it is now current at the `0.0.66` candidate
> above, and the prior `0.0.65` measurement is preserved here as the record of
> what was believed.*

<!-- BEGIN GENERATED: readme-achievements -->
Source identity: candidate commit `8433fd45de287485bfcd5967ad6401601e19822b`; build source-tree digest `c954130dc85725700e8c1b4cef6a8a722c3fed4aad49e595eb13975faba47d2d`; crate version `0.0.66` (payload identity recorded in `atlas-refresh/publish-0.0.66.json`); `libcrypto.so.3` sha256 `c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b`; `libssl.so.3` sha256 `ac675ab3565e423549f92a69613e2b97ca5efb5890d212c792e1bef8d85ef721`. Derived by `forensics/tools/render_docs.py`; `--check` fails if a block and its evidence disagree.

| Dimension | Result | Evidence |
|---|---|---|
| **Downstream drop-in, Safe-33 cohort** | **33 / 33 families at `L7-functional`**, candidate and authority; measured at the identity above; **33/33 cohort rows reuse committed measurements at that same identity**; the consumer counter is 0/33 `SAFE_COMPATIBLE` with 1 risk-accepted family (`openssh`) (a functional-level count is not a consumer graduation) | `forensics/downstream/runtime-functional-atlas.json` (`body.runs`); `CAMPAIGN-STATUS.json` (`consumers`) |
| **Downstream drop-in, 1000-family corpus** | **142 / 1000 at `L7-functional`**; candidate 142 / authority 143 `L7-functional`; measured asymmetry: authority-only `xilinx-bootgen`; **307 recipes, 253 built, 245 linked**; 156 loaded, 86 `L4-linked`, 72 failed, 758 not attempted (693 with no recipe); 283 of 307 rows reuse committed measurements at the same identity | same atlas, `body.counts.by_subject`, `body.evidence_reuse`; `forensics/downstream/build-link-atlas.json` |
| **Library test suite** | **2,833 passing, 0 failing, 56 ignored** | `atlas-refresh/test-baseline.json` (`full-library-run`) |
| **Memory safety: mechanisms** | **6 mechanisms discharged at mechanism scope** — RC-1 refcounting, OB-1 OwnedBuf release state, OB-2 OwnedStr string ownership, OB-3 OwnedCtx/RawCtx context ownership, ERR-1 ERR error-queue ownership and allocator file-coordinate seam, GEN-1 GENERAL_NAME selected-arm representation | `CAMPAIGN-STATUS.json` (`mechanism_discharges`) |
| **Memory safety: boundaries** | 19 scoped boundary discharges (B23, B25, B27, B29, B45, B48, B49, B50, B51, B52, B53, B54, B55, B56, B57, B60, B67, B69, B70); 4 proposals not applied (B28, B46, B47, B71); **B39–B40 independently checked**; B41–B43 batch-checked; B44 author-evidenced | `atlas-refresh/boundary-sweep-*.json` |
| **Memory safety: files converted / partial** | **941 files**: 118 `ZERO_UNSAFE`, 15 `BOUNDARY_COVERED`, 786 `PARTIAL` (audited 761/761), 22 `TEST_ONLY`, **0 unaccounted** | `atlas-refresh/unsafe-census.json`, `atlas-refresh/post-census-delta.json` |
| **`SAFE_COMPATIBLE` consumers** | **0 / 33** — no family has a proven dependency closure; 1 risk-accepted family (`openssh`) is not a graduation | `CAMPAIGN-STATUS.json` (`consumers`) |
| **BOUNDARY / SEAL gates** | **`NOT_RUN` / `NOT_RUN`** — no independent caller/dependency-closure audit, Miri/ASan/Loom/mutation control, authority differential, full forensic regeneration or held-out compatibility for the S16–S61 cluster | `CAMPAIGN-STATUS.json` (`gates.boundary_gate`, `gates.seal_gate`) |
| **Allocator / ABI invariants** | **preserved** — recorded invariant planes: `abi_courts`, `allocator_seam`, `exported_symbols`, `repr_c_layouts`, `unsafe_lints` | `CAMPAIGN-STATUS.json` (`structural_invariants`) |
| **Known gaps** | `CLOSURE-NON-MONOTONE` REPAIRED; `S21-O1` CLOSED; `S22-RETAINED` RETAINED; `DOWNSTREAM-IMPLEMENTATION` 0 OPEN AT THE MEASURED IDENTITY; `DOWNSTREAM-h2o` CLOSED; `DOWNSTREAM-charybdis` CLOSED IN S61 (carried forward); `DOWNSTREAM-fastd` ENVIRONMENT; `DOWNSTREAM-HARNESS-FIXTURE` 76 CARRIED S59-S60 BLOCKERS + 25 NEW VENUE/BUILD BLOCKERS; `DOWNSTREAM-BELOW-L7` 100 FAMILIES; `DOWNSTREAM-S42-SYMMETRIC-LOSSES` CLOSED IN S44; `DOWNSTREAM-partclone` CLOSED; `DOWNSTREAM-perl-net-ssleay` CLOSED; `DOWNSTREAM-NO-RECIPE` 693 UNMEASURED; `DOWNSTREAM-MEDUSA` HARNESS; `DOWNSTREAM-S53-YIELD` 2 NEW L7 / 35 ADMITTED; `DOWNSTREAM-S60-YIELD` 7 NEW L7 / 30 ADMITTED; `S56-RESIDUALS` RETAINED; `S57-RACE` DATA-RACE FREEDOM NOT ESTABLISHED; `S58-SECURITY-CALLBACK` PERMISSIVE ARMS RETAINED; `S61-RESIDUALS` OTHER CALLBACK ARMS REMAIN PERMISSIVE; `ELEMENT-7-PRECISION` OPEN — FAIL; `CONTRACTED-OBLIGATIONS-BLOCKED` 215 BLOCKED at the applied v1u closure (222 at the historical v1r closure); `RELEASE-EVIDENCE-DEBT` OPEN; `SSL-CONF-WITNESS` OPEN — blocks 18 SSL_SESSION sites | `CAMPAIGN-STATUS.json` (`known_gaps`) |
| **Release** | **Crate version `0.0.66`**; build identity in `atlas-refresh/build-0.0.66.json`, payload identity in `atlas-refresh/publish-0.0.66.json`. Install-tree artefacts `libcrypto.so.3` `c98ebb0a…` / `libssl.so.3` `ac675ab3…` from `atlas-refresh/build-0.0.66.json`. The crate payload ships **source and documentation only, with no binaries**; those install-tree hashes describe the repository build recorded in the build receipt, not the crate payload. The previous version receipt is `0.0.65`. | `atlas-refresh/publish-0.0.66.json`; `Cargo.toml` |

Downstream evidence reuse: **283 of 307 recipe-backed families reuse committed rows at the same candidate identity** (`committed-rows`, `candidate_identity_match=true`); 24 families were newly measured in the latest batch. A reused row is still a measurement at the identity above, but it was not re-run in that batch. The Safe-33 cohort has 33/33 of its families in the reused set.
<!-- END GENERATED: readme-achievements -->

### Current recorded figures versus the generated block (2026-12-09)

The generated block above is now rendered at candidate `8433fd45d` / crate
`0.0.66` and is the current record; the figures below state what it and the
ledger now record:

- **Library test floor.** The ledger's `current_test_floor` is now **2,833
  passed / 0 failed / 56 ignored** (`docs/TODO-LEDGER.json`), matching the
  release-evidence GitHub Actions run `48474979752` at `8433fd45d`
  (`atlas-refresh/test-baseline.json`), also recorded by the generated block.
  Retrospective runs at earlier identities — **2,831** at the 0.0.65
  release-candidate gate (`d4adaa4e9` / `3ac87e83e`,
  [`docs/RELEASE-0.0.65-CANDIDATE.md`](docs/RELEASE-0.0.65-CANDIDATE.md)) and
  **2,833** in the CT-T8 receipt (`29c2b1fa3`) and the split milestone
  (`c9eac5264`) — are retained as the older records; the former
  typed-restoration floor of **2,823** at `9f661089d` is superseded. The
  pre-0.0.65 **2,610** row was the `4d93c937` measurement; the block now shows
  2,833.
- **Downstream L7.** The ledger's `DS-COUNT-200` records the frozen P1000
  **L7-functional 184 / 1,000** (authority **185**) at P1000 candidate
  `d72c60d9` ([`forensics/downstream/p1000-run.json`](forensics/downstream/p1000-run.json)).
  The generated block's **142 candidate / 143 authority** is the
  `runtime-functional-atlas.json` measurement at the identity named by its
  `candidate_identity` DSO digests (`6188dbdc…` / `b98a8ef1…`), a different
  measurement identity than the block's first-line candidate `8433fd45d`.
  These are different measurement identities, not a regression or an
  improvement claim. The generated `184` in the Phase-24
  blockers block below is the count at **L5 or above**, not the L7 figure.
- **Safety and release.** Mechanism/boundary discharges, `SAFE_COMPATIBLE`
  0/33 with one risk-accepted family, and `BOUNDARY`/`SEAL` `NOT_RUN` are
  unchanged in the ledger. The generated Release row now names `0.0.66`, the
  newest published version (crates.io, 2026-12-10), bound to the split pair in
  `atlas-refresh/build-0.0.66.json` and the payload in
  `atlas-refresh/publish-0.0.66.json`
  (see [`docs/STATUS-2026-12-08.md`](docs/STATUS-2026-12-08.md) §2).

**Release position.** The newest published version is **`0.0.66`** (crates.io, 2026-12-10, sha256 `82bffd933c7e9ce44033693386eff59326a155fea7d30099d398024971a89afc`, source commit `8433fd45d`, published `.crate` 10,369,355 B / 1,391 files), the first split-pair release. The previous release, **`0.0.65`**, was published 2026-12-09T19:51:05Z (sha256 `a5f71935b664c7ea377e43ddaa249260a71cb9a2baf07927ef84fa3835902f31`, source commit `235afc629`, `.crate` 10,332,878 B / 1,375 files), with tag `v0.0.65` and the GitHub release linked above. `PROMO-02` / `PROMO-08` are `DONE` for publication. The 0.0.65 dry-run publish measured a cgroup peak of 3,354,984,448 B (~3.12 GiB) at an 8 GiB cap on the host because the court container was unavailable; the actual upload's peak was not separately captured. That host run is a recorded deviation from the court-only rule, and publication is not a verification result. The generated Release row above now names `0.0.66`; it is corroborated by `atlas-refresh/publish-0.0.66.json`, which records the published payload, and `atlas-refresh/build-0.0.66.json`, which records the install-tree split pair. *Superseded text (2026-11-28): an earlier version of this paragraph named 0.0.51 and then 0.0.52, and before that said no release commit, tag, push or upload had occurred and that the checksum was `PENDING`. Each statement was true when written and false later; they are retained as a correction record rather than deleted. The generated Release row records the `0.0.54` measurement; [`docs/STATUS-2026-12-08.md`](docs/STATUS-2026-12-08.md) §2 and `evidence/release-0.0.65/PUBLICATION.md` govern the current publication state.*

### The families at `L7-functional`

<!-- BEGIN GENERATED: readme-l7-families -->
**143 of 1000 counted corpus families are `L7-functional`** — candidate 142 / authority 143 `L7-functional`; measured asymmetry: authority-only `xilinx-bootgen`; 72 failed, 156 loaded, 307 recipes, 758 not attempted.

`aircrack-ng`, `arm-trusted-firmware-tools`, `axel`, `bannergrab`, `bruteforce-salted-openssl`, `carbon-c-relay`, `charybdis`, `cowpatty`, `curl`, `curl-minimal`, `cyrus-sasl`, `cyrus-sasl-digestmd5`, `cyrus-sasl-scram`, `dcap-tunnel-ssl`, `dma`, `dovecot`, `duo_unix`, `efitools`, `eggdrop`, `elinks`, `epic5`, `epic5-lite`, `ewf-tools`, `ewftools`, `fetchmail`, `fossil`, `fsverity-utils`, `gensio`, `gftp-text`, `git-crypt`, `gmnisrv`, `haproxy`, `hcxkeys`, `hcxtools`, `hiredis-ssl`, `hitch`, `httperf`, `httping`, `hydra`, `icecast`, `icecast2`, `ima-evm-utils`, `imapfilter`, `iperf3`, `ircd-hybrid`, `ircii`, `irssi`, `isync`, `jimtcl`, `keepalived`, `kmod`, `ldns`, `ldnsutils`, `lftp`, `libarchive`, `libcpp-httplib0.11`, `libcrypt-openssl-bignum-perl`, `libcrypt-openssl-dsa-perl`, `libcrypt-openssl-ec-perl`, `libcrypt-openssl-pkcs10-perl`, `libcrypt-openssl-random-perl`, `libcrypt-openssl-rsa-perl`, `libcrypt-openssl-x509-perl`, `libcrypt-smime-perl`, `libevent`, `libevent-openssl-2.1-7`, `libfsverity`, `librdkafka`, `libre`, `librelp`, `libretls`, `libtpms`, `libu2f-server`, `libxmlsec1`, `lighttpd`, `links`, `lua-luaossl`, `lua-sec`, `lynx`, `makepasswd`, `memcached`, `mini-httpd`, `mktorrent`, `monit`, `mosquitto`, `mutt`, `ncrack`, `net-snmp`, `nginx`, `njs`, `nmap`, `nmap-ncat`, `nmh`, `nrpe`, `nsd`, `opendkim`, `openldap`, `openssh`, `openssh-client`, `openvpn`, `partclone`, `perl-crypt-openssl-aes`, `perl-crypt-openssl-bignum`, `perl-crypt-openssl-dsa`, `perl-crypt-openssl-random`, `perl-crypt-openssl-rsa`, `perl-crypt-openssl-x509`, `perl-crypt-smime`, `perl-net-ssleay`, `php`, `postfix`, `prosody`, `proxytunnel`, `pure-ftpd`, `radsecproxy`, `redis`, `rhash`, `rsync`, `ruby`, `s-nail`, `shellinabox`, `siege`, `sipsak`, `slowhttptest`, `slrn`, `socat`, `sofia-sip`, `squid`, `sslscan`, `sslsplit`, `ssmtp`, `strongswan`, `stunnel`, `swtpm`, `tcl-tls`, `tcpdump`, `tinc`, `tnftp`, `vsftpd`, `w3m`, `wrk`, `xilinx-bootgen`, `yara`.

**Freshness:** `candidate_identity_match=true`; 142 of 143 listed rows reuse committed measurements at the identity above. Reused rows are measurements at that identity, not rows carried forward from a different candidate. The Safe-33 cohort has 33/33 of its families in the reused set. Newly measured in the latest batch: `ewftools`.
<!-- END GENERATED: readme-l7-families -->

Client, server, library, signing, interception, VPN, mail, DNS, IMAP, IRC,
XMPP, FTP, MQTT, Kafka, TPM, SNMP and digest/KDF faces are all represented. Each
row records a build against this crate's headers and libraries, linked with
`-Wl,--no-as-needed` so the subject libraries are provably loaded, and exercised
by a deterministic local workload with a negative control. The reconciled atlas
(`forensics/downstream/runtime-functional-atlas.json`, `body.counts.by_subject`
and `body.evidence_reuse`) records **candidate 142 / authority 143**
`L7-functional` out of **307 recipe-backed** families, with **758 not
attempted** and **693 with no recipe**. Of those 307 recipe-backed rows, **283
reuse committed measurements at the same candidate identity**
(`candidate_identity_match = true`) and **0 are carried forward from a
different identity**; the reused rows are measurements at the identity above,
not re-runs in the latest batch. *Superseded (2026-11-28): an earlier version
recorded **candidate 207 / authority 209** `L7-functional`, with **223 candidate
loaded** (224 authority), **7 candidate failed** (5 authority) and **755 not
attempted**, and stated that all 307 recipe-backed rows are **carried forward**
from the superseded identity `dc17cfdd…`/`75cc3979…` (`evidence_reuse.mode =
"committed-rows-carried-forward"`, `families_reused = 307`,
`candidate_identity_match = false`), none a fresh measurement at the identity
above and every carried row naming that superseded identity. Those statements
were true at the superseded identity and are retained as a correction record
rather than deleted.* The last full
no-reuse run (S52, 196 of 200 at `cd71d401`/`efd460de`) and the S59
re-measurement (198 of 216 at `c8a99c59`/`5992c29d`) remain history. The three
families lost in S42 (`dma`, `libssh`, `sslscan`) were recovered in S44, so the
Safe-33 cohort is 33/33 at `L7-functional` — a functional-level count, not a
consumer count: 27 of the 33 families are carried forward from `26ba36ff…`, 6
are measured at `1c03ec0a…`, and the committed consumer figure is **0/33
`SAFE_COMPATIBLE`** with 1 risk-accepted family (`openssh`), `ETP0-CLM-032`
`SUPERSEDED`. On the candidate side **165** of the 307 recipe-backed
families are below L7 (307 − 142), against **164** on the authority side; the
measured asymmetry is the authority-only `xilinx-bootgen`. The authority count
fell from **209** to **143** in the same run, and 67 of the 72 candidate
failures are load failures, of which **58** have a reason byte-identical to the
authority's, so the drop is a **measurement-reproducibility finding**, not
evidence of a candidate-only regression; neither subject's change is claimed
here as an improvement or a regression. *Superseded (2026-11-28): an earlier
version read "67 of the 72 candidate failures are load failures whose reasons
are byte-identical across both subjects"; the measured figure is 58 of 67
reasons byte-identical to the authority's, so that wording is retained as a
correction record rather than deleted.* *Superseded (2026-11-28): an earlier version
recorded **100** candidate families below L7 (307 − 207) against **98** on the
authority side, attributing the difference to the measured authority-only
asymmetry `ewftools` and `xilinx-bootgen`; those figures are retained as a
correction record rather than deleted.* `fdm` was repaired from ENVIRONMENT in S53, three fixtures
were lifted in S60, `charybdis` was repaired in S61, and **693** families have
no admitted recipe.

### Memory safety is partial — precisely what that means

This project does **not** claim to be memory-safe yet. The honest ledger is
derived from the receipts:

<!-- BEGIN GENERATED: readme-memory-safety -->
| Status | What it covers |
|---|---|
| **Discharged (mechanism scope)** | **6** — RC-1 shared reference counting; OB-1 OwnedBuf release state; OB-2 OwnedStr string ownership; OB-3 OwnedCtx/RawCtx context ownership; ERR-1 ERR error-queue ownership and allocator file-coordinate seam; GEN-1 GENERAL_NAME selected-arm representation. Mechanism scope only; not a file-level or consumer-level graduation. |
| **Discharged (scoped boundary)** | **19 receipts** — B23 (`B23-WPKT-1`, `B23-WPKT-2`), B25 (`B25-RL-4`, `B25-RL-5`), B27 (`B26-X1`), B29 (`B29-UI-1`, `B29-UI-2`, `B29-UI-3`), B45 (`B45-ENG-CB-001`, `B45-ENG-CB-002`, `B45-ENG-CB-003`, `B45-ENG-CB-004`, `B45-ENG-CB-005`, `B45-ENG-CB-006`, `B45-ENG-CB-007`, `B45-ENG-CB-008`, `B45-ENG-CB-009`), B48 (`B48-SHA-001`, `B48-SHA-002`, `B48-SHA-003`, `B48-SHA-004`, `B48-SHA-005`, `B48-SHA-006`, `B48-SHA-007`, `B48-SHA-008`, `B48-SHA-009`, `B48-SHA-010`, `B48-SHA-011`, `B48-SHA-012`, `B48-SHA-013`, `B48-MD5-001`, `B48-MD5-002`, `B48-MD5-003`, `B48-MD5-004`, `B48-MD5-005`, `B48-MD5-006`, `B48-MD4-001`, `B48-MD4-002`, `B48-BLAKE2-001`, `B48-BLAKE2-002`, `B48-BLAKE2-003`, `B48-BLAKE2-004`, `B48-SHA3-001`, `B48-SHA3-002`, `B48-SHA3-003`, `B48-MDC2-001`, `B48-MDC2-002`, `B48-RIPE-001`, `B48-RIPE-002`, `B48-WP-001`, `B48-WP-002`, `B48-SM3-001`, `B48-SHA-100`, `B48-SHA-101`, `B48-SHA-102`, `B48-SHA-103`, `B48-SHA-104`, `B48-SHA-105`, `B48-SHA-106`, `B48-MD5-100`, `B48-MD4-100`, `B48-BLAKE2-100`, `B48-BLAKE2-101`, `B48-SHA3-100`, `B48-SHA3-101`, `B48-MDC2-100`, `B48-RIPE-100`, `B48-WP-100`, `B48-SM3-100`, `B48-SM3-101`, `B48-NULL-001`, `B48-NULL-002`, `B48-NULL-003`, `B48-METH-001`, `B48-METH-002`, `B48-METH-003`, `B48-METH-004`, `B48-METH-005`, `B48-METH-006`, `B48-METH-007`, `B48-METH-008`, `B48-METH-009`, `B48-METH-010`, `B48-METH-011`, `B48-METH-012`, `B48-METH-013`, `B48-METH-014`, `B48-METH-015`, `B48-METH-016`, `B48-METH-017`, `B48-METH-018`, `B48-METH-019`, `B48-METH-020`), B49 (`B49-I2R-001`, `B49-I2R-002`, `B49-I2R-003`, `B49-I2R-004`, `B49-I2R-005`, `B49-I2R-006`, `B49-I2R-007`, `B49-I2R-008`, `B49-I2R-009`, `B49-I2R-010`, `B49-I2R-011`, `B49-I2R-012`, `B49-I2R-013`, `B49-I2R-014`, `B49-I2R-015`, `B49-I2R-016`, `B49-I2R-017`, `B49-I2R-018`, `B49-I2R-019`, `B49-I2R-020`, `B49-I2R-021`, `B49-I2R-022`), B50 (`B50-I2S-001`, `B50-I2S-002`, `B50-I2S-003`, `B50-I2S-004`, `B50-I2S-005`, `B50-I2S-006`, `B50-I2S-007`, `B50-I2S-008`, `B50-I2S-009`, `B50-I2S-010`, `B50-I2S-011`), B51 (`B51-V2I-001`, `B51-V2I-002`, `B51-V2I-003`, `B51-V2I-004`, `B51-V2I-005`, `B51-V2I-006`, `B51-V2I-007`, `B51-V2I-008`, `B51-V2I-009`, `B51-V2I-010`), B52 (`B52-S2I-001`, `B52-S2I-002`, `B52-S2I-003`, `B52-S2I-004`, `B52-S2I-005`, `B52-S2I-006`, `B52-S2I-007`, `B52-S2I-008`, `B52-S2I-009`), B53 (`src/slh_dsa/adrs.rs:119`, `src/slh_dsa/adrs.rs:128`, `src/slh_dsa/adrs.rs:134`, `src/slh_dsa/adrs.rs:147`, `src/slh_dsa/adrs.rs:154`, `src/slh_dsa/adrs.rs:166`, `src/slh_dsa/adrs.rs:172`, `src/slh_dsa/adrs.rs:178`, `src/slh_dsa/adrs.rs:184`, `src/slh_dsa/adrs.rs:193`, `src/slh_dsa/adrs.rs:200`, `src/slh_dsa/adrs.rs:207`, `src/slh_dsa/adrs.rs:221`, `src/slh_dsa/adrs.rs:228`, `src/slh_dsa/adrs.rs:241`, `src/slh_dsa/adrs.rs:248`, `src/slh_dsa/adrs.rs:254`, `src/slh_dsa/adrs.rs:260`, `src/slh_dsa/hash.rs:179`, `src/slh_dsa/hash.rs:212`, `src/slh_dsa/hash.rs:240`, `src/slh_dsa/hash.rs:272`, `src/slh_dsa/hash.rs:301`, `src/slh_dsa/hash.rs:332`, `src/slh_dsa/hash.rs:392`, `src/slh_dsa/hash.rs:442`, `src/slh_dsa/hash.rs:531`, `src/slh_dsa/hash.rs:558`, `src/slh_dsa/hash.rs:586`, `src/slh_dsa/hash.rs:618`), B54 (72 ledger-applied boundaries), B55 (10 ledger-applied boundaries), B56 (21 ledger-applied boundaries), B57 (2 ledger-applied boundaries), B60 (2 ledger-applied boundaries), B67 (`BIO-READBUF-001`, `BIO-READBUF-002`), B69 (`RAND-CTX-001`, `RAND-CTX-002`, `RAND-CTX-003`), B70 (`CMS-FREE-001`, `CMS-FREE-002`). Proposals not applied (not counted): B28, B46, B47, B71. Retained boundaries stay `CONTRACTED`. |
| **Independently checked (not discharged)** | B39–B40 boundary-checked (memory-BIO constructor/destructor, connect-BIO descriptor); B41–B43 batch-checked; B44 **author-evidenced only**. |
| **Uninitialised-storage class** | **5 UNSOUND fixed** (4 owner-shaped + 1 frame-local), from 32 owner-shaped entries examined; 16 safe-by-construction and 12 misuse-resistant. CLOSED for the typed-accessor-over-uninitialised-storage class: both ml_dsa allocation surfaces and the scratch partition initialise before publication; the pkcs12 and bn owning-buffer accessors and the ssl t1_lib peer-sigalgs write no longer form a typed view over uninitialised storage. Retained: ml_dsa Vector::init / matrix_init remain safe constructors over caller raw pointers; they do not dereference, so no UB is reachable alone. Making them unsafe fn is the AGENTS.md section 1 end state, deferred because it touches about 20 call sites; x509::pcy_lib::tree_levels aliasing obligation (owner-derived borrow) remains retained; provider::cipher_gcm out-buffer slice formation was retained here in S22 and is now reconstructed: S40 eliminated getivgen's and gcm_tls_cipher's whole-extent typed slices over caller-writable output (OWNERSHIP_RECONSTRUCTED, not SAFETY_DISCHARGED) |
| **STOP-class defects** | **0 open** — `B27-X2` (`STOP-CLASS`, B27) **closed by B28**; `NEO-ERR-1` (`STOP_LEVEL`, B33) **fixed in B33**. |
| **Audited but not converted** | **786 `PARTIAL` files**; 761/761 audited, 0 remaining. Audit completion is not discharge. |
| **Not discharged** | Receipt-backed mechanisms still open: `BIO`, `RUNTIME_ALLOC_OWNERSHIP`; `SAFE_COMPATIBLE` remains 0/33. |
| **BOUNDARY / SEAL gates** | **`NOT_RUN` / `NOT_RUN`** — the S16–S61 cluster has no independent caller/dependency-closure audit, Miri/ASan/Loom/mutation control, authority differential, full forensic regeneration or held-out compatibility. |
| **Known gaps** | `CLOSURE-NON-MONOTONE` REPAIRED; `S21-O1` CLOSED; `S22-RETAINED` RETAINED; `DOWNSTREAM-IMPLEMENTATION` 0 OPEN AT THE MEASURED IDENTITY; `DOWNSTREAM-h2o` CLOSED; `DOWNSTREAM-charybdis` CLOSED IN S61 (carried forward); `DOWNSTREAM-fastd` ENVIRONMENT; `DOWNSTREAM-HARNESS-FIXTURE` 76 CARRIED S59-S60 BLOCKERS + 25 NEW VENUE/BUILD BLOCKERS; `DOWNSTREAM-BELOW-L7` 100 FAMILIES; `DOWNSTREAM-S42-SYMMETRIC-LOSSES` CLOSED IN S44; `DOWNSTREAM-partclone` CLOSED; `DOWNSTREAM-perl-net-ssleay` CLOSED; `DOWNSTREAM-NO-RECIPE` 693 UNMEASURED; `DOWNSTREAM-MEDUSA` HARNESS; `DOWNSTREAM-S53-YIELD` 2 NEW L7 / 35 ADMITTED; `DOWNSTREAM-S60-YIELD` 7 NEW L7 / 30 ADMITTED; `S56-RESIDUALS` RETAINED; `S57-RACE` DATA-RACE FREEDOM NOT ESTABLISHED; `S58-SECURITY-CALLBACK` PERMISSIVE ARMS RETAINED; `S61-RESIDUALS` OTHER CALLBACK ARMS REMAIN PERMISSIVE; `ELEMENT-7-PRECISION` OPEN — FAIL; `CONTRACTED-OBLIGATIONS-BLOCKED` 215 BLOCKED at the applied v1u closure (222 at the historical v1r closure); `RELEASE-EVIDENCE-DEBT` OPEN; `SSL-CONF-WITNESS` OPEN — blocks 18 SSL_SESSION sites |
| **`SAFE_COMPATIBLE` consumers** | **0 / 33** — no family has a proven dependency closure; 1 risk-accepted family (`openssh`) is not a graduation. |
<!-- END GENERATED: readme-memory-safety -->

The planned conversion order is attacker exposure × eliminability: TLS state
machines and record processing first, then key schedule and targeted AEAD, then
the CMS mechanisms behind the unresolved CVE replays, then ASN.1/X.509 decode
and verification, then ML-DSA, then the remaining provider and algorithm cores.

**Current state:**
[`STATUS.md`](https://github.com/infinityabundance/openssl-rs/blob/main/forensics/STATUS.md) ·
[`SEAL-CENSUS.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/SEAL-CENSUS.md) ·
[`PARITY_MODEL.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/PARITY_MODEL.md)

## Where the memory-safety campaign actually stands (2026-10-30; graduation record 2026-11-17)

> **2026-11-17 — `SAFE_COMPATIBLE` issued for `ssh` and `sshd` at candidate b85c.**
> `evidence/SAFE-COMPATIBLE-openssh-b85c.json` records the graduation at the measured
> OpenSSH consumer closure: 290/290 obligations `DISCHARGED`, element 7 PASS, L7 PASS
> including the authority-linked differential. **All seven mechanisms are
> `SAFETY_DISCHARGED` at that scope** — `SSL_SESSION`, `RUNTIME_CONCURRENCY`,
> `EVP_PKEY_PROVIDER`, `X509_VERIFY_POLICY`, `RAND_CMS_STORE_KEYFMT`, `C_ABI_CONTRACT`
> and `BIO` — with condition 3 met where it was raised (X509 69/69, RAND 17/17, EVP
> external surface) and no memory-safety defect demonstrated for any of them at this
> scope. An earlier "five mechanisms remain below mechanism-wide grade" label is
> **retracted in the record itself**: it was a scope expansion, not a measurement. The
> two residuals kept are the external provider pointer-type obligation (an ABI
> contract for a provider that misdeclares its own table) and the focused instrument
> coverage. The independent adjudicator's **`NOT ESTABLISHED`** verdict
> (`evidence/b85c-adjudication.json`) stays in the record as history and is not
> reinterpreted.
> The generated `SAFE_COMPATIBLE` counter below now reads `1 / 33`: `openssh`
> is the one admitted cohort family counted, on the strength of the b85c
> graduation record (`ssh` and `sshd` are that family's two consumer binaries).
> It read `0 / 33` before that graduation. The bullets below remain the
> 2026-10-30 record.
>
> **Superseded 2026-11-23 by ETP-T15 (recorded here 2026-11-25).** The b85c
> record was reconciled as a principal **risk acceptance**, not a
> `SAFE_COMPATIBLE` graduation. The counter therefore reads **0 / 33
> `SAFE_COMPATIBLE` with 1 risk-accepted family (`openssh`)**, and
> `ETP0-CLM-032` is `SUPERSEDED`. The `1 / 33` sentences above are retained as
> the 2026-11-17 history; they are not the current figure. The generated rows
> in this document were regenerated from `CAMPAIGN-STATUS.json` on 2026-11-25.

Apart from the b85c record above, receipts only: no other graduation is claimed,
and nothing here claims constant-time behaviour or that the BOUNDARY/SEAL gates
passed. This section was refreshed for the 0.0.51 candidate. 0.0.51 is a
packaging/documentation release, **not a verification event**: nothing below was
re-measured at it unless a bullet says so. References to 0.0.43 and earlier remain
as the identity at which a measurement was taken; they are history, not current
claims.

- **The consumer closure is ACCEPTED, with zero refusals**
  (`evidence/closure-ssh-v1r.json`, `evidence/inventory-sshd-v1r.json`;
  candidate `0590d371d`, committed install `libcrypto 23ec6944…` /
  `libssl 493795c2…`, analysis identity `cede10d6…`). Both `ssh` and `sshd`
  resolve against the repaired bound: **624 / 623 reachable files**, 8,686 /
  8,652 reachable functions, **312 reachable production obligations = 90
  DISCHARGED / 222 BLOCKED / 0 UNKNOWN**, 52,022 edge records with 0 defects
  and 0 oracle violations, closure rounds 2 and converged, one admission pass
  with **27 refuted exclusions admitted**, and **5 symbolic values resolved,
  0 blocking**. Acceptance means no refusal condition fired; it is not a
  graduation and carries no consumer claim. **This is the historical v1r
  measurement.** The applied closure is at candidate v1u: accepted, 314
  reachable production obligations = 99 DISCHARGED / 215 BLOCKED / 0 UNKNOWN
  (see the B45 bullet below; the total is 314 because two `SSL_SESSION`
  operations in `src/ssl/t1_trce.rs` are reachable in the relinked binary).
- **The analyzer precision checkpoint reduced the target-bounded set**
  (`evidence/base-slot-partial-summary.json`): at the pre-engine DSO, reachable
  target-bounded unresolved sites moved **81 → 71** and base-slot-partial
  **50 → 39** (10 sites proved), with the reachable-function digest unchanged
  and obligations unchanged. Element 7 remains FAIL. This checkpoint is **not
  re-measured at 0.0.51**.
- **The engine lock precondition is now explicit**
  (`evidence/mechanism-discharge-ENGINE-CLEANUP.json`, independent verdict in
  `evidence/mechanism-discharge-ENGINE-CLEANUP-review.json`):
  `engine_table_cleanup` documents and enforces the initialised-lock
  precondition, its idempotence test initialises the lock, and a new C8 pins the
  NULL-lock no-op. That package alone discharged nothing; its five review
  conditions are now closed and the discharge was applied separately as **B45**
  (next bullet), at a candidate where the control and the claim share one
  identity.
- **One scoped discharge is now applied: B45**
  (`atlas-refresh/boundary-sweep-B45.json`, review in
  `evidence/mechanism-discharge-ENGINE-CLEANUP-B45-review.json`, application
  record in `evidence/mechanism-discharge-ENGINE-CLEANUP-v1t.json`). Nine
  zero-argument engine-table cleanup thunks in `src/engine/tb_*.rs` moved
  BLOCKED → DISCHARGED at candidate **v1u** (`9eccc7e9`), for both `ssh` and
  `sshd`, and nothing else moved: the applied closure is **314 obligations =
  99 DISCHARGED / 215 BLOCKED / 0 UNKNOWN**, `ACCEPTED` with zero refusals
  (`evidence/closure-ssh-v1u.json`, `evidence/inventory-sshd-v1u.json`;
  `-B45-baseline` twins carry the pre-discharge 90 / 224 / 0). The count is 314,
  not 312, because the relinked binary makes two `SSL_SESSION` operations in
  `src/ssl/t1_trce.rs` reachable; that is an identity effect, not new work.
  `mechanisms.C_ABI_CONTRACT` remains **`UNSAFE_OPEN`** — nine caller sites are
  not a mechanism discharge — and `engine_list_cleanup` (`eng_list.rs`) and
  `dynamic_data_ctx_free_func` (`eng_dyn.rs:401`) stay **BLOCKED**. The control
  behind the boundary is a mutation-sensitive test: removing the acquisition
  guard makes
  `cleanup_preserves_the_table_when_the_write_lock_acquisition_fails` fail. The
  redundant `lock.is_null()` guard is recorded as behaviourally undetectable, so
  no claim rests on detecting its removal. Residuals stay OPEN and recorded:
  `B20-TBL-3` `CONTRACTED` with `B20-R2`/`B20-R3`, Miri/ASan/TSan/dudect
  `NOT_RUN`, third-party provider destructor null contract unverified, and
  `B45-D1` (the authority frees and NULLs `global_engine_lock`; landing
  `engine_cleanup_int` must re-open the nine).
- **`SSL_CONF` is contracted but not dischargeable yet** (18 `SSL_SESSION`
  sites; `atlas-refresh/boundary-sweep-B46.json`, `-B47.json`, reviews in
  `evidence/ssl-conf-boundary-review-2026-10-30.json`). Every site now carries
  a fn-level contract, and two independent reviews still **refused** both
  receipts. The reason is the standard, not the code: `AGENTS.md` §7 requires a
  precondition to be established by callers or an external ABI contract, and
  §7/§21 both say documentation alone does not discharge. The authority
  documents cross-thread exclusivity of `SSL`/`SSL_CTX`
  (`SSL_CTX_new.pod:97-99`, `openssl-threads.pod:19`, the QUIC multi-stream
  guide) but documents nothing for `SSL_CONF_CTX` or same-thread overlap, and
  the statements that exist are advisory. An in-use guard was added and the
  reviews refused the discharge again, correctly: six entry points remain
  unguarded and a C caller can still free the context from another thread. All
  18 sites stay **BLOCKED**; nothing is applied. Whether the authority's general
  rule counts as the missing witness is a campaign adjudication, recorded as the
  `SSL-CONF-WITNESS` gap, not something to settle by relabelling a residual.
- **Miri was run on `ssl_conf`, and it bounds its own claim**
  (`evidence/miri-ssl-conf-v1.json`). All four `ssl::ssl_conf` tests, including
  the two-iteration option-list path, pass under Stacked Borrows and Tree
  Borrows with no UB diagnostic — with `cfg(miri)`-only pure-Rust stand-ins for
  libc `isspace` and `strchr`, so this is a modified-model result about the Rust
  code around the boundary, not authentic execution. The **control does not
  fire**: restoring the pre-fix borrow shape still passes Miri, because the
  mutation path returns before the stale shared reference is used. So the
  earlier borrow fix on this branch is recorded as **hardening of a latent
  borrow-discipline violation**, not as a repaired instance of observed
  undefined behaviour. That correction is in the receipt and in the commit
  history.
- **Element 7 is FAIL** (`element_7` in the same receipts): **141 reachable
  unresolved** indirect sites, **81 target-bounded** and 60 contract-bounded
  (46 `ABI_CONTRACT_EXPORT_CALLBACK` + 14 `ABI_CONTRACT_PROVIDER`), 0
  unclassified. A pre-engine analyzer checkpoint reduced target-bounded to
  **71** (base-slot-partial 50 → 39) but is **not re-measured at 0.0.51**.
  `SAFE_COMPATIBLE` therefore stays **0/33** on the cohort counter (see the
  2026-11-17 b85c record above for the principal-issued verdict): 215 obligations
  are contracted
  but BLOCKED at the applied v1u closure (222 at the historical v1r closure),
  and no family inherits safety from an accepted closure alone
  (`AGENTS.md` §7).
- **The analyzer repair is implemented and measured**
  (`atlas-refresh/closure-fixpoint-repair.json`): the residual admission is now
  a class-independent superset of every class the resolver may admit (monotone
  bound), admission is iterated to a least fixed point with an explicit
  non-convergence refusal, the reachable set is persisted under an analysis
  identity that is not the DSO digest, every unresolved symbol carries a
  disposition, and the result is a strict superset of the pre-repair reachable
  set with `CRYPTO_cbc128_encrypt` restored. The precision classes moved from
  **194 → 81** target-bounded sites after the source-backed GOT/static-table and
  exported-callback proofs. `atlas-refresh/closure-monotonicity-finding.json`
  remains the historical finding, superseded by this repair.
- **Seven real defects were found by the campaign's instruments** — the static
  closure analyser, its probes and the downstream corpus — not by a crash in
  the field:
  1. the non-monotone residual bound (`DEFECT-NONMONOTONE-BOUND`), which dropped
     whole target sets under a byte-identical consumer;
  2. the one-pass closure that never scanned a function reached only through
     residual admission (`DEFECT-ONE-PASS-CLOSURE`);
  3. unsound oracle inheritance that accepted the narrowed exclusions
     (`DEFECT-ORACLE-INHERITANCE`) — all three in
     `atlas-refresh/closure-fixpoint-repair.json`;
  4. target sets derived from emitted symbol names instead of stored
     GOT/static-table values (`atlas-refresh/element7-regression-v1j.json`,
     commit `00d7fd8a3`);
  5. the legacy SHA-256/384/512/512-224/512-256 NULL `md_data` write reachable
     through the exported `EVP_MD_meth_get_init` (`ad5913099`);
  6. the same NULL `md_data` write in MD4, RIPEMD-160 and Whirlpool, now refused
     where the pinned authority SIGSEGVs
     (`evidence/legacy-md-init-fix.json`, `D-LEGACY-MD-INIT-MD-DATA-1`);
  7. the GCM `EVP_CTRL_GCM_SET_IV_FIXED -1` sentinel regression that broke
     OpenSSH's AES-GCM handshake (commit `49cff7886` rejected the sentinel;
     `1c2bc4001` forwards `SIZE_MAX` and copies `ivlen`, as the authority
     returns 1).
  The legacy digest crashes are **fixed** (5, 6); the fixed-point re-derivation
  is **implemented** (1–3).
- **The downstream corpus was green at 0.0.43** (`f8f366298`,
  `courts/phase17/downstream`): all six families — curl, git, haproxy, nginx,
  openssh, python — passed, `RT-DOWNSTREAM-CORPUS` passed, and OpenSSH was
  restored to **31/31** after the GCM fix. That is a historical measurement,
  **superseded as a current statement** by the generated atlas above (283 of
  307 recipe-backed rows reuse measurements at the same candidate identity, and
  0 are carried forward from a different identity). *Superseded (2026-11-28): an
  earlier version of this parenthetical said all 307 recipe-backed rows are
  carried forward, `candidate_identity_match=false`; that statement was true at
  the superseded identity and is retained as a correction record rather than
  deleted.*
  The historic S'' freeze (`atlas-refresh/freeze-S-double-prime.json`) still
  records the 0.0.42 source/artefact/consumer identity, and published 0.0.42
  carried that source.

**Known open work**

- **Element-7 precision**: the accepted v1r closure has 81 target-bounded
  reachable sites. The pre-engine analyzer checkpoint reduced that to **71**
  (base-slot-partial 50 → 39), but it is **not re-measured at 0.0.51** and the
  sites still lack a bounded target set, so element 7 remains FAIL.
- **215 contracted obligations awaiting discharge** (BLOCKED) at the applied
  v1u closure (222 at the historical v1r closure), inside each family's
  dependency closure; `SAFE_COMPATIBLE` remains **0/33** on the cohort counter
  (the b85c record above is the principal-issued verdict for two consumer
  binaries). Nine engine cleanup
  callbacks were discharged as the scoped boundary **B45**; the remaining
  engine-package sites stay BLOCKED and the mechanism stays `UNSAFE_OPEN`.
- **Release-evidence debt (recorded at 0.0.43).** FRF's 143 manifests are still
  `0.0.27`; the Phase-18 unsafe-bounds ratchet is +3,017 real sites and needs a
  reviewable re-base; the Phase-24 candidate freeze and P1000 counts are pinned
  to `0.0.27`; the Phase-25 planes carry 47k per-file hashes and four Miri
  findings from the stale candidate; 892 prerequisite findings were then gated
  until those strata seal, and the required CI gates were then **red** (892
  prerequisite findings; phases 18/20/23/24/25). They were relaxed and then
  restored for the 0.0.43 merge; that is recorded as debt, not as a success. At
  the 2026-12-08 status the prerequisite count is **844**, and the CI/merge
  blockers are the docs-consistency gate (2 new A13 findings), the Phase-24
  downstream seal and Docker access; `main` could not then advance
  ([`docs/STATUS-2026-12-08.md`](docs/STATUS-2026-12-08.md) §7). **Superseded
  2026-12-10:** the promotion chain continued through PRs #110 and #111 onto
  `main`, and `release/0.0.55` was retired with its publication record preserved
  at [`docs/RELEASE-0.0.55-PUBLISHED.md`](docs/RELEASE-0.0.55-PUBLISHED.md). The
  0.0.44 and 0.0.51 releases were **not** verification events.
- The 13 `src/evp/legacy_sha.rs` update/final/ctrl callbacks still dereference
  `md_data` without a check (`atlas-refresh/openssh-v1j-sites.json`; BLOCKED).
- S56/S57 races are not established; no faithful Loom model exists
  (`atlas-refresh/v3-boundary-instruments.json`, `s56_s57_loom`).
- The court host checkout is bind-mounted read-write at `/work` (`AGENTS.md`
  §6); `docker/openssl-rs-court.sh` is committed mode `100644`, with no
  executable bit.

## Where the conservation strata stand

The twenty-six strata (0–25) and their subjects are in `docs/RELEASE_GATES.md` §1. Their
**derived state** is generated in
[`forensics/phase-state.md`](https://github.com/infinityabundance/openssl-rs/blob/main/forensics/phase-state.md)
by `forensics/tools/phase_state.py` and rendered into
[`STATUS.md`](https://github.com/infinityabundance/openssl-rs/blob/main/forensics/STATUS.md);
that generated file is authoritative over any prose, and this page does not restate
which strata are complete. For shape, the strata group as:

| strata | subject |
|---|---|
| 0–2 | the constitution, the archaeology, and the distribution shell — the `libcrypto.so.3` / `libssl.so.3` / `libcrypto.a` / `libssl.a` / `legacy.so` / `openssl` artefacts, headers, pkg-config and install tree, with the ABI courts that prove a binary built against the authority runs against the candidate unmodified |
| 3–17 | the substantive library strata: the runtime, BIO/CONF, `BN`/`ASN.1`/DER/PEM, the provider core, the EVP framework, the native primitives, RAND/DRBG, the key formats, X.509, the protocol families, legacy compatibility, TLS/DTLS, QUIC/ECH, the CLI/config contract, and the downstream replacement court |
| 18 | the hostile fuzz / security / side-channel hardening stratum |
| 19–21 | performance / CPU dispatch, the 3.6.4 custodian seal, and the maintenance-delta machinery |
| 22 | authority exhaustiveness and the whole-program compatibility atlas |
| 23 | multitrack authority compatibility and OpenSSL lineage |
| 24 | downstream-1000 replacement atlas and the empirical drop-in corpus |
| 25 | memory-safety atlas, unsafe trusted-computing-base census, and the historical CVE extinction court |

> **Safe-33 conversion status.** The generated blocker block below is frozen at
> the Phase-24 derivation and is superseded for current counts by the generated
> achievement block earlier in this page, which derives them from
> `forensics/downstream/runtime-functional-atlas.json`. For conversion,
> discharge, test-count and consumer claims read
> [`forensics/memory-safety/campaign/safe-c33/STATUS-2026-10-20.md`](forensics/memory-safety/campaign/safe-c33/STATUS-2026-10-20.md);
> `forensics/STATUS.md` is generated and requires regeneration by
> `forensics/tools/render_status.py` before its downstream figures can be
> quoted. No count is typed in this paragraph deliberately: typed counts go
> stale, which is exactly what the generated blocks exist to prevent.

<!-- BEGIN GENERATED: downstream-blockers -->

## Downstream-1000 biggest movers (generated)

Every one of the 1000 counted families, partitioned by its **deepest blocker** and the classes ranked by **mover potential**, with the feasible recipe queue, is in the
[generated report](https://github.com/infinityabundance/openssl-rs/blob/main/docs/PHASE-24-BIGGEST-MOVERS.md) (`docs/PHASE-24-BIGGEST-MOVERS.md`); the same table is cited by
`docs/SEAL-CENSUS.md`. This block is generated from
`forensics/downstream/shared-blockers.json` — **do not edit it by hand.**

| blocker class | families | mover potential | fixability | per-fix leverage |
|---|---|---|---|---|
| `no-admitted-recipe` | 697 | 697 | `recipe-admission` | 1.0 |
| `candidate-configure-failure` | 43 | 43 | `candidate-fix` | 43.0 |
| `authority-baseline-limited` | 31 | 31 | `authority-limited` | 31.0 |
| `no-fixture` | 12 | 12 | `fixture-addition` | 1.0 |
| `candidate-load-failure` | 4 | 4 | `candidate-fix` | 4.0 |
| `candidate-functional-failure` | 3 | 3 | `candidate-fix` | 3.0 |
| `candidate-link-failure` | 3 | 3 | `candidate-fix` | 3.0 |
| `candidate-runtime-failure` | 3 | 3 | `candidate-fix` | 3.0 |
| `recipe-build-system-unsupported` | 1 | 1 | `recipe-build-system` | 1.0 |

**797 of the 1000 counted families are blocked; 203 are `DROP_IN_PASS`** (774 are `DROP_IN_NOT_APPLICABLE`, 226 measurable). The `drop-in-pass` figure is a baseline-normalized verdict count, not a rung: of the 203 drop-in passes, 19 are at L4-linked with no admitted runtime workload for those families and 184 reach L5 or above.

* a selected population is not a random sample: the 1,000 counted families are selected from frozen ranking evidence, so their blocker shares do not generalise to all downstream software
* 1000/1000 is not a security proof: a full pass is not a guarantee that any consumer is safe, and the analysis makes no statement about an unmeasured consumer
* a build is not a functional proof: the configure/link/load rungs are not behaving, and only the functional levels are behavioural evidence
* direct and transitive consumers are different evidence: the two are never summed
* a heuristic ranking is not a measurement of buildability: the feasible recipe queue is ranked by frozen breadth signals, and no family in it has been built by this analysis

<!-- END GENERATED: downstream-blockers -->

## Compatibility target

The goal is substitution: an unmodified OpenSSL consumer should be able to
compile, link, load, execute, and observe the same externally visible behaviour
against the stated authority and build profile. The reconstructed distribution
artifacts are `libcrypto.so.3`, `libssl.so.3`, `libcrypto.a`, `libssl.a`,
`legacy.so`, provider modules, public headers, pkg-config metadata, and the
`openssl` executable, with their own symbol namespaces, SONAMEs and version
nodes. See
[`CUSTODIAN_CONTRACT.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/CUSTODIAN_CONTRACT.md).

Compatibility is evaluated independently across ABI, semantics, ownership,
error behaviour, state transitions, concurrency, correctness vectors, and
downstream behaviour. Passing evidence is scoped to the surface actually
exercised; unknown behaviour remains unknown.

## Verification

Compatibility is tested against the pinned OpenSSL build using **differential
courts**: one probe compiled against the authority and against the candidate,
whose transcripts are compared line by line. Construction correctness is a
separate plane of published test vectors, and ABI, symbol-ownership, prototype
and dispatch planes are checked independently. Results are retained as
machine-readable evidence and are not converted directly into compatibility
claims — promotion to `PARITY_VERIFIED` is per dimension, by court.

Which symbols are `SCAFFOLDED` and which are `IMPLEMENTED` — per library — is
generated in [`STATUS.md`](https://github.com/infinityabundance/openssl-rs/blob/main/forensics/STATUS.md)
under "Implementation state"; this page types none of those counts. No symbol is
`PARITY_VERIFIED`; that state is promoted only by a court, dimension by dimension
(`docs/PARITY_MODEL.md`).

> Generated evidence is authoritative over descriptive prose. Where a document
> and a generated artifact disagree, the artifact is right.

**Performance position (`PARTIAL`: a provisional parity run, not the full frontier).**
`PERF-SPLIT` is `PARTIAL`: a provisional, single-machine, same-harness comparison
of the current `libcrypto` (`0ba5490f…`) against a 3.6.4 authority build
(`67371d71…`) measured parity within ~1% on SHA-256, AES-256-GCM, ECDSA-P256 and
RSA-2048 ([`docs/PERFORMANCE-PROVISIONAL-2026-12-10.md`](docs/PERFORMANCE-PROVISIONAL-2026-12-10.md)).
That is a timing-only parity observation; the primitive AWS-LC/BoringSSL
frontier is now measured on one runner class
([`docs/PERFORMANCE-FRONTIER-RUN-497cad836.md`](docs/PERFORMANCE-FRONTIER-RUN-497cad836.md)),
while a rustls TLS-handshake comparison and performance parity remain open
(`CONS-03`, `PERF-SPLIT`, `PARTIAL`). Historical points at
an earlier candidate ([`docs/PERFORMANCE-FRONTIER.md`](docs/PERFORMANCE-FRONTIER.md) §1)
measured P-256 ECDSA sign **34.71×** slower and RSA-2048 private **5.43×**
slower; a later SHA-256 SHA-NI change measured **1.052×** (parity) at that point
(`docs/PERFORMANCE-FRONTIER-TODO.md`, PFP-12). These are historical
measurements, not a fresh full benchmark, not a uniform multiplier, and not a
compatibility result; no symbol is `PARITY_VERIFIED`, and no performance figure
promotes a symbol.

Evidence and method:
[`PARITY_MODEL.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/PARITY_MODEL.md) ·
[`REPRODUCIBILITY.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/REPRODUCIBILITY.md) ·
[`SEAL-CENSUS.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/SEAL-CENSUS.md) ·
[`DECISIONS.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/DECISIONS.md)

## Build and test

Authority-bearing execution — differential courts, forensic probes, benchmarks
and authority builds — runs only in the isolated, resource-capped court
container, never on the host
([`CUSTODIAN_CONTRACT.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/CUSTODIAN_CONTRACT.md) §11).
Unit tests and static derivation may run outside it.

```bash
# build the pinned court image and start it with OOM protection
bash docker/openssl-rs-court.sh build
bash docker/openssl-rs-court.sh up
bash docker/openssl-rs-court.sh verify

# admit and build the pinned authorities, then generate the atlas
bash docker/openssl-rs-court.sh exec bash forensics/tools/build_atlas.sh

# build and test the implementation crate (the local gate; one heavy command at a time)
bash docker/openssl-rs-court.sh exec sh -c 'cd /work && CARGO_BUILD_JOBS=4 cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test --lib -- --test-threads=4'

# long-lived evidence and sensitivity testing use a second, separately pinned
# tooling container (see docs/REPRODUCIBILITY.md §1.2 for why)
bash docker/openssl-rs-frf-court.sh up
bash docker/openssl-rs-frf-court.sh exec bash forensics/frf/run_courts.sh
```

The court applies hard resource caps (`--memory=8g --memory-swap=8g`,
`--pids-limit=2048`, `--cpus=8`, `--restart=no`) so a runaway court OOM-kills
inside the container rather than pressuring the host.

The local gate is exactly:

```
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test --lib -- --test-threads=4
```

The highest recorded full-library run is **2,833 passed / 0 failed / 56
ignored**, in the CT-T8 receipt (`29c2b1fa3` / `4f80950f6`) and the split
milestone (`c9eac5264`, [SPLIT-MILESTONE.md](forensics/rt-split/SPLIT-MILESTONE.md)).
The 0.0.65 release-candidate gate records **2,831 passed / 0 failed / 56
ignored** at `d4adaa4e9` / `3ac87e83e`
([`docs/RELEASE-0.0.65-CANDIDATE.md`](docs/RELEASE-0.0.65-CANDIDATE.md) §Gate).
The ledger's `current_test_floor` is now **2,833** (`docs/TODO-LEDGER.json`),
set by the release-evidence run `48474979752` at `8433fd45d`
(`atlas-refresh/test-baseline.json`); the earlier typed-restoration floor of
**2,823** at `9f661089d` is superseded. The generated block's test row now shows
the same 2,833; its former **2,610** row was the older `4d93c937`
measurement, and the 2,231/52 record at `cc7762e5d` and the campaign's earlier
1,962/42 floor are superseded. The rule is no unexplained
removals and no newly ignored tests, not a frozen literal. 0.0.51 is a
packaging/documentation release, **not a verification event**. The `cargo test`
line above is the library gate only: it is not the differential courts, which
run in the court against the pinned authority.

## Architecture

One Cargo package. One first-party implementation crate. No workspace, no
component crates, and no implementation dependencies: everything the product
does is implemented here. Internal modules may be arbitrarily numerous.

Zero runtime and zero build dependencies. The only dependency in the manifest is
one `cfg(loom)` dev-dependency, `loom 0.7`, enabled only when a test build sets
`--cfg loom`; ordinary builds and ordinary test runs never link it.

The export totals quoted here are historical at v1p, the 0.0.43 rebuild and
the 0.0.51 rebuild, with 0 added and 0 removed between those identities
(`atlas-refresh/build-0.0.51.json`). Counting rule: `nm -D --defined-only
<file> | wc -l`, which **includes** the linker-emitted version-node definition
symbols, gives **5,906** for `libcrypto.so.3` and **608** for `libssl.so.3`.
The owned-export rule, which strips those definitions, gives **5,896** and
**603**. They are **not re-measured at 0.0.65**. The 0.0.65 candidate records a
deliberate divergence of seven declared internal symbols
([`docs/RELEASE-0.0.65-CANDIDATE.md`](docs/RELEASE-0.0.65-CANDIDATE.md)
§Non-claims), and `internal_export_check` counters of 6,538 exported
definitions / 246 non-authority / 7 declared internal; those counters use a
different rule and do not replace the historical `nm` totals.

The single implementation still emits the multiple runtime artifacts the
distribution contract requires, with their own symbol namespaces, SONAMEs and
version nodes preserved. The crate's own type and the link machinery that
produces those artifacts are described in
[`Cargo.toml`](https://github.com/infinityabundance/openssl-rs/blob/main/Cargo.toml)
and [`ABI_POLICY.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/ABI_POLICY.md);
the directory layout of the evidence is documented in
[`REPRODUCIBILITY.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/REPRODUCIBILITY.md).

## Documentation

| document | governs |
|---|---|
| [`CUSTODIAN_CONTRACT.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/CUSTODIAN_CONTRACT.md) | mission, the single-crate rule, what "custodian compatible" means |
| [`PARITY_MODEL.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/PARITY_MODEL.md) | obligation states, evidence planes, promotion rules, residuals |
| [`RELEASE_GATES.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/RELEASE_GATES.md) | stratum order, maturity levels, court taxonomy |
| [`REPRODUCIBILITY.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/REPRODUCIBILITY.md) | receipts, determinism, court venue |
| [`SEAL-CENSUS.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/SEAL-CENSUS.md) | the generated obligations and courts census |
| [`DECISIONS.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/DECISIONS.md) | the engineering decision record |

Additional policies — ABI, provider architecture, ownership and lifetimes,
concurrency, FIPS claims, `unsafe` Rust, security divergences, and non-claims —
are under [`docs/`](https://github.com/infinityabundance/openssl-rs/tree/main/docs).

## Limitations

- **Not FIPS validated.** Behavioural parity with the FIPS provider is not
  validation.
- **No cryptographic-security claim follows from OpenSSL parity.** Passing the
  OpenSSL oracle proves compatibility over the observed surface; it does not
  prove an implementation is cryptographically sound. Conversely, a perfect
  standards implementation can still be OpenSSL-incompatible.
- **Memory safety is measured, not established.** The memory-safety benefit of
  Rust is not asserted here: the crate still carries a large `unsafe` surface,
  measured per module by `forensics/tools/unsafe_footprint.py` and rendered in
  `forensics/STATUS.md` (generated): **63,339 unsafe sites, 11,148
  `extern "C" fn`, 76 modules, over 900 files, 947,054 lines, 89.4% of the
  unsafe sites in the parser/algorithm core rather than a boundary shim**. `docs/UNSAFE.md` cites the generated table and
  the `UNSAFE-FOOTPRINT` growth ceiling; the count is a footprint, not a proof
  that the unsafe code is correct.
- **No universal claims from finite evidence.** Every claim names its authority,
  profile and platform.
- **Unknown is a research result.** `UNKNOWN` is reported, not traded for
  confidence.

See [`NON_CLAIMS.md`](https://github.com/infinityabundance/openssl-rs/blob/main/docs/NON_CLAIMS.md).

## Licence

Apache-2.0 OR MIT. Provenance for any OpenSSL interface material used for
archaeology is recorded in
[`NOTICE`](https://github.com/infinityabundance/openssl-rs/blob/main/NOTICE).
