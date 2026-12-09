# 0.0.60 downstream rebind — STOP at identity verification

Date: 2026-12-05. Tree HEAD: `088afa080` (staging). Not committed.

## Step 1 — artefact identity check: FAILED, task stopped here

Expected 0.0.60 pair (per `docs/RELEASE-0.0.60-CANDIDATE.md`):

| artefact | expected SHA-256 | measured on disk |
|---|---|---|
| `artifacts/phase2/libcrypto.so.3` | `4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a` | `cdf26521a07ad1646d0e1dc97ac1448677c22a8241fe34606ebc2cf58f7834e5` |
| `artifacts/phase2/libssl.so.3`    | `cf7eca43c8c809f9dff64d96ddb4e8235b677e2ef2601a8b7555db415ba25a63` | `c1732ac28824dd750545d34b7c0ad7f2e593f315234971ed425c21d24461ea70` |

The task path `artifacts/phase2/lib/…` does not exist; the pair lives at
`artifacts/phase2/…` and is byte-identical to `artifacts/phase2/install/lib/…`.

A hash sweep of all 154 `libcrypto.so.3`/`libssl.so.3` files under the tree
found **0** matches for either expected digest. The documented 0.0.60 pair is
not present in this checkout.

## Cause (diagnostic, not a substituted candidate)

The on-disk pair was rebuilt at 2026-12-05 07:57, after the frozen-candidate
build recorded in `evidence/release-0.0.60/build.log` (07:21, `v0.0.60`). Current
HEAD `088afa080` is two commits past the release source `S = 1e107eaa7`:
`f2f41f28f` (`bn: write the blinding operands at width…`) and `088afa080`
(`ct: rsa-noncrt-blind is a mandatory gate entry`). The ledger row
`CT-GATE-NONCRT-BLIND-MATRIX` names the on-disk `cdf26521` DSO as its subject, so
the measured pair is the post-S CT worktree, not the 0.0.60 distribution pair.
Rebuilding S was not attempted (no authority in the brief to produce a new
candidate; STOP is the required response).

## Not run (steps 2–6)

- 2. No install/rename of 0.0.59→`*.0.0.59`; no relink; no `ldd` confirmation.
- 3. OpenSSH `courts/phase17/downstream/openssh/probe.sh`, curl
  `forensics/downstream/curl-hybrid/hybrid_probe.sh`, curl functional
  `courts/phase17/downstream/curl/live_tls_probe.sh`: **NOT_RUN**.
- 4. No per-case counts, consumer binary digests, raw court logs, or control
  results (no court executed).
- 5. Tracked downstream summary/ledger rebind **NOT_RUN**; no digest moved.
  `python3 forensics/tools/docs_consistency.py` **NOT_RUN** (no ledger change).
- 6. See below.

## What is not established

- No `SAFE_COMPATIBLE` graduation, and no rebind to 0.0.60.
- OpenSSH hybrid-group negotiation is not tested here, and even when tested it
  does not prove OpenSSL-RS's ML-KEM executed.
- regress-unit, keyformat, kexprobe, Wycheproof/ACVP and CT evidence remain at
  their earlier identities.
- The 0.0.60 distribution pair was never located or exercised in this checkout.

## Resume condition

Provide artifacts whose `libcrypto.so.3`/`libssl.so.3` hash to the two 0.0.60
digests above, or authorise a reproducible rebuild from `S = 1e107eaa7` and
re-freeze.

## Memory (this invocation)

`free -g` before hashing: available 27 GiB, swap 3 GiB free. cap =
min(4g, 27−8) = 4g, floor met. No court started, so no oom/oom_kill to report.
