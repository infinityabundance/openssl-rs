# 0.0.65 — downstream functional evidence

Candidate: source `b36977a69`, version `0.0.65`.

- `libcrypto.so.3` `012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250`
- `libssl.so.3` `4b0ce8f762ce1eab91e1456da1504811f716410649ffae550f6596db1d3d66af`

Libraries verified to resolve from the candidate prefix by `ldd` on the consumer
binaries before each probe, so these are measurements of the intended artifacts
rather than of whatever happened to be on the loader path.

## Results

| consumer | binding | probe | result |
|---|---|---|---|
| curl | `RUNPATH` `/work/court/curl-hybrid/install/lib`; pair replaced in place, no relink needed | `hybrid_probe.sh` | **PASS**, exit 0, `SUMMARY failures=0`; X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 and the negative/refusal control all PASS |
| OpenSSH | rebuilt against `/work/court/build65/install`; `ssh -V` = `OpenSSH_10.5p1, OpenSSL 3.6.4 25 Aug 2026`; links `libcrypto.so.3` from the candidate prefix | `probe.sh` | **PASS (31/31, 16/16)**, exit 0, `31 pass, 0 fail`, `concurrent_logins=16/16` |

Both figures are identical to the 0.0.64 measurements: no regression observed
from the change set separating 0.0.64 from this candidate.

## What this establishes, and what it does not

Establishes: these two consumer configurations build, link and run against this
specific pair, including the hybrid post-quantum groups and the refusal control,
and OpenSSH's full functional probe plus concurrent login.

Does not establish:

- any `SAFE_COMPATIBLE` graduation — this is L4 build/link plus L7 functional
  evidence for two named consumers, not the dependency-closure discharge that
  graduation requires;
- anything about consumers not named here;
- that the split artifact pair exists: the canonical target emits shared
  libraries only, and libssl still carries its own emitted copies of the routed
  functions until the binary split removes them;
- anything about the published crate bytes for 0.0.65, which had not been
  produced when this was written.

## Environment note

The canonical build target emits no `libopenssl_rs.a`, `legacy.so` or
`bin/openssl`, so the OpenSSH prefix was assembled from the hashed pair plus
headers from `/work/artifacts/phase2/install/include`; `configure` matched
headers to library at 3.6.4 and no legacy provider was required.

---

## Correction (2026-12-09): the candidate build now exists at `235afc629`

**Superseded 2026-12-09 — the `b36977a69` candidate and its `012ffd77…` /
`4b0ce8f7…` digests stated above were true when written and are preserved as the
record of what was believed.**

The release-evidence GitHub Actions run `48419701472` built the canonical split
pair at the published source commit `235afc629` — `libcrypto.so.3`
`147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4` (17,358,200 B)
and `libssl.so.3` `3dbc6e457d6ec10fde8e097f871583522a89543e91d864ef27191d1b2b74211a`
(6,999,760 B) — and measured `cargo test --lib -- --test-threads=4` = 2,833
passed / 0 failed / 56 ignored / 2,889 total there. `atlas-refresh/build-0.0.65.json`
now binds to `235afc629` with this pair.

The curl and OpenSSH L4/L7 results above were measured against the `b36977a69`
pair and have not been re-run against the `235afc629` split pair; they do not
transfer to the newly measured build.
