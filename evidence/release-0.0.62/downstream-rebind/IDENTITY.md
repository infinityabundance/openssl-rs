# 0.0.62 downstream rebind — identity

Source candidate S: `c0afe56482a368307bec985eefb83b3b9505cc71` (`release: 0.0.62`).
Evidence HEAD: `eb152e0df` (staging; not committed). Date: 2026-12-05.

## Candidate DSOs (built at S, worktree `.repro-0062` mounted at `/work`)

| artefact | sha256 | expected |
|---|---|---|
| `libcrypto.so.3` | `5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf` | MATCH |
| `libssl.so.3` | `ef254428a052db57b865089ec2759ecd9c73dde70722ff1848dd11cfe3667fe7` | MATCH |

Present byte-identically at `artifacts/phase2/` and `artifacts/phase2/install/lib/`.
The new export is present: `00000000001f6770 T openssl_rs_err_raise_with@@OPENSSL_3.0.0`.

## Install prefixes (consumer RUNPATH targets)

| prefix | now `libcrypto.so.3` | now `libssl.so.3` | previous pair retained as |
|---|---|---|---|
| `/work/court/openssh-release/install/lib` | `5d4cd0fd…` | `ef254428…` | `libcrypto.so.3.0.0.60` = `4ce7a722…`, `libssl.so.3.0.0.60` = `cf7eca43…` |
| `/work/court/curl-hybrid/install/lib` | `5d4cd0fd…` | `ef254428…` | idem |

Both prefixes held the **0.0.60** pair (`4ce7a722` / `cf7eca43`, matching
`evidence/release-0.0.60`) before this run; it was retained under its true version
as `*.0.0.60`, alongside the existing `*.0.0.57` / `*.0.0.58`. No relink.

`ldd` (main court):
- `/court/openssh-cand/openssh-10.5p1/sshd` → `libcrypto.so.3 => /work/court/openssh-release/install/lib/libcrypto.so.3`
- `/work/court/curl-hybrid/curl/curl-8.22.0/src/curl` → `libssl.so.3` and `libcrypto.so.3` from `/work/court/curl-hybrid/install/lib`

## Consumer binaries (unchanged by the rebind)

| binary | sha256 |
|---|---|
| candidate `sshd` | `e252ca932ee238b593877ae6349b096bed01894bc197000c2c709909c12d3dcd` |
| candidate `ssh` | `e208dbc5e1e3fd7bbf2181fc54ec734d32b1fc07927d56beb8d20ab17224b77e` |
| candidate `ssh-keygen` | `9911fd031491a7aacb81b633bdc241a16c7a6e85f38b3449f87f76cbaf9b4f32` |
| candidate `ssh-agent` | `a06e31144a57585a99735f4a06a6fbe74490f740d71060dfad0dae5a790fd845` |
| candidate `ssh-add` | `ca20f3004ce185f0a5ff8613b08ee8703ae1ffc43d0661991259c9f7a0797fd7` |
| authority `sshd` | `2dc55938ae1e91384af8ee7f637ffb8cfc81390508981a78f9a3440a40a916ac` |
| curl 8.22.0 | `06e787f568b360ccc6cffdb08d8aa7cf6b531980c5a6167ca722a89c4b2519e9` |

## Build and install method

`git worktree add --detach .repro-0062 <S>`; the untracked authority input
`forensics/authorities/prefix/openssl-3.6.4-production` (26 MB, not part of S) was
copied byte-for-byte from the main checkout. A dedicated court
(`openssl-rs-court-repro`, image `openssl-rs-court:1`, `memory.max=4294967296`)
mounted the worktree at `/work`; the tracked `forensics/tools/build_phase2.sh`
built and ran the ten Phase-2 courts (`all_pass=True`). The resulting pair was
`cp`-installed into both prefixes (`chmod 755`); the prior pair was `mv`-renamed
to `*.0.0.60`. The main checkout's own artifacts were **not** used as the evidence
source.
