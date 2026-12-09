# 0.0.60 downstream rebind — identity

Source candidate S: `1e107eaa7d439756debb172ff53e8110041e2e8c` (`release: 0.0.60`).
Evidence HEAD: `088afa080`. Date: 2026-12-05.

## Candidate DSOs (built at S, worktree `.repro-0060` mounted at `/work`)

| artefact | sha256 | expected |
|---|---|---|
| `libcrypto.so.3` | `4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a` | MATCH |
| `libssl.so.3` | `cf7eca43c8c809f9dff64d96ddb4e8235b677e2ef2601a8b7555db415ba25a63` | MATCH |

Present byte-identically at `artifacts/phase2/` and `artifacts/phase2/install/lib/`.

## Install prefixes (consumer RUNPATH targets)

| prefix | now `libcrypto.so.3` | now `libssl.so.3` | previous pair retained as |
|---|---|---|---|
| `/work/court/openssh-release/install/lib` | `4ce7a722…` | `cf7eca43…` | `libcrypto.so.3.0.0.58` = `0d5bdb7e…`, `libssl.so.3.0.0.58` = `b31be2f4…` |
| `/work/court/curl-hybrid/install/lib` | `4ce7a722…` | `cf7eca43…` | idem |

`libcrypto.so.3.0.0.57` / `libssl.so.3.0.0.57` were already present and remain.
(A rename to `*.0.0.59` would mislabel the measured 0.0.58 pair; true identity used.)

`ldd` (main court):
- `/court/openssh-cand/openssh-10.5p1/sshd` → `libcrypto.so.3 => /work/court/openssh-release/install/lib/libcrypto.so.3`
- `/work/court/curl-hybrid/curl/curl-8.22.0/src/curl` → `libssl.so.3` and `libcrypto.so.3` from `/work/court/curl-hybrid/install/lib`

## Consumer binaries (unchanged by the rebind)

| binary | sha256 |
|---|---|
| candidate `ssh` | `e208dbc5e1e3fd7bbf2181fc54ec734d32b1fc07927d56beb8d20ab17224b77e` |
| candidate `sshd` | `e252ca932ee238b593877ae6349b096bed01894bc197000c2c709909c12d3dcd` |
| candidate `ssh-keygen` | `9911fd031491a7aacb81b633bdc241a16c7a6e85f38b3449f87f76cbaf9b4f32` |
| candidate `ssh-agent` | `a06e31144a57585a99735f4a06a6fbe74490f740d71060dfad0dae5a790fd845` |
| candidate `ssh-add` | `ca20f3004ce185f0a5ff8613b08ee8703ae1ffc43d0661991259c9f7a0797fd7` |
| authority `ssh` | `b7bbc656430e50856f43b9d62959f6b714fb38ca010251c95bb42325389de05b` |
| authority `sshd` | `2dc55938ae1e91384af8ee7f637ffb8cfc81390508981a78f9a3440a40a916ac` |
| curl 8.22.0 | `06e787f568b360ccc6cffdb08d8aa7cf6b531980c5a6167ca722a89c4b2519e9` |
| peer `bin/openssl` (4.1.1) | `e999531cdf47ccc3ff0b690626dada1ce7db55aebea304f4e70fa3cdb4c47cb1` |
| peer `libssl.so.4` | `e5f2c573776d3edb5a5315a8aba58b5f6a940da7e7d21089848d5f0627ddecab` |
| peer `libcrypto.so.4` | `0948ce82b3096e9eaa070d02db18a306844c520e96f90d6d269bc9cf1d5c12df` |

## Install method

The `lib*.so.3` files in each prefix were `mv`-renamed to `lib*.so.3.0.0.58`
(retaining the previous pair under its true version) and the S build's
`libcrypto.so.3` / `libssl.so.3` were `cp`-installed and `chmod 755`. No relink.
