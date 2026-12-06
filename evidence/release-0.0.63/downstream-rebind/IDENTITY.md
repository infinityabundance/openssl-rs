# 0.0.63 downstream rebind — identity

Date: 2026-12-05. Source candidate `S = f9c48c2988d8f9a1bad5af222e6d17495d02b981`
("release: 0.0.63"). Evidence tree HEAD: `663c9515a` (not committed).

## Candidate DSOs (built at S in worktree `.repro-0063` mounted at `/work`)

| artefact | expected | measured at S | result |
|---|---|---|---|
| `libcrypto.so.3` | `745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219` | `745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219` | MATCH |
| `libssl.so.3` | `f34f6bf20685d5d9e69d8a43da802fe9ed22e51150ca99dc2d50c453ab89137a` | `f34f6bf20685d5d9e69d8a43da802fe9ed22e51150ca99dc2d50c453ab89137a` | MATCH |

Identical at `artifacts/phase2/` and `artifacts/phase2/install/lib/`.

## Declared internal cross-DSO symbols

`libcrypto.so.3` exports all four:

```
00000000003e8de0 T openssl_rs_thread_event_key@@OPENSSL_3.0.0
00000000003e8f20 T openssl_rs_thread_event_register@@OPENSSL_3.0.0
0000000000497520 T openssl_rs_thread_local_get_ex@@OPENSSL_3.0.0
0000000000497530 T openssl_rs_thread_local_set_ex@@OPENSSL_3.0.0
```

`libssl.so.3` does **not** reference them dynamically. `readelf -sW` shows four
`LOCAL FUNC` copies (`t` in `nm`), there is no `DYN` undefined entry, and
`nm -D --undefined-only libssl.so.3 | grep openssl_rs_thread` is empty. The DSO
does carry `DT_NEEDED libcrypto.so.3`, so a dynamic reference would resolve, but
the built artifact contains localized copies instead. This differs from the
batch brief's stated expectation; it is recorded as measured, not relabelled.

## Install prefixes (consumer RUNPATH targets)

| prefix | now `libcrypto.so.3` | now `libssl.so.3` | previous pair retained as |
|---|---|---|---|
| `/work/court/openssh-release/install/lib` | `745f72da…` | `f34f6bf2…` | `libcrypto.so.3.0.0.62` = `5d4cd0fd…`, `libssl.so.3.0.0.62` = `ef254428…` |
| `/work/court/curl-hybrid/install/lib` | `745f72da…` | `f34f6bf2…` | idem |

Both prefixes held the **0.0.62** pair before this run. Its digests were measured
first (`5d4cd0fd…` / `ef254428…`, matching `evidence/release-0.0.62`), so it was
retained under that true version as `*.0.0.62`. The S pair was `cp`-installed
(`chmod 755`) inside the main court; no relink.

## Consumer binaries (unchanged by the rebind)

| binary | sha256 |
|---|---|
| candidate `sshd` | `e252ca932ee238b593877ae6349b096bed01894bc197000c2c709909c12d3dcd` |
| candidate `ssh` | `e208dbc5e1e3fd7bbf2181fc54ec734d32b1fc07927d56beb8d20ab17224b77e` |
| candidate `ssh-keygen` | `9911fd031491a7aacb81b633bdc241a16c7a6e85f38b3449f87f76cbaf9b4f32` |
| candidate `ssh-agent` | `a06e31144a57585a99735f4a06a6fbe74490f740d71060dfad0dae5a790fd845` |
| candidate `ssh-add` | `ca20f3004ce185f0a5ff8613b08ee8703ae1ffc43d0661991259c9f7a0797fd7` |
| curl 8.22.0 | `06e787f568b360ccc6cffdb08d8aa7cf6b531980c5a6167ca722a89c4b2519e9` |

`ldd` resolves the rebound prefixes:
`sshd → /work/court/openssh-release/install/lib/libcrypto.so.3`;
`curl → /work/court/curl-hybrid/install/lib/{libssl,libcrypto}.so.3`.

## Build and install method

`git worktree add --detach .repro-0063 <S>` inside the repo; the untracked
authority input `forensics/authorities/prefix/openssl-3.6.4-production` (26 MB,
not part of S) was copied byte-for-byte from the main checkout. A dedicated court
(`openssl-rs-court-repro0063`, image `openssl-rs-court:1`, `memory.max=4294967296`)
mounted the worktree at `/work`; the tracked `forensics/tools/build_phase2.sh`
built it and all ten Phase-2 courts reported `all_pass=True`. The main checkout's
own `artifacts/phase2` was **not** the evidence source: the install `cp` read
from `/work/.repro-0063/artifacts/phase2/install/lib/`, and the worktree build
ran at 22:19–22:20 (`build-S.log`). The main checkout also currently holds the
same S pair (mtime 22:08:59, produced by the 0.0.63 release build before this
session), so digest equality alone cannot distinguish the two; provenance is
established by the source path and the timestamps.
