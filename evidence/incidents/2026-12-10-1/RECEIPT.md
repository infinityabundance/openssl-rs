# Memory incident — 2026-12-10-1

Classification: AGENTS.md §24.1 — an OOM kill (journal `oom-kill`) of a process
during a heavy command. The enforced 4 GiB cap did its job; the host was not at
risk.

Source identity: repository `/home/user/DEV/openssl-rs`, branch `staging`,
HEAD `baf0302dc93c6f65903dad0c4a9dfb3febfe7b06` (`source_head` of the
re-frozen inventory). The analysed candidate pair is libcrypto
`0ba5490f8e1a2d7b070714efd614b21fb7682a67f6e3a792091a3f37c2d7f3a9` / libssl
`2db69850673ce0e36324db04ab3a323024147f28b654a68fab17ea892e51ff43`, bound by
the re-frozen 13.7 MB inventory `/var/tmp/v1-candidate-freeze.json`
(`v1_census.py`, `cargo clippy --lib --tests --message-format=json -- -W
unsafe_code`; scratch, not committed).

## §24.6 fields

| field | value |
|---|---|
| **command** | `python3 forensics/tools/consumer_closure.py --family openssh --artifact <ssh, sha256 4cabb495f57d5dfc2447465d87860ab14af9918ae6b490421a6030ba523c8a8d> --install artifacts/phase2/install --inventory /var/tmp/v1-candidate-freeze.json` |
| **`available` before** | 38 GiB |
| **cap** | 4 GiB (`systemd-run … MemoryMax=4G`) |
| **observed peak** | 4 GiB — cgroup peak at the cap (36m32s CPU before the kill) |
| **OOM evidence** | journal `oom-kill`; the cgroup peak reached the 4 GiB cap |
| **what was lost** | the closure verdict and its receipt: no `--output` receipt was written, so no closure evidence exists for this pair at this attempt. No repository data and no host state were lost — contained in the scope cgroup. |
| **reduced unit that replaced it** | the OpenSSH 9.9p1 build (ssh `4cabb495…`) and the re-frozen inventory (`0ba5490f`/`2db69850`, `source_head baf0302dc`) were retained; the closure run was deferred, not retried (§24.2) |
| **modules subsequently run** | none — the closure is not a unittest module; no reduction-by-module applied |

Host reserve: `available` 38 GiB against a 4 GiB cap left ~34 GiB for the
editor and everything else. No host pressure was observed.

## Why 4 GiB was not enough (measured, not guessed)

The closure analysis peaks at **7,496,060,928 B (~6.98 GiB)** cgroup, recorded in
`evidence/build-window-2026-12-02/openssh-closure-consumer-4g-failure.txt`, where
the same 4 GiB court attempt failed and a dedicated **8 GiB** run completed with
that peak, no OOM. The 4 GiB cap is therefore known-insufficient for the
`openssh` family closure and this attempt is below the measured requirement.

The earlier 4 GiB attempt in that build-window record aborted through
`MemoryError` (an `RLIMIT_DATA` refusal, `oom=0`, `oom_kill=0`), i.e. a fifth,
independent failure mechanism from the cgroup OOM seen here (§6.1). Both are
recorded separately; neither is an OOM of the host.

## Cap established for the re-run (not this session)

Per §24.2 the command is **not** retried at the same size, and not immediately.
A later session must run `consumer_closure.py --family openssh` at a **measured
8 GiB cap** — above the recorded 6.98 GiB peak — with the scratch inventory bound
to libcrypto `0ba5490f` / libssl `2db69850`, deriving the cap from the then-live
`free -g` under §6.1/§24.4 and recording observed peak RSS, cgroup `memory.peak`,
the cgroup cap and host reserve as four distinct quantities.

## Standing state at this incident

- Inventory re-frozen and bound to the on-disk pair; scratch copy not committed.
- OpenSSH 9.9p1 built against `artifacts/phase2/install` from the SHA-verified
  tarball (`b343fbcd…c02`); `ssh -V` = `OpenSSH_9.9p1, OpenSSL 3.6.4`; `ldd`
  resolves libcrypto to the local install. Scratch tree `/var/tmp/openssh-closure`,
  not committed.
- Closure: `NOT_RUN` for this pair at this attempt (no receipt). Any future
  pass is `PARTIAL`-free only when the receipt exists and names this pair.
