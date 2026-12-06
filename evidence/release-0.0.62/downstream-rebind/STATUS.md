# 0.0.62 downstream rebind — RESULT

Date: 2026-12-05. Source candidate `S = c0afe56482a368307bec985eefb83b3b9505cc71`
("release: 0.0.62"). Evidence tree HEAD: `eb152e0df` (staging; not committed).

## 1. Build at S — MATCH

A worktree `.repro-0062` at S was created inside the repo; the untracked authority
input `forensics/authorities/prefix/openssl-3.6.4-production` (26 MB, not part of S)
was copied byte-for-byte from the main checkout. A dedicated court
(`openssl-rs-court-repro`, image `openssl-rs-court:1`, `memory.max=4294967296`)
mounted the worktree at `/work`; the tracked `forensics/tools/build_phase2.sh`
built it and ran the ten Phase-2 courts (`all_pass=True`).

| artefact | expected | measured at S | result |
|---|---|---|---|
| `libcrypto.so.3` | `5d4cd0fd…644caf` | `5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf` | MATCH |
| `libssl.so.3` | `ef254428…67fe7` | `ef254428a052db57b865089ec2759ecd9c73dde70722ff1848dd11cfe3667fe7` | MATCH |

Identical at `artifacts/phase2/` and `artifacts/phase2/install/lib/`; the new
export is present (`openssl_rs_err_raise_with@@OPENSSL_3.0.0`).

**Recorded incident (not silently resolved).** The first build invocation omitted
`OPENSSL_RS_COURT_NAME`, so it ran in the *main* court against the main checkout
(HEAD `eb152e0df`), producing `2999f76a`/`6ae6799c` and overwriting the main
checkout's working `artifacts/phase2` (whose DSOs had been `5d4cd0`/`ef2544`
before the run, although the committed HEAD copies are the 0.0.54-era
`836b3675`/`11ec3121`). The build was then re-run correctly in the repro court
(worktree at S) and the main checkout's `artifacts/phase2` and
`forensics/atlas/implemented-surface.json` were restored from that verified S
build; their DSO digests are again `5d4cd0`/`ef2544`. The evidence source is the
worktree build, not the main checkout.

## 2. Consumer rebind

Prefixes `court/openssh-release/install/lib` and `court/curl-hybrid/install/lib`.
Both held the **0.0.60** pair (`4ce7a722` / `cf7eca43`); it was retained under its
true version as `*.0.0.60` (alongside existing `*.0.0.57`/`*.0.0.58`) and the S
pair installed (`cp` + `chmod 755`). No relink; consumer digests unchanged (see
`IDENTITY.md`).

## 3. Courts (all PASS)

- `courts/phase17/downstream/openssh/probe.sh` — candidate **31 pass / 0 fail**,
  **16/16 concurrent**; authority arm **31 pass / 0 fail**, 16/16. Default kex
  `mlkem768x25519-sha256`; advertised kex 16.
- `forensics/downstream/curl-hybrid/hybrid_probe.sh` — **3/3 groups PASS**
  (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) + refusal control PASS
  (exit 35, 0 bytes, `no suitable key share`).
- `courts/phase17/downstream/curl/live_tls_probe.sh` — HTTP 200, verify 0;
  unrelated-CA control rejected (exit 60, verify 20); **16/16 concurrent 200s**.

## 4. Loader check

`ldd -r` on the installed `libssl.so.3`, `libcrypto.so.3` and on every consumer
binary (`sshd`, `ssh`, `ssh-keygen`, `ssh-agent`, `ssh-add`, curl) reports **no
undefined symbol errors**. `libcrypto.so.3` defines
`openssl_rs_err_raise_with@@OPENSSL_3.0.0`; `libssl` localizes its copy and imports
nothing new. See `loader-check.log`.

## 5. Evidence

`IDENTITY.md`, `RESULTS.md`, `build-S.log`, `openssh-cand.log`,
`openssh-auth.log`, `curl-hybrid.log`, `curl-live-tls.log`, `loader-check.log`.

## 6. Ledger

`docs/TODO-LEDGER.{md,json}` rows `DS-SAFECOMPAT-OPENSSH` and `DS-SAFECOMPAT-CURL`
now name the 0.0.62 digests and counts (text kept equivalent in both).

## Memory

Before the build: `free -g` available 24–25 GiB. Cap =
`min(4g, available-12g) = 4g` (floor met). Repro court `memory.max=4294967296`,
`memory.peak=2389151744` B (2.22 GiB), `oom=0 oom_kill=0`; main court
`oom=0 oom_kill=0`. One heavy command at a time; `CARGO_BUILD_JOBS=4`.

## What this does NOT establish

- **No `SAFE_COMPATIBLE` graduation**; both ledger rows remain `OPEN`. This is a
  wire/functional/loader rebind, not a safety result (§7 closure unchanged).
- Hybrid-group negotiation (and OpenSSH `mlkem768x25519`) does **not** prove that
  OpenSSL-RS's ML-KEM implementation executed; the peer side and the `libssl`
  embedded crate copy are not instrumented here.
- `regress-unit`, key-format, `kexprobe`, Wycheproof/ACVP and the CT/timing
  evidence remain at their earlier candidate identities; they were not re-run at
  the 0.0.62 pair.
- The live-TLS arm reused the verified unmodified curl `06e787f5…` (via
  `CURL`/`WORK` overrides) rather than rebuilding curl at 0.0.62.
