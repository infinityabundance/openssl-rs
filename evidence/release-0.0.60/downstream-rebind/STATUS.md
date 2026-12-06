# 0.0.60 downstream rebind — RESULT

Date: 2026-12-05. Source candidate `S = 1e107eaa7d439756debb172ff53e8110041e2e8c`
("release: 0.0.60"). Evidence tree HEAD: `088afa080` (staging; not committed).

The earlier STOP receipt is preserved verbatim as `STATUS-STOP.md` (history: the
on-disk pair then was HEAD's, not S's).

## 1. Build at S — MATCH

A worktree `.repro-0060` at S was created inside the repo and mounted at `/work`
in a dedicated court (`openssl-rs-court-repro`, image `openssl-rs-court:1`,
`memory.max=4294967296`) and built with the tracked `forensics/tools/build_phase2.sh`.
The untracked authority input `forensics/authorities/prefix/openssl-3.6.4-production`
(26 MB, not part of S) was copied byte-for-byte from the main checkout because the
fresh worktree does not carry it.

| artefact | expected | measured at S | result |
|---|---|---|---|
| `libcrypto.so.3` | `4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a` | `4ce7a722…8f44a` | MATCH |
| `libssl.so.3` | `cf7eca43c8c809f9dff64d96ddb4e8235b677e2ef2601a8b7555db415ba25a63` | `cf7eca43…a63` | MATCH |

Identical at `artifacts/phase2/` and `artifacts/phase2/install/lib/`. The main
checkout's `artifacts/phase2` (HEAD) was **not** used; the DSOs contain no embedded
`/work` paths, and the build is path-independent (both consumer prefixes hash the
same), so the worktree mount reproduces the frozen pair.

## 2. Consumer rebind

Prefixes: `court/openssh-release/install/lib` and `court/curl-hybrid/install/lib`.

**Discrepancy from the brief (recorded, not silently resolved):** the pair present
in both prefixes before this run was **0.0.58** (`0d5bdb7e…` / `b31be2f4…`, matching
`evidence/release-0.0.58`), not 0.0.59. Per the established convention (retain the
*previous* pair under its true version) it was retained as `*.0.0.58`, alongside the
existing `*.0.0.57`. The new pair `4ce7a722…` / `cf7eca43…` is now installed.
`ldd` resolves `sshd → court/openssh-release/install/lib/libcrypto.so.3` and
`curl → court/curl-hybrid/install/lib/{libssl,libcrypto}.so.3`. Consumer binaries
were not relinked; their digests are unchanged (see `IDENTITY.md`).

## 3. Courts (all PASS)

- `courts/phase17/downstream/openssh/probe.sh` — candidate **31 pass / 0 fail**,
  **16/16 concurrent**; authority arm **31 pass / 0 fail**, 16/16. Default kex
  `mlkem768x25519-sha256`.
- `forensics/downstream/curl-hybrid/hybrid_probe.sh` — **3/3 groups PASS**
  (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) + refusal control PASS
  (exit 35, 0 bytes, `no suitable key share`).
- `courts/phase17/downstream/curl/live_tls_probe.sh` — **16/16 concurrent 200s**;
  unrelated-CA control rejected (exit 60, verify 20); functional fetch HTTP 200,
  verify 0, `live_tls_probe.sh: OK`.

## 4. Evidence in this directory

`IDENTITY.md` (digests, consumer digests, install method), `RESULTS.md` (per-case
counts and controls), raw logs `openssh-cand.log`, `openssh-auth.log`,
`curl-hybrid.log`, `curl-live-tls.log`, and the preserved `STATUS-STOP.md`.

## 5. Ledger

`docs/TODO-LEDGER.{md,json}` rows `DS-SAFECOMPAT-OPENSSH` and `DS-SAFECOMPAT-CURL`
now name the 0.0.60 digests and counts (text kept equivalent in both).

## 6. What this does NOT establish

- **No `SAFE_COMPATIBLE` graduation**; both ledger rows remain `OPEN`. This is a
  wire/functional rebind, not a safety result (§7 closure unchanged).
- Hybrid-group negotiation (and OpenSSH `mlkem768x25519`) does **not** prove that
  OpenSSL-RS's ML-KEM implementation executed: the peer/authority side and the
  `libssl` embedded copy are not instrumented here.
- `regress-unit`, key-format, `kexprobe`, Wycheproof/ACVP and the CT/timing
  evidence remain at their earlier candidate identities; they were not re-run at
  the 0.0.60 pair.
- The live-TLS arm reused the verified unmodified curl `06e787f5…` (via
  `CURL`/`WORK` overrides) rather than rebuilding curl at 0.0.60.

## Memory (this invocation)

`free -g` before the build: available 26–27 GiB, swap 3 GiB free. Cap =
`min(4g, available-12g) = 4g` (floor met). Repro court `memory.max=4294967296`,
`memory.peak=2336583680` B (2.18 GiB), `oom=0 oom_kill=0`; main court
`oom=0 oom_kill=0`. One heavy command at a time; `CARGO_BUILD_JOBS=4`.
