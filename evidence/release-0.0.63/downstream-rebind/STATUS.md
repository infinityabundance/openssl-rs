# 0.0.63 downstream rebind — status

- Source `S = f9c48c2988d8f9a1bad5af222e6d17495d02b981`; `libcrypto 745f72da…`
  and `libssl f34f6bf2…` **MATCH**.
- Installed into `court/openssh-release/install/lib` and
  `court/curl-hybrid/install/lib`; the prior pair was measured as 0.0.62
  (`5d4cd0fd…` / `ef254428…`) and retained as `*.0.0.62`. No relink.
- OpenSSH: **31/31, 16/16**, default kex `mlkem768x25519-sha256`.
- curl hybrid: **0/3 groups** (exit 60, verify 68, handshakes reached the group);
  refusal control **PASS** (exit 35, 0 bytes).
- curl live TLS: **exit 60 / verify 68, 0/16**; unrelated-CA control **PASS**
  (exit 60 / verify 20).
- Functional result: **FAIL at 0.0.63** on the curl/libssl verification path;
  same certs verify OK with the candidate CLI and passed at 0.0.62.
- Loader: **clean** (`ldd -r` no undefined symbols). The four internal symbols
  are exported by libcrypto; libssl carries LOCAL copies and has no dynamic
  undefined references to them (recorded as measured).
- Evidence: `IDENTITY.md`, `RESULTS.md`, `digests.txt`, `build-S.log`,
  `openssh-cand.log`, `curl-hybrid.log`, `curl-live-tls.log`,
  `loader-check.log`.
- Ledger `DS-SAFECOMPAT-OPENSSH` / `DS-SAFECOMPAT-CURL`: digests and counts
  rebound to 0.0.63; both remain `OPEN`; no `SAFE_COMPATIBLE` advancement.
- Worktree `.repro-0063` and the repro court are removed after the run. The main
  checkout's `artifacts/phase2` was not the evidence source: the install read from
  `/work/.repro-0063/...` and the worktree build ran at 22:19–22:20, whereas the
  main artifacts carry mtime 22:08:59 from the earlier 0.0.63 release build (same
  S digests, so provenance rests on source path and timestamps).
