# DS-SAFECOMPAT-OPENSSH — 0.0.58 rebinding result

Date: 2026-12-04. Source HEAD `26d454b2716cf00d469e1bfb367fc0b0f75ebe7f`.
Bound candidate: `artifacts/phase2` libcrypto `0d5bdb7e…` / libssl `b31be2f4…`.
Authority: pinned OpenSSL `3.6.4`, libcrypto `611e511d…` (unchanged).

Harness reused verbatim: `courts/phase17/downstream/openssh/probe.sh`
(`sha256 791f8920…`) — same cases, same counts, same authority side. The
0.0.57 library pair was retained as `*.0.0.57` in the prefix, matching the
curl-hybrid convention; the 0.0.58 pair was placed under the same SONAMEs and
both arms were rebuilt so their rpath resolves it. Raw transcripts:
`probe-candidate-0.0.58.txt` (`c641cc59…`) and
`probe-authority-611e511d.txt` (`d253c807…`).

## Measured result

| arm | pass | fail | concurrent logins | default-negotiated kex |
|---|---|---|---|---|
| candidate (0.0.58) | 31 | 0 | 16/16 | `mlkem768x25519-sha256` |
| authority (`611e511d`) | 31 | 0 | 16/16 | `mlkem768x25519-sha256` |

Advertised algorithm counts on both arms: kex 16, key 16, cipher 10, mac 16,
sig 11. The two arms' PASS/FAIL verdicts are identical; the only differing
line is the volatile `sshd started (pid …)` value (see `verdict-diff.txt`).
The candidate links libcrypto only (no libssl), resolving it from
`/work/court/openssh-release/install/lib`.

## Scope — what this does not establish

- **Negotiating `mlkem768x25519-sha256` does not, by itself, prove that
  OpenSSL-RS's ML-KEM implementation executed.** The probe records the
  negotiated group and a successful login; it does not instrument which
  implementation produced the key share, and no symbol-level witness was
  taken in this run.
- The full OpenSSH regression suite, the key-format (`ssh-keygen`) native
  `openssh-key-v1` tests, the cross-implementation kex probe
  (`kexprobe`/`cross-verify.sh`) and Wycheproof/ACVP vectors were **not
  re-run**; they remain bound to their earlier identities (not to 0.0.58).
- No safety or constant-time evidence is added: ownership, aliasing, FFI,
  Miri/ASan/TSan and timing instruments are `NOT_RUN` here.
- **No `SAFE_COMPATIBLE` graduation is advanced**; `DS-SAFECOMPAT-OPENSSH`
  stays `OPEN` and §7 remains unmet at its earlier evidence state.
