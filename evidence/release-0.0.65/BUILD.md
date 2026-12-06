# 0.0.65 — build identity and same-environment reproducibility

Source identity `S`: commit `b36977a6990a7115d0ca6382b23b2ab64104fbfe`
(branch `staging`). The crate version is `0.0.65`.

Verdict on this receipt's own scope: **same-environment determinism only**.
Two canonical builds by the same operator, on the same host, in the same court
image, from the same commit, produced byte-identical artifacts. That is not
independent third-party reproduction and it is not functional verification.

## Command

```
OPENSSL_RS_COURT_DATA=16777216 bash docker/openssl-rs-court.sh exec \
  env OPENSSL_RS_SUBAGENT=1 CARGO_BUILD_JOBS=4 \
  bash forensics/tools/frc_canonical_build.sh 0.0.65 <OUT_DIR> <TARGET_DIR>
```

Both `OUT_DIR` and `TARGET_DIR` must live inside the repository (`/work`); an
earlier attempt with a target directory outside the repo failed in the
build-input identity step with

```
ValueError: '/court/build65-target/...' is not in the subpath of '/work'
```

after cargo had already finished. Both directories must also be fresh: the
recipe refuses an `OUT_DIR` that already holds a build.

Build 1: `/work/court/build65` + `/work/court/build65-target`
Build 2: `/work/court/build65b` + `/work/court/build65b-target`
Both exited 0.

## Artifact digests (identical across both builds)

| artifact | sha256 |
|---|---|
| `libcrypto.so.3` | `012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250` |
| `libssl.so.3` | `4b0ce8f762ce1eab91e1456da1504811f716410649ffae550f6596db1d3d66af` |
| `libcrypto.so.3.debug` | `799eb08277f9d5ee9a68ebb22113dd9d518418bf91aa8f453ff8e99d31d2ffa6` |
| `libcrypto.so.3.stripped` | `89cd140f9c46b205bed455154a8aa5503a35b835d431c5dfa20a18e2a5ac5ef3` |
| `libcrypto.so.3.unstripped` | `012ffd77cffa0de232307e6a53e37721a39e3dcefbe232dc5a309746ff32c250` (same as `libcrypto.so.3`) |
| `libssl.so.3.debug` | `5e0d48002e07b65e23f44822259239a2883fb14c31886008af542f00845bf9fa` |
| `libssl.so.3.stripped` | `dbe897390d4a9c40ad5a155ea96b6bef16063d215fb345ef4e960dd9488ea7e9` |
| `libssl.so.3.unstripped` | `4b0ce8f762ce1eab91e1456da1504811f716410649ffae550f6596db1d3d66af` (same as `libssl.so.3`) |

**REPRODUCIBLE 8/8**, 0 differing artifacts. All eight digests above are shown
in full. They were read directly from both `court/build65/candidate/` and
`court/build65b/candidate/` on 2026-12-06, and each pair matched byte-for-byte;
the earlier version of this table truncated four of them to a prefix and
deferred the full value to the court logs.

## Limits, stated rather than implied

- The install prefix `/work/court/build65/candidate` contains the shared
  libraries and their debug/stripped/unstripped variants plus split reports.
  It does **not** contain `libcrypto.a`, `libssl.a`, `libopenssl_rs.a`,
  `legacy.so` or `bin/openssl`; the canonical target does not emit them. A
  digest quoted elsewhere for `libopenssl_rs.a` comes from a different build
  context and must not be compared with these installs.
- Neither build was functionally exercised by the dispatch that ran it: no
  tests, no probes, no downstream consumer. Reproducibility of bytes is not
  reproducibility of behaviour.
- The `libcrypto.so.3` / `libssl.so.3` digests differ from the published 0.0.64
  artifacts, so no evidence bound to 0.0.64 may be carried forward to this
  candidate without re-running it at these digests. In particular the runtime
  witnesses in `forensics/rt-split/` and the constant-time matrix are
  `NOT_RUN` at `012ffd77…`.
- The constant-time release gate, the downstream consumer courts and any
  release publication are **NOT_RUN** here. They are separate gates and this
  receipt does not stand in for any of them.
