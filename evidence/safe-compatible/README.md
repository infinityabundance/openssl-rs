# SAFE_COMPATIBLE gap statement — OpenSSH 10.5p1 and curl 8.22.0

Candidate-bound, adjudicable gap statements for two consumers, produced by a
single verification subagent at `staging` `c04ecb8c8`. **Nothing here graduates
a consumer.** Both are `SAFE_COMPATIBLE: NOT MET`; this directory records the
witnesses, the mechanism deduplication, the intersection with the open FRC
obligations, and the single smallest next action for each unmet criterion.

## Frozen identities (verified, not assumed)

| item | value | witness |
|---|---|---|
| libcrypto | `2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb`, build-id `9ec9249d7f40ba2a7e6491cc8489e16964759aa0` | `sha256sum` + `readelf -n` on `artifacts/install-2ec587d7-adc238f3/lib/libcrypto.so.3` |
| libssl | `adc238f399dae2c191f40f87c1fb6e88b564166ca2220a0c4233cacf873028ac`, build-id `9d99245edb5d200b3e9224b4dc03a04e677bc673` | same |
| install prefix | `artifacts/install-2ec587d7-adc238f3/` | `INSTALL-IDENTITY.json`; both libs hash to the frozen pair |
| authority | `forensics/authorities/prefix/openssl-3.6.4-production/` (`openssl-rt-3.6.4-r2`) | used by the curl probe as `s_server` |

The pair is the one frozen in `docs/HANDOFF-MERGE-BLOCKERS.md` ("Evidence
subject promoted to `2ec587d7`; libssl `adc238f3` frozen as a pair") and in
`evidence/frc4/CANDIDATE-2ec587d7.md` (one canonical build from source
`d6b0c395`, one static archive). An earlier adjudication
(`evidence/frc4/PROMOTION-ADJUDICATION-2ec587d7.md` §3) said "there is no libssl
candidate digest at this source"; that statement predates the libssl build and
the pair freeze, and is superseded by `evidence/frc4/REPRODUCTION-2ec587d7-libssl.json`
and `evidence/frc4/l7-2ec587d7/NEWPREFIX-RERUN.json`.

## Consumers

| consumer | version | source tarball sha256 | executed binary sha256 |
|---|---|---|---|
| OpenSSH | 10.5p1 | `d44d28a839ea9daf969cc69150fde59910b2b39361dad81a3bd6cbd19218db11` | `ssh` `ab8a6b41…`, `sshd` `15de9603…`, `ssh-keygen` `401cbccf…`, `ssh-agent` `406c4b68…`, `ssh-add` `2827a9e3…` |
| curl | 8.22.0 | `d54dd598bf05927a726deb38df31c6a255ba83ff1de57c5d1464dac3ed8f44a1` | `curl` `946e17ac…` |

## Per-consumer files

- `openssh/linked-identity.txt` — executed binaries, RUNPATH, BIND_NOW, resolved lib paths/hashes/build-ids, `ssh -V`.
- `openssh/imported-crypto-symbols.txt` — per-binary and union imported crypto symbols.
- `openssh/static-reachability.md` — mechanism → source `file:line`.
- `openssh/dynamic-reachability.md` — `LD_PRELOAD` call witness with caller-module attribution (the binaries are `BIND_NOW`, so `LD_DEBUG` is load-time and is not used).
- `openssh/call-witness/` — attributed `SCALL` counts and small raw traces.
- `openssh/run-witness.txt` — probe transcript (31 pass, 0 fail).
- `curl/linked-identity.txt`, `curl/imported-crypto-symbols.txt`, `curl/static-reachability.md`, `curl/dynamic-reachability.md`, `curl/call-witness/`, `curl/run-witness.txt`.
- `GAP-openssh.md`, `GAP-curl.md`, `GAP-SUMMARY.md`.

## Method notes (honesty)

- The four columns **imported / linked / statically reachable / dynamically
  executed** are kept separate throughout. Absence of an import is never used to
  claim absence of a mechanism.
- `LD_DEBUG=bindings` is a *load-time* witness for the OpenSSH executables
  (`BIND_NOW`, full RELRO). It is therefore **not** used as OpenSSH execution
  evidence; only for curl (`BIND_NOW: no`, lazy binding).
- The OpenSSH execution witness is an `LD_PRELOAD` logging shim
  (`tools/sc_trace.c`) that forwards to the real symbols and logs the caller
  module via `dladdr`. This distinguishes a consumer-direct call from a
  libcrypto-internal call; both are interposed, so the attribute is required.
- The static-copy finding for curl is a previously recorded divergence
  (`evidence/frc4/l7-2ec587d7/RECEIPT.json`, "the recorded whole-archive
  divergence"), re-confirmed here on the frozen `adc238f3`.
