# PFP-101 — the 67 shared load failures

Measured at `123417ee` with the install tree built at `4d93c937` (`libcrypto 6188dbdc`).
**67 candidate load failures; 58 carry a reason byte-identical to the authority's.**
That identity is the finding: the failure does not distinguish the two libraries, so it measures the harness or the venue.

## Categories

| category | count |
|---|---|
| rebuilt tree holds no program | 35 |
| L7 harness compile failure | 28 |
| program did not start | 4 |

## Root causes

**L7 harness compile failure (28).** The generated workload harness includes headers that the court image does not install. Missing headers observed:

- `apr.h` (2)
- `version.h` (2)
- `getdns/getdns.h` (2)
- `rabbitmq-c/export.h` (2)
- `evhtp/config.h` (1)
- `jose/jose.h` (1)
- `jansson.h` (1)
- `libssh/libssh_version.h` (1)
- `tins/config.h` (1)
- `lws_config.h` (1)
- `zipconf.h` (1)

The harness is the *measurement instrument*, not the subject: a missing `-dev` package in the image makes a family unmeasurable for both subjects. This is an infrastructure requirement (court image), not a library defect.

**Rebuilt tree holds no program (33).** The runner resolves a program path inside the pristine build tree and finds nothing. `workload` is null and `steps` is empty for these rows, so the failure is recorded at the load stage although the program was never produced — the build outcome and the load outcome are conflated. This is a harness classification defect: a build that produced no program should be a build outcome, not a load failure.

**Program did not start (4)** and **other (2)** remain unattributed.

## What is not claimed

No family is claimed repaired. Nothing here is evidence about OpenSSL-RS: the failures are identical across subjects.

## Required fix (not applied)

1. Court image: install the `-dev` packages for the 28 harness-compile families (the header list above names the immediate ones). `docker/` is infrastructure scope and was not edited.
2. Harness: classify 'the build produced no program' as a build outcome, so 33 rows stop masquerading as load failures.
3. Re-measure with `--output` and compare; only then may a corpus count be called stable on this venue.
