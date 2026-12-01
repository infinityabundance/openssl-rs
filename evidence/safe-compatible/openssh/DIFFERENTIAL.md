# OpenSSH 10.5p1 — authority-linked differential and cross-implementation crypto witnesses

**Scope:** compatibility + cryptographic-correctness evidence for the OpenSSH
consumer at the frozen candidate. This unit does **not** produce safety evidence
and does **not** move OpenSSH to `SAFE_COMPATIBLE`: no mechanism is
`SAFETY_DISCHARGED`, and FRC-5/FRC-6 are unchanged (AGENTS.md §7, §8).

Machine-readable twin: [`DIFFERENTIAL.json`](DIFFERENTIAL.json).

| axis | this unit |
|---|---|
| compatibility (differential court) | **RUN** — same probe on candidate-linked and authority-linked OpenSSH |
| cryptographic correctness (cross-implementation) | **PARTIAL** — ECDSA/ECDH/DH agreement measured; Wycheproof/ACVP vectors and constant-time instruments **NOT_RUN** |
| safety (ownership/aliasing/FFI) | **NOT_RUN** — not attempted here; see `GAP-openssh.md` rows 9–11 |

> **Later batch (2026-12-01):** the gaps named below as not run were partly
> closed by a separate unit — the regress-unit suite (`REGRESS-UNITTESTS.md`,
> row #5) and Wycheproof ECDSA/ECDH vectors (`WYCHEPROOF.md`, row #13b, which
> remains PARTIAL because ACVP and finite-field-DH vectors were not obtained).
> This receipt's own verdict is unchanged.

## 1. Arms

Both arms are the **same** released OpenSSH 10.5p1 tarball
(`d44d28a8…18db11`, pinned by `courts/phase17/downstream/openssh/build.sh`), linked
against two different libcryptos by the same `build.sh` flags. Only
`--with-ssl-dir` (and the explicit `-Wl,-rpath`) differs.

| | candidate arm | authority arm |
|---|---|---|
| libcrypto sha256 | `2ec587d7bfe3…d38a933bb` | `611e511db4273c4b…18ec0efd2` |
| libcrypto build-id | `9ec9249d7f40ba2a7e6491cc8489e16964759aa0` | `5b4871ce9d78edeafc96f143d7d6697d943ad804` |
| install prefix | `/work/artifacts/install-2ec587d7-adc238f3` | `/work/forensics/authorities/prefix/openssl-3.6.4-production` |
| work dir | `/court/openssh` (pre-existing) | `/court/openssh-authority` (built here) |
| `ssh` sha256 | `ab8a6b4112371a1d7a02141b696c74280ab81ef5e2eb0ac6d22d93e8c71cb7c1` | `a90d0d7c02b8dd760f35a6e1cad5120be0af1d3e5d999b6be6edb728ec6b9a5b` |
| `sshd` sha256 | `15de9603be734af78e842e41753bc5e0890bc26592d9ea8f2f043d2868f97ad6` | `3a8a42fe866508742c6b76216a08e8918a75bd6dd55e00f76aba2c1f8b7d05e3` |
| `ssh-keygen` sha256 | `401cbccf1454b4bb65895e3132fbc3644400ddf8baf18d1d72e2c344936a85d1` | `83cdd443c9e6cccab4bcdcfd6605969483c2197549b3bf74c48c5fc5fa120edf` |
| run-time libcrypto | `<candidate>/lib/libcrypto.so.3` | `<authority>/lib/libcrypto.so.3` |
| libssl linked | no | no |

Full per-binary hashes, `ldd` resolution, script hashes, toolchain and kernel:
[`differential/arms-identity.txt`](differential/arms-identity.txt).

**Authority build:** wall **19 s**, sampled cgroup peak **1,061,879,808 B
(1.06 GB)** under the 4 GiB cap, `oom_kill 0`.
Command:

```sh
CANDIDATE=/work/forensics/authorities/prefix/openssl-3.6.4-production \
WORK=/court/openssh-authority \
taskset -c 0-3 sh /work/courts/phase17/downstream/openssh/build.sh
```

`taskset -c 0-3` makes `nproc` report 4 inside the build, so `make -j$(nproc)`
is `-j4` (the court's parallelism discipline), without editing `build.sh`.
The candidate arm was **not** rebuilt or modified.

Memory gate (AGENTS.md §6.1/§24): `available` 13 GiB →
`cap = min(4 GiB, 13 − 8) = 4 GiB`, floor met, host reserve 9 GiB. The court
container's `memory.max` is 4,294,967,296 B and `RLIMIT_DATA` 4,194,304 KiB.

## 2. Court differential

The reference driver is `courts/phase17/downstream/openssh/probe.sh`
(`sha256 791f8920…fd44`), run unchanged against each arm:

```sh
# authority arm
CANDIDATE=/work/forensics/authorities/prefix/openssl-3.6.4-production \
WORK=/court/openssh-authority SRC=/court/openssh-authority/openssh-10.5p1 \
INSTALL=/court/openssh-authority/install PORT=2223 \
sh /work/courts/phase17/downstream/openssh/probe.sh

# candidate arm (same run, fresh keys)
CANDIDATE=/work/artifacts/install-2ec587d7-adc238f3 \
WORK=/court/openssh SRC=/court/openssh/openssh-10.5p1 \
INSTALL=/court/openssh/install PORT=2222 \
sh /work/courts/phase17/downstream/openssh/probe.sh
```

| field | candidate | authority | delta |
|---|---|---|---|
| summary | **31 pass, 0 fail** | **31 pass, 0 fail** | none |
| `ssh -V` | `OpenSSH_10.5p1, OpenSSL 3.6.4 25 Aug 2026` | same | none |
| negotiated kex/hostkey/cipher/MAC (17 forced cases + default) | see transcript | identical strings | none |
| advertised counts (kex/key/cipher/mac/sig) | 16 / 16 / 10 / 16 / 11 | same | none |
| `sshd -t` | PASS | PASS | none |
| 16 concurrent logins | 16/16 | 16/16 | none |
| sshd error/crash scan | none | none | none |
| `ldd` libcrypto path | candidate prefix | authority prefix | **environmental — the experiment's independent variable** |

Normalized diff (ASLR addresses, PIDs, ports, run-ephemeral key fingerprints and
container hostname masked): **one hunk, two lines** — the `ldd` library path.
See [`differential/probe-normalized.diff`](differential/probe-normalized.diff).

Raw diff: 38 changed lines, all volatile. The six key fingerprints change
because each run generates fresh keys; comparing key material across runs is not
a meaningful field. The algorithmic fields above are identical.

Transcripts: [`differential/probe-candidate.txt`](differential/probe-candidate.txt),
[`differential/probe-authority.txt`](differential/probe-authority.txt).

**Stale-label note (not a divergence).** Two matrix cases are labelled
`EXPECT FAIL: key parse defect` in `probe.sh`; both PASS on **both** arms at this
identity. The label is obsolete text, not an arm difference.

## 3. Cross-implementation crypto witnesses

Source: [`differential/kexprobe.c`](differential/kexprobe.c) (EVP-only probe,
built once per arm) and [`differential/cross-verify.sh`](differential/cross-verify.sh).
Full transcript with PASS/FAIL per cell:
[`differential/cross-verify.txt`](differential/cross-verify.txt) —
**28 pass, 0 fail**.

Run:

```sh
sh /work/evidence/safe-compatible/openssh/differential/cross-verify.sh
```

The probe builds `kexprobe-cand` / `kexprobe-auth` with the respective
`-I<prefix>/include -L<prefix>/lib -Wl,-rpath,<prefix>/lib -lcrypto`; `ldd`
confirms each resolves its own arm's `libcrypto.so.3`.

### 3.1 ECDSA signature cross-verification (`ssh-keygen -Y sign` / `-Y verify`)

Each arm generates its own key; a signature made by one arm is verified by the
other, both directions.

| curve | cand-sign → auth-verify | auth-sign → cand-verify | negative control (verify under an unrelated key) | SPKI DER of generated pubkeys under both encoders |
|---|---|---|---|---|
| P-256 | **PASS** | **PASS** | correctly **rejected** | identical, 91 bytes |
| P-384 | **PASS** | **PASS** | correctly **rejected** | identical, 120 bytes |
| P-521 | **PASS** | **PASS** | correctly **rejected** | identical, 158 bytes |

"SPKI DER of generated pubkeys under both encoders" means: take the **same**
OpenSSH public key file produced by one arm, convert it with **each** arm's
`ssh-keygen -e -m PKCS8`, and compare the DER. Agreement shows both arms encode
the same key identically; it is not a claim that two independently generated
random keys are equal.

### 3.2 Public-key encoding from fixed private values (byte-identical SPKI DER)

`kexprobe pub <group> <priv>` derives the public value with the linked library
(EC point multiplication / DH modular exponentiation) and writes SPKI DER.

| group | pub(A) sha256 | pub(B) sha256 | byte-identical across arms |
|---|---|---|---|
| P-256 | `4d660b7a3d1c33ad…2163cd46` | `e95f5e7a6b0c95bb…8edbf2757a` | **yes** |
| P-384 | `85050252679b381b…aad0cfe68` | `3a6c8fa224f461bc…91bfa5468e` | **yes** |
| P-521 | `f5537b1af3a7eccd…9f2198a1` | `ff80ee97eb04192d…e8315821` | **yes** |
| DH group14 (`modp_2048`) | `26405c9b9d053171…70affd38` | `f9fba73e6f1485d4…f97ccc9e86bf` | **yes** |

DER files: [`differential/spki/`](differential/spki/).

### 3.3 Shared-secret matrix (all arm combinations)

For each group, the same fixed private value is derived against the peer public
key produced by **each** arm; all 8 combinations of (private-key arm) ×
(peer-public-key arm) are compared.

| group | shared secret | length | 8/8 identical |
|---|---|---|---|
| ECDH P-256 | `85b6906f681cd861…e500c704` | 32 B | **yes** |
| ECDH P-384 | `d9472e060d3d24e6…980ab817` | 48 B | **yes** |
| ECDH P-521 (extra) | `01f6e9a25fef5f7e…002ba8aff8` | 66 B | **yes** |
| DH group14 (`modp_2048`) | `bf1c9d02c70a80bf…cce55281ea027` | 256 B | **yes** |

Negative control: a different peer key under the same private value yields a
different secret (PASS), so the equality comparison is sensitive.

The DH exponent is the same on both arms and the public exponentiation is
executed by each arm's `BN_mod_exp`; the ECDH scalar multiplication is executed
by each arm's `EC_POINT_mul`/provider exchange.

## 4. Divergences and defects

- **Divergences recorded:** none. No behavioural difference was observed
  between the arms in either the court or the crypto witnesses.
- **Defects found:** none. Nothing was changed in `src/`.
- **Environmental observations (not findings):**
  1. The authority prefix's `bin/openssl` CLI has no rpath and fails against the
     system libssl/libcrypto unless `LD_LIBRARY_PATH` names the prefix. The
     witnesses use the arm-linked `ssh-keygen` and arm-linked `kexprobe`, so
     this does not affect any result.
  2. Probe keys and fingerprints are regenerated each run; they are masked as
     volatile in the normalized diff.

## 5. What this establishes, and what it does not

**Establishes (compatibility + cross-implementation correctness):**

- the same OpenSSH release, built from the pinned tarball against the authority
  and against the candidate, completes the same 31-case functional court with
  identical negotiated algorithms and counts;
- ECDSA P-256/384/521 signatures interoperate in both directions across the two
  implementations;
- the two implementations produce byte-identical SPKI public-key encodings from
  the same fixed private values, and identical ECDH (P-256/384/521) and
  DH-group14 shared secrets in every arm combination.

**Does not establish:**

- `SAFE_COMPATIBLE`, or any `SAFETY_DISCHARGED` mechanism (FRC-5 is still
  0/99; FRC-6 candidate-bound reachability is still `NOT_RUN`);
- correctness against Wycheproof/ACVP vectors (not run);
- constant-time behaviour of ECDSA/ECDH/DH (not run; source inspection is not a
  constant-time result, §8/§11);
- the OpenSSH regress-unit suite (still `NOT_RUN`);
- anything about the FRC-1/2/4 kernel obligations.

Per AGENTS.md §8, these are separate axes: a green differential is not a safety
result, and agreement between two implementations is not a standards-vector
result.
