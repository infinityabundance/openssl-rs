# Superseding the subject line of `88d4a765` (evidence integrity, not history)

```yaml
status:      SUPERSEDES the commit subject's implication; the original record is preserved unedited
subject:     commit 88d4a765c35dfdd69d36a51a36eefcb3e9c0d325
date:        2026-11-29
scope:       wording and scope of the claim, not the measurements or their counts
```

This document corrects what the **subject line** of `88d4a765` says a measurement
established. It does not rewrite the commit, the receipt, the queue row or the
deployment-DSO report, and it changes none of their numbers.

## 1. The original claim, verbatim

Commit `88d4a765c35dfdd69d36a51a36eefcb3e9c0d325` (author date
`Sun Nov 29 04:39:15 2026 -0500`) has the subject:

> **FRC-3: ctgrind and dudect both detect a leak on the shipped ECDSA sign path**

The subject is the line that gets quoted. Read alone it says the shipped sign
path leaks a secret. The commit body is narrower, and it is the body that is
correct:

> Verdict: LEAK_DETECTED by both instruments.  The scope is the message digest,
> which is public in the standard model; the nonce and private key were not
> tainted, and cache sets, branch-predictor state, speculation and the machine
> code remain unmeasured.

## 2. What the measurement actually established

Subject: the shipped DSO `libcrypto.so.3` with sha256
`6188dbdcdcb6d6883a258d53347a9615ca37954d15e808f00cdc5a11269dad52`, through
the P-256 `ECDSA_do_sign` path, with a **fixed key** and a **32-byte message
digest tainted** (nothing else).

It established a real, reproducible dependence of the sign path on the
**public message digest**:

* ctgrind (stock memcheck plus `VALGRIND_MAKE_MEM_UNDEFINED`): **114
  conditional jumps and 4 uninitialised uses** on the sign path, in `BN_nnmod`,
  `BN_mod_mul_montgomery`, `BN_to_montgomery`, `BN_ucmp`, `divide_fallible` and
  `is_at_infinity`;
* dudect (vendored `dc269651`): **max |t| = 23.03**, state `LEAKAGE_FOUND`
  (60,000 measurements);
* controls discriminated: `cmpcmp` reported 0 and max |t| 2.90; `cmpnaive`
  reported 4096 errors and max |t| 214,062.

So the shipped sign path is **not constant-time with respect to a public
input**. That is a genuine result, and it contradicts the relational property
FRC-3 exists to establish. It is a public-data timing/control-flow channel.

## 3. What it did not establish

* **No private-key dependence.** `d` was not tainted.
* **No nonce dependence.** `k` was not tainted. (On the supplied-digest arm the
  nonce is derived from `SHA-512(counter || zero-padded d || digest || fresh
  randomness)`; only the digest half of that input was marked.)
* **No exploitability.** No attack was attempted, and none is shown or
  claimed. A detectable public-data timing difference is not a key-recovery
  result.
* **No cache-set, branch-predictor, speculation or machine-code analysis.**

The word "leak" in the subject, without "of the public digest", is therefore
not supported for secrets.

## 4. What later established secret dependence

These are separate subjects and separate populations; they are **not** a
before/after of the shipped DSO and must not be read as one.

### 4.1 T12 populations on the debug test binary

Subject: `target/debug/deps/openssl_rs-15836397857dcb1e`, sha256
`96ed8327c491e2df2bf683361db64337ce380aa2719e5caa16f208ab5dbc1899`, a
**debug test binary** (not the shipped DSO), under valgrind 3.19.0 with taint
applied inside Rust test code. Complete counts with `--error-limit=no`:

| population | conditional jumps | uninitialised uses | contexts |
|---|---:|---:|---:|
| complete sign, private-scalar limbs tainted (`nonce` and `s` inherit) | 123 | 8 | 131 |
| same, `CTGRIND_CONTROL=1` | 124 | 8 | 132 |
| `_ex`, caller-supplied `kinv` plus the private scalar | 42 | 0 | 42 |

The control adds exactly one context, so the negative control fires. This is
evidence that the **source** contains secret-dependent control flow; the
binary is a debug test build.

### 4.2 Deployment-DSO populations on `606b63c3`

Subject: the stripped deployment DSO
`606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348`
(12,435,696 B, GNU build-id
`a01fb20392f806b7bfbf99931d03db9b919bb428`), release `debug=2`, no test
seams, taint applied only through the public C ABI:

| population | result |
|---|---|
| complete sign, tainted `d` | **7 contexts / 6 sites** per sign (signing interior) |
| supplied `kinv` | **2 contexts** (`kinv` only) / **3 contexts** (`kinv` + `d`) |
| tainted public digest | 15 contexts |

The same DSO also carries a reproducible **scalar-length timing effect** with
a caller-supplied fixed nonce: KEYCLASS measured 4-limb vs 2-limb `d` at
**20/20** runs in one direction, Stouffer Z **+31.4**, median **+1.265 TSC**,
localised by callgrind to `import_scalar`/`adopts_scalar` (the
`stage_limbs` loop bound). Commit `196889d8` rebuilds the ingress so that the
work no longer depends on the limb count: after the fix, `limb2` is **0
fires, 8/12, Z −1.39, median −0.057 TSC**, `len` is **0 fires, Z −0.13**, and
the same-key control is **0 fires, Z +0.31**; the calibration canaries still
discriminate. That is the later secret-dependence result, and it is bound to
candidate `8e48150a` in `evidence/frc4/CANDIDATE-8e48150a.json`.

## 5. The corrected one-sentence characterisation to quote

> On the shipped DSO `6188dbdc…`, ctgrind and dudect detected a timing and
> control-flow dependence on the **public message digest** (114 conditional
> jumps; dudect max |t| 23.03), which is not a private-key or nonce leak;
> private-scalar and nonce dependence was established later, separately, on a
> debug test binary (T12: 123 conditional jumps for a tainted key, 42 for a
> tainted `kinv`) and on the deployment DSO `606b63c3…` (7 contexts for a
> tainted `d`, 2–3 for a tainted `kinv`, plus a reproducible scalar-length
> timing effect), with no exploitability shown.

## 6. The original record is preserved unedited

`88d4a765` is **not** amended, rebased or force-pushed. Its message, the
measurements in `evidence/frc3/RECEIPT.md` §9, the FRC-3 row in
`docs/FRC-TODO.md`, and the shipped-DSO note in `evidence/frc3/dso/REPORT.md`
all keep their original numbers. This document supersedes only the subject's
unqualified implication; it does not replace the measurement.

## 7. Where this supersession is linked

* `evidence/frc3/RECEIPT.md` — immediately after the §9.7 verdict.
* `docs/FRC-TODO.md` — in the FRC-3 queue row, beside the "real instruments"
  entry.
* `evidence/frc3/dso/REPORT.md` — beside the sentence that cites the
  message-taint run on `6188dbdc…`.
