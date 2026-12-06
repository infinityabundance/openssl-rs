# Authority-side ctgrind harness repair (`CT-AUTHORITY-TAINT-HARNESS`)

The authority half of `courts/phase18/timing/ct_rsa.c` used to taint through
`struct bn_mirror { char pad[8]; BN_ULONG *d; int top; }`, which is this crate's
BIGNUM layout. On the pinned authority binary `top_of(dd)` read `0`, so
`mark_secret` marked no limbs and every authority run reported
`0 errors from 0 contexts` whatever the authority did. Those results were void.

## Identity

| item | value |
|---|---|
| authority binary | `forensics/authorities/prefix/openssl-3.6.4-production/lib/libcrypto.so.3`, sha256 `611e511db4273c4b6b522031fd171efce71b80661bb8310c2a21dfd18ec0efd2` |
| candidate DSO (crate, for the comparison) | `artifacts/phase2/install/lib/libcrypto.so.3`, sha256 `a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d` |
| fixture | `courts/phase18/timing/fixtures/rsa2048.der`, sha256 `e21dc60477d01d7524cbeb840f15f6d03abf043adebff811d0ad2a9d8fa4e4f1` |
| instrument | valgrind 3.19.0 memcheck, `--tool=memcheck --error-exitcode=99 --leak-check=no --error-limit=no --num-callers=8` |
| court | `openssl-rs-court-58-tools`, cgroup cap `4294967296` B (4 GiB); host `available` 26 GiB → cap `min(4, 18) = 4g` |

## The repair

1. **Runtime layout detection.** `detect_bn_layout()` allocates a probe BIGNUM
   with a distinctive two-limb value (`0xA5A5…<<64 | 0x5A5A…`), probes only the
   two header offsets that can hold the limb pointer (0 for the authority, one
   word in for the crate), verifies the candidate pointer is mapped
   (`mincore`) and dereferences to the expected limbs, then reads `top` from the
   adjacent word and `dmax` from the following one. The result is cached and
   printed once:

   - authority: `ctrsa.bn_layout=d_off=0 top_off=8 dmax_off=12 top=2 dmax=3 probe_bits=128`
   - crate: `ctrsa.bn_layout=d_off=8 top_off=16 dmax_off=20 top=2 dmax=0 probe_bits=128`

   There is no compile-time layout switch for a caller to get wrong.

2. **Hard failure.** `ct_fail()` prints `ctrsa.FATAL: …` and `abort()`s when:
   - detection cannot find a limb pointer with an adjacent matching `top`;
   - `top` reads `<= 0` for a BIGNUM whose `BN_num_bits()` is non-zero
     (`top_of`, used by both marking and the operand print);
   - a limb pointer is NULL for a non-zero BIGNUM; or
   - taint was requested but no limb was marked (`g_marked_limbs == 0`).

   Exercised as a negative control: a test-only copy with the probe expectation
   changed to `0` prints
   `ctrsa.FATAL: layout detection failed: probe_bits=128, no limb pointer with an adjacent top=2 at offset 0 or 8; refusing to run a harness that would mark nothing`
   and exits `134` (SIGABRT). A second test-only copy that shifts the cached
   `top` slot onto a zero header word prints
   `ctrsa.FATAL: BIGNUM …: BN_num_bits=2046 but detected top=0 … refusing to taint nothing`
   and also exits `134`, exercising the non-zero-value/`top=0` branch.

3. **Positive control.** New modes `cmpnaive` (deliberately leaky early-exit
   compare) and `cmpcmp` (full-length `CRYPTO_memcmp`, must stay silent). The
   authority run fires the positive control:

   | mode | ERROR SUMMARY |
   |---|---|
   | `cmpnaive` | **4096 errors from 1 contexts** |
   | `cmpcmp` | 0 errors from 0 contexts |

   Logs: `forensics/ct-rsa-blinding/raw/auth.cmpnaive.log`,
   `auth.cmpcmp.log`.

## Before / after authority counts

| mode | old harness (void) | repaired harness | top frames (repaired) |
|---|---:|---:|---|
| `noncrt` | 0 / 0 contexts | **2 contexts** | `bn_correct_top` (called by `BN_mod_exp_mont_consttime`), `bn2binpad` |
| `noncrt_blind` | 0 / 0 contexts | **3 contexts** | `bn_correct_top`, `bn2binpad` ×2 |

Raw logs: `raw/auth.noncrt.repaired.log`, `raw/auth.noncrt_blind.repaired.log`
(the old void runs remain at `raw/auth.noncrt.log`, `raw/auth.noncrt_blind.log`).
Both modes returned `1` and produced `ctrsa.out=e6333307e55a0325`, the same value
as the crate. The same repaired driver against the crate still reports **9**
(`noncrt`) and **11** (`noncrt_blind`), i.e. the repair did not change the crate
result (`raw/noncrt.repaired.log`, `raw/noncrt_blind.repaired.log`).

## What the authority run changes in `RANKING.md`

The repaired binary **contradicts two specifics** of the earlier source-only
reading (now corrected in `forensics/ct-residue-ranking/RANKING.md` A.4/A.5):

- The authority non-CRT path does **not** run the variable-time
  `BN_mod_exp_mont` sliding window. `rsa_ossl_private_encrypt` sets
  `BN_FLG_CONSTTIME` on `d` (`rsa_ossl.c:404`), so `BN_mod_exp_mont` dispatches
  to `BN_mod_exp_mont_consttime` (`bn_exp.c:332–335`). No context appears at the
  `bn_exp.c:414`/`:434` exponent-bit branches.
- The authority run shows **no** context in `BN_BLINDING_invert_ex` or
  `bn_mul_mont_fixed_top`. The harness taints limb contents, not the `top`
  length metadata those functions branch on, so the earlier "same tops in the
  same functions" claim is not observable and is not established by the binary.

The authority is still variable-time on the secret-derived **result top**, at
`bn_correct_top` (inside the consttime exponentiation) and at `bn2binpad`. That
supports the broad "authority leaks the result top" reading, but the crate's 8
blind-only frames are not shown to have same-function authority counterparts.
The verdict was narrowed accordingly.

## Reproduction

Inside `openssl-rs-court-58-tools` (`sh docker/openssl-rs-court.sh exec …`):

```
cc -D_GNU_SOURCE -O1 -g -Wno-deprecated-declarations \
   -I/work/forensics/authorities/prefix/openssl-3.6.4-production/include \
   /work/courts/phase18/timing/ct_rsa.c \
   -L/work/forensics/authorities/prefix/openssl-3.6.4-production/lib \
   -Wl,-rpath,/work/forensics/authorities/prefix/openssl-3.6.4-production/lib \
   -l:libcrypto.so.3 -ldl -o /work/forensics/ct-rsa-blinding/raw/ct_rsa_auth

LD_LIBRARY_PATH=/work/forensics/authorities/prefix/openssl-3.6.4-production/lib \
valgrind --tool=memcheck --error-exitcode=99 --leak-check=no --error-limit=no \
   --num-callers=8 --log-file=raw/auth.<mode>.repaired.log \
   raw/ct_rsa_auth <mode> /work/courts/phase18/timing/fixtures/rsa2048.der
```

Modes used here: `noncrt`, `noncrt_blind`, `cmpnaive`, `cmpcmp`. The crate build
is the same command with `artifacts/phase2/install/{include,lib}`.

## Not established

A memcheck context count is not statistical timing evidence (dudect `NOT_RUN`).
The authority run does not observe `top`-metadata branches (the taint model
deliberately marks only limb contents), so absence of a context at
`BN_BLINDING_invert_ex`/`bn_mul_mont_fixed_top` is not a constant-time claim.
`ct_release_gate.py` and every gate witness were **not** modified.
