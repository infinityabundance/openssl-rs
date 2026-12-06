# Superseded STOP record (preserved, not deleted)

The 2026-12-05 STOP adjudication that preceded `ADJUDICATION.md` is summarised
here so the prior belief is preserved:

- It refused the claim that the six `rsa-noncrt` losses were the same six that
  `rsa-noncrt-blind` lost: `rsa-noncrt` at `4ce7a722` carried 9 `BN_bn2binpad`
  export contexts on `rsa_ossl_private_encrypt <- run_noncrt:535 <- main:651`;
  `rsa-noncrt-blind` lost 6 `memmove` + 1 `bn_mod_mul_montgomery_fixed_top` + 1
  `fixed_mont_mul` carrier and kept its 3 `BN_bn2binpad`. The sets are disjoint.
- It did not rebind a witness, left the gate at exit 3 `UNCLASSIFIED`, and kept
  `CT-GATE-NONCRT-BLIND-MATRIX` BLOCKED.
- Its refusal was correct for the identity it was given. It did not test the
  producer-side width mechanism, which `ADJUDICATION.md` now proves from source
  and disassembly.
