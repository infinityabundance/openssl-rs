# OpenSSH 10.5p1 — static reachability (consumer source)

Consumer: unmodified portable OpenSSH 10.5p1, tarball sha256
`d44d28a8…`. Executed binaries and their hashes are in `linked-identity.txt`.
The citations below are from the extracted tree
`/court/openssh/openssh-10.5p1` (identical bytes to the tarball). They justify
*which imported entry point the consumer's own code calls*; they do not by
themselves establish execution (see `dynamic-reachability.md`).

## Entry points and their consumer call sites

| mechanism | imported entry point(s) | consumer source | reachability |
|---|---|---|---|
| ECDSA (P-256/384/521) sign | `EVP_DigestSignInit`, `EVP_DigestSign` | `sshkey.c:491` `sshkey_pkey_digest_sign`, call at `:515/516`; `ssh-ecdsa.c:339` | **statically reachable** |
| ECDSA / Ed25519 verify | `EVP_DigestVerifyInit`, `EVP_DigestVerify` | `ed25519-openssl.c:222`; ECDSA verify path in `ssh-ecdsa.c` | **statically reachable** |
| Ed25519 sign | `EVP_DigestSignInit`, `EVP_DigestSign` | `ed25519-openssl.c:152` | **statically reachable** |
| RSA sign (PKCS#1 v1.5 / PSS) | `EVP_DigestSign*` | `sshkey.c:515`, `ssh-rsa.c` | **statically reachable** |
| ECDSA signature (de)serialisation | `d2i_ECDSA_SIG`, `i2d_ECDSA_SIG` | `ssh-ecdsa-sk.c:367,377` (`i2d`), `sk-usbhid.c:1041` (`d2i`) | **statically reachable** (FIDO/SK ECDSA path); dynamically exercised on the ordinary ECDSA sign path too — see `dynamic-reachability.md` |
| ECDH (NIST P-256/384/521) | `ECDH_compute_key` | `kexecdh.c:173` | **statically reachable** |
| finite-field DH | `DH_compute_key` | `kexdh.c:97` | **statically reachable** |
| symmetric ciphers (AES-GCM/CTR, ChaCha20-Poly1305, 3DES) | `EVP_CipherInit`, `EVP_Cipher`, `EVP_CIPHER_CTX_*`, `EVP_aes_*`, `EVP_chacha20` | `cipher.c:293,311,381,387` | **statically reachable** |
| hashes | `EVP_Digest*`, `EVP_MD_CTX_*`, `EVP_sha*` | `sshkey.c`, `hmac.c`, `kex*.c` | **statically reachable** |
| randomness | `RAND_bytes`, `RAND_status` | `entropy.c:126` (`RAND_bytes`), `openbsd-compat/bsd-getentropy.c:45,54` | **statically reachable** |
| BIGNUM / BN_CTX | `BN_CTX_new`, `BN_CTX_free` (imported); `BN_*` | DH/EC/RSA key and kex paths | **statically reachable** (consumer allocates/frees the `BN_CTX`); the pool `BN_CTX_start/get/end` operations occur inside libcrypto |

## What is *not* on this consumer's path

- **Caller-supplied-inverse ECDSA.** OpenSSH imports **none** of
  `ECDSA_do_sign`, `ECDSA_do_sign_ex`, `ECDSA_sign`, `ECDSA_sign_ex`,
  `ECDSA_sign_setup`. Its ECDSA signing goes through `EVP_DigestSign`, whose
  provider path draws the nonce itself (`kinv = NULL`). The caller-supplied
  `kinv` arm of the nonce-inverse residual is therefore **not reachable from
  consumer code** (see `imported-crypto-symbols.txt`; the union contains
  `ECDSA_SIG_*` only).
- **libssl.** No OpenSSH binary imports any `libssl.so.3` symbol (`imported-crypto-symbols.txt`;
  verified as an empty intersection against the libssl export set).
- **PKCS#11 ECDSA.** `ssh-pkcs11-client.c` installs its own `EC_KEY_METHOD`
  `sign_sig` forwarding callback, so that path performs signing in
  `ssh-pkcs11-helper`, not in the candidate's `sign_sig_impl`. This is a bypass
  of the candidate signing kernels, not a path onto them.

## Imported but not statically located here

`RAND_bytes` is imported and called from `entropy.c:126`, but the traced
sign/keygen operations used `RAND_status` only (see `dynamic-reachability.md`);
`RAND_bytes` is executed on paths not traced in this batch (e.g. seed
collection). This is recorded rather than asserted.
