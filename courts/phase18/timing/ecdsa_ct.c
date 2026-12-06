/*
 * FRC-3 ctgrind harness: P-256 ECDSA signing through the shipped DSO.
 *
 * Technique — the project's ctgrind (stock Valgrind plus client requests, per
 * courts/phase18/timing/README.md; the legacy patched fork is not used): build a
 * fixed P-256 key, then mark the 32-byte message digest undefined with
 * VALGRIND_MAKE_MEM_UNDEFINED and call ECDSA_do_sign under memcheck.  Any branch
 * or address that depends on the message — and therefore on the derived nonce k
 * — is reported as "Conditional jump or move depends on uninitialised value(s)".
 *
 * Controls (same as ct_bn.c): cmpcmp (CRYPTO_memcmp; must NOT fire) and
 * cmpnaive (early-exit comparison; MUST fire).  A run where cmpnaive does not
 * fire is not evidence.
 *
 * Modes: ecdsa | cmpcmp | cmpnaive
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

#include <valgrind/memcheck.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

static volatile int g_sink;
static EC_KEY *g_eck;
static unsigned char g_msg[32];

/* Fixed P-256 private key, deterministic: priv_bytes = {1..32}, big-endian,
 * which is a valid scalar (well below the group order n). */
static int setup_key(void)
{
    unsigned char priv_bytes[32];
    BIGNUM *priv = NULL;
    EC_POINT *pub = NULL;
    BN_CTX *ctx = NULL;
    const EC_GROUP *grp;
    int i, ok = 0;

    for (i = 0; i < 32; i++)
        priv_bytes[i] = (unsigned char)(i + 1);

    g_eck = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (g_eck == NULL)
        goto out;
    priv = BN_bin2bn(priv_bytes, sizeof(priv_bytes), NULL);
    if (priv == NULL || !EC_KEY_set_private_key(g_eck, priv))
        goto out;
    grp = EC_KEY_get0_group(g_eck);
    if (grp == NULL)
        goto out;
    pub = EC_POINT_new(grp);
    ctx = BN_CTX_new();
    if (pub == NULL || ctx == NULL)
        goto out;
    if (!EC_POINT_mul(grp, pub, priv, NULL, NULL, ctx))
        goto out;
    if (!EC_KEY_set_public_key(g_eck, pub))
        goto out;
    ok = 1;

out:
    BN_free(priv);
    EC_POINT_free(pub);
    BN_CTX_free(ctx);
    if (!ok) {
        EC_KEY_free(g_eck);
        g_eck = NULL;
    }
    return ok;
}

/* The measurement.  The message digest is the only secret (the key is fixed);
 * tainting it taints the RFC 6979 nonce k and everything derived from it. */
static int do_ecdsa(void)
{
    ECDSA_SIG *s;

    /* Sanity, outside the taint region: sign + verify a defined message. */
    memset(g_msg, 0, sizeof(g_msg));
    s = ECDSA_do_sign(g_msg, (int)sizeof(g_msg), g_eck);
    if (s == NULL)
        return 0;
    if (ECDSA_do_verify(g_msg, (int)sizeof(g_msg), s, g_eck) != 1) {
        ECDSA_SIG_free(s);
        return 0;
    }
    ECDSA_SIG_free(s);

    VALGRIND_MAKE_MEM_UNDEFINED(g_msg, sizeof(g_msg));
    s = ECDSA_do_sign(g_msg, (int)sizeof(g_msg), g_eck);
    VALGRIND_MAKE_MEM_DEFINED(g_msg, sizeof(g_msg));
    if (s == NULL)
        return 0;
    ECDSA_SIG_free(s);
    return 1;
}

/* Negative control: the library's constant-time comparison. */
static int do_cmpcmp(void)
{
    unsigned char *a = NULL, *b = NULL;
    int r;

    if (posix_memalign((void **)&a, 64, 4096) != 0 ||
        posix_memalign((void **)&b, 64, 4096) != 0)
        return 0;
    memset(a, 0x5a, 4096);
    memset(b, 0x5a, 4096);
    b[4095] ^= 0x01;
    VALGRIND_MAKE_MEM_UNDEFINED(a, 4096);
    r = CRYPTO_memcmp(a, b, 4096);
    VALGRIND_MAKE_MEM_DEFINED(a, 4096);
    g_sink = r;
    free(a);
    free(b);
    return 1;
}

/* Positive control: deliberately leaky comparison, early exit on the first
 * mismatching byte.  memcheck must report a conditional jump on the secret. */
static int do_cmpnaive(void)
{
    unsigned char *a = NULL, *b = NULL;
    volatile unsigned char acc = 0;
    int i, r = 0;

    if (posix_memalign((void **)&a, 64, 4096) != 0 ||
        posix_memalign((void **)&b, 64, 4096) != 0)
        return 0;
    memset(a, 0x5a, 4096);
    memset(b, 0x5a, 4096);
    b[4095] ^= 0x01;
    VALGRIND_MAKE_MEM_UNDEFINED(a, 4096);
    for (i = 0; i < 4096; i++) {
        if (a[i] != b[i]) {
            r = 1;
            break;
        }
        acc = (unsigned char)(acc * 3u + b[i]);
    }
    VALGRIND_MAKE_MEM_DEFINED(a, 4096);
    g_sink = r + acc;
    free(a);
    free(b);
    return 1;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    int ok;

    {
        Dl_info di;
        if (dladdr((void *)ECDSA_do_sign, &di) != 0)
            fprintf(stderr, "ecdsa_ct.base=%p ecdsa_do_sign=%p off=%#lx\n",
                    di.dli_fbase, (void *)ECDSA_do_sign,
                    (unsigned long)((char *)ECDSA_do_sign -
                                    (char *)di.dli_fbase));
        if (dladdr((void *)main, &di) != 0)
            fprintf(stderr, "ecdsa_ct.exe_base=%p\n", di.dli_fbase);
    }

    if (strcmp(mode, "ecdsa") == 0) {
        if (!setup_key()) {
            fprintf(stderr, "ecdsa_ct.setup_key failed\n");
            return 2;
        }
        ok = do_ecdsa();
        EC_KEY_free(g_eck);
    } else if (strcmp(mode, "cmpcmp") == 0) {
        ok = do_cmpcmp();
    } else if (strcmp(mode, "cmpnaive") == 0) {
        ok = do_cmpnaive();
    } else {
        fprintf(stderr, "usage: %s ecdsa|cmpcmp|cmpnaive\n", argv[0]);
        return 2;
    }
    fprintf(stderr, "ecdsa_ct.%s.returned=%d\n", mode, ok);
    return ok ? 0 : 1;
}
