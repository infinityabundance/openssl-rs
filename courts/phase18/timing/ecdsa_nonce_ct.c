/*
 * FRC-3: sign once with the nonce tainted by nonce_taint_shim.so.
 *
 * Everything except the nonce is defined: the key is fixed, the digest is a
 * plain constant.  Any memcheck report on this run is therefore about the nonce
 * and the values derived from it (k^-1, r*d, s), which are the ECDSA secrets.
 *
 * The signature is verified outside any taint region before the result is
 * reported, so a failing signer cannot be mistaken for a clean measurement.
 *
 * Modes: sign | cmpcmp | cmpnaive   (the controls mirror ecdsa_ct.c)
 */
#define _GNU_SOURCE
#include <stdio.h>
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
    if (!ok && g_eck != NULL) {
        EC_KEY_free(g_eck);
        g_eck = NULL;
    }
    return ok;
}

static int sign_and_verify(void)
{
    ECDSA_SIG *s;

    memset(g_msg, 0x42, sizeof(g_msg));
    s = ECDSA_do_sign(g_msg, (int)sizeof(g_msg), g_eck);
    if (s == NULL)
        return 0;
    /* Verification is outside any taint region: the shim untaints by process
     * exit, so this checks the bytes the signer actually produced. */
    if (ECDSA_do_verify(g_msg, (int)sizeof(g_msg), s, g_eck) != 1) {
        ECDSA_SIG_free(s);
        return 0;
    }
    ECDSA_SIG_free(s);
    return 1;
}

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
            fprintf(stderr, "ecdsa_nonce_ct.base=%p offset=%#lx\n", di.dli_fbase,
                    (unsigned long)((char *)ECDSA_do_sign - (char *)di.dli_fbase));
    }

    if (strcmp(mode, "sign") == 0) {
        if (!setup_key()) {
            fprintf(stderr, "ecdsa_nonce_ct.setup_key failed\n");
            return 2;
        }
        ok = sign_and_verify();
        EC_KEY_free(g_eck);
    } else if (strcmp(mode, "cmpcmp") == 0) {
        ok = do_cmpcmp();
    } else if (strcmp(mode, "cmpnaive") == 0) {
        ok = do_cmpnaive();
    } else {
        fprintf(stderr, "usage: %s sign|cmpcmp|cmpnaive\n", argv[0]);
        return 2;
    }
    fprintf(stderr, "ecdsa_nonce_ct.%s.returned=%d\n", mode, ok);
    return ok ? 0 : 1;
}
