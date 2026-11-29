/*
 * FRC-4 deployment-subject selection / callgrind probe.
 *
 * Runs against the retained stripped DSO.  It:
 *   1. reports dladdr() for the ECDSA entry points, and the /proc/self/maps
 *      path for the mapped libcrypto (the runner hashes that path);
 *   2. reports the runtime sign callbacks attached to a fresh P-256 key
 *      (EC_KEY_get_method + EC_KEY_METHOD_get_sign), as resolve_signer.c does;
 *   3. performs one production ECDSA_do_sign for a standard P-256 key inside a
 *      Callgrind instrumentation region, so call counts for the typed P-256
 *      symbols can be read from the callgrind output.
 *
 * The Callgrind client requests are the standard self-cancelling no-op
 * sequences when the program is not run under Callgrind.
 *
 * usage: select [quiet]     (quiet suppresses the informational printout)
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <valgrind/callgrind.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

typedef int (*ec_sign_fn)(int type, const unsigned char *dgst, int dlen,
                          unsigned char *sig, unsigned int *siglen,
                          const BIGNUM *kinv, const BIGNUM *r, EC_KEY *eckey);
typedef int (*ec_sign_setup_fn)(EC_KEY *eckey, BN_CTX *ctx_in,
                                BIGNUM **kinvp, BIGNUM **rp);
typedef ECDSA_SIG *(*ec_sign_sig_fn)(const unsigned char *dgst, int dgst_len,
                                     const BIGNUM *in_kinv, const BIGNUM *in_r,
                                     EC_KEY *eckey);

static void report_ptr(const char *label, void *p)
{
    Dl_info info;
    printf("%s=%p", label, p);
    if (p != NULL && dladdr(p, &info) != 0)
        printf(" dli_sname=%s dli_fname=%s dli_fbase=%p",
               info.dli_sname ? info.dli_sname : "(null)",
               info.dli_fname ? info.dli_fname : "(null)", info.dli_fbase);
    else
        printf(" dladdr=failed");
    putchar('\n');
}

static void report_maps(void)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[4096];

    if (f == NULL)
        return;
    while (fgets(line, sizeof(line), f) != NULL) {
        if (strstr(line, "libcrypto") != NULL)
            printf("maps: %s", line);
    }
    fclose(f);
}

static EC_KEY *make_key(int nid)
{
    unsigned char priv[48];
    EC_KEY *k = NULL;
    BIGNUM *d = NULL;
    EC_POINT *p = NULL;
    BN_CTX *ctx = NULL;
    const EC_GROUP *g;
    unsigned i, len = (nid == NID_secp384r1) ? 48u : 32u;
    int ok = 0;

    for (i = 0; i < len; i++)
        priv[i] = (unsigned char)(i + 1);
    k = EC_KEY_new_by_curve_name(nid);
    if (k == NULL)
        goto out;
    d = BN_bin2bn(priv, (int)len, NULL);
    if (d == NULL || !EC_KEY_set_private_key(k, d))
        goto out;
    g = EC_KEY_get0_group(k);
    p = EC_POINT_new(g);
    ctx = BN_CTX_new();
    if (p == NULL || ctx == NULL)
        goto out;
    if (!EC_POINT_mul(g, p, d, NULL, NULL, ctx))
        goto out;
    if (!EC_KEY_set_public_key(k, p))
        goto out;
    ok = 1;
out:
    BN_free(d);
    EC_POINT_free(p);
    BN_CTX_free(ctx);
    if (!ok) {
        EC_KEY_free(k);
        k = NULL;
    }
    return k;
}

int main(int argc, char **argv)
{
    int quiet = argc > 1 && strcmp(argv[1], "quiet") == 0;
    int nid = (argc > 1 && strcmp(argv[1], "p384") == 0)
                  ? NID_secp384r1
                  : NID_X9_62_prime256v1;
    unsigned char msg[32];
    EC_KEY *k;
    const EC_KEY_METHOD *meth;
    ec_sign_fn sign = NULL;
    ec_sign_setup_fn sign_setup = NULL;
    ec_sign_sig_fn sign_sig = NULL;
    ECDSA_SIG *sig;

    if (!quiet) {
        report_ptr("select.ECDSA_do_sign", (void *)ECDSA_do_sign);
        report_ptr("select.ECDSA_do_sign_ex", (void *)ECDSA_do_sign_ex);
        report_ptr("select.CRYPTO_memcmp", (void *)CRYPTO_memcmp);
        report_maps();
    }

    if (!quiet)
        printf("select.curve=%s\n", nid == NID_secp384r1 ? "P-384" : "P-256");

    k = make_key(nid);
    if (k == NULL) {
        fprintf(stderr, "select: key setup failed\n");
        return 2;
    }
    if (!quiet) {
        meth = EC_KEY_get_method(k);
        printf("select.method=%p\n", (const void *)meth);
        if (meth != NULL) {
            EC_KEY_METHOD_get_sign(meth, &sign, &sign_setup, &sign_sig);
            report_ptr("select.sign", (void *)sign);
            report_ptr("select.sign_setup", (void *)sign_setup);
            report_ptr("select.sign_sig", (void *)sign_sig);
        }
    }

    memset(msg, 0x42, sizeof(msg));

    CALLGRIND_ZERO_STATS;
    CALLGRIND_START_INSTRUMENTATION;
    sig = ECDSA_do_sign(msg, (int)sizeof(msg), k);
    CALLGRIND_STOP_INSTRUMENTATION;
    CALLGRIND_DUMP_STATS;

    if (sig == NULL) {
        fprintf(stderr, "select: sign failed\n");
        EC_KEY_free(k);
        return 2;
    }
    /* Validate outside the instrumented region. */
    if (ECDSA_do_verify(msg, (int)sizeof(msg), sig, k) != 1) {
        fprintf(stderr, "select: verify failed\n");
        ECDSA_SIG_free(sig);
        EC_KEY_free(k);
        return 2;
    }
    ECDSA_SIG_free(sig);
    EC_KEY_free(k);
    fprintf(stderr, "select.sign_ok=1\n");
    return 0;
}
