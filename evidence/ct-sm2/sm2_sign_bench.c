/* SM2 sign timing: the provider SM2/SM3 DigestSign path, public API only.
 *
 *   cc -O2 -I artifacts/phase2/install/include sm2_sign_bench.c \
 *      -L <distribution> -Wl,-rpath,<distribution> -l:libcrypto.so.3 -o sm2_sign_bench
 *   LD_LIBRARY_PATH=<target> ./sm2_sign_bench 2000
 *
 * Prints one line per run: SM2_SIGN iters=<n> us_per_sign=<x>. Both the authority
 * and the candidate implement the same public symbols, so the same binary runs
 * against either DSO via LD_LIBRARY_PATH.
 */
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_seconds(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

int main(int argc, char **argv)
{
    int iters = argc > 1 ? atoi(argv[1]) : 2000;
    unsigned char warm = 0;
    unsigned char sig[256];
    const unsigned char msg[] = "message digest";
    const size_t mlen = sizeof(msg) - 1;
    OSSL_PARAM gparams[2];
    EVP_PKEY_CTX *kctx;
    EVP_PKEY *pkey = NULL;
    EVP_MD *md;
    double t0, dt;
    int i;

    (void)RAND_bytes(&warm, 1);

    kctx = EVP_PKEY_CTX_new_from_name(NULL, "SM2", NULL);
    if (kctx == NULL)
        return 2;
    gparams[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                  (char *)"SM2", 0);
    gparams[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_keygen_init(kctx) <= 0
        || EVP_PKEY_CTX_set_params(kctx, gparams) <= 0
        || EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        fprintf(stderr, "keygen failed\n");
        return 2;
    }
    EVP_PKEY_CTX_free(kctx);
    md = EVP_MD_fetch(NULL, "SM3", NULL);
    if (md == NULL)
        return 2;

    /* One warm-up sign. */
    {
        EVP_MD_CTX *sctx = EVP_MD_CTX_new();
        EVP_PKEY_CTX *pctx = NULL;
        size_t siglen = sizeof(sig);

        (void)EVP_DigestSignInit(sctx, &pctx, md, NULL, pkey);
        (void)EVP_DigestSignUpdate(sctx, msg, mlen);
        (void)EVP_DigestSignFinal(sctx, sig, &siglen);
        EVP_MD_CTX_free(sctx);
    }

    t0 = now_seconds();
    for (i = 0; i < iters; i++) {
        EVP_MD_CTX *sctx = EVP_MD_CTX_new();
        EVP_PKEY_CTX *pctx = NULL;
        size_t siglen = sizeof(sig);

        if (sctx == NULL
            || EVP_DigestSignInit(sctx, &pctx, md, NULL, pkey) <= 0
            || EVP_DigestSignUpdate(sctx, msg, mlen) <= 0
            || EVP_DigestSignFinal(sctx, sig, &siglen) <= 0) {
            fprintf(stderr, "sign failed at %d\n", i);
            return 2;
        }
        EVP_MD_CTX_free(sctx);
    }
    dt = now_seconds() - t0;

    printf("SM2_SIGN iters=%d us_per_sign=%.3f\n", iters,
           dt / (double)iters * 1e6);

    EVP_MD_free(md);
    EVP_PKEY_free(pkey);
    return 0;
}
