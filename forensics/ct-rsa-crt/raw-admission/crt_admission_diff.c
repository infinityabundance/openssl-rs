/*
 * crt_admission_diff.c -- acceptance/behaviour differential for RSA CRT key
 * shapes. One library per process (`--lib`); run twice and diff stdout.
 *
 * Builds a key from the pinned DER fixture, then replaces single components
 * through the public `RSA_set0_*` setters before any private operation. This is
 * exactly the path an ingested key takes when an application edits it, and it
 * exercises the admission the candidate moved to ingestion.
 */
#define _GNU_SOURCE
#include <openssl/bn.h>
#include <openssl/rsa.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    BIGNUM *(*BN_new)(void);
    void (*BN_free)(BIGNUM *);
    BIGNUM *(*BN_bin2bn)(const unsigned char *, int, BIGNUM *);
    BIGNUM *(*BN_dup)(const BIGNUM *);
    int (*BN_set_word)(BIGNUM *, BN_ULONG);
    int (*BN_copy)(BIGNUM *, const BIGNUM *);
    int (*BN_clear_bit)(BIGNUM *, int);
    int (*BN_set_bit)(BIGNUM *, int);
    int (*BN_rshift)(BIGNUM *, const BIGNUM *, int);
    int (*BN_add_word)(BIGNUM *, BN_ULONG);
    int (*BN_num_bits)(const BIGNUM *);
    RSA *(*d2i_RSAPrivateKey)(RSA **, const unsigned char **, long);
    void (*RSA_free)(RSA *);
    int (*RSA_size)(const RSA *);
    void (*RSA_get0_key)(const RSA *, const BIGNUM **, const BIGNUM **, const BIGNUM **);
    void (*RSA_get0_factors)(const RSA *, const BIGNUM **, const BIGNUM **);
    void (*RSA_get0_crt_params)(const RSA *, const BIGNUM **, const BIGNUM **, const BIGNUM **);
    int (*RSA_set0_key)(RSA *, BIGNUM *, BIGNUM *, BIGNUM *);
    int (*RSA_set0_factors)(RSA *, BIGNUM *, BIGNUM *);
    int (*RSA_set0_crt_params)(RSA *, BIGNUM *, BIGNUM *, BIGNUM *);
    int (*RSA_check_key)(const RSA *);
    int (*RSA_private_encrypt)(int, const unsigned char *, unsigned char *, RSA *, int);
    int (*RSA_private_decrypt)(int, const unsigned char *, unsigned char *, RSA *, int);
    void (*RSA_blinding_off)(RSA *);
} api_t;

static api_t api;
static void *handle;

#define LOAD(field, symbol)                                                    \
    do {                                                                       \
        void *s = dlsym(handle, symbol);                                       \
        if (s == NULL) {                                                       \
            fprintf(stderr, "dlsym(%s) failed: %s\n", symbol, dlerror());      \
            return 0;                                                          \
        }                                                                      \
        memcpy(&api.field, &s, sizeof(s));                                     \
    } while (0)

static int load_api(const char *path)
{
    handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "dlopen(%s): %s\n", path, dlerror());
        return 0;
    }
    LOAD(BN_new, "BN_new"); LOAD(BN_free, "BN_free");
    LOAD(BN_bin2bn, "BN_bin2bn"); LOAD(BN_dup, "BN_dup");
    LOAD(BN_set_word, "BN_set_word"); LOAD(BN_copy, "BN_copy");
    LOAD(BN_clear_bit, "BN_clear_bit"); LOAD(BN_set_bit, "BN_set_bit");
    LOAD(BN_rshift, "BN_rshift"); LOAD(BN_add_word, "BN_add_word");
    LOAD(BN_num_bits, "BN_num_bits");
    LOAD(d2i_RSAPrivateKey, "d2i_RSAPrivateKey");
    LOAD(RSA_free, "RSA_free"); LOAD(RSA_size, "RSA_size");
    LOAD(RSA_get0_key, "RSA_get0_key");
    LOAD(RSA_get0_factors, "RSA_get0_factors");
    LOAD(RSA_get0_crt_params, "RSA_get0_crt_params");
    LOAD(RSA_set0_key, "RSA_set0_key");
    LOAD(RSA_set0_factors, "RSA_set0_factors");
    LOAD(RSA_set0_crt_params, "RSA_set0_crt_params");
    LOAD(RSA_check_key, "RSA_check_key");
    LOAD(RSA_private_encrypt, "RSA_private_encrypt");
    LOAD(RSA_private_decrypt, "RSA_private_decrypt");
    LOAD(RSA_blinding_off, "RSA_blinding_off");
#undef LOAD
    return 1;
}

static uint64_t fnv1a(const unsigned char *p, size_t n)
{
    uint64_t h = 1469598103934665603ULL;
    size_t i;
    for (i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ULL; }
    return h;
}

static unsigned char *read_file(const char *path, long *len)
{
    FILE *f = fopen(path, "rb");
    unsigned char *b; long n;
    if (f == NULL) return NULL;
    if (fseek(f, 0, SEEK_END) != 0 || (*len = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    n = *len; b = malloc((size_t)n + 1);
    if (b != NULL && fread(b, 1, (size_t)n, f) != (size_t)n) { free(b); b = NULL; }
    fclose(f);
    return b;
}

static RSA *load_key(const unsigned char *der, long len)
{
    const unsigned char *pp = der;
    return api.d2i_RSAPrivateKey(NULL, &pp, len);
}

static void run_case(const char *name, const unsigned char *der, long len,
                     int kind)
{
    RSA *rsa = load_key(der, len);
    const BIGNUM *n = NULL, *e = NULL, *d = NULL;
    const BIGNUM *p = NULL, *q = NULL;
    const BIGNUM *dmp1 = NULL, *dmq1 = NULL, *iqmp = NULL;
    unsigned char msg[512], out[512];
    int size, check, enc = -1, dec = -1;
    uint64_t he = 0, hd = 0;
    BIGNUM *x = NULL, *y = NULL, *z = NULL;

    if (rsa == NULL) { printf("%s: load=0\n", name); return; }
    api.RSA_get0_key(rsa, &n, &e, &d);
    api.RSA_get0_factors(rsa, &p, &q);
    api.RSA_get0_crt_params(rsa, &dmp1, &dmq1, &iqmp);
    size = api.RSA_size(rsa);
    if (size <= 0 || size > (int)sizeof(msg)) {
        printf("%s: bad-size\n", name); api.RSA_free(rsa); return;
    }

    /* Apply the mutation through the public setters, before any operation. */
    switch (kind) {
    case 0: /* valid, unmodified */
        break;
    case 1: /* p made even */
        x = api.BN_dup(p); api.BN_clear_bit(x, 0);
        api.RSA_set0_factors(rsa, x, NULL); x = NULL;
        break;
    case 2: /* p replaced by a tiny odd prime: unbalanced */
        x = api.BN_new(); api.BN_set_word(x, 3);
        api.RSA_set0_factors(rsa, x, NULL); x = NULL;
        break;
    case 3: /* p shifted right 64 bits: short but odd */
        x = api.BN_new(); api.BN_rshift(x, p, 64); api.BN_set_bit(x, 0);
        api.RSA_set0_factors(rsa, x, NULL); x = NULL;
        break;
    case 4: /* iqmp zero */
        x = api.BN_new(); api.BN_set_word(x, 0);
        api.RSA_set0_crt_params(rsa, NULL, NULL, x); x = NULL;
        break;
    case 5: /* iqmp wider than the prime width */
        x = api.BN_dup(iqmp);
        api.BN_set_bit(x, api.BN_num_bits(p) + 64);
        api.RSA_set0_crt_params(rsa, NULL, NULL, x); x = NULL;
        break;
    case 6: /* n replaced by n + 2 */
        x = api.BN_dup(n); api.BN_add_word(x, 2);
        api.RSA_set0_key(rsa, x, NULL, NULL); x = NULL;
        break;
    case 7: /* q replaced by a tiny odd prime */
        x = api.BN_new(); api.BN_set_word(x, 5);
        api.RSA_set0_factors(rsa, NULL, x); x = NULL;
        break;
    default:
        break;
    }

    check = api.RSA_check_key(rsa);
    api.RSA_blinding_off(rsa);
    memset(msg, 0, sizeof(msg));
    msg[0] = 0x00;
    { int i; for (i = 1; i < size; i++) msg[i] = (unsigned char)(0x40 + (i & 0x3f)); }
    enc = api.RSA_private_encrypt(size, msg, out, rsa, RSA_NO_PADDING);
    if (enc > 0) he = fnv1a(out, (size_t)size);
    memset(out, 0, sizeof(out));
    dec = api.RSA_private_decrypt(size, msg, out, rsa, RSA_NO_PADDING);
    if (dec > 0) hd = fnv1a(out, (size_t)size);
    printf("%s check=%d enc=%d he=%016llx dec=%d hd=%016llx\n",
           name, check, enc, (unsigned long long)he, dec, (unsigned long long)hd);

    (void)y; (void)z;
    api.RSA_free(rsa);
}

static const char *const CASES[] = {
    "valid", "p_even", "p_small", "p_short", "iqmp_zero",
    "iqmp_wide", "n_plus2", "q_small",
};

int main(int argc, char **argv)
{
    const char *lib = argc > 1 ? argv[1] : NULL;
    const char *der_path = argc > 2 ? argv[2]
                                    : "courts/phase18/timing/fixtures/rsa2048.der";
    unsigned char *der; long len; size_t i;

    if (lib == NULL || !load_api(lib)) return 2;
    der = read_file(der_path, &len);
    if (der == NULL) { perror(der_path); return 2; }
    for (i = 0; i < sizeof(CASES) / sizeof(CASES[0]); i++)
        run_case(CASES[i], der, len, (int)i);
    free(der);
    return 0;
}
