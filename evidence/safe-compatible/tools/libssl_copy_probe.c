/*
 * libssl_copy_probe.c — measure the consumer-visible consequences of the
 * candidate libssl.so.3 carrying its own crypto implementation.
 *
 * Build once against the candidate prefix and once against the authority
 * prefix, exactly as curl links them (-lssl -lcrypto). Everything the program
 * calls that libssl does not export (ERR_*, CRYPTO_*, RAND_*, X509_*) binds to
 * libcrypto.so.3; everything libssl owns (SSL_*) binds to libssl.so.3.
 *
 * Modes:
 *   (none)     all in-process tests
 *   cleanup    OPENSSL_init_ssl twice, OPENSSL_cleanup, init again
 *
 * Read-only against the install; writes nothing. Exit status is 0 even when a
 * divergence is observed: the divergence is the output, not a failure.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/x509.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/bio.h>

/* ------------------------------------------------------------------ */
/* A pointer set used only to detect a free of a block the hook never  */
/* handed out. Plain malloc/free, never the OpenSSL seam, so it cannot */
/* recurse through the hook.                                           */
/* ------------------------------------------------------------------ */
#define TSIZE (1u << 17)
static void *tset[TSIZE];

static size_t thash(void *p)
{
    uintptr_t x = (uintptr_t)p >> 4;
    x *= 0x9E3779B97F4A7C15ULL;
    x ^= x >> 29;
    return (size_t)(x & (TSIZE - 1));
}

static void tadd(void *p)
{
    size_t i, first = (size_t)-1, n;
    if (p == NULL)
        return;
    i = thash(p);
    for (n = 0; n < TSIZE; n++) {
        void *e = tset[i];
        if (e == p)
            return;
        if (e == (void *)1) {
            if (first == (size_t)-1)
                first = i;
        } else if (e == NULL) {
            tset[first != (size_t)-1 ? first : i] = p;
            return;
        }
        i = (i + 1) & (TSIZE - 1);
    }
    if (first != (size_t)-1)
        tset[first] = p;
}

static int tdel(void *p)
{
    size_t i, n;
    if (p == NULL)
        return 1;
    i = thash(p);
    for (n = 0; n < TSIZE; n++) {
        void *e = tset[i];
        if (e == NULL)
            return 0;
        if (e == p) {
            tset[i] = (void *)1;
            return 1;
        }
        i = (i + 1) & (TSIZE - 1);
    }
    return 0;
}

static size_t hook_mallocs, hook_reallocs, hook_frees, foreign_frees;
static int hook_installed;

static void *h_malloc(size_t n, const char *f, int l)
{
    void *p;
    (void)f;
    (void)l;
    hook_mallocs++;
    p = malloc(n ? n : 1);
    tadd(p);
    return p;
}

static void *h_realloc(void *p, size_t n, const char *f, int l)
{
    void *q;
    (void)f;
    (void)l;
    hook_reallocs++;
    if (n == 0) {
        if (p != NULL) {
            tdel(p);
            free(p);
        }
        return NULL;
    }
    q = realloc(p, n);
    if (p != NULL)
        tdel(p);
    tadd(q);
    return q;
}

static void h_free(void *p, const char *f, int l)
{
    (void)f;
    (void)l;
    if (p == NULL)
        return;
    hook_frees++;
    if (!tdel(p))
        foreign_frees++;
    free(p);
}

static void install_hook(void)
{
    hook_installed = CRYPTO_set_mem_functions(h_malloc, h_realloc, h_free);
}

/* ------------------------------------------------------------------ */

static void drain(const char *tag)
{
    unsigned long e;
    int n = 0;
    while ((e = ERR_get_error()) != 0) {
        const char *r = ERR_reason_error_string(e);
        printf("  drain[%s %d] 0x%lx lib=%d reason=%s\n", tag, n++, e,
               ERR_GET_LIB(e), r ? r : "(null)");
    }
    if (n == 0)
        printf("  drain[%s] EMPTY\n", tag);
}

/* libssl raises, libcrypto's ERR_* reads. This is curl's direction. */
static void test_error(void)
{
    SSL_CTX *ctx;
    int r;
    unsigned long e;

    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        printf("ERRTEST: SSL_CTX_new failed\n");
        drain("ctxnew");
        return;
    }
    r = SSL_CTX_set_cipher_list(ctx, "THIS-IS-NOT-A-CIPHER");
    e = ERR_peek_error();
    printf("ERRTEST: set_cipher_list=%d peek=0x%lx lib=%d reason=%s\n",
           r, e, e ? ERR_GET_LIB(e) : -1,
           e ? (ERR_reason_error_string(e) ? ERR_reason_error_string(e) : "(null)")
             : "(none)");
    drain("ssl-raised");
    SSL_CTX_free(ctx);
}

/* libcrypto raises, libssl raises, one queue: do both records appear, in  */
/* order, through libcrypto's reader?                                    */
static void test_mixed(void)
{
    SSL_CTX *ctx;
    BIO *b;
    int r;

    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_client_method());
    b = BIO_new_file("/nonexistent/libssl-copy-probe.pem", "r");
    r = ctx ? SSL_CTX_set_cipher_list(ctx, "NOPE") : -1;
    printf("MIXED: bio_new_file=%p ssl_set_cipher=%d\n", (void *)b, r);
    drain("mixed");
    BIO_free(b);
    SSL_CTX_free(ctx);
}

/* Does an application's CRYPTO_set_mem_functions see libssl's own    */
/* allocations? On the authority it must.                             */
static void test_alloc(void)
{
    size_t m0, m1, m2;
    SSL_CTX *ctx;
    SSL *s;

    m0 = hook_mallocs;
    ctx = SSL_CTX_new(TLS_client_method());
    m1 = hook_mallocs;
    s = ctx ? SSL_new(ctx) : NULL;
    m2 = hook_mallocs;
    printf("ALLOC: installed=%d mallocs ctx_new=%zu ssl_new=%zu total=%zu "
           "reallocs=%zu frees=%zu foreign=%zu\n",
           hook_installed, m1 - m0, m2 - m1, hook_mallocs, hook_reallocs,
           hook_frees, foreign_frees);
    SSL_free(s);
    SSL_CTX_free(ctx);
}

/* An X509 parsed inside libssl, released through libcrypto's X509_free. */
/* The authority allocates it through libcrypto (same allocator table);   */
/* a self-contained libssl allocates it through its own table and the    */
/* free then crosses allocators.                                         */
static void test_x509(const char *cert)
{
    SSL_CTX *ctx;
    X509 *c;
    int u;
    size_t f0, ff0;

    if (cert == NULL) {
        printf("X509: no certificate path supplied; skipped\n");
        return;
    }
    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        printf("X509: SSL_CTX_new failed\n");
        return;
    }
    u = SSL_CTX_use_certificate_file(ctx, cert, SSL_FILETYPE_PEM);
    c = (u == 1) ? SSL_CTX_get0_certificate(ctx) : NULL;
    f0 = hook_frees;
    ff0 = foreign_frees;
    /* X509_up_ref/X509_free are libcrypto exports; the block was made in
     * libssl's certificate parse. Up-ref, drop libssl's reference, then let
     * libcrypto release the last one. */
    if (c != NULL)
        X509_up_ref(c);
    SSL_CTX_free(ctx);
    if (c != NULL)
        X509_free(c);
    printf("X509: use=%d cert=%p frees_during=%zu foreign_during=%zu "
           "foreign_total=%zu\n",
           u, (void *)c, hook_frees - f0, foreign_frees - ff0, foreign_frees);
}

/* A raise that really goes through the crate's error machinery: the
 * certificate parser fails, raise_ssl(ERR_R_PEM_LIB). Unlike the cipher-list
 * path this is not a silent return. */
static void test_raise(const char *junk)
{
    SSL_CTX *ctx;
    int u;
    unsigned long e;

    if (junk == NULL) {
        printf("RAISE: no junk path supplied; skipped\n");
        return;
    }
    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_client_method());
    u = ctx ? SSL_CTX_use_certificate_file(ctx, junk, SSL_FILETYPE_PEM) : -1;
    e = ERR_peek_error();
    printf("RAISE: use_certificate_file(junk)=%d peek=0x%lx lib=%d reason=%s\n",
           u, e, e ? ERR_GET_LIB(e) : -1,
           e ? (ERR_reason_error_string(e) ? ERR_reason_error_string(e) : "(null)")
             : "(none)");
    drain("ssl-raise");
    SSL_CTX_free(ctx);
}

static void test_rand(void)
{
    unsigned char a[32], b[32];
    int s0, r1, r2, s1;

    s0 = RAND_status();
    r1 = RAND_bytes(a, 32);
    r2 = RAND_bytes(b, 32);
    s1 = RAND_status();
    printf("RAND: status_before=%d bytes=%d,%d differ=%d status_after=%d\n",
           s0, r1, r2, memcmp(a, b, sizeof a) != 0, s1);
}

static void test_init(void)
{
    int a = OPENSSL_init_ssl(0, NULL);
    int b = OPENSSL_init_ssl(0, NULL);
    printf("INIT: init_ssl=%d,%d\n", a, b);
}

static int mode_cleanup(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    int r;
    SSL_CTX_free(ctx);
    OPENSSL_cleanup();
    r = OPENSSL_init_ssl(0, NULL);
    printf("CLEANUP: init_ssl_after_cleanup=%d\n", r);
    return 0;
}

/* After OPENSSL_cleanup the authority refuses re-init and safe callers must
 * treat the library as dead. Does the candidate?
 */
static int mode_reinit(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *ctx2;
    int r;
    SSL_CTX_free(ctx);
    OPENSSL_cleanup();
    r = OPENSSL_init_ssl(0, NULL);
    printf("REINIT: init_ssl_after_cleanup=%d\n", r);
    ctx2 = SSL_CTX_new(TLS_client_method());
    printf("REINIT: SSL_CTX_new_after_cleanup=%p\n", (void *)ctx2);
    if (ctx2 != NULL)
        SSL_CTX_free(ctx2);
    printf("REINIT: survived\n");
    return 0;
}

/* ------------------------------------------------------------------ */
/* RAND / DRBG sharing                                                */
/*                                                                    */
/* The primary DRBG owns the entropy state and lives in the default    */
/* lib ctx's slot 5 (`RAND_GLOBAL`). If libssl's handshake draws from  */
/* that same object, instantiating libssl's per-thread public child    */
/* makes the primary generate seed material, which advances the        */
/* primary's `reseed_counter`. Reading that counter before and after a  */
/* ClientHello is therefore a direct witness of which primary was     */
/* used, independent of OS entropy and therefore reproducible.         */
/* ------------------------------------------------------------------ */
static int read_reseed_counter(EVP_RAND_CTX *r, unsigned int *out)
{
    OSSL_PARAM params[2];
    unsigned int v = 0;

    *out = 0;
    if (r == NULL)
        return 0;
    params[0] = OSSL_PARAM_construct_uint("reseed_counter", &v);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_RAND_CTX_get_params(r, params) != 1)
        return 0;
    *out = v;
    return 1;
}

/* Drive a client handshake far enough to write the ClientHello, then read */
/* the client random libssl chose. No server is present: SSL_do_handshake  */
/* returns WANT_READ after writing, which is not an error here.            */
static int client_hello_random(unsigned char out[32])
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL *ssl;
    BIO *rbio, *wbio;
    int r;
    size_t n;

    if (ctx == NULL)
        return -1;
    ssl = SSL_new(ctx);
    if (ssl == NULL) {
        SSL_CTX_free(ctx);
        return -1;
    }
    rbio = BIO_new(BIO_s_mem());
    wbio = BIO_new(BIO_s_mem());
    if (rbio == NULL || wbio == NULL) {
        BIO_free(rbio);
        BIO_free(wbio);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -1;
    }
    SSL_set_bio(ssl, rbio, wbio); /* SSL takes ownership of both BIOs */
    SSL_set_connect_state(ssl);
    r = SSL_do_handshake(ssl);
    n = SSL_get_client_random(ssl, out, 32);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return n == 32 ? r : -2;
}

/* usage: probe randshare ssl|crypto                                       */
/*                                                                        */
/* A fresh process is required: the first consumer of the public child    */
/* instantiates it from the primary and advances the counter, so a prior  */
/* draw would make the witness ambiguous. `ssl` exercises libssl's RAND   */
/* path (the handshake); `crypto` exercises libcrypto's RAND_bytes and is */
/* the positive control that the counter instrument fires at all.         */
static int mode_randshare(const char *which)
{
    EVP_RAND_CTX *P;
    unsigned int c0 = 0, c1 = 0;
    unsigned char cr[32] = {0}, tmp[32];
    int rc = 0, ok0, ok1, setok = 0;

    ERR_clear_error();
    P = RAND_get0_primary(NULL);
    /* `reseed_counter` only moves when the primary reseeds, so ask it to reseed on
     * every request. A child's instantiation then draws a seed from the primary,
     * which is a generate, which reseeds, which bumps the counter. The instrument
     * is thus a direct witness that the primary this libcrypto names generated. */
    if (P != NULL) {
        unsigned int rr = 1;
        OSSL_PARAM sp[2];
        sp[0] = OSSL_PARAM_construct_uint("reseed_requests", &rr);
        sp[1] = OSSL_PARAM_construct_end();
        setok = EVP_RAND_CTX_set_params(P, sp);
    }
    ok0 = read_reseed_counter(P, &c0);
    if (strcmp(which, "ssl") == 0)
        rc = client_hello_random(cr);
    else
        rc = RAND_bytes(tmp, sizeof tmp);
    ok1 = read_reseed_counter(P, &c1);
    printf("RANDSHARE[%s]: primary=%p set_reseed=%d counters_ok=%d,%d c0=%u c1=%u delta=%ld rc=%d\n",
           which, (void *)P, setok, ok0, ok1, c0, c1, (long)c1 - (long)c0, rc);
    if (strcmp(which, "ssl") == 0) {
        int i;
        printf("RANDSHARE[ssl]: client_random=");
        for (i = 0; i < 32; i++)
            printf("%02x", cr[i]);
        printf("\n");
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Provider registry sharing                                           */
/*                                                                    */
/* `legacy` is loaded through libcrypto, which is the only place an    */
/* application can load it. A libssl cipher-list match on a legacy-    */
/* only cipher (3DES or RC4) then succeeds only if libssl's fetch path */
/* reads the same provider store. `EVP_MD_fetch("MD4")` is libcrypto's */
/* positive control that the module really loaded.                     */
/* ------------------------------------------------------------------ */
static int mode_providershare(void)
{
    OSSL_PROVIDER *def, *legacy;
    EVP_MD *md;
    EVP_CIPHER *c3des, *crc4;
    SSL_CTX *ctx;
    int c3des_ssl = -1, crc4_ssl = -1, aes = -1;

    ERR_clear_error();
    /* The default provider is loaded explicitly too: a first named load disables
     * fallback loading, so a process that loads only `legacy` before any TLS use
     * has no default provider and SSL_CTX_new refuses (measured on the authority). */
    def = OSSL_PROVIDER_load(NULL, "default");
    legacy = OSSL_PROVIDER_load(NULL, "legacy");
    printf("PROVIDERSHARE: default_loaded=%d legacy_loaded=%d\n", def != NULL, legacy != NULL);
    /* Positive controls: libcrypto, which loaded the provider, must see its legacy
     * algorithms. If these are NULL the module did not take effect at all. */
    md = EVP_MD_fetch(NULL, "MD4", NULL);
    c3des = EVP_CIPHER_fetch(NULL, "DES-EDE3-CBC", NULL);
    crc4 = EVP_CIPHER_fetch(NULL, "RC4", NULL);
    printf("PROVIDERSHARE: libcrypto_md4=%d des_ede3=%d rc4=%d\n",
           md != NULL, c3des != NULL, crc4 != NULL);
    EVP_MD_free(md);
    EVP_CIPHER_free(c3des);
    EVP_CIPHER_free(crc4);
    /* The libssl side. A non-weak cipher is the control that the API works; the
     * legacy-only ciphers are the family test. The authority is built with
     * `no-weak-ssl-ciphers`, so both are expected to be refused there — which
     * means this path is NOT evidence about the provider registry, only about the
     * build's cipher policy. */
    ctx = SSL_CTX_new(TLS_client_method());
    printf("PROVIDERSHARE: ssl_ctx=%p\n", (void *)ctx);
    if (ctx != NULL) {
        aes = SSL_CTX_set_cipher_list(ctx, "AES128-SHA");
        c3des_ssl = SSL_CTX_set_cipher_list(ctx, "DES-CBC3-SHA");
        crc4_ssl = SSL_CTX_set_cipher_list(ctx, "RC4-SHA");
        SSL_CTX_free(ctx);
    }
    printf("PROVIDERSHARE: libssl_cipher_aes128=%d 3des=%d rc4=%d\n", aes, c3des_ssl, crc4_ssl);
    if (legacy != NULL)
        OSSL_PROVIDER_unload(legacy);
    if (def != NULL)
        OSSL_PROVIDER_unload(def);
    return 0;
}

/* A provider-configuration test that does not need a legacy-only TLS algorithm.
 *
 * Loading any named provider through libcrypto disables automatic fallback
 * loading in the store it lands in, so a process that loads only `legacy` has no
 * default provider. If libssl reads that same store, its cipher/digest fetches
 * find nothing and `SSL_CTX_new` refuses; if it reads a private store, its own
 * fallback loads `default` and the context is built. The authority refuses the
 * context, and so must a build that shares the registry.
 *
 * This is the direct witness the cipher-name test cannot be: the authority is
 * built with `no-weak-ssl-ciphers`, so no legacy-only cipher is reachable through
 * a TLS cipher list on either side. */
static int mode_providerfallback(void)
{
    OSSL_PROVIDER *legacy;
    SSL_CTX *ctx;
    int aes = -1, hello = -2;

    ERR_clear_error();
    legacy = OSSL_PROVIDER_load(NULL, "legacy");
    printf("PROVIDERFALLBACK: legacy_loaded=%d\n", legacy != NULL);
    ctx = SSL_CTX_new(TLS_client_method());
    printf("PROVIDERFALLBACK: ssl_ctx_after_legacy_only=%p\n", (void *)ctx);
    if (ctx != NULL) {
        unsigned char cr[32];
        aes = SSL_CTX_set_cipher_list(ctx, "AES128-SHA");
        hello = client_hello_random(cr);
        printf("PROVIDERFALLBACK: cipher_aes128=%d hello=%d\n", aes, hello);
        SSL_CTX_free(ctx);
    }
    if (legacy != NULL)
        OSSL_PROVIDER_unload(legacy);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "cleanup") == 0)
        return mode_cleanup();
    if (argc > 1 && strcmp(argv[1], "reinit") == 0)
        return mode_reinit();
    if (argc > 1 && strcmp(argv[1], "randshare") == 0)
        return mode_randshare(argc > 2 ? argv[2] : "ssl");
    if (argc > 1 && strcmp(argv[1], "providershare") == 0)
        return mode_providershare();
    if (argc > 1 && strcmp(argv[1], "providerfallback") == 0)
        return mode_providerfallback();

    install_hook();
    printf("BUILD: %s\n", OpenSSL_version(OPENSSL_VERSION));
    test_error();
    test_mixed();
    test_raise(argc > 2 ? argv[2] : NULL);
    test_alloc();
    test_x509(argc > 1 ? argv[1] : NULL);
    test_rand();
    test_init();
    return 0;
}
