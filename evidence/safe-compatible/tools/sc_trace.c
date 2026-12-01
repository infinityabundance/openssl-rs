/*
 * sc_trace.c — LD_PRELOAD call-logging shim for the SAFE_COMPATIBLE gap work.
 *
 * Why this exists
 * ---------------
 * The OpenSSH consumer binaries are linked BIND_NOW (full RELRO), so
 * `LD_DEBUG=bindings` reports load-time relocations, not executed calls.  The
 * court image ships no gdb/valgrind/ltrace/perf.  This shim is the
 * "candidate-side logging entry point": the loader prefers these definitions
 * over the real libcrypto ones, each wrapper logs once to stderr
 * (`SCALL <name>`) and forwards to the real symbol via dlsym(RTLD_NEXT).
 * Because the wrapper body runs on every actual call, the SCALL lines are an
 * execution witness independent of BIND_NOW.
 *
 * It is instrumentation only: no crypto is reimplemented.  It is not part of
 * the crate, not shipped, and not linked into any candidate artefact.
 *
 * Build (inside the court):
 *   gcc -shared -fPIC -O2 -o libsc_trace.so sc_trace.c -ldl
 * Run:
 *   LD_PRELOAD=/abs/path/libsc_trace.so ssh-keygen -Y sign ...
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stddef.h>
#include <dlfcn.h>

/* SCLOG records the caller's module so a consumer-direct call can be told
 * apart from a libcrypto/libssl-internal PLT call: LD_PRELOAD interposes both. */
#define SCLOG(n)                                                              \
    do {                                                                      \
        void *ra = __builtin_return_address(0);                               \
        Dl_info di;                                                           \
        const char *mod = "<unknown>";                                        \
        if (dladdr(ra, &di) && di.dli_fname) mod = di.dli_fname;              \
        fprintf(stderr, "SCALL %s from=%s\n", (n), mod);                     \
    } while (0)

static void *sc_sym(const char *n)
{
    void *p = dlsym(RTLD_NEXT, n);
    if (!p)
        fprintf(stderr, "SCALL_MISSING %s\n", n);
    return p;
}

/* randomness */
int RAND_bytes(unsigned char *buf, int num)
{
    typedef int (*fn_t)(unsigned char *, int);
    static fn_t real;
    SCLOG("RAND_bytes");
    if (!real) real = (fn_t)sc_sym("RAND_bytes");
    return real(buf, num);
}

int RAND_status(void)
{
    typedef int (*fn_t)(void);
    static fn_t real;
    SCLOG("RAND_status");
    if (!real) real = (fn_t)sc_sym("RAND_status");
    return real();
}

/* EVP signing / verification (the surface OpenSSH actually calls) */
int EVP_DigestSignInit(void *ctx, void **pctx, const void *type, void *engine,
                       void *pkey)
{
    typedef int (*fn_t)(void *, void **, const void *, void *, void *);
    static fn_t real;
    SCLOG("EVP_DigestSignInit");
    if (!real) real = (fn_t)sc_sym("EVP_DigestSignInit");
    return real(ctx, pctx, type, engine, pkey);
}

int EVP_DigestSign(void *ctx, unsigned char *sigret, size_t *siglen,
                   const unsigned char *tbs, size_t tbslen)
{
    typedef int (*fn_t)(void *, unsigned char *, size_t *, const unsigned char *,
                        size_t);
    static fn_t real;
    SCLOG("EVP_DigestSign");
    if (!real) real = (fn_t)sc_sym("EVP_DigestSign");
    return real(ctx, sigret, siglen, tbs, tbslen);
}

int EVP_DigestVerifyInit(void *ctx, void **pctx, const void *type, void *engine,
                         void *pkey)
{
    typedef int (*fn_t)(void *, void **, const void *, void *, void *);
    static fn_t real;
    SCLOG("EVP_DigestVerifyInit");
    if (!real) real = (fn_t)sc_sym("EVP_DigestVerifyInit");
    return real(ctx, pctx, type, engine, pkey);
}

int EVP_DigestVerify(void *ctx, const unsigned char *sigret, size_t siglen,
                     const unsigned char *tbs, size_t tbslen)
{
    typedef int (*fn_t)(void *, const unsigned char *, size_t,
                        const unsigned char *, size_t);
    static fn_t real;
    SCLOG("EVP_DigestVerify");
    if (!real) real = (fn_t)sc_sym("EVP_DigestVerify");
    return real(ctx, sigret, siglen, tbs, tbslen);
}

/* ECDSA signature (de)serialisation — the item-7.7 divergence surface */
void *d2i_ECDSA_SIG(void **a, const unsigned char **in, long len)
{
    typedef void *(*fn_t)(void **, const unsigned char **, long);
    static fn_t real;
    SCLOG("d2i_ECDSA_SIG");
    if (!real) real = (fn_t)sc_sym("d2i_ECDSA_SIG");
    return real(a, in, len);
}

int i2d_ECDSA_SIG(const void *sig, unsigned char **pp)
{
    typedef int (*fn_t)(const void *, unsigned char **);
    static fn_t real;
    SCLOG("i2d_ECDSA_SIG");
    if (!real) real = (fn_t)sc_sym("i2d_ECDSA_SIG");
    return real(sig, pp);
}

/* EC key generation / ECDH derive */
void *EC_KEY_new_by_curve_name(int nid)
{
    typedef void *(*fn_t)(int);
    static fn_t real;
    SCLOG("EC_KEY_new_by_curve_name");
    if (!real) real = (fn_t)sc_sym("EC_KEY_new_by_curve_name");
    return real(nid);
}

int EC_KEY_generate_key(void *key)
{
    typedef int (*fn_t)(void *);
    static fn_t real;
    SCLOG("EC_KEY_generate_key");
    if (!real) real = (fn_t)sc_sym("EC_KEY_generate_key");
    return real(key);
}

int ECDH_compute_key(void *out, size_t outlen, const void *pub_key,
                     const void *ecdh, void *kdf)
{
    typedef int (*fn_t)(void *, size_t, const void *, const void *, void *);
    static fn_t real;
    SCLOG("ECDH_compute_key");
    if (!real) real = (fn_t)sc_sym("ECDH_compute_key");
    return real(out, outlen, pub_key, ecdh, kdf);
}

/* finite-field DH (OpenSSH kexdh / kexgex) */
int DH_compute_key(unsigned char *out, const void *pub_key, void *dh)
{
    typedef int (*fn_t)(unsigned char *, const void *, void *);
    static fn_t real;
    SCLOG("DH_compute_key");
    if (!real) real = (fn_t)sc_sym("DH_compute_key");
    return real(out, pub_key, dh);
}

/* BIGNUM / BN_CTX (the BN_CTX poison obligation's mechanism) */
int BN_rand(void *rnd, int bits, int top, int bottom)
{
    typedef int (*fn_t)(void *, int, int, int);
    static fn_t real;
    SCLOG("BN_rand");
    if (!real) real = (fn_t)sc_sym("BN_rand");
    return real(rnd, bits, top, bottom);
}

int BN_mod_exp_mont_consttime(void *rr, const void *a, const void *p,
                              const void *m, void *ctx, void *in_mont)
{
    typedef int (*fn_t)(void *, const void *, const void *, const void *, void *,
                        void *);
    static fn_t real;
    SCLOG("BN_mod_exp_mont_consttime");
    if (!real) real = (fn_t)sc_sym("BN_mod_exp_mont_consttime");
    return real(rr, a, p, m, ctx, in_mont);
}

void BN_CTX_start(void *ctx)
{
    typedef void (*fn_t)(void *);
    static fn_t real;
    SCLOG("BN_CTX_start");
    if (!real) real = (fn_t)sc_sym("BN_CTX_start");
    real(ctx);
}

void *BN_CTX_get(void *ctx)
{
    typedef void *(*fn_t)(void *);
    static fn_t real;
    SCLOG("BN_CTX_get");
    if (!real) real = (fn_t)sc_sym("BN_CTX_get");
    return real(ctx);
}

void BN_CTX_end(void *ctx)
{
    typedef void (*fn_t)(void *);
    static fn_t real;
    SCLOG("BN_CTX_end");
    if (!real) real = (fn_t)sc_sym("BN_CTX_end");
    real(ctx);
}
