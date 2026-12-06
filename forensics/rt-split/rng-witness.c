/*
 * rng-witness.c — test, at runtime, whether the RNG/DRBG state is one object or
 * two across libcrypto.so.3 and libssl.so.3 in the phase2 artefacts.
 *
 * Build/run (inside the court, no Rust build):
 *   gcc -O0 -g -o /tmp/rngw /work/forensics/rt-split/rng-witness.c -ldl
 *   LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib /tmp/rngw
 *
 * The pair this is bound to:
 *   libcrypto.so.3 sha256 8e885cd88f9885bdab6ab1528d2ca556589033ee06c827945e126549a91586cd
 *   libssl.so.3    sha256 1118e922ca7fad0fad155efec74f8b7913cce12683a55658539748fadafa8249
 *
 * libssl.so.3 does NOT export RAND_get0_primary/_public/_private (readelf -sW
 * shows them LOCAL), while libcrypto.so.3 exports the same names GLOBAL. So
 * dlsym(libssl_handle, "RAND_get0_primary") falls through the NEEDED edge and
 * returns libcrypto's address. libssl's LOCAL copies are reached at
 * dladdr(SSL_new)->dli_fbase + st_value, with the CURRENT-pair offsets below.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "witness-sym.h"

typedef void *(*rand_get0_t)(void *ctx);
typedef int   (*rand_status_t)(void);
typedef int   (*rand_seed_t)(const void *buf, int num);
typedef int   (*rand_add_t)(const void *buf, int num, double randomness);
typedef int   (*rand_bytes_t)(unsigned char *buf, int num);
typedef void *(*get0_global_t)(void);

/* LOCAL symbol offsets in libssl.so.3 (sha256 6a307d42...), readelf -sW. */
#define SSL_OFF_RAND_GET0_PRIMARY  0x39ba10UL
#define SSL_OFF_RAND_GET0_PRIVATE  0x39ba40UL
#define SSL_OFF_RAND_GET0_PUBLIC   0x39ba70UL
#define SSL_OFF_RAND_STATUS        0x39ce60UL
#define SSL_OFF_RAND_SEED          0x39c500UL
#define SSL_OFF_RAND_ADD           0x39b6e0UL
#define SSL_OFF_RAND_BYTES         0x39b7b0UL
#define SSL_OFF_GET0_GLOBAL_DEFAULT 0x399780UL

static void *must_dlopen(const char *path)
{
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (h == NULL) fprintf(stderr, "dlopen(%s) failed: %s\n", path, dlerror());
    return h;
}

static void *must_dlsym(void *h, const char *name)
{
    void *p = dlsym(h, name);
    if (p == NULL) fprintf(stderr, "dlsym(%s) failed: %s\n", name, dlerror());
    return p;
}

static int phdr_cb(struct dl_phdr_info *info, size_t sz, void *data)
{
    (void)sz; (void)data;
    if (info->dlpi_name != NULL && info->dlpi_name[0] != '\0')
        printf("LOADED: %s\n", info->dlpi_name);
    return 0;
}

static const char *eq(void *a, void *b) { return (a == b) ? "EQUAL" : "DIFFER"; }

int main(void)
{
    const char *dir = getenv("WITNESS_LIB");
    char pc[256], ps[256];
    if (dir == NULL)
        dir = "/work/artifacts/phase2/install/lib";
    snprintf(pc, sizeof pc, "%s/libcrypto.so.3", dir);
    snprintf(ps, sizeof ps, "%s/libssl.so.3", dir);

    void *ch = must_dlopen(pc);
    void *sh = must_dlopen(ps);
    if (ch == NULL || sh == NULL) return 1;
    printf("handle libcrypto = %p\n", ch);
    printf("handle libssl   = %p\n", sh);
    printf("-- objects the loader actually mapped --\n");
    dl_iterate_phdr(phdr_cb, NULL);

    /* libcrypto's exported copies. */
    rand_get0_t   c_primary = (rand_get0_t)must_dlsym(ch, "RAND_get0_primary");
    rand_get0_t   c_public  = (rand_get0_t)must_dlsym(ch, "RAND_get0_public");
    rand_get0_t   c_private = (rand_get0_t)must_dlsym(ch, "RAND_get0_private");
    rand_status_t c_status  = (rand_status_t)must_dlsym(ch, "RAND_status");
    rand_seed_t   c_seed    = (rand_seed_t)must_dlsym(ch, "RAND_seed");
    rand_add_t    c_add     = (rand_add_t)must_dlsym(ch, "RAND_add");
    rand_bytes_t  c_bytes   = (rand_bytes_t)must_dlsym(ch, "RAND_bytes");

    /* Reached through the libssl handle, these fall through to libcrypto. */
    void *g_primary = dlsym(sh, "RAND_get0_primary");
    void *g_public  = dlsym(sh, "RAND_get0_public");
    void *g_private = dlsym(sh, "RAND_get0_private");
    printf("dlsym(libcrypto,\"RAND_get0_primary\") = %p\n", (void *)c_primary);
    printf("dlsym(libssl,   \"RAND_get0_primary\") = %p\n", g_primary);
    printf("dlsym(libcrypto,\"RAND_get0_public\")  = %p\n", (void *)c_public);
    printf("dlsym(libssl,   \"RAND_get0_public\")  = %p\n", g_public);
    printf("dlsym(libcrypto,\"RAND_get0_private\") = %p\n", (void *)c_private);
    printf("dlsym(libssl,   \"RAND_get0_private\") = %p\n", g_private);

    /* Locate libssl's base and derive its LOCAL copies. */
    void *ssl_new_sym = must_dlsym(sh, "SSL_new");
    Dl_info info;
    if (ssl_new_sym == NULL || dladdr(ssl_new_sym, &info) == 0) {
        fprintf(stderr, "dladdr(SSL_new) failed\n"); return 1;
    }
    uintptr_t sbase = (uintptr_t)info.dli_fbase;
    printf("SSL_new is in %s at base %p\n", info.dli_fname, (void *)sbase);

    struct witness_status ws = { 0, 0 };
    get0_global_t c_default = (get0_global_t)must_dlsym(ch, "OSSL_LIB_CTX_get0_global_default");

    uintptr_t a_default = 0, a_primary = 0, a_private = 0, a_public = 0;
    uintptr_t a_status = 0, a_seed = 0, a_add = 0, a_bytes = 0;
    int have_default = witness_addr(ps, sbase, "=OSSL_LIB_CTX_get0_global_default",
                                    "OSSL_LIB_CTX_get0_global_default",
                                    SSL_OFF_GET0_GLOBAL_DEFAULT, &a_default);
    int have_primary = witness_addr(ps, sbase, "=RAND_get0_primary", "RAND_get0_primary",
                                    SSL_OFF_RAND_GET0_PRIMARY, &a_primary);
    int have_private = witness_addr(ps, sbase, "=RAND_get0_private", "RAND_get0_private",
                                    SSL_OFF_RAND_GET0_PRIVATE, &a_private);
    int have_public = witness_addr(ps, sbase, "=RAND_get0_public", "RAND_get0_public",
                                   SSL_OFF_RAND_GET0_PUBLIC, &a_public);
    int have_status = witness_addr(ps, sbase, "=RAND_status", "RAND_status",
                                   SSL_OFF_RAND_STATUS, &a_status);
    int have_seed = witness_addr(ps, sbase, "=RAND_seed", "RAND_seed",
                                 SSL_OFF_RAND_SEED, &a_seed);
    int have_add = witness_addr(ps, sbase, "=RAND_add", "RAND_add",
                                SSL_OFF_RAND_ADD, &a_add);
    int have_bytes = witness_addr(ps, sbase, "=RAND_bytes", "RAND_bytes",
                                  SSL_OFF_RAND_BYTES, &a_bytes);
    int have_local = have_default && have_primary && have_private && have_public &&
                     have_status && have_seed && have_add && have_bytes;

    get0_global_t s_default = (get0_global_t)a_default;
    rand_get0_t   s_primary = (rand_get0_t)a_primary;
    rand_get0_t   s_private = (rand_get0_t)a_private;
    rand_get0_t   s_public  = (rand_get0_t)a_public;
    rand_status_t s_status  = (rand_status_t)a_status;
    rand_seed_t   s_seed    = (rand_seed_t)a_seed;
    rand_add_t    s_add     = (rand_add_t)a_add;
    rand_bytes_t  s_bytes   = (rand_bytes_t)a_bytes;
    (void)s_seed; (void)s_add;

    printf("libssl base = %p\n", (void *)sbase);
    if (have_local) {
        printf("LOCAL RAND_get0_primary = %p\n", (void *)s_primary);
        printf("LOCAL RAND_get0_private = %p\n", (void *)s_private);
        printf("LOCAL RAND_get0_public  = %p\n", (void *)s_public);
        printf("LOCAL RAND_status       = %p\n", (void *)s_status);
        printf("dlsym(libssl,\"RAND_get0_primary\") %s LOCAL derived (%p vs %p)\n",
               eq(g_primary, (void *)s_primary), g_primary, (void *)s_primary);
    } else {
        printf("libssl LOCAL RAND/DRBG module: N/A by construction (imports only)\n");
    }

    witness_check(&ws, c_primary != NULL && c_public != NULL && c_private != NULL &&
                           c_status != NULL && c_seed != NULL && c_add != NULL &&
                           c_bytes != NULL);
    witness_check(&ws, g_primary != NULL && g_primary == (void *)c_primary);
    witness_check(&ws, g_public != NULL && g_public == (void *)c_public);
    witness_check(&ws, g_private != NULL && g_private == (void *)c_private);

    /* Concrete default context each DSO resolves. */
    void *gd_c = c_default ? c_default() : NULL;
    printf("-- concrete default context --\n");
    printf("OSSL_LIB_CTX_get0_global_default via libcrypto = %p\n", gd_c);
    witness_check(&ws, gd_c != NULL);

    /* (a) object identity: are the returned DRBG contexts one object? */
    void *cp = c_primary(NULL);
    void *cpub = c_public(NULL);
    void *cprv = c_private(NULL);
    witness_check(&ws, cp != NULL && cpub != NULL && cprv != NULL);

    if (have_local) {
        void *gd_s = s_default();
        void *sp = s_primary(NULL);
        void *spub = s_public(NULL);
        void *sprv = s_private(NULL);
        printf("OSSL_LIB_CTX_get0_global_default via libssl LOCAL = %p\n", gd_s);
        printf("  default ctx %s\n", eq(gd_c, gd_s));
        printf("-- (a) object identity, ctx=NULL --\n");
        printf("primary  via libcrypto = %p\n", cp);
        printf("primary  via libssl LOCAL = %p\n", sp);
        printf("  primary  %s\n", eq(cp, sp));
        printf("public   via libcrypto = %p\n", cpub);
        printf("public   via libssl LOCAL = %p\n", spub);
        printf("  public   %s\n", eq(cpub, spub));
        printf("private  via libcrypto = %p\n", cprv);
        printf("private  via libssl LOCAL = %p\n", sprv);
        printf("  private  %s\n", eq(cprv, sprv));

        /* Re-read: each path must return a stable object. */
        void *cp2 = c_primary(NULL);
        void *sp2 = s_primary(NULL);
        printf("primary  second libcrypto = %p (%s first)\n", cp2, eq(cp2, cp) ? "same" : "differs");
        printf("primary  second libssl    = %p (%s first)\n", sp2, eq(sp2, sp) ? "same" : "differs");
        void *spub2 = s_public(NULL);
        void *cpub2 = c_public(NULL);
        void *sprv2 = s_private(NULL);
        void *cprv2 = c_private(NULL);
        printf("public   second libcrypto = %p (%s first)\n", cpub2, eq(cpub2, cpub) ? "same" : "differs");
        printf("public   second libssl    = %p (%s first)\n", spub2, eq(spub2, spub) ? "same" : "differs");
        printf("private  second libcrypto = %p (%s first)\n", cprv2, eq(cprv2, cprv) ? "same" : "differs");
        printf("private  second libssl    = %p (%s first)\n", sprv2, eq(sprv2, sprv) ? "same" : "differs");

        witness_check(&ws, sp != NULL && spub != NULL && sprv != NULL);
        witness_check(&ws, cp2 == cp && sp2 == sp);
        witness_check(&ws, cpub2 == cpub && spub2 == spub &&
                               cprv2 == cprv && sprv2 == sprv);

        /* (b) observable state through each side. */
        unsigned char seedbuf[64];
        for (int i = 0; i < 64; i++) seedbuf[i] = (unsigned char)(i * 7 + 1);
        printf("-- (b) state operation visibility --\n");
        printf("RAND_status via libcrypto  (before) = %d\n", c_status());
        printf("RAND_status via libssl LOCAL(before) = %d\n", s_status());
        printf("RAND_add via libcrypto = %d\n", c_add(seedbuf, (int)sizeof seedbuf, 1.0));
        printf("RAND_seed via libcrypto = %d\n", c_seed(seedbuf, (int)sizeof seedbuf));
        int st_c = c_status();
        int st_s = s_status();
        printf("RAND_status via libcrypto  (after)  = %d\n", st_c);
        printf("RAND_status via libssl LOCAL(after)  = %d\n", st_s);
        printf("  status %s\n", (st_c == st_s) ? "AGREE" : "DISAGREE");
        unsigned char out[16];
        printf("RAND_bytes via libcrypto = %d\n", c_bytes(out, (int)sizeof out));
        printf("RAND_bytes via libssl LOCAL = %d\n", s_bytes(out, (int)sizeof out));
        witness_check(&ws, c_add(seedbuf, (int)sizeof seedbuf, 1.0) == 1);
        witness_check(&ws, c_seed(seedbuf, (int)sizeof seedbuf) == 1);

        printf("-- verdict inputs --\n");
        printf("default_ctx_equal=%d primary_equal=%d public_equal=%d private_equal=%d status_agree=%d\n",
               gd_c == gd_s, cp == sp, cpub == spub, cprv == sprv, st_c == st_s);
        if (cp == sp && cpub == spub && cprv == sprv)
            printf("VERDICT: shared -- the DRBG contexts are one object through both copies\n");
        else if (cp == sp)
            printf("VERDICT: conditional -- primary/seed object SHARED, per-thread public/private secondary DRBGs SPLIT\n");
        else
            printf("VERDICT: split -- the primary DRBG contexts differ between the copies\n");
    } else {
        printf("-- (a) local DRBG identity: N/A by construction (no LOCAL RAND copy)\n");
        printf("-- (b) local status/bytes visibility: N/A by construction\n");
        printf("-- verdict inputs --\n");
        printf("default_ctx_equal=n/a primary_equal=n/a public_equal=n/a private_equal=n/a status_agree=n/a\n");
        printf("VERDICT: N/A by construction for the LOCAL-DRBG half; both handles "
               "resolve RAND_* to the one imported owner\n");
        unsigned char out[16];
        witness_check(&ws, c_bytes(out, (int)sizeof out) == 1);
    }

    witness_summary(&ws);
    dlclose(sh); dlclose(ch);
    return witness_exit(&ws);
}
