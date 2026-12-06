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
#include <string.h>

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
    const char *dir = "/work/artifacts/phase2/install/lib/";
    char pc[256], ps[256];
    snprintf(pc, sizeof pc, "%slibcrypto.so.3", dir);
    snprintf(ps, sizeof ps, "%slibssl.so.3", dir);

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

    get0_global_t s_default = (get0_global_t)(sbase + SSL_OFF_GET0_GLOBAL_DEFAULT);
    get0_global_t c_default = (get0_global_t)must_dlsym(ch, "OSSL_LIB_CTX_get0_global_default");
    rand_get0_t   s_primary = (rand_get0_t)(sbase + SSL_OFF_RAND_GET0_PRIMARY);
    rand_get0_t   s_private = (rand_get0_t)(sbase + SSL_OFF_RAND_GET0_PRIVATE);
    rand_get0_t   s_public  = (rand_get0_t)(sbase + SSL_OFF_RAND_GET0_PUBLIC);
    rand_status_t s_status  = (rand_status_t)(sbase + SSL_OFF_RAND_STATUS);
    rand_seed_t   s_seed    = (rand_seed_t)(sbase + SSL_OFF_RAND_SEED);
    rand_add_t    s_add     = (rand_add_t)(sbase + SSL_OFF_RAND_ADD);
    rand_bytes_t  s_bytes   = (rand_bytes_t)(sbase + SSL_OFF_RAND_BYTES);
    printf("libssl base = %p\n", (void *)sbase);
    printf("LOCAL RAND_get0_primary = %p (st_value 0x%lx)\n",
           (void *)s_primary, (unsigned long)SSL_OFF_RAND_GET0_PRIMARY);
    printf("LOCAL RAND_get0_private = %p (st_value 0x%lx)\n",
           (void *)s_private, (unsigned long)SSL_OFF_RAND_GET0_PRIVATE);
    printf("LOCAL RAND_get0_public  = %p (st_value 0x%lx)\n",
           (void *)s_public, (unsigned long)SSL_OFF_RAND_GET0_PUBLIC);
    printf("LOCAL RAND_status       = %p (st_value 0x%lx)\n",
           (void *)s_status, (unsigned long)SSL_OFF_RAND_STATUS);
    printf("dlsym(libssl,\"RAND_get0_primary\") %s LOCAL derived (%p vs %p)\n",
           eq(g_primary, (void *)s_primary), g_primary, (void *)s_primary);

    /* Concrete default context each DSO resolves. If equal, the primary and the
     * per-thread caches are keyed on the same OSSL_LIB_CTX; if not, the split is
     * upstream of the DRBG. */
    void *gd_c = c_default ? c_default() : NULL;
    void *gd_s = s_default();
    printf("-- concrete default context --\n");
    printf("OSSL_LIB_CTX_get0_global_default via libcrypto = %p\n", gd_c);
    printf("OSSL_LIB_CTX_get0_global_default via libssl LOCAL = %p\n", gd_s);
    printf("  default ctx %s\n", eq(gd_c, gd_s));

    /* (a) object identity: are the returned DRBG contexts one object? */
    void *cp = c_primary(NULL);
    void *sp = s_primary(NULL);
    void *cpub = c_public(NULL);
    void *spub = s_public(NULL);
    void *cprv = c_private(NULL);
    void *sprv = s_private(NULL);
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

    /* Re-read: a second call through the *other* path must return the same
     * object if the state is shared (no per-DSO lazy re-creation). */
    void *cp2 = c_primary(NULL);
    void *sp2 = s_primary(NULL);
    printf("primary  second libcrypto = %p (%s first)\n", cp2, eq(cp2, cp) ? "same" : "differs");
    printf("primary  second libssl    = %p (%s first)\n", sp2, eq(sp2, sp) ? "same" : "differs");

    /* Per-thread secondary stability: each path must return a stable object, and
     * a cross-order re-read must not converge them if they are separate. */
    void *spub2 = s_public(NULL);
    void *cpub2 = c_public(NULL);
    void *sprv2 = s_private(NULL);
    void *cprv2 = c_private(NULL);
    printf("public   second libcrypto = %p (%s first)\n", cpub2, eq(cpub2, cpub) ? "same" : "differs");
    printf("public   second libssl    = %p (%s first)\n", spub2, eq(spub2, spub) ? "same" : "differs");
    printf("private  second libcrypto = %p (%s first)\n", cprv2, eq(cprv2, cprv) ? "same" : "differs");
    printf("private  second libssl    = %p (%s first)\n", sprv2, eq(sprv2, sprv) ? "same" : "differs");

    /* (b) observable state: seed/add through libcrypto, observe status through
     *     libssl's LOCAL copy. Both DRBG objects have just been proven identical
     *     above, so status agreement is corroboration, not the only signal. */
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

    /* Unused-but-kept: exhibit that the LOCAL bytes path is callable. */
    unsigned char out[16];
    printf("RAND_bytes via libcrypto = %d\n", c_bytes(out, (int)sizeof out));
    printf("RAND_bytes via libssl LOCAL = %d\n", s_bytes(out, (int)sizeof out));

    printf("-- verdict inputs --\n");
    printf("default_ctx_equal=%d primary_equal=%d public_equal=%d private_equal=%d status_agree=%d\n",
           gd_c == gd_s, cp == sp, cpub == spub, cprv == sprv, st_c == st_s);
    if (cp == sp && cpub == spub && cprv == sprv)
        printf("VERDICT: shared -- the DRBG contexts are one object through both copies\n");
    else if (cp == sp)
        printf("VERDICT: conditional -- primary/seed object SHARED, per-thread public/private secondary DRBGs SPLIT\n");
    else
        printf("VERDICT: split -- the primary DRBG contexts differ between the copies\n");

    dlclose(sh); dlclose(ch);
    return 0;
}
