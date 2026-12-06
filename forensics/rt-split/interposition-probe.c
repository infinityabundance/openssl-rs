/*
 * interposition-probe.c — observes the two witnessed classes (error queue and
 * allocator funnel) under a third-party allocator interposer, and reports
 * whether the shared routing survives.
 *
 * Build/run (inside the court, no Rust build):
 *   gcc -O0 -g -o /tmp/ip interposition-probe.c -ldl
 *   LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib /tmp/ip control
 *   LD_PRELOAD=/tmp/crypto-shim.so LD_LIBRARY_PATH=... /tmp/ip shim
 *
 * The recording allocator is installed through libcrypto's exported
 * CRYPTO_set_mem_functions immediately after dlopen, before any OpenSSL API
 * call, because OPENSSL init latches ALLOW_CUSTOMIZE and later installs return
 * 0.  The wrapper delegates to libc malloc/realloc/free, so no path can be an
 * invalid free even if routing is local.
 *
 * All st_value offsets and digests are bound to:
 *   libcrypto.so.3 sha256 47af1d79f45c4a931d8490a0301ac73aefc1a96b795358dda375c99385d2eaee
 *   libssl.so.3    sha256 4071cace3162f678a94834224f7e58d589798cd8efc4163c2611cbb5c7690c22
 * They MUST be re-read for any other artefact (readelf -sW).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "witness-sym.h"

typedef void *(*malloc_fn_t)(size_t, const char *, int);
typedef void *(*realloc_fn_t)(void *, size_t, const char *, int);
typedef void  (*free_fn_t)(void *, const char *, int);
typedef int   (*set_mem_fn_t)(malloc_fn_t, realloc_fn_t, free_fn_t);

typedef void          (*err_new_t)(void);
typedef void          (*err_set_debug_t)(const char *, int, const char *);
typedef void          (*err_set_error_t)(int, int, const char *, ...);
typedef unsigned long (*err_peek_t)(void);
typedef void          (*err_clear_t)(void);

typedef void *(*bn_new_t)(void);
typedef void  (*bn_free_t)(void *);
typedef void *(*md_ctx_new_t)(void);
typedef void  (*md_ctx_free_t)(void *);
typedef const void *(*tls_method_t)(void);
typedef void *(*ssl_ctx_new_t)(const void *);
typedef void  (*ssl_ctx_free_t)(void *);

struct shim_counts {
    unsigned long long malloc_calls;
    unsigned long long realloc_calls;
    unsigned long long free_calls;
    unsigned long long cleanse_calls;
    unsigned long long rtl_next_missing;
};

/* libssl.so.3 LOCAL st_value (sha256 4071cace...), readelf -sW. */
#define SSL_OFF_CRYPTO_MALLOC   0x2047f0UL
#define SSL_OFF_CRYPTO_FREE     0x204710UL
#define SSL_OFF_MALLOC_FN       0x8be918UL
#define SSL_OFF_FREE_FN         0x8be910UL
#define SSL_OFF_ERR_NEW         0x3147d0UL
#define SSL_OFF_ERR_SET_DEBUG   0x315df0UL
#define SSL_OFF_ERR_SET_ERROR   0x578310UL
#define SSL_OFF_ERR_PEEK        0x314a30UL
#define SSL_OFF_ERR_CLEAR       0x312800UL

/* libcrypto.so.3 LOCAL st_value (sha256 47af1d79...), readelf -sW. */
#define CR_OFF_MALLOC_FN        0x904928UL
#define CR_OFF_FREE_FN          0x904920UL

#define ERR_LIB_USER 128
#define PACK(lib, reason) ((unsigned long)(((unsigned long)(lib) << 23) | (unsigned long)(reason)))
#define E_S PACK(ERR_LIB_USER, 5678)

static unsigned long g_w_malloc, g_w_realloc, g_w_free;

static void *w_malloc(size_t n, const char *f, int l)
{
    (void)f; (void)l;
    g_w_malloc++;
    return malloc(n);
}
static void *w_realloc(void *p, size_t n, const char *f, int l)
{
    (void)f; (void)l;
    g_w_realloc++;
    return realloc(p, n);
}
static void w_free(void *p, const char *f, int l)
{
    (void)f; (void)l;
    g_w_free++;
    free(p);
}

static void *must_dlopen(const char *path, int flags)
{
    void *h = dlopen(path, flags);
    if (h == NULL)
        fprintf(stderr, "dlopen(%s) failed: %s\n", path, dlerror());
    return h;
}

static void *must_dlsym(void *h, const char *name)
{
    void *p = dlsym(h, name);
    if (p == NULL)
        fprintf(stderr, "dlsym(%s) failed: %s\n", name, dlerror());
    return p;
}

static void *read_slot(uintptr_t addr)
{
    return *(void *volatile *)addr;
}

static unsigned long long shim_total(const struct shim_counts *c)
{
    return c->malloc_calls + c->realloc_calls + c->free_calls + c->cleanse_calls;
}

static void raise_with(err_new_t n, err_set_debug_t d, err_set_error_t e,
                       const char *who, int line, int reason)
{
    n();
    d("interposition-probe.c", line, who);
    e(ERR_LIB_USER, reason, NULL);
}

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "control";
    const char *dir = getenv("WITNESS_LIB");
    char pc[256], ps[256];
    if (dir == NULL)
        dir = "/work/artifacts/phase2/install/lib";
    snprintf(pc, sizeof pc, "%s/libcrypto.so.3", dir);
    snprintf(ps, sizeof ps, "%s/libssl.so.3", dir);

    void (*shim_get)(struct shim_counts *) =
        (void (*)(struct shim_counts *))dlsym(RTLD_DEFAULT, "shim_get_counts");
    const char *(*shim_id)(void) = (const char *(*)(void))dlsym(RTLD_DEFAULT, "shim_identity");
    int shim_present = (shim_get != NULL);
    struct shim_counts sc0, sc1;
    memset(&sc0, 0, sizeof sc0);
    memset(&sc1, 0, sizeof sc1);

    printf("== interposition-probe mode=%s ==\n", mode);
    printf("shim present: %s", shim_present ? "yes" : "no");
    if (shim_id != NULL)
        printf(" (%s)", shim_id());
    printf("\n");

    /* libcrypto RTLD_GLOBAL so the shim's dlsym(RTLD_NEXT) can see it, matching a
     * consumer that links libcrypto directly (it is in the global scope there). */
    void *ch = must_dlopen(pc, RTLD_NOW | RTLD_GLOBAL);
    void *sh = must_dlopen(ps, RTLD_NOW | RTLD_LOCAL);
    if (ch == NULL || sh == NULL)
        return 1;

    void *c_malloc_p = must_dlsym(ch, "CRYPTO_malloc");
    malloc_fn_t  c_malloc = (malloc_fn_t)c_malloc_p;
    free_fn_t    c_free   = (free_fn_t)must_dlsym(ch, "CRYPTO_free");
    set_mem_fn_t c_setmem = (set_mem_fn_t)must_dlsym(ch, "CRYPTO_set_mem_functions");
    err_peek_t   c_peek   = (err_peek_t)must_dlsym(ch, "ERR_peek_error");
    err_clear_t  c_clear  = (err_clear_t)must_dlsym(ch, "ERR_clear_error");

    Dl_info info;
    if (dladdr(must_dlsym(sh, "SSL_new"), &info) == 0) { fprintf(stderr, "dladdr(SSL_new) failed\n"); return 1; }
    uintptr_t sbase = (uintptr_t)info.dli_fbase;
    if (dladdr(c_malloc_p, &info) == 0) { fprintf(stderr, "dladdr(CRYPTO_malloc) failed\n"); return 1; }
    uintptr_t cbase = (uintptr_t)info.dli_fbase;
    printf("libssl   base = 0x%lx\n", (unsigned long)sbase);
    printf("libcrypto base = 0x%lx\n", (unsigned long)cbase);

    struct witness_status ws = { 0, 0 };
    uintptr_t a_malloc = 0, a_free = 0, a_enew = 0, a_edebug = 0, a_eerr = 0;
    uintptr_t a_epeek = 0, a_eclear = 0;
    int have_malloc = witness_addr(ps, sbase, "=CRYPTO_malloc", "CRYPTO_malloc",
                                   SSL_OFF_CRYPTO_MALLOC, &a_malloc);
    int have_free = witness_addr(ps, sbase, "=CRYPTO_free", "CRYPTO_free",
                                 SSL_OFF_CRYPTO_FREE, &a_free);
    int have_enew = witness_addr(ps, sbase, "=ERR_new", "ERR_new",
                                 SSL_OFF_ERR_NEW, &a_enew);
    int have_edebug = witness_addr(ps, sbase, "=ERR_set_debug", "ERR_set_debug",
                                   SSL_OFF_ERR_SET_DEBUG, &a_edebug);
    int have_eerr = witness_addr(ps, sbase, "=ERR_set_error", "ERR_set_error",
                                 SSL_OFF_ERR_SET_ERROR, &a_eerr);
    int have_epeek = witness_addr(ps, sbase, "=ERR_peek_error", "ERR_peek_error",
                                  SSL_OFF_ERR_PEEK, &a_epeek);
    int have_eclear = witness_addr(ps, sbase, "=ERR_clear_error", "ERR_clear_error",
                                   SSL_OFF_ERR_CLEAR, &a_eclear);
    malloc_fn_t     s_malloc = (malloc_fn_t)a_malloc;
    free_fn_t       s_free   = (free_fn_t)a_free;
    err_new_t       s_new    = (err_new_t)a_enew;
    err_set_debug_t s_debug  = (err_set_debug_t)a_edebug;
    err_set_error_t s_err    = (err_set_error_t)a_eerr;
    err_peek_t      s_peek   = (err_peek_t)a_epeek;
    err_clear_t     s_clear  = (err_clear_t)a_eclear;
    int have_queue = have_enew && have_edebug && have_eerr && have_epeek && have_eclear;

    uintptr_t a_s_mfn = 0, a_s_ffn = 0, a_c_mfn = 0, a_c_ffn = 0;
    int have_s_mfn = witness_addr(ps, sbase, "3mem9MALLOC_FN", "libssl MALLOC_FN",
                                  SSL_OFF_MALLOC_FN, &a_s_mfn);
    int have_s_ffn = witness_addr(ps, sbase, "3mem7FREE_FN", "libssl FREE_FN",
                                  SSL_OFF_FREE_FN, &a_s_ffn);
    int have_c_mfn = witness_addr(pc, cbase, "3mem9MALLOC_FN", "libcrypto MALLOC_FN",
                                  CR_OFF_MALLOC_FN, &a_c_mfn);
    int have_c_ffn = witness_addr(pc, cbase, "3mem7FREE_FN", "libcrypto FREE_FN",
                                  CR_OFF_FREE_FN, &a_c_ffn);

    /* Replicate dso_shared's decision: the handle obtained with RTLD_NOLOAD names the already
     * loaded object, so its own definition is authoritative and the global scope (a shim
     * included) is not consulted. Sharing requires the handle to resolve and the symbol to be
     * non-null. */
    printf("-- allocator routing precondition (dso_shared::resolve_shared_symbol) --\n");
    {
        void *sib = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_NOLOAD);
        const char *names[3] = { "CRYPTO_malloc", "CRYPTO_realloc", "CRYPTO_free" };
        int ok = 1;
        for (int i = 0; i < 3; i++) {
            void *own = (sib != NULL) ? dlsym(sib, names[i]) : NULL;
            void *global = dlsym(RTLD_DEFAULT, names[i]);
            printf("  %s: sibling-handle=%p global=%p nonnull=%d\n",
                   names[i], own, global, own != NULL);
            if (own == NULL)
                ok = 0;
        }
        printf("  triple all-sibling: %d (1 => is_shared() would be true)\n", ok);
    }

    printf("hook slots before install: libcrypto MALLOC_FN=%p FREE_FN=%p ; libssl MALLOC_FN=%p FREE_FN=%p\n",
           have_c_mfn ? read_slot(a_c_mfn) : NULL,
           have_c_ffn ? read_slot(a_c_ffn) : NULL,
           have_s_mfn ? read_slot(a_s_mfn) : NULL,
           have_s_ffn ? read_slot(a_s_ffn) : NULL);

    /* Install the recorder BEFORE any OpenSSL API call. */
    int rc = (c_setmem != NULL) ? c_setmem(w_malloc, w_realloc, w_free) : -1;
    printf("install recorder via libcrypto CRYPTO_set_mem_functions: rc=%d\n", rc);
    witness_check(&ws, rc == 1);
    printf("hook slots after install:  libcrypto MALLOC_FN=%p FREE_FN=%p ; libssl MALLOC_FN=%p FREE_FN=%p\n",
           have_c_mfn ? read_slot(a_c_mfn) : NULL,
           have_c_ffn ? read_slot(a_c_ffn) : NULL,
           have_s_mfn ? read_slot(a_s_mfn) : NULL,
           have_s_ffn ? read_slot(a_s_ffn) : NULL);
    if (have_c_ffn)
        witness_check(&ws, read_slot(a_c_ffn) == (void *)w_free);
    if (have_c_mfn)
        witness_check(&ws, read_slot(a_c_mfn) == (void *)w_malloc);
    /* libssl's DATA copy of the hook slot is not written by an install that
     * targeted libcrypto; equality is reported, not asserted. */

    /* (a) is the shim entered at all? */
    printf("-- (a) shim entry --\n");
    {
        malloc_fn_t g_malloc = (malloc_fn_t)dlsym(RTLD_DEFAULT, "CRYPTO_malloc");
        free_fn_t   g_free   = (free_fn_t)dlsym(RTLD_DEFAULT, "CRYPTO_free");
        printf("dlsym(RTLD_DEFAULT,CRYPTO_malloc) = %p\n", (void *)g_malloc);
        printf("dlsym(libcrypto_handle,CRYPTO_malloc) = %p\n", c_malloc_p);
        printf("global == libcrypto-own: %d (0 => interposed)\n", (void *)g_malloc == c_malloc_p);

        unsigned long r0 = g_w_malloc;
        if (shim_get != NULL) shim_get(&sc0);
        void *p = g_malloc(64, "probe/direct-global", 1);
        if (shim_get != NULL) shim_get(&sc1);
        printf("a1 direct RTLD_DEFAULT CRYPTO_malloc: shim %llu->%llu entered=%d ; recorder fired=%lu\n",
               shim_total(&sc0), shim_total(&sc1), shim_total(&sc1) > shim_total(&sc0),
               g_w_malloc - r0);
        witness_check(&ws, g_w_malloc - r0 == 1);
        g_free(p, "probe/direct-global", 2);
    }
    {
        bn_new_t bn_new = (bn_new_t)dlsym(ch, "BN_new");
        bn_free_t bn_free = (bn_free_t)dlsym(ch, "BN_free");
        unsigned long r0 = g_w_malloc;
        if (shim_get != NULL) shim_get(&sc0);
        void *bn = (bn_new != NULL) ? bn_new() : NULL;
        if (shim_get != NULL) shim_get(&sc1);
        printf("a2 libcrypto BN_new: shim %llu->%llu entered=%d ; recorder fired=%lu (bn=%p)\n",
               shim_total(&sc0), shim_total(&sc1), shim_total(&sc1) > shim_total(&sc0),
               g_w_malloc - r0, bn);
        /* BN_new allocates lazily, so a zero recorder delta here is normal;
         * only its non-NULL result is asserted. */
        witness_check(&ws, bn != NULL);
        if (bn != NULL && bn_free != NULL) bn_free(bn);
    }
    {
        md_ctx_new_t md_new = (md_ctx_new_t)dlsym(ch, "EVP_MD_CTX_new");
        md_ctx_free_t md_free = (md_ctx_free_t)dlsym(ch, "EVP_MD_CTX_free");
        unsigned long r0 = g_w_malloc;
        if (shim_get != NULL) shim_get(&sc0);
        void *md = (md_new != NULL) ? md_new() : NULL;
        if (shim_get != NULL) shim_get(&sc1);
        printf("a3 libcrypto EVP_MD_CTX_new: shim %llu->%llu entered=%d ; recorder fired=%lu (md=%p)\n",
               shim_total(&sc0), shim_total(&sc1), shim_total(&sc1) > shim_total(&sc0),
               g_w_malloc - r0, md);
        witness_check(&ws, md != NULL && g_w_malloc - r0 > 0);
        if (md != NULL && md_free != NULL) md_free(md);
    }
    {
        tls_method_t tls_method = (tls_method_t)dlsym(sh, "TLS_client_method");
        ssl_ctx_new_t ssl_ctx_new = (ssl_ctx_new_t)dlsym(sh, "SSL_CTX_new");
        ssl_ctx_free_t ssl_ctx_free = (ssl_ctx_free_t)dlsym(sh, "SSL_CTX_free");
        unsigned long r0 = g_w_malloc;
        if (shim_get != NULL) shim_get(&sc0);
        const void *meth = (tls_method != NULL) ? tls_method() : NULL;
        void *ctx = (meth != NULL && ssl_ctx_new != NULL) ? ssl_ctx_new(meth) : NULL;
        if (shim_get != NULL) shim_get(&sc1);
        printf("a4 libssl SSL_CTX_new: shim %llu->%llu entered=%d ; recorder fired=%lu (ctx=%p)\n",
               shim_total(&sc0), shim_total(&sc1), shim_total(&sc1) > shim_total(&sc0),
               g_w_malloc - r0, ctx);
        witness_check(&ws, ctx != NULL && g_w_malloc - r0 > 0);
        if (ctx != NULL && ssl_ctx_free != NULL) ssl_ctx_free(ctx);
    }

    /* (c) does libssl's LOCAL CRYPTO_malloc reach libcrypto's installed table? */
    printf("-- (c) allocator funnel --\n");
    {
        unsigned long r0 = g_w_malloc;
        void *a = c_malloc(64, "probe/libcrypto", 10);
        printf("c1 libcrypto CRYPTO_malloc via handle: recorder malloc fired=%lu (a=%p)\n",
               g_w_malloc - r0, a);
        c_free(a, "probe/libcrypto", 11);
    }
    if (have_malloc && have_free) {
        unsigned long r0 = g_w_malloc;
        if (shim_get != NULL) shim_get(&sc0);
        void *b = s_malloc(64, "probe/libssl-local", 12);
        if (shim_get != NULL) shim_get(&sc1);
        printf("c2 libssl LOCAL CRYPTO_malloc: recorder malloc fired=%lu ; shim %llu->%llu entered=%d (b=%p)\n",
               g_w_malloc - r0, shim_total(&sc0), shim_total(&sc1),
               shim_total(&sc1) > shim_total(&sc0), b);
        witness_check(&ws, b != NULL && g_w_malloc - r0 == 1);
        s_free(b, "probe/libssl-local", 13);
    } else {
        printf("c2 libssl LOCAL CRYPTO_malloc: N/A by construction\n");
    }
    printf("note: the recorder delegates to libc, so no invalid free is provoked\n");

    /* (b) error queue: raise through libssl's LOCAL path, peek through libcrypto. */
    printf("-- (b) error queue --\n");
    if (have_queue) {
        c_clear(); s_clear();
        raise_with(s_new, s_debug, s_err, "raise-through-libssl-local", 300, 5678);
        unsigned long seen_c = c_peek();
        unsigned long seen_s = s_peek();
        printf("ssl-LOCAL raise: libcrypto sees 0x%08lx, libssl-LOCAL sees 0x%08lx (expect 0x%08lx)\n",
               seen_c, seen_s, E_S);
        printf("queue shared: %d (1 => libcrypto's peek sees libssl's local raise)\n",
               seen_c == E_S && seen_s == E_S);
        witness_check(&ws, seen_c == E_S && seen_s == E_S);
        c_clear(); s_clear();
    } else {
        printf("libssl LOCAL error queue: N/A by construction\n");
    }

    if (shim_get != NULL) {
        shim_get(&sc1);
        printf("-- shim counters (final) --\n");
        printf("malloc=%llu realloc=%llu free=%llu cleanse=%llu rtl_next_missing=%llu\n",
               sc1.malloc_calls, sc1.realloc_calls, sc1.free_calls,
               sc1.cleanse_calls, sc1.rtl_next_missing);
    }

    printf("== end mode %s ==\n", mode);
    witness_summary(&ws);
    dlclose(sh);
    dlclose(ch);
    return witness_exit(&ws);
}
