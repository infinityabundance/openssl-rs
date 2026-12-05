/*
 * allocator-witness.c — test, at runtime, whether the allocator hooks
 * (MALLOC_FN / REALLOC_FN / FREE_FN) are shared or split between the two DSOs
 * of the phase2 artefacts, and whether a block allocated in one DSO can be
 * released through the other's copy without a cross-allocator mismatch.
 *
 * Build/run (inside the court, no Rust build):
 *   gcc -O0 -g -o /tmp/aw allocator-witness.c -ldl
 *   LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib /tmp/aw default
 *   LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib /tmp/aw install
 *
 * The digests and st_value offsets below are bound to:
 *   libcrypto.so.3 sha256 605ae6c24fae1bb2f671f991cabafa847bb4a9b29bbe10768503261260e51b8c
 *   libssl.so.3    sha256 a281a7578557a0e10f744f182e85f2a28924a59962b29ebe33086370934a0b33
 * They MUST be re-read for any other artefact (readelf -sW).
 *
 * libssl.so.3 carries its whole openssl_rs runtime as LOCAL symbols, so
 * dlsym(libssl,"CRYPTO_malloc") falls through libssl's NEEDED libcrypto.so.3
 * and returns libcrypto's GLOBAL symbol. libssl's own copy is reached at
 * dladdr(libssl export)->dli_fbase + st_value.
 *
 * Modes:
 *   default — shipped configuration (no CRYPTO_set_mem_functions): compare the
 *             public/local entry points, CRYPTO_get_mem_functions results, read
 *             both DSOs' hook slots, cross-free under the libc defaults.
 *   install — a libc-delegating recording allocator is installed through
 *             libcrypto's exported CRYPTO_set_mem_functions BEFORE any CRYPTO_*
 *             allocation; then observe whether libssl's LOCAL CRYPTO_malloc /
 *             CRYPTO_free forward to that single installed table. The wrapper
 *             delegates to libc malloc/realloc/free, so no path can be an
 *             invalid free even if routing were local.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void *(*malloc_fn_t)(size_t, const char *, int);
typedef void *(*realloc_fn_t)(void *, size_t, const char *, int);
typedef void  (*free_fn_t)(void *, const char *, int);
typedef void  (*get_mem_fn_t)(malloc_fn_t *, realloc_fn_t *, free_fn_t *);
typedef int   (*set_mem_fn_t)(malloc_fn_t, realloc_fn_t, free_fn_t);

typedef void          (*err_new_t)(void);
typedef void          (*err_set_debug_t)(const char *, int, const char *);
typedef void          (*err_set_error_t)(int, int, const char *, ...);
typedef unsigned long (*err_peek_t)(void);
typedef void          (*err_clear_t)(void);

/* libssl.so.3 LOCAL st_value (sha256 a281a757...), readelf -sW. */
#define SSL_OFF_CRYPTO_MALLOC      0x3d8f10UL
#define SSL_OFF_CRYPTO_REALLOC     0x3d90e0UL
#define SSL_OFF_CRYPTO_FREE        0x3d8e30UL
#define SSL_OFF_CRYPTO_GETMEM      0x3d8ea0UL
#define SSL_OFF_CRYPTO_SETMEM      0x3dabe0UL
#define SSL_OFF_OPENSSL_CLEANSE    0x3ddaf0UL
#define SSL_OFF_MALLOC_FN          0x8bb408UL
#define SSL_OFF_REALLOC_FN         0x8bb3f8UL
#define SSL_OFF_FREE_FN            0x8bb400UL
#define SSL_OFF_ERR_NEW            0x49c9a0UL
#define SSL_OFF_ERR_SET_DEBUG      0x49de20UL
#define SSL_OFF_ERR_SET_ERROR      0x5723a0UL
#define SSL_OFF_ERR_PEEK           0x49cb70UL
#define SSL_OFF_ERR_CLEAR          0x49aee0UL

/* libcrypto.so.3 LOCAL st_value (sha256 605ae6c2...), readelf -sW. */
#define CR_OFF_MALLOC_FN           0x902418UL
#define CR_OFF_REALLOC_FN          0x902408UL
#define CR_OFF_FREE_FN             0x902410UL

#define ERR_LIB_USER 128
#define PACK(lib, reason) ((unsigned long)(((unsigned long)(lib) << 23) | (unsigned long)(reason)))

static int g_wrap_active;
static unsigned long g_w_malloc, g_w_realloc, g_w_free;
static void *g_last_malloc, *g_last_free;

static void *w_malloc(size_t n, const char *f, int l)
{
    (void)f; (void)l;
    g_w_malloc++;
    void *p = malloc(n);
    g_last_malloc = p;
    return p;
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
    g_last_free = p;
    free(p);
}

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

static void *read_slot(uintptr_t base, unsigned long off)
{
    return *(void *volatile *)(base + off);
}

static void raise_with(err_new_t n, err_set_debug_t d, err_set_error_t e,
                       const char *who, int line, int reason)
{
    n();
    d("allocator-witness.c", line, who);
    e(ERR_LIB_USER, reason, NULL);
}

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "default";
    int install_mode = (strcmp(mode, "install") == 0);

    const char *dir = "/work/artifacts/phase2/install/lib/";
    char pc[256], ps[256];
    snprintf(pc, sizeof pc, "%slibcrypto.so.3", dir);
    snprintf(ps, sizeof ps, "%slibssl.so.3", dir);

    printf("== mode: %s ==\n", mode);
    void *ch = must_dlopen(pc);
    void *sh = must_dlopen(ps);
    if (ch == NULL || sh == NULL) return 1;

    /* libcrypto exports */
    void *c_malloc_p  = must_dlsym(ch, "CRYPTO_malloc");
    void *c_free_p    = must_dlsym(ch, "CRYPTO_free");
    void *c_cleanse_p = must_dlsym(ch, "OPENSSL_cleanse");
    malloc_fn_t  c_malloc  = (malloc_fn_t)c_malloc_p;
    free_fn_t    c_free    = (free_fn_t)c_free_p;
    get_mem_fn_t c_getmem  = (get_mem_fn_t)must_dlsym(ch, "CRYPTO_get_mem_functions");
    set_mem_fn_t c_setmem  = (set_mem_fn_t)must_dlsym(ch, "CRYPTO_set_mem_functions");
    err_peek_t   c_peek    = (err_peek_t)must_dlsym(ch, "ERR_peek_error");
    err_clear_t  c_clear   = (err_clear_t)must_dlsym(ch, "ERR_clear_error");

    /* bases */
    Dl_info info;
    if (dladdr(must_dlsym(sh, "SSL_new"), &info) == 0) { fprintf(stderr, "dladdr(SSL_new) failed\n"); return 1; }
    uintptr_t sbase = (uintptr_t)info.dli_fbase;
    printf("libssl   base = 0x%lx (%s)\n", (unsigned long)sbase, info.dli_fname);
    if (dladdr(c_malloc_p, &info) == 0) { fprintf(stderr, "dladdr(CRYPTO_malloc) failed\n"); return 1; }
    uintptr_t cbase = (uintptr_t)info.dli_fbase;
    printf("libcrypto base = 0x%lx (%s)\n", (unsigned long)cbase, info.dli_fname);

    /* libssl LOCAL entry points */
    malloc_fn_t  s_malloc  = (malloc_fn_t)(sbase + SSL_OFF_CRYPTO_MALLOC);
    realloc_fn_t s_realloc = (realloc_fn_t)(sbase + SSL_OFF_CRYPTO_REALLOC);
    free_fn_t    s_free    = (free_fn_t)(sbase + SSL_OFF_CRYPTO_FREE);
    get_mem_fn_t s_getmem  = (get_mem_fn_t)(sbase + SSL_OFF_CRYPTO_GETMEM);
    set_mem_fn_t s_setmem  = (set_mem_fn_t)(sbase + SSL_OFF_CRYPTO_SETMEM);
    err_new_t       s_new   = (err_new_t)(sbase + SSL_OFF_ERR_NEW);
    err_set_debug_t s_debug = (err_set_debug_t)(sbase + SSL_OFF_ERR_SET_DEBUG);
    err_set_error_t s_err   = (err_set_error_t)(sbase + SSL_OFF_ERR_SET_ERROR);
    err_peek_t      s_peek  = (err_peek_t)(sbase + SSL_OFF_ERR_PEEK);
    err_clear_t     s_clear = (err_clear_t)(sbase + SSL_OFF_ERR_CLEAR);

    /* validate the offsets: computed local ptr must live in libssl */
    {
        Dl_info li;
        if (dladdr((void *)s_malloc, &li) != 0)
            printf("local CRYPTO_malloc resolves to %s at base 0x%lx (offset 0x%lx)\n",
                   li.dli_fname, (unsigned long)(uintptr_t)li.dli_fbase,
                   (unsigned long)((uintptr_t)s_malloc - (uintptr_t)li.dli_fbase));
    }

    printf("-- (a) entry-point pointer comparison --\n");
    printf("dlsym(libcrypto,\"CRYPTO_malloc\") = %p\n", c_malloc_p);
    printf("dlsym(libssl,   \"CRYPTO_malloc\") = %p\n", must_dlsym(sh, "CRYPTO_malloc"));
    printf("libssl LOCAL    CRYPTO_malloc    = %p  (crypto==%p local==%p)\n",
           (void *)s_malloc, c_malloc_p, c_malloc_p);
    printf("dlsym(libcrypto,\"CRYPTO_free\")   = %p\n", c_free_p);
    printf("dlsym(libssl,   \"CRYPTO_free\")   = %p\n", must_dlsym(sh, "CRYPTO_free"));
    printf("libssl LOCAL    CRYPTO_free      = %p\n", (void *)s_free);
    printf("dlsym(libcrypto,\"OPENSSL_cleanse\")= %p\n", c_cleanse_p);
    printf("dlsym(libssl,   \"OPENSSL_cleanse\")= %p\n", must_dlsym(sh, "OPENSSL_cleanse"));
    printf("libssl LOCAL    OPENSSL_cleanse  = %p\n",
           (void *)(sbase + SSL_OFF_OPENSSL_CLEANSE));

    printf("-- CRYPTO_get_mem_functions --\n");
    {
        malloc_fn_t cm = NULL, sm = NULL; realloc_fn_t cr = NULL, sr = NULL; free_fn_t cf = NULL, sf = NULL;
        c_getmem(&cm, &cr, &cf);
        s_getmem(&sm, &sr, &sf);
        printf("libcrypto reports malloc=%p realloc=%p free=%p\n",
               (void *)cm, (void *)cr, (void *)cf);
        printf("libssl   reports malloc=%p realloc=%p free=%p\n",
               (void *)sm, (void *)sr, (void *)sf);
        printf("get_mem malloc equal=%d  free equal=%d\n",
               (void *)cm == (void *)sm, (void *)cf == (void *)sf);
    }

    printf("-- hook slots (MALLOC_FN/REALLOC_FN/FREE_FN) before any install --\n");
    {
        void *cm = read_slot(cbase, CR_OFF_MALLOC_FN), *cr = read_slot(cbase, CR_OFF_REALLOC_FN),
             *cf = read_slot(cbase, CR_OFF_FREE_FN);
        void *sm = read_slot(sbase, SSL_OFF_MALLOC_FN), *sr = read_slot(sbase, SSL_OFF_REALLOC_FN),
             *sf = read_slot(sbase, SSL_OFF_FREE_FN);
        printf("libcrypto MALLOC_FN=%p REALLOC_FN=%p FREE_FN=%p\n", cm, cr, cf);
        printf("libssl   MALLOC_FN=%p REALLOC_FN=%p FREE_FN=%p\n", sm, sr, sf);
        printf("hook FREE_FN equal=%d (both null => both use libc default free)\n", cf == sf);
    }

    if (install_mode) {
        int rc = c_setmem(w_malloc, w_realloc, w_free);
        printf("-- instalment via libcrypto CRYPTO_set_mem_functions: rc=%d --\n", rc);
        if (rc != 1) {
            printf("install refused (ALLOW_CUSTOMIZE already latched); wrapper phase skipped\n");
        } else {
            g_wrap_active = 1;
            void *cf = read_slot(cbase, CR_OFF_FREE_FN), *sf = read_slot(sbase, SSL_OFF_FREE_FN);
            void *cm = read_slot(cbase, CR_OFF_MALLOC_FN), *sm = read_slot(sbase, SSL_OFF_MALLOC_FN);
            printf("after install: libcrypto MALLOC_FN=%p FREE_FN=%p\n", cm, cf);
            printf("after install: libssl   MALLOC_FN=%p FREE_FN=%p\n", sm, sf);
            printf("storage equality MALLOC_FN=%d FREE_FN=%d (split if 0)\n", cm == sm, cf == sf);
            printf("libcrypto FREE_FN == w_free: %d; libssl FREE_FN == w_free: %d\n",
                   cf == (void *)w_free, sf == (void *)w_free);

            /* Does libssl's LOCAL allocator funnel reach the one installed table? */
            unsigned long m0 = g_w_malloc, f0 = g_w_free;
            void *p = s_malloc(64, "witness/libssl-local", 1);
            printf("libssl LOCAL CRYPTO_malloc(64) = %p; wrapper malloc fired=%lu\n",
                   p, g_w_malloc - m0);
            s_free(p, "witness/libssl-local", 2);
            printf("libssl LOCAL CRYPTO_free     -> wrapper free fired=%lu\n", g_w_free - f0);

            /* Cross-DSO: allocate via libcrypto export, free via libssl LOCAL. */
            m0 = g_w_malloc; f0 = g_w_free;
            void *q = c_malloc(64, "witness/libcrypto", 3);
            printf("libcrypto CRYPTO_malloc(64) = %p; wrapper malloc fired=%lu\n",
                   q, g_w_malloc - m0);
            s_free(q, "witness/libssl-local-cross", 4);
            printf("cross free via libssl LOCAL -> wrapper free fired=%lu (1 => routed to the same table)\n",
                   g_w_free - f0);
        }
    } else {
        printf("-- (c) cross-free under the shipped libc defaults --\n");
        void *cf = read_slot(cbase, CR_OFF_FREE_FN), *sf = read_slot(sbase, SSL_OFF_FREE_FN);
        if (cf != sf) {
            printf("FREE_FN hooks differ (%p vs %p): refusing to provoke a cross free\n", cf, sf);
        } else {
            void *p = c_malloc(64, "witness/libcrypto", 10);
            printf("libcrypto CRYPTO_malloc(64) = %p\n", p);
            s_free(p, "witness/libssl-local", 11);
            printf("freed that block via libssl LOCAL CRYPTO_free: ok\n");
            void *q = s_malloc(64, "witness/libssl-local", 12);
            printf("libssl LOCAL CRYPTO_malloc(64) = %p\n", q);
            c_free(q, "witness/libcrypto", 13);
            printf("freed that block via libcrypto CRYPTO_free: ok\n");
        }
    }

    printf("-- (b) is allocator().is_shared() true? (queue-witness inference) --\n");
    c_clear(); s_clear();
    raise_with(s_new, s_debug, s_err, "raise-through-libssl-local", 300, 4321);
    unsigned long seen = c_peek();
    printf("raise via libssl LOCAL ERR_new, read via libcrypto ERR_peek_error = 0x%08lx (expect 0x%08lx)\n",
           seen, PACK(ERR_LIB_USER, 4321));
    printf("cross-visible => libssl err_state_ptr took the shared branch => is_shared() true: %d\n",
           seen == PACK(ERR_LIB_USER, 4321));
    c_clear(); s_clear();

    printf("== end mode %s ==\n", mode);
    dlclose(sh); dlclose(ch);
    return 0;
}
