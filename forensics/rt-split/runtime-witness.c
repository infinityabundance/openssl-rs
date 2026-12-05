/*
 * runtime-witness.c — prove at runtime that the error queue is duplicated
 * between libcrypto.so.3 and libssl.so.3 in the phase2 artefacts.
 *
 * Build/run (inside the court, no Rust build):
 *   gcc -O0 -g -o /tmp/rtw /work/forensics/rt-split/runtime-witness.c -ldl
 *   LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib /tmp/rtw
 *
 * Why not dlsym() for libssl's copy: libssl.so.3 carries its error module as
 * LOCAL symbols (not exported), so dlsym(ssl_handle, "ERR_new") falls through
 * to the dependency libcrypto.so.3 and returns libcrypto's GLOBAL symbol. The
 * libssl copy is reached at  dladdr(libssl export)->dli_fbase + st_value  using
 * the LOCAL offsets from readelf/nm; they are bound to the DSO digests recorded
 * in RUNTIME-WITNESS.md.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef void          (*err_new_t)(void);
typedef void          (*err_set_debug_t)(const char *, int, const char *);
typedef void          (*err_set_error_t)(int, int, const char *, ...);
typedef unsigned long (*err_peek_t)(void);
typedef unsigned long (*err_get_t)(void);
typedef void          (*err_clear_t)(void);
typedef void         *(*err_get_state_t)(void);

/* LOCAL symbol offsets in libssl.so.3 (sha256 a281a757...), readelf -sW. */
#define SSL_OFF_ERR_NEW        0x49c9a0UL
#define SSL_OFF_ERR_SET_DEBUG  0x49de20UL
#define SSL_OFF_ERR_SET_ERROR  0x5723a0UL
#define SSL_OFF_ERR_PEEK       0x49cb70UL
#define SSL_OFF_ERR_GET        0x49c470UL
#define SSL_OFF_ERR_CLEAR      0x49aee0UL

#define ERR_LIB_USER 128
#define PACK(lib, reason) ((unsigned long)(((unsigned long)(lib) << 23) | (unsigned long)(reason)))
#define E_C PACK(ERR_LIB_USER, 1234)
#define E_S PACK(ERR_LIB_USER, 5678)

static void *must_dlopen(const char *path)
{
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (h == NULL) {
        fprintf(stderr, "dlopen(%s) failed: %s\n", path, dlerror());
    }
    return h;
}

static void *must_dlsym(void *h, const char *name)
{
    void *p = dlsym(h, name);
    if (p == NULL) {
        fprintf(stderr, "dlsym(%s) failed: %s\n", name, dlerror());
    }
    return p;
}

static int phdr_cb(struct dl_phdr_info *info, size_t sz, void *data)
{
    (void)sz;
    (void)data;
    if (info->dlpi_name != NULL && info->dlpi_name[0] != '\0') {
        printf("LOADED: %s\n", info->dlpi_name);
    }
    return 0;
}

static void raise_with(err_new_t n, err_set_debug_t d, err_set_error_t e,
                       const char *who, int line, int reason)
{
    n();
    d("runtime-witness.c", line, who);
    e(ERR_LIB_USER, reason, NULL);
}

int main(void)
{
    const char *dir = "/work/artifacts/phase2/install/lib/";
    char pc[256], ps[256];
    snprintf(pc, sizeof pc, "%slibcrypto.so.3", dir);
    snprintf(ps, sizeof ps, "%slibssl.so.3", dir);

    void *ch = must_dlopen(pc);
    void *sh = must_dlopen(ps);
    if (ch == NULL || sh == NULL) {
        return 1;
    }
    printf("handle libcrypto = %p\n", ch);
    printf("handle libssl   = %p\n", sh);
    printf("-- objects the loader actually mapped --\n");
    dl_iterate_phdr(phdr_cb, NULL);

    /* libcrypto copy: exported GLOBAL symbols, picked by name from its handle. */
    err_new_t       c_new   = (err_new_t)must_dlsym(ch, "ERR_new");
    err_set_debug_t c_debug = (err_set_debug_t)must_dlsym(ch, "ERR_set_debug");
    err_set_error_t c_err   = (err_set_error_t)must_dlsym(ch, "ERR_set_error");
    err_peek_t      c_peek  = (err_peek_t)must_dlsym(ch, "ERR_peek_error");
    err_get_t       c_get   = (err_get_t)must_dlsym(ch, "ERR_get_error");
    err_clear_t     c_clear = (err_clear_t)must_dlsym(ch, "ERR_clear_error");

    /* What dlsym() returns for the same name from each handle. libssl does not
     * export its ERR_* copy, so the loader resolves the name through its
     * NEEDED libcrypto. They should be the same address. */
    void *new_via_c = dlsym(ch, "ERR_new");
    void *new_via_s = dlsym(sh, "ERR_new");
    printf("dlsym(libcrypto,\"ERR_new\") = %p\n", new_via_c);
    printf("dlsym(libssl,   \"ERR_new\") = %p\n", new_via_s);

    /* The crate bridges the two copies through libcrypto's exported
     * ERR_get_state (runtime::dso_shared::err_state_ptr). If both handles
     * resolve that symbol and it returns the same pointer, the per-thread
     * queue is one object even though two symbol copies were emitted. */
    void *gs_c = dlsym(ch, "ERR_get_state");
    void *gs_s = dlsym(sh, "ERR_get_state");
    printf("dlsym(libcrypto,\"ERR_get_state\") = %p\n", gs_c);
    printf("dlsym(libssl,   \"ERR_get_state\") = %p\n", gs_s);
    if (gs_c != NULL) {
        printf("ERR_get_state() via libcrypto = %p\n", ((err_get_state_t)gs_c)());
    }
    if (gs_s != NULL) {
        printf("ERR_get_state() via libssl   = %p\n", ((err_get_state_t)gs_s)());
    }

    /* libssl copy: base of the libssl mapping + LOCAL symbol offsets. */
    void *ssl_new_sym = must_dlsym(sh, "SSL_new");
    Dl_info info;
    if (ssl_new_sym == NULL || dladdr(ssl_new_sym, &info) == 0) {
        fprintf(stderr, "dladdr(SSL_new) failed\n");
        return 1;
    }
    uintptr_t sbase = (uintptr_t)info.dli_fbase;
    printf("SSL_new   is in %s at base %p\n", info.dli_fname, (void *)sbase);
    {
        Dl_info ci;
        if (new_via_c != NULL && dladdr(new_via_c, &ci) != 0) {
            printf("ERR_new   is in %s at base %p (st_value 0x%lx)\n",
                   ci.dli_fname, ci.dli_fbase,
                   (uintptr_t)new_via_c - (uintptr_t)ci.dli_fbase);
        }
    }
    err_new_t       s_new   = (err_new_t)(sbase + SSL_OFF_ERR_NEW);
    err_set_debug_t s_debug = (err_set_debug_t)(sbase + SSL_OFF_ERR_SET_DEBUG);
    err_set_error_t s_err   = (err_set_error_t)(sbase + SSL_OFF_ERR_SET_ERROR);
    err_peek_t      s_peek  = (err_peek_t)(sbase + SSL_OFF_ERR_PEEK);
    err_clear_t     s_clear = (err_clear_t)(sbase + SSL_OFF_ERR_CLEAR);
    printf("libssl base = %p; libcrypto ERR_new = %p; libssl ERR_new = %p\n",
           (void *)sbase, new_via_c, (void *)s_new);

    /* Start clean in both copies. */
    c_clear();
    s_clear();

    /* (1)+(2) Raise through libcrypto's copy, read both queues. */
    raise_with(c_new, c_debug, c_err, "raise-through-libcrypto", 100, 1234);
    unsigned long v1 = c_peek();   /* libcrypto read */
    unsigned long v2 = s_peek();   /* libssl read    */

    /* Drain libcrypto (peek left it) and reset libssl. */
    (void)c_get();
    s_clear();

    /* (3)+(4) Raise through libssl's copy, read both queues. */
    raise_with(s_new, s_debug, s_err, "raise-through-libssl", 200, 5678);
    unsigned long v3 = c_peek();   /* libcrypto read */
    unsigned long v4 = s_peek();   /* libssl read    */

    /* End-to-end through the real public libssl entry point: SSL_new(NULL)
     * raises SSL_R_NULL_SSL_CTX via libssl's own error module. */
    c_clear();
    s_clear();
    void *(*ssl_new)(void *) = (void *(*)(void *))ssl_new_sym;
    void *ret = ssl_new(NULL);
    unsigned long v5 = c_peek();   /* libcrypto read of libssl's raise */
    unsigned long v6 = s_peek();   /* libssl read of libssl's raise    */

    printf("-- four observed values --\n");
    printf("v1 crypto-raised, read via libcrypto = 0x%08lx (expected 0x%08lx)\n", v1, E_C);
    printf("v2 crypto-raised, read via libssl    = 0x%08lx (expected 0x0)\n", v2);
    printf("v3 ssl-raised,    read via libcrypto = 0x%08lx (expected 0x0)\n", v3);
    printf("v4 ssl-raised,    read via libssl    = 0x%08lx (expected 0x%08lx)\n", v4, E_S);
    printf("-- end-to-end via SSL_new(NULL) --\n");
    printf("SSL_new(NULL) returned %p\n", ret);
    printf("v5 SSL_new raise, read via libcrypto = 0x%08lx (expected 0x0)\n", v5);
    printf("v6 SSL_new raise, read via libssl    = 0x%08lx (expected nonzero)\n", v6);

    dlclose(sh);
    dlclose(ch);
    return 0;
}
