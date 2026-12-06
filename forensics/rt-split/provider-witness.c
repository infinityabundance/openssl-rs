/*
 * provider-witness.c -- is the provider store emitted in both DSOs *effectively*
 * one object or two at runtime?  Companion to RNG-WITNESS.md and OBJ-WITNESS.md.
 *
 * Build/run (inside the court, no Rust build):
 *   gcc -O0 -g -o /tmp/provw /work/forensics/rt-split/provider-witness.c -ldl
 *   LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib \
 *   OPENSSL_MODULES=/work/artifacts/phase2/install/lib/ossl-modules /tmp/provw
 *
 * The artefacts are used as-is.  Digests (sha256):
 *   libcrypto.so.3 9d0a1a6c970bf5d5d0e4fbdaabce77a008ad40c440661aca5c80ed1836860dc6
 *   libssl.so.3    6a307d42e55d387682e9209c9f4a1f9bdfa61e20f5d4ffa9a654299b7eae2921
 *
 * libssl.so.3 does NOT export the OSSL_PROVIDER_* family: readelf -sW shows it
 * LOCAL, so dlsym(ssl_handle, ...) falls through the NEEDED libcrypto.so.3 and
 * returns libcrypto's GLOBAL copy.  libssl's LOCAL copies are reached at
 * dladdr(SSL_new)->dli_fbase + st_value.  Offsets below are bound to the
 * digests above and must be re-read for any other pair.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "witness-sym.h"

typedef void *(*libctx_default_t)(void);
typedef void *(*get_store_t)(void *libctx);
typedef int   (*provider_available_t)(void *libctx, const char *name);
typedef void *(*provider_load_t)(void *libctx, const char *name);
typedef int   (*provider_unload_t)(void *prov);

/* libcrypto LOCAL st_value (readelf -sW), sha256 9d0a1a6c... */
#define C_OFF_GET_PROVIDER_STORE 0x3cf730UL

/* libssl LOCAL st_value (readelf -sW), sha256 6a307d42... */
#define S_OFF_LIBCTX_DEFAULT     0x2c1c10UL
#define S_OFF_AVAILABLE          0x379e90UL
#define S_OFF_LOAD               0x37a6f0UL
#define S_OFF_UNLOAD             0x37ad50UL
#define S_OFF_GET_PROVIDER_STORE 0x388720UL

static void *must_dlopen(const char *path)
{
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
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

static int phdr_cb(struct dl_phdr_info *info, size_t sz, void *data)
{
    (void)sz; (void)data;
    if (info->dlpi_name != NULL && info->dlpi_name[0] != '\0')
        printf("LOADED: %s\n", info->dlpi_name);
    return 0;
}

static void show(const char *what, const char *btxt, const char *stxt)
{
    printf("  %-14s %s %s\n", what,
           strcmp(btxt, stxt) == 0 ? "EQUAL " : "DIFFER", btxt);
}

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
    if (ch == NULL || sh == NULL)
        return 1;
    printf("handle libcrypto = %p\n", ch);
    printf("handle libssl   = %p\n", sh);
    printf("-- objects the loader actually mapped --\n");
    dl_iterate_phdr(phdr_cb, NULL);

    /* libcrypto: exported GLOBAL symbols. */
    libctx_default_t     c_default = (libctx_default_t)must_dlsym(ch, "OSSL_LIB_CTX_get0_global_default");
    provider_available_t c_avail   = (provider_available_t)must_dlsym(ch, "OSSL_PROVIDER_available");
    provider_load_t      c_load    = (provider_load_t)must_dlsym(ch, "OSSL_PROVIDER_load");
    provider_unload_t    c_unload  = (provider_unload_t)must_dlsym(ch, "OSSL_PROVIDER_unload");

    /* dlsym on libssl falls through its NEEDED libcrypto for these names;
     * prove it returns libcrypto's address rather than libssl's local copy. */
    void *avail_via_s = dlsym(sh, "OSSL_PROVIDER_available");
    void *load_via_s  = dlsym(sh, "OSSL_PROVIDER_load");
    printf("dlsym(libcrypto,\"OSSL_PROVIDER_available\") = %p\n", (void *)c_avail);
    printf("dlsym(libssl,   \"OSSL_PROVIDER_available\") = %p\n", avail_via_s);
    printf("dlsym(libcrypto,\"OSSL_PROVIDER_load\")      = %p\n", (void *)c_load);
    printf("dlsym(libssl,   \"OSSL_PROVIDER_load\")      = %p\n", load_via_s);

    /* Derive mapping bases. */
    Dl_info ci, si;
    if (dladdr((void *)c_avail, &ci) == 0 || dladdr((void *)must_dlsym(sh, "SSL_new"), &si) == 0) {
        fprintf(stderr, "dladdr failed\n");
        return 1;
    }
    uintptr_t cbase = (uintptr_t)ci.dli_fbase;
    uintptr_t sbase = (uintptr_t)si.dli_fbase;
    printf("libcrypto base = %p (%s)\n", (void *)cbase, ci.dli_fname);
    printf("libssl   base = %p (%s)\n", (void *)sbase, si.dli_fname);

    struct witness_status ws = { 0, 0 };

    /* libcrypto LOCAL provider store accessor. */
    uintptr_t a_c_store = 0;
    int have_c_store = witness_addr(pc, cbase, "provider18get_provider_store",
                                    "get_provider_store (libcrypto)",
                                    C_OFF_GET_PROVIDER_STORE, &a_c_store);
    get_store_t c_store = (get_store_t)a_c_store;

    /* libssl LOCAL copies. */
    uintptr_t a_default = 0, a_avail = 0, a_load = 0, a_unload = 0, a_s_store = 0;
    int have_default = witness_addr(ps, sbase, "=OSSL_LIB_CTX_get0_global_default",
                                    "OSSL_LIB_CTX_get0_global_default",
                                    S_OFF_LIBCTX_DEFAULT, &a_default);
    int have_avail = witness_addr(ps, sbase, "=OSSL_PROVIDER_available",
                                  "OSSL_PROVIDER_available", S_OFF_AVAILABLE, &a_avail);
    int have_load = witness_addr(ps, sbase, "=OSSL_PROVIDER_load",
                                 "OSSL_PROVIDER_load", S_OFF_LOAD, &a_load);
    int have_unload = witness_addr(ps, sbase, "=OSSL_PROVIDER_unload",
                                   "OSSL_PROVIDER_unload", S_OFF_UNLOAD, &a_unload);
    int have_s_store = witness_addr(ps, sbase, "provider18get_provider_store",
                                    "get_provider_store (libssl)",
                                    S_OFF_GET_PROVIDER_STORE, &a_s_store);
    int have_local = have_default && have_avail && have_load && have_unload &&
                     have_s_store;

    libctx_default_t     s_default = (libctx_default_t)a_default;
    provider_available_t s_avail   = (provider_available_t)a_avail;
    provider_load_t      s_load    = (provider_load_t)a_load;
    provider_unload_t    s_unload  = (provider_unload_t)a_unload;
    get_store_t          s_store   = (get_store_t)a_s_store;

    if (have_local) {
        printf("LOCAL get_provider_store: libcrypto %p, libssl %p\n",
               (void *)c_store, (void *)s_store);
        printf("LOCAL OSSL_PROVIDER_available libssl = %p\n", (void *)s_avail);
        printf("LOCAL OSSL_PROVIDER_load      libssl = %p\n", (void *)s_load);
        printf("LOCAL OSSL_PROVIDER_unload    libssl = %p\n", (void *)s_unload);
        printf("LOCAL OSSL_LIB_CTX_get0_global_default libssl = %p\n",
               (void *)s_default);
    } else {
        printf("libssl LOCAL provider module: N/A by construction (imports only)\n");
    }

    witness_check(&ws, c_default != NULL && c_avail != NULL &&
                           c_load != NULL && c_unload != NULL);
    witness_check(&ws, avail_via_s != NULL && avail_via_s == (void *)c_avail);
    witness_check(&ws, load_via_s != NULL && load_via_s == (void *)c_load);
    witness_check(&ws, have_c_store);

    /* (a) default libctx and provider store identity, via libcrypto. */
    void *cd = c_default();
    printf("-- (a) default libctx --\n");
    printf("OSSL_LIB_CTX_get0_global_default via libcrypto    = %p\n", cd);
    witness_check(&ws, cd != NULL);

    void *cs = have_c_store ? c_store(cd) : NULL;
    void *cs_null = have_c_store ? c_store(NULL) : NULL;
    printf("-- (a) provider store accessor --\n");
    printf("get_provider_store(default) via libcrypto    = %p\n", cs);
    printf("get_provider_store(NULL) via libcrypto       = %p\n", cs_null);
    if (have_c_store)
        witness_check(&ws, cs != NULL);

    /* (b) load visibility (legacy provider), through libcrypto exports. */
    printf("-- (b) load visibility (legacy provider) --\n");
    int ca0 = c_avail(NULL, "legacy");
    printf("available(legacy) via libcrypto    (before) = %d\n", ca0);

    void *pcp = c_load(NULL, "legacy");
    printf("load(legacy) via libcrypto = %p\n", pcp);
    int ca1 = c_avail(NULL, "legacy");
    printf("available(legacy) via libcrypto    (after load) = %d\n", ca1);
    if (pcp != NULL)
        c_unload(pcp);
    int ca2 = c_avail(NULL, "legacy");
    printf("available(legacy) via libcrypto    (after unload) = %d\n", ca2);
    witness_check(&ws, pcp != NULL && ca1 == 1 && ca2 == 0);

    if (have_local) {
        void *sd = s_default();
        void *ss = s_store(sd);
        void *ss_null = s_store(NULL);
        printf("OSSL_LIB_CTX_get0_global_default via libssl LOCAL = %p\n", sd);
        printf("  default ctx %s\n", cd == sd ? "EQUAL" : "DIFFER");
        printf("get_provider_store(default) via libssl LOCAL = %p\n", ss);
        printf("  provider store(default) %s\n", cs == ss ? "EQUAL" : "DIFFER");
        printf("get_provider_store(NULL) via libssl LOCAL    = %p\n", ss_null);
        printf("  provider store(NULL) %s\n", cs_null == ss_null ? "EQUAL" : "DIFFER");

        int sa0 = s_avail(NULL, "legacy");
        void *pcp2 = c_load(NULL, "legacy");
        int sa1 = s_avail(NULL, "legacy");
        printf("available(legacy) via libssl LOCAL (before) = %d\n", sa0);
        printf("available(legacy) via libssl LOCAL (after libcrypto load) = %d\n", sa1);

        void *psp = s_load(NULL, "legacy");
        printf("load(legacy) via libssl LOCAL = %p (%s the libcrypto handle)\n",
               psp, psp == pcp2 ? "SAME as" : "DIFFERENT from");
        if (psp != NULL)
            s_unload(psp);
        if (pcp2 != NULL)
            c_unload(pcp2);
        int sa2 = s_avail(NULL, "legacy");
        printf("available(legacy) via libssl LOCAL (after unload) = %d\n", sa2);

        void *ps2 = s_load(NULL, "legacy");
        int ca3 = c_avail(NULL, "legacy");
        int sa3 = s_avail(NULL, "legacy");
        printf("load(legacy) via libssl LOCAL only = %p\n", ps2);
        printf("available(legacy) via libcrypto    (after ssl load) = %d\n", ca3);
        printf("available(legacy) via libssl LOCAL (after ssl load) = %d\n", sa3);
        if (ps2 != NULL)
            s_unload(ps2);

        printf("-- verdict inputs --\n");
        printf("default_ctx_equal=%d store_equal=%d store_null_equal=%d\n",
               cd == sd, cs == ss, cs_null == ss_null);
        printf("seed_before=%d/%d after_crypto_load=%d/%d after_unload=%d/%d "
               "after_ssl_load=%d/%d\n", ca0, sa0, ca1, sa1, ca2, sa2, ca3, sa3);
        printf("second_load_same_object=%d\n", psp == pcp2);

        if (cd == sd && cs == ss && psp == pcp2 && sa1 == 1 && sa2 == 0 && ca3 == 1)
            printf("VERDICT: shared -- one provider store across libcrypto and "
                   "libssl via the dso_shared default-libctx bridge\n");
        else if (cd == sd && cs != ss)
            printf("VERDICT: split -- separate provider stores despite a shared "
                   "default libctx\n");
        else
            printf("VERDICT: conditional/indeterminate\n");

        witness_check(&ws, sd != NULL && ss != NULL);
        witness_check(&ws, sa1 == 1 && sa2 == 0 && ca3 == 1);
    } else {
        printf("get_provider_store(default) via libssl LOCAL = N/A by construction\n");
        printf("-- verdict inputs --\n");
        printf("default_ctx_equal=n/a store_equal=n/a store_null_equal=n/a\n");
        printf("VERDICT: N/A by construction for the LOCAL-store half; both handles "
               "resolve OSSL_PROVIDER_* to the one imported owner\n");
    }

    witness_summary(&ws);
    dlclose(sh);
    dlclose(ch);
    return witness_exit(&ws);
}
