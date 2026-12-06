/*
 * obj-witness.c — is the OBJ/NID database emitted in both DSOs *effectively*
 * split at runtime?  Companion to RUNTIME-WITNESS.md (error queue) and
 * ALLOCATOR-WITNESS.md (allocator hooks).
 *
 * Build/run (inside the court, no Rust build):
 *   gcc -O0 -g -o /tmp/objw /work/forensics/rt-split/obj-witness.c -ldl
 *   LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib /tmp/objw
 *
 * The artefacts are used as-is.  Digests (sha256):
 *   libcrypto.so.3 9d0a1a6c970bf5d5d0e4fbdaabce77a008ad40c440661aca5c80ed1836860dc6
 *   libssl.so.3    6a307d42e55d387682e9209c9f4a1f9bdfa61e20f5d4ffa9a654299b7eae2921
 *
 * libssl.so.3 does NOT export OBJ_create / OBJ_txt2nid: readelf -sW shows them
 * LOCAL (0x171620 / 0x173ed0), so dlsym(ssl_handle, ...) falls through the
 * NEEDED libcrypto.so.3 and returns libcrypto's GLOBAL copy.  libssl's LOCAL
 * copies are reached at dladdr(libssl export)->dli_fbase + st_value.  The
 * offsets below are bound to the digests above and must be re-read for any
 * other artefact.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "witness-sym.h"

typedef int (*obj_create_t)(const char *, const char *, const char *);
typedef int (*obj_txt2nid_t)(const char *);
typedef int (*obj_new_nid_t)(int);

/* libssl LOCAL st_value (readelf -sW), sha256 6e7dc2ac... */
#define SSL_OFF_OBJ_CREATE   0x4d47a0UL
#define SSL_OFF_OBJ_TXT2NID  0x4d7190UL
#define SSL_OFF_OBJ_NEW_NID  0x4d59e0UL

#define NID_undef 0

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

    /* libcrypto copy: exported GLOBAL symbols. */
    obj_create_t  c_create = (obj_create_t)must_dlsym(ch, "OBJ_create");
    obj_txt2nid_t c_txt    = (obj_txt2nid_t)must_dlsym(ch, "OBJ_txt2nid");
    obj_new_nid_t c_newnid = (obj_new_nid_t)must_dlsym(ch, "OBJ_new_nid");

    /* dlsym on libssl falls through its NEEDED libcrypto for these names;
     * prove it returns libcrypto's address rather than libssl's local copy. */
    void *create_via_s = dlsym(sh, "OBJ_create");
    void *txt_via_s    = dlsym(sh, "OBJ_txt2nid");

    /* libssl LOCAL copies: base of the libssl mapping + LOCAL st_value. */
    void *ssl_new_sym = must_dlsym(sh, "SSL_new");
    Dl_info info;
    if (ssl_new_sym == NULL || dladdr(ssl_new_sym, &info) == 0) {
        fprintf(stderr, "dladdr(SSL_new) failed\n");
        return 1;
    }
    uintptr_t sbase = (uintptr_t)info.dli_fbase;
    printf("SSL_new is in %s at base %p\n", info.dli_fname, (void *)sbase);

    struct witness_status ws = { 0, 0 };
    uintptr_t a_create = 0, a_txt = 0, a_newnid = 0;
    int have_create = witness_addr(ps, sbase, "=OBJ_create", "OBJ_create",
                                   SSL_OFF_OBJ_CREATE, &a_create);
    int have_txt    = witness_addr(ps, sbase, "=OBJ_txt2nid", "OBJ_txt2nid",
                                   SSL_OFF_OBJ_TXT2NID, &a_txt);
    int have_newnid = witness_addr(ps, sbase, "=OBJ_new_nid", "OBJ_new_nid",
                                   SSL_OFF_OBJ_NEW_NID, &a_newnid);
    int have_local  = have_create && have_txt && have_newnid;
    obj_create_t  s_create = (obj_create_t)a_create;
    obj_txt2nid_t s_txt    = (obj_txt2nid_t)a_txt;
    obj_new_nid_t s_newnid = (obj_new_nid_t)a_newnid;
    if (have_local)
        printf("libssl base = %p; LOCAL OBJ_create = %p (st_value 0x%lx); "
               "LOCAL OBJ_txt2nid = %p (st_value 0x%lx)\n",
               (void *)sbase, (void *)s_create, SSL_OFF_OBJ_CREATE,
               (void *)s_txt, SSL_OFF_OBJ_TXT2NID);
    else
        printf("libssl LOCAL OBJ module: N/A by construction (imports only)\n");

    /* (1) Register a new application OID through libcrypto. */
    const char *oid  = "1.3.6.1.4.1.99999.1";
    const char *sn   = "zed-witness";
    const char *ln   = "Zed Witness";
    int created = c_create(oid, sn, ln);
    printf("OBJ_create via libcrypto(\"%s\") returned nid = %d\n", oid, created);

    printf("dlsym(libcrypto,\"OBJ_create\")  = %p\n", (void *)c_create);
    printf("dlsym(libssl,   \"OBJ_create\")  = %p\n", create_via_s);
    printf("dlsym(libcrypto,\"OBJ_txt2nid\") = %p\n", (void *)c_txt);
    printf("dlsym(libssl,   \"OBJ_txt2nid\") = %p\n", txt_via_s);

    witness_check(&ws, c_create != NULL && c_txt != NULL && c_newnid != NULL);
    witness_check(&ws, create_via_s != NULL && create_via_s == (void *)c_create);
    witness_check(&ws, txt_via_s != NULL && txt_via_s == (void *)c_txt);

    /* (2a) Ask libcrypto whether it knows the OID. */
    int c_created = c_txt(oid);
    /* (2b) Ask libssl's LOCAL copy whether it knows the OID, if it has one. */
    int s_created = NID_undef;
    printf("OBJ_txt2nid via libcrypto       (\"%s\") = %d\n", oid, c_created);
    if (have_local) {
        s_created = s_txt(oid);
        printf("OBJ_txt2nid via libssl LOCAL    (\"%s\") = %d\n", oid, s_created);
    } else {
        printf("OBJ_txt2nid via libssl LOCAL    (\"%s\") = N/A by construction\n", oid);
    }

    /* (3) Built-in OID baseline through both copies: sha256WithRSAEncryption. */
    const char *builtin = "1.2.840.113549.1.1.11";
    int c_builtin = c_txt(builtin);
    printf("OBJ_txt2nid via libcrypto       (\"%s\") = %d\n", builtin, c_builtin);
    if (have_local)
        printf("OBJ_txt2nid via libssl LOCAL    (\"%s\") = %d\n", builtin, s_txt(builtin));
    else
        printf("OBJ_txt2nid via libssl LOCAL    (\"%s\") = N/A by construction\n", builtin);

    /* (4) Short-name baseline. */
    int c_cn = c_txt("commonName");
    printf("OBJ_txt2nid via libcrypto       (\"commonName\") = %d\n", c_cn);
    if (have_local)
        printf("OBJ_txt2nid via libssl LOCAL    (\"commonName\") = %d\n", s_txt("commonName"));
    else
        printf("OBJ_txt2nid via libssl LOCAL    (\"commonName\") = N/A by construction\n");

    /* (5) The shared NID counter, when the LOCAL copy exists. */
    if (have_local) {
        int n_c = c_newnid(1);
        int n_s = s_newnid(1);
        printf("OBJ_new_nid via libcrypto       (1) = %d\n", n_c);
        printf("OBJ_new_nid via libssl LOCAL    (1) = %d\n", n_s);
        printf("NID counter: libcrypto %d, next via libssl LOCAL %d -> %s\n",
               n_c, n_s, (n_s == n_c + 1) ? "shared (successor)" : "split");
    } else {
        printf("OBJ_new_nid LOCAL counter: N/A by construction\n");
    }

    printf("-- verdict inputs --\n");
    printf("created_nid=%d crypto_lookup=%d ssl_local_lookup=%d (NID_undef=%d)\n",
           created, c_created, have_local ? s_created : -1, NID_undef);
    printf("builtin crypto_lookup=%d\n", c_builtin);
    if (!have_local) {
        printf("VERDICT: N/A by construction for the LOCAL-OBJ half; both handles "
               "resolve OBJ_create/OBJ_txt2nid to the one imported owner\n");
    } else if (created > 0 && c_created == created && s_created == NID_undef) {
        printf("VERDICT: split -- libssl LOCAL copy returns NID_undef for the "
               "OID libcrypto registered\n");
    } else if (created > 0 && c_created == created && s_created == created) {
        printf("VERDICT: shared -- both copies see the new NID %d\n", created);
    } else {
        printf("VERDICT: conditional/indeterminate\n");
    }

    /* Functional invariants, independent of which verdict is observed. */
    witness_check(&ws, created > 0 && c_created == created);
    witness_check(&ws, c_builtin > 0);
    witness_check(&ws, c_cn > 0);
    if (have_local)
        witness_check(&ws, s_created == created || s_created == NID_undef);

    witness_summary(&ws);
    dlclose(sh);
    dlclose(ch);
    return witness_exit(&ws);
}
