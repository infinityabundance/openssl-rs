/*
 * alloc_failure.c — P-256 ECDSA allocation-failure differential harness.
 *
 * Three subjects, one binary shape per subject (each compiled against that
 * subject's own headers and run with that subject's DSO on LD_LIBRARY_PATH):
 *
 *   A  upstream OpenSSL 3.6.4  (authority)
 *   B  FRC-3 pre-refinement DSO 606b63c3
 *   C  FRC-4 candidate DSO      8e48150a
 *
 * Two injection mechanisms:
 *
 *   --mode install   install the harness's own counting/failing allocator with
 *                    CRYPTO_set_mem_functions (OpenSSL's documented application
 *                    allocator interface).  The hook receives the allocation's
 *                    (size, __FILE__, __LINE__), so each seam allocation is
 *                    attributed to its source coordinate.  This mechanism is
 *                    the same on all three subjects and is what an application
 *                    that supplies its own allocator actually observes.
 *
 *   --mode preload   do not install anything; rely on alloc_preload.so on
 *                    LD_PRELOAD.  This is the raw libc heap axis and is the
 *                    only mechanism that reaches a Rust `Box`/`Vec` allocation
 *                    inside B/C (which CRYPTO_set_mem_functions does not see).
 *
 *   --mode native    install nothing and arm nothing; the operator supplies
 *                    OpenSSL's own OPENSSL_MALLOC_FAILURES.  Used only to
 *                    cross-check that the install-mode hook reproduces the
 *                    authority's FAILTEST semantics.
 *
 * The failure index counts allocation requests (malloc/realloc) made after the
 * harness arms the mechanism, i.e. the allocations of one operation on an
 * already-warm key.  In install and native mode the index counts only non-zero
 * requests, matching `FAILTEST()`'s position after the `num == 0` early return
 * in CRYPTO_malloc.  Preload mode counts every request it observes.
 *
 * Build per subject (inside the court):
 *   cc -O2 -g -fno-strict-aliasing -Wno-deprecated-declarations \
 *      -I <subject-include> alloc_failure.c -L <subject-lib> -l:libcrypto.so.3 \
 *      -ldl -lpthread -lm -o alloc_failure.<subject>
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* RFC 6979 A.2.5 P-256 private key and SHA-256("sample"): a fixed key and a
 * fixed 32-byte digest, so every subject signs the same input.  The nonce is
 * still drawn from the library's RNG; --repeat measures whether that changes
 * the allocation count (it must not, and the sweep records it). */
static const char *PRIV_HEX =
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
static const unsigned char DGST[32] = {
    0xaf, 0x2b, 0xdb, 0xe1, 0xaa, 0x9b, 0x6e, 0xc1, 0xe2, 0xad, 0xe1, 0xd6,
    0x94, 0xf4, 0x1f, 0xc7, 0x1a, 0x83, 0x1d, 0x02, 0x68, 0xe9, 0x89, 0x15,
    0x62, 0x11, 0x3d, 0x8a, 0x62, 0xad, 0xd1, 0xbf,
};

enum mode { MODE_INSTALL, MODE_PRELOAD, MODE_NATIVE };
enum op { OP_SIGN, OP_SIGN_EX, OP_SIGN_SETUP, OP_SIGN_BUF };

/* ------------------------------------------------------------------ */
/* install-mode allocator                                              */
/* ------------------------------------------------------------------ */

#define MAXREC 65536
struct rec {
    size_t size;
    char file[128];
    int line;
    int is_realloc;
    int failed;
};
static struct rec g_rec[MAXREC];
static long g_calls;       /* every hook call */
static long g_nonzero;     /* non-zero-size hook calls = the failure index */
static long g_zero;        /* zero-size hook calls */
static long g_fail_at;     /* 1-based non-zero index to fail; 0 = never */
static int g_armed;
static long g_failed_index;
static long g_failed_size;
static long g_seam_live;   /* seam blocks allocated and not yet released */

static void rec_add(size_t n, const char *f, int l, int is_realloc, int failed)
{
    if (g_calls < MAXREC) {
        struct rec *r = &g_rec[g_calls];
        r->size = n;
        r->line = l;
        r->is_realloc = is_realloc;
        r->failed = failed;
        r->file[0] = '\0';
        if (f != NULL)
            snprintf(r->file, sizeof r->file, "%s", f);
    }
    g_calls++;
}

static int should_fail_install(size_t n)
{
    if (n == 0) {
        g_zero++;
        return 0;
    }
    g_nonzero++;
    if (g_armed && g_fail_at > 0 && g_nonzero == g_fail_at) {
        g_failed_index = g_nonzero;
        g_failed_size = (long)n;
        return 1;
    }
    return 0;
}

static void *h_malloc(size_t n, const char *f, int l)
{
    int failed = should_fail_install(n);
    void *p;

    rec_add(n, f, l, 0, failed);
    if (failed)
        return NULL;
    p = malloc(n);
    if (p != NULL)
        g_seam_live++;
    return p;
}

static void *h_realloc(void *p, size_t n, const char *f, int l)
{
    int failed = should_fail_install(n);
    void *q;

    rec_add(n, f, l, 1, failed);
    if (failed)
        return NULL;
    if (p == NULL) {
        q = realloc(NULL, n);
        if (q != NULL)
            g_seam_live++;
        return q;
    }
    if (n == 0) {
        g_seam_live--;
        return realloc(p, 0);
    }
    return realloc(p, n);
}

static void h_free(void *p, const char *f, int l)
{
    (void)f;
    (void)l;
    if (p != NULL) {
        g_seam_live--;
        free(p);
    }
}

/* ------------------------------------------------------------------ */
/* preload-mode control API (resolved lazily, never linked)            */
/* ------------------------------------------------------------------ */

static void (*p_reset)(void);
static void (*p_arm)(long);
static void (*p_disarm)(void);
static long (*p_count)(void);
static long (*p_failed_index)(void);
static long (*p_failed_size)(void);
static long (*p_seq_len)(void);
static size_t (*p_seq_size)(long);
static int (*p_seq_realloc)(long);
static long (*p_live)(void);
static void *(*p_failed_caller)(void);

static int preload_resolve(void)
{
#define GET(sym, var)                                                    \
    do {                                                                 \
        *(void **)(&(var)) = dlsym(RTLD_DEFAULT, sym);                    \
        if ((var) == NULL) {                                             \
            fprintf(stderr, "alloc_failure: preload symbol %s missing\n", sym); \
            return 0;                                                    \
        }                                                                \
    } while (0)
    GET("allocprobe_reset", p_reset);
    GET("allocprobe_arm", p_arm);
    GET("allocprobe_disarm", p_disarm);
    GET("allocprobe_count", p_count);
    GET("allocprobe_failed_index", p_failed_index);
    GET("allocprobe_failed_size", p_failed_size);
    GET("allocprobe_seq_len", p_seq_len);
    GET("allocprobe_seq_size_at", p_seq_size);
    GET("allocprobe_seq_is_realloc_at", p_seq_realloc);
    GET("allocprobe_live", p_live);
    GET("allocprobe_failed_caller", p_failed_caller);
    return 1;
}

/* ------------------------------------------------------------------ */
/* operation                                                           */
/* ------------------------------------------------------------------ */

struct outcome {
    int ret_nonnull;      /* sign / sign_ex: ECDSA_SIG* != NULL */
    int ret_int;          /* sign_buf / sign_setup return value */
    int r_null, s_null;   /* sign / sign_ex components */
    int r_bits, s_bits;
    int kinv_null, rp_null; /* sign_setup outputs */
    int kinv_bits, rp_bits;
    unsigned int siglen;
    int buf_changed;
    unsigned char bufcopy[256];   /* sign_buf: the caller buffer, for post-disarm verify */
    /* ownership handed back to the caller, released after disarm */
    ECDSA_SIG *sig;
    BIGNUM *kinv;
    BIGNUM *rp;
};

static void outcome_free(struct outcome *o)
{
    if (o->sig != NULL)
        ECDSA_SIG_free(o->sig);
    if (o->kinv != NULL)
        BN_clear_free(o->kinv);
    if (o->rp != NULL)
        BN_free(o->rp);
    o->sig = NULL;
    o->kinv = NULL;
    o->rp = NULL;
}

static void run_op(EC_KEY *key, enum op op, struct outcome *o)
{
    memset(o, 0, sizeof *o);
    o->sig = NULL;
    o->kinv = NULL;
    o->rp = NULL;
    o->r_bits = o->s_bits = -1;
    o->kinv_bits = o->rp_bits = -1;

    switch (op) {
    case OP_SIGN:
    case OP_SIGN_EX: {
        ECDSA_SIG *sig = (op == OP_SIGN)
            ? ECDSA_do_sign(DGST, (int)sizeof DGST, key)
            : ECDSA_do_sign_ex(DGST, (int)sizeof DGST, NULL, NULL, key);
        const BIGNUM *r = NULL, *s = NULL;

        o->sig = sig;
        o->ret_nonnull = sig != NULL;
        if (sig != NULL) {
            ECDSA_SIG_get0(sig, &r, &s);
            o->r_null = r == NULL;
            o->s_null = s == NULL;
            o->r_bits = (r != NULL) ? BN_num_bits(r) : -1;
            o->s_bits = (s != NULL) ? BN_num_bits(s) : -1;
        }
        break;
    }
    case OP_SIGN_SETUP: {
        BIGNUM *kinv = NULL, *rp = NULL;
        int ok = ECDSA_sign_setup(key, NULL, &kinv, &rp);

        o->ret_int = ok;
        o->kinv = kinv;
        o->rp = rp;
        o->kinv_null = kinv == NULL;
        o->rp_null = rp == NULL;
        o->kinv_bits = (kinv != NULL) ? BN_num_bits(kinv) : -1;
        o->rp_bits = (rp != NULL) ? BN_num_bits(rp) : -1;
        break;
    }
    case OP_SIGN_BUF: {
        unsigned char buf[256];
        unsigned int siglen = 0xdeadbeefU;
        size_t i, changed = 0;
        int ok;

        memset(buf, 0xA5, sizeof buf);
        ok = ECDSA_sign(0, DGST, (int)sizeof DGST, buf, &siglen, key);
        for (i = 0; i < sizeof buf; i++)
            if (buf[i] != 0xA5)
                changed++;
        o->ret_int = ok;
        o->siglen = siglen;
        o->buf_changed = (int)changed;
        memcpy(o->bufcopy, buf, sizeof buf);
        break;
    }
    }
}

/* ------------------------------------------------------------------ */
/* error queue                                                         */
/* ------------------------------------------------------------------ */

struct errrec {
    unsigned long code;
    int lib;
    int reason;
    char file[128];
    int line;
};

static int drain_errors(struct errrec *out, int max)
{
    int n = 0;
    unsigned long e;
    const char *f = NULL, *func = NULL, *data = NULL;
    int l = 0, flags = 0;

    while (n < max) {
        e = ERR_get_error_all(&f, &l, &func, &data, &flags);
        if (e == 0)
            break;
        out[n].code = e;
        out[n].lib = ERR_GET_LIB(e);
        out[n].reason = ERR_GET_REASON(e);
        out[n].line = l;
        out[n].file[0] = '\0';
        if (f != NULL)
            snprintf(out[n].file, sizeof out[n].file, "%s", f);
        n++;
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* key                                                                 */
/* ------------------------------------------------------------------ */

static EC_KEY *make_key(void)
{
    EC_KEY *key;
    const EC_GROUP *group;
    BN_CTX *ctx;
    BIGNUM *d = NULL;
    EC_POINT *pub;

    key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (key == NULL)
        return NULL;
    group = EC_KEY_get0_group(key);
    ctx = BN_CTX_new();
    pub = EC_POINT_new(group);
    if (group == NULL || ctx == NULL || pub == NULL
        || BN_hex2bn(&d, PRIV_HEX) == 0
        || EC_POINT_mul(group, pub, d, NULL, NULL, ctx) == 0
        || EC_KEY_set_private_key(key, d) == 0
        || EC_KEY_set_public_key(key, pub) == 0) {
        BN_free(d);
        EC_POINT_free(pub);
        BN_CTX_free(ctx);
        EC_KEY_free(key);
        return NULL;
    }
    BN_free(d);
    EC_POINT_free(pub);
    BN_CTX_free(ctx);
    return key;
}

/* ------------------------------------------------------------------ */
/* identity                                                            */
/* ------------------------------------------------------------------ */

static char g_libpath[4096];
static uintptr_t g_lib_base;

static int phdr_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    (void)data;
    if (info->dlpi_name != NULL && strstr(info->dlpi_name, "libcrypto.so.3") != NULL) {
        snprintf(g_libpath, sizeof g_libpath, "%s", info->dlpi_name);
        g_lib_base = (uintptr_t)info->dlpi_addr;
        return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* JSON helpers                                                        */
/* ------------------------------------------------------------------ */

static void jstr(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;

    putchar('"');
    for (; *p != '\0'; p++) {
        switch (*p) {
        case '"': fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\n': fputs("\\n", stdout); break;
        case '\t': fputs("\\t", stdout); break;
        default:
            if (*p < 0x20)
                printf("\\u%04x", *p);
            else
                putchar(*p);
        }
    }
    putchar('"');
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

static const char *op_name(enum op op)
{
    switch (op) {
    case OP_SIGN: return "sign";
    case OP_SIGN_EX: return "sign_ex";
    case OP_SIGN_SETUP: return "sign_setup";
    case OP_SIGN_BUF: return "sign_buf";
    }
    return "?";
}

static const char *mode_name(enum mode m)
{
    switch (m) {
    case MODE_INSTALL: return "install";
    case MODE_PRELOAD: return "preload";
    case MODE_NATIVE: return "native";
    }
    return "?";
}

int main(int argc, char **argv)
{
    enum mode mode = MODE_INSTALL;
    enum op op = OP_SIGN;
    long fail_at = 0;
    int repeat = 1;
    int dump_seq = 0;
    int stress = 0;
    int i;
    EC_KEY *key;
    struct outcome o;
    long count, failed_index, allocs_after;
    unsigned long long caller_offset;
    int verified;
    long failed_size = -1;
    struct errrec errs[64];
    int nerr;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--op") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "sign") == 0) op = OP_SIGN;
            else if (strcmp(v, "sign_ex") == 0) op = OP_SIGN_EX;
            else if (strcmp(v, "sign_setup") == 0) op = OP_SIGN_SETUP;
            else if (strcmp(v, "sign_buf") == 0) op = OP_SIGN_BUF;
            else { fprintf(stderr, "bad --op\n"); return 2; }
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "install") == 0) mode = MODE_INSTALL;
            else if (strcmp(v, "preload") == 0) mode = MODE_PRELOAD;
            else if (strcmp(v, "native") == 0) mode = MODE_NATIVE;
            else { fprintf(stderr, "bad --mode\n"); return 2; }
        } else if (strcmp(argv[i], "--fail") == 0 && i + 1 < argc) {
            fail_at = strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--repeat") == 0 && i + 1 < argc) {
            repeat = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--dump-seq") == 0) {
            dump_seq = 1;
        } else if (strcmp(argv[i], "--stress") == 0 && i + 1 < argc) {
            stress = atoi(argv[++i]);
        } else {
            fprintf(stderr, "unknown argument %s\n", argv[i]);
            return 2;
        }
    }

    /* Installed first: the authority's CRYPTO_set_mem_functions refuses after
     * the first allocation, and so does the crate's. */
    if (mode == MODE_INSTALL) {
        if (CRYPTO_set_mem_functions(h_malloc, h_realloc, h_free) != 1) {
            fprintf(stderr, "alloc_failure: CRYPTO_set_mem_functions refused "
                            "(an allocation happened before it)\n");
            return 4;
        }
    } else if (mode == MODE_PRELOAD) {
        if (!preload_resolve())
            return 3;
    }

    dl_iterate_phdr(phdr_cb, NULL);
    ERR_clear_error();

    key = make_key();
    if (key == NULL) {
        fprintf(stderr, "alloc_failure: key setup failed\n");
        return 6;
    }

    /* Warm-up: one successful operation, so per-key/per-group lazy state
     * (Montgomery contexts, BN_CTX pool growth, DRBG seeding) is built before
     * anything is measured. */
    run_op(key, op, &o);
    outcome_free(&o);
    ERR_clear_error();
    /* `prefix_nonzero` is the number of non-zero seam allocations from process
     * start through this warm-up.  Native `OPENSSL_MALLOC_FAILURES` counting
     * starts at the first `CRYPTO_malloc`, so the driver uses this value to
     * aim the authority's own FAILTEST at an install-mode index. */
    {
        long prefix = (mode == MODE_INSTALL) ? g_nonzero : -1;
        long live_warm = (mode == MODE_INSTALL) ? g_seam_live
                         : (mode == MODE_PRELOAD ? p_live() : -1);

        printf("{\"kind\":\"identity\",\"library\":");
        jstr(g_libpath[0] != '\0' ? g_libpath : "<not found>");
        printf(",\"op\":\"%s\",\"mode\":\"%s\",\"prefix_nonzero\":%ld,"
               "\"live_warm\":%ld,\"lib_base\":%llu}\n",
               op_name(op), mode_name(mode), prefix, live_warm,
               (unsigned long long)g_lib_base);
        /* The measured run may abort on a failed Rust allocation; the identity
         * line carries the load bias the driver needs to offset-symbolise the
         * trace the preload wrote to stderr. */
        fflush(stdout);
    }

    if (repeat > 0 || dump_seq) {
        int k;

        for (k = 0; k < (repeat > 0 ? repeat : 1); k++) {
            if (mode == MODE_INSTALL) {
                g_calls = 0;
                g_nonzero = 0;
                g_zero = 0;
                g_fail_at = 0;
                g_armed = 0;
                g_failed_index = 0;
                g_failed_size = 0;
            } else if (mode == MODE_PRELOAD) {
                p_reset();
                p_arm(0);
            }
            run_op(key, op, &o);
            if (mode == MODE_PRELOAD)
                p_disarm();

            if (mode == MODE_INSTALL)
                count = g_calls;
            else if (mode == MODE_PRELOAD)
                count = p_count();
            else
                count = -1;
            printf("{\"kind\":\"count\",\"rep\":%d,\"calls\":%ld,"
                   "\"nonzero\":%ld,\"zero\":%ld,\"ok\":%d}\n",
                   k, count,
                   mode == MODE_INSTALL ? g_nonzero : (mode == MODE_PRELOAD ? p_count() : -1),
                   mode == MODE_INSTALL ? g_zero : -1,
                   op == OP_SIGN || op == OP_SIGN_EX ? o.ret_nonnull
                       : (op == OP_SIGN_BUF ? o.ret_int : o.ret_int));
            outcome_free(&o);
        }

        if (dump_seq) {
            long n, j;

            if (mode == MODE_INSTALL) {
                g_calls = 0;
                g_nonzero = 0;
                g_zero = 0;
                g_fail_at = 0;
                g_armed = 0;
            } else if (mode == MODE_PRELOAD) {
                p_reset();
                p_arm(0);
            }
            run_op(key, op, &o);
            if (mode == MODE_PRELOAD)
                p_disarm();
            n = (mode == MODE_INSTALL) ? g_calls : (mode == MODE_PRELOAD ? p_seq_len() : 0);
            printf("{\"kind\":\"seq\",\"length\":%ld,\"items\":[", n);
            for (j = 0; j < n; j++) {
                if (mode == MODE_INSTALL) {
                    printf("%s{\"i\":%ld,\"size\":%zu,\"realloc\":%d,\"file\":",
                           j ? "," : "", j + 1, g_rec[j].size, g_rec[j].is_realloc);
                    jstr(g_rec[j].file);
                    printf(",\"line\":%d}", g_rec[j].line);
                } else if (mode == MODE_PRELOAD) {
                    printf("%s{\"i\":%ld,\"size\":%zu,\"realloc\":%d}",
                           j ? "," : "", j + 1,
                           j < MAXREC ? p_seq_size(j) : (size_t)-1,
                           p_seq_realloc(j));
                }
            }
            printf("]}\n");
            outcome_free(&o);
        }
    }

    /* Stress mode: repeat the same failing operation N times and report the
     * live-block count after each.  A per-operation leak shows a constant
     * positive increment per iteration; a one-time retained buffer (the error
     * state, for example) plateaus after the first.  This is the only leak
     * screening available on the preload axis, which valgrind's allocator
     * replacement pre-empts. */
    if (stress > 0) {
        int k;

        for (k = 0; k < stress; k++) {
            long live;

            ERR_clear_error();
            if (mode == MODE_INSTALL) {
                g_calls = 0;
                g_nonzero = 0;
                g_zero = 0;
                g_failed_index = 0;
                g_failed_size = 0;
                g_fail_at = fail_at;
                g_armed = 1;
            } else if (mode == MODE_PRELOAD) {
                p_arm(fail_at);
            }
            run_op(key, op, &o);
            if (mode == MODE_INSTALL)
                g_armed = 0;
            else if (mode == MODE_PRELOAD)
                p_disarm();
            count = (mode == MODE_INSTALL) ? g_calls
                    : (mode == MODE_PRELOAD ? p_count() : -1);
            failed_index = (mode == MODE_INSTALL) ? g_failed_index
                            : (mode == MODE_PRELOAD ? p_failed_index() : -1);
            outcome_free(&o);
            nerr = drain_errors(errs, 64);
            live = (mode == MODE_INSTALL) ? g_seam_live
                   : (mode == MODE_PRELOAD ? p_live() : -1);
            printf("{\"kind\":\"stress\",\"rep\":%d,\"calls\":%ld,"
                   "\"failed_index\":%ld,\"live_after\":%ld,\"err_count\":%d,"
                   "\"ret_nonnull\":%d,\"ret_int\":%d,"
                   "\"kinv_null\":%d,\"rp_null\":%d}\n",
                   k, count, failed_index, live, nerr,
                   o.ret_nonnull, o.ret_int, o.kinv_null, o.rp_null);
        }
        EC_KEY_free(key);
        fflush(stdout);
        return 0;
    }

    /* The measured run. */
    if (mode == MODE_INSTALL) {
        g_calls = 0;
        g_nonzero = 0;
        g_zero = 0;
        g_failed_index = 0;
        g_failed_size = 0;
        g_fail_at = fail_at;
        g_armed = 1;
    } else if (mode == MODE_PRELOAD) {
        p_arm(fail_at);
    }
    run_op(key, op, &o);
    if (mode == MODE_INSTALL)
        g_armed = 0;
    else if (mode == MODE_PRELOAD)
        p_disarm();

    if (mode == MODE_INSTALL) {
        count = g_calls;
        failed_index = g_failed_index;
        failed_size = g_failed_size;
    } else if (mode == MODE_PRELOAD) {
        count = p_count();
        failed_index = p_failed_index();
        failed_size = p_failed_size();
    } else {
        count = -1;
        failed_index = -1;
    }
    allocs_after = (fail_at > 0 && failed_index > 0) ? (count - failed_index) : 0;
    caller_offset = 0;
    if (mode == MODE_PRELOAD && failed_index > 0 && p_failed_caller != NULL) {
        void *cp = p_failed_caller();

        if (cp != NULL)
            caller_offset = (unsigned long long)((uintptr_t)cp - g_lib_base);
    }

    /* Verify on the success arms, after the mechanism is disarmed so the verify
     * path's own allocations neither count nor fail.  -1 means "not applicable"
     * (no object), -2 means "DER did not parse". */
    verified = -1;
    if (o.sig != NULL && (op == OP_SIGN || op == OP_SIGN_EX)) {
        verified = ECDSA_do_verify(DGST, (int)sizeof DGST, o.sig, key);
    } else if (op == OP_SIGN_BUF && o.ret_int == 1 && o.siglen > 0
               && o.siglen <= sizeof o.bufcopy) {
        const unsigned char *p = o.bufcopy;
        ECDSA_SIG *parsed = d2i_ECDSA_SIG(NULL, &p, (long)o.siglen);

        if (parsed != NULL) {
            verified = ECDSA_do_verify(DGST, (int)sizeof DGST, parsed, key);
            ECDSA_SIG_free(parsed);
        } else {
            verified = -2;
        }
    }

    /* Release the returned objects and drain the error queue before the
     * live-blocks snapshot, so neither the caller-owned output nor the error
     * queue's own bookkeeping is mistaken for state the operation retained. */
    outcome_free(&o);
    nerr = drain_errors(errs, 64);
    {
        long live_after = (mode == MODE_INSTALL) ? g_seam_live
                          : (mode == MODE_PRELOAD ? p_live() : -1);

    printf("{\"kind\":\"run\",\"op\":\"%s\",\"mode\":\"%s\",\"fail_index\":%ld,"
           "\"armed\":%d,\"calls\":%ld,\"failed_index\":%ld,\"failed_size\":%ld,"
           "\"allocs_after_failure\":%ld,\"live_after\":%ld,"
           "\"failed_caller_offset\":%llu,"
           "\"ret_nonnull\":%d,\"ret_int\":%d,"
           "\"r_null\":%d,\"s_null\":%d,\"r_bits\":%d,\"s_bits\":%d,"
           "\"kinv_null\":%d,\"rp_null\":%d,\"kinv_bits\":%d,\"rp_bits\":%d,"
           "\"siglen\":%u,\"buf_changed\":%d,\"verified\":%d,"
           "\"err_count\":%d,\"errors\":[",
           op_name(op), mode_name(mode), fail_at,
           fail_at > 0 ? 1 : 0, count, failed_index, failed_size,
           allocs_after, live_after,
           caller_offset,
           o.ret_nonnull, o.ret_int,
           o.r_null, o.s_null, o.r_bits, o.s_bits,
           o.kinv_null, o.rp_null, o.kinv_bits, o.rp_bits,
           o.siglen, o.buf_changed,
           verified,
           nerr);
    }
    {
        int k;

        for (k = 0; k < nerr; k++) {
            printf("%s{\"code\":%lu,\"lib\":%d,\"reason\":%d,\"file\":",
                   k ? "," : "", errs[k].code, errs[k].lib, errs[k].reason);
            jstr(errs[k].file);
            printf(",\"line\":%d}", errs[k].line);
        }
    }
    printf("]}\n");

    outcome_free(&o);
    EC_KEY_free(key);
    fflush(stdout);
    return 0;
}
