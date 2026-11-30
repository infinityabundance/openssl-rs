/*
 * alloc_preload.c — LD_PRELOAD allocation interposer for the FRC-3
 * allocation-failure differential.
 *
 * This is the raw-heap axis.  It counts and can fail every libc allocation
 * entry point a workload reaches (`malloc`, `calloc`, `realloc`,
 * `aligned_alloc`, `posix_memalign`, `memalign`) and counts `free`.  Unlike
 * `CRYPTO_set_mem_functions`, which only sees allocations routed through the
 * library's own seam, this reaches allocations that a Rust `Box`/`Vec` makes
 * through the system allocator.
 *
 * The harness arms it immediately before the operation under test and disarms
 * immediately after, so the counts describe the operation and not key setup.
 *
 * Derived from courts/phase18/timing/alloc_probe.c (the bootstrap arena and
 * dlsym resolution pattern are unchanged); the additions are the arm /
 * sequence-recording API the differential driver needs.
 *
 * Build:
 *   cc -O2 -fPIC -shared alloc_preload.c -ldl -o alloc_preload.so
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <execinfo.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void *(*real_malloc)(size_t);
static void *(*real_calloc)(size_t, size_t);
static void *(*real_realloc)(void *, size_t);
static void (*real_free)(void *);
static void *(*real_aligned_alloc)(size_t, size_t);
static int (*real_posix_memalign)(void **, size_t, size_t);
static void *(*real_memalign)(size_t, size_t);

/* Bootstrap arena for allocations made while dlsym resolves the real
 * symbols.  Anything served from the arena is recognised by address and
 * freed as a no-op. */
static _Alignas(16) unsigned char arena[65536];
static size_t arena_used;
static int resolving;

#define MAX_SEQ 16384
struct arec {
    size_t size;
    int is_realloc;
    int failed;
};
static struct arec seq[MAX_SEQ];
static long seq_n;
static long armed_fail_at;   /* 1-based; 0 = never */
static long armed_count;     /* allocation requests since arm */
static long armed_failed_index;
static long armed_failed_size;
static void *armed_failed_caller;
static int armed;

static int from_arena(const void *p)
{
    const unsigned char *b = p;

    return b >= arena && b < arena + sizeof arena;
}

static void *arena_alloc(size_t n)
{
    size_t aligned = (n + 15u) & ~(size_t)15u;
    void *p;

    if (aligned > sizeof arena - arena_used)
        return NULL;
    p = arena + arena_used;
    arena_used += aligned;
    return p;
}

static void resolve(void)
{
    if (real_malloc != NULL)
        return;
    resolving = 1;
    real_malloc = dlsym(RTLD_NEXT, "malloc");
    real_calloc = dlsym(RTLD_NEXT, "calloc");
    real_realloc = dlsym(RTLD_NEXT, "realloc");
    real_free = dlsym(RTLD_NEXT, "free");
    real_aligned_alloc = dlsym(RTLD_NEXT, "aligned_alloc");
    real_posix_memalign = dlsym(RTLD_NEXT, "posix_memalign");
    real_memalign = dlsym(RTLD_NEXT, "memalign");
    resolving = 0;
}

/* Record one request; answer 1 when it is the armed one. */
static int note(size_t n, int is_realloc)
{
    int fail = 0;

    if (!armed)
        return 0;
    armed_count++;
    if (armed_fail_at > 0 && armed_count == armed_fail_at) {
        fail = 1;
        armed_failed_index = armed_count;
        armed_failed_size = n;
    }
    if (seq_n < MAX_SEQ) {
        seq[seq_n].size = n;
        seq[seq_n].is_realloc = is_realloc;
        seq[seq_n].failed = fail;
    }
    seq_n++;
    return fail;
}

static long g_live;   /* successful allocations still not released */

/* On the failing request, record the library instruction that asked for it, so
 * the report can name the allocation site.  This macro is expanded in each
 * interposer's own body, so `return_address(0)` is that interposer's caller.
 *
 * The trace line goes to stderr with `write(2)` and hand-rolled formatting: the
 * process may abort immediately afterwards (an infallible Rust allocation), so
 * a buffered stdio path would lose the one datum that names the aborting site.
 * The pointer is absolute; the harness prints the DSO load bias (`lib_base`) in
 * its identity line, and the driver subtracts it and runs addr2line. */
static void push_dec(char **p, unsigned long v)
{
    char tmp[24];
    int i = 0;

    do {
        tmp[i++] = (char)('0' + v % 10);
        v /= 10;
    } while (v != 0);
    while (i > 0)
        *(*p)++ = tmp[--i];
}

static void push_hex(char **p, unsigned long long v)
{
    static const char d[] = "0123456789abcdef";
    char tmp[20];
    int i = 0;

    do {
        tmp[i++] = d[v & 0xf];
        v >>= 4;
    } while (v != 0);
    while (i > 0)
        *(*p)++ = tmp[--i];
}

static void fail_trace(size_t n, void *caller)
{
    char buf[96];
    char *p = buf;

    memcpy(p, "allocprobe-fail size=", 21);
    p += 21;
    push_dec(&p, (unsigned long)n);
    memcpy(p, " caller=0x", 10);
    p += 10;
    push_hex(&p, (unsigned long long)(uintptr_t)caller);
    *p++ = '\n';
    (void)!write(2, buf, (size_t)(p - buf));
}

/* A short unwound stack at the failing request.  The return address alone lands
 * in a shared generic (`finish_grow`, `malloc_request`); the caller frames are
 * what name the crate function whose allocation policy is being exercised.  Any
 * allocation the unwinder itself makes is served by the real allocator without
 * arming, so the capture cannot recurse into itself or perturb the count. */
static void *btbuf[24];
static int btn;
static volatile int in_bt;

static void capture_bt(void)
{
    int i;

    if (in_bt)
        return;
    in_bt = 1;
    btn = backtrace(btbuf, 24);
    in_bt = 0;
    for (i = 1; i < btn; i++) {
        char buf[40];
        char *p = buf;

        memcpy(p, "allocprobe-bt ", 14);
        p += 14;
        push_dec(&p, (unsigned long)i);
        *p++ = ' ';
        memcpy(p, "0x", 2);
        p += 2;
        push_hex(&p, (unsigned long long)(uintptr_t)btbuf[i]);
        *p++ = '\n';
        (void)!write(2, buf, (size_t)(p - buf));
    }
}

#define FAIL_RETURN(v)                                                       \
    do {                                                                     \
        armed_failed_caller =                                                \
            __builtin_extract_return_addr(__builtin_return_address(0));      \
        fail_trace(n, armed_failed_caller);                                  \
        capture_bt();                                                        \
        return (v);                                                          \
    } while (0)

/* ---- control API the harness resolves with dlsym(RTLD_DEFAULT, ...) ---- */

void allocprobe_reset(void)
{
    seq_n = 0;
    armed_count = 0;
    armed_failed_index = 0;
    armed_failed_size = 0;
    armed_failed_caller = NULL;
}

void allocprobe_arm(long fail_at)
{
    allocprobe_reset();
    armed_fail_at = fail_at;
    armed = 1;
}

void allocprobe_disarm(void)
{
    armed = 0;
}

long allocprobe_count(void)
{
    return armed_count;
}

long allocprobe_failed_index(void)
{
    return armed_failed_index;
}

long allocprobe_failed_size(void)
{
    return armed_failed_size;
}

long allocprobe_seq_len(void)
{
    return seq_n;
}

/* The return address of the interposer's caller: the library instruction that
 * requested the failing block.  The harness subtracts the DSO load bias and the
 * report symbolises the offset against the matching unstripped DSO. */
void *allocprobe_failed_caller(void)
{
    return armed_failed_caller;
}

size_t allocprobe_seq_size_at(long i)
{
    if (i < 0 || i >= seq_n || i >= MAX_SEQ)
        return (size_t)-1;
    return seq[i].size;
}

int allocprobe_seq_is_realloc_at(long i)
{
    if (i < 0 || i >= seq_n || i >= MAX_SEQ)
        return -1;
    return seq[i].is_realloc;
}

int allocprobe_seq_failed_at(long i)
{
    if (i < 0 || i >= seq_n || i >= MAX_SEQ)
        return -1;
    return seq[i].failed;
}

long allocprobe_live(void)
{
    return g_live;
}

/* ---- the interposers ---- */

void *malloc(size_t n)
{
    void *p;

    if (in_bt)
        return real_malloc != NULL ? real_malloc(n) : NULL;
    if (real_malloc == NULL && !resolving)
        resolve();
    if (resolving || real_malloc == NULL) {
        resolving = 1;
        p = arena_alloc(n);
        resolving = 0;
        return p;
    }
    if (note(n, 0))
        FAIL_RETURN(NULL);
    p = real_malloc(n);
    if (p != NULL)
        g_live++;
    return p;
}

void *calloc(size_t a, size_t b)
{
    void *p;
    size_t n;

    if (in_bt)
        return real_calloc != NULL ? real_calloc(a, b) : NULL;
    if (real_malloc == NULL && !resolving)
        resolve();
    if (__builtin_mul_overflow(a, b, &n))
        return NULL;
    if (resolving || real_calloc == NULL) {
        resolving = 1;
        p = arena_alloc(n);
        resolving = 0;
        if (p != NULL)
            memset(p, 0, n);
        return p;
    }
    if (note(n, 0))
        FAIL_RETURN(NULL);
    p = real_calloc(a, b);
    if (p != NULL)
        g_live++;
    return p;
}

void *realloc(void *p, size_t n)
{
    void *q;

    if (in_bt)
        return real_realloc != NULL ? real_realloc(p, n) : NULL;
    if (real_malloc == NULL && !resolving)
        resolve();
    if (resolving || real_realloc == NULL) {
        q = arena_alloc(n);
        if (p != NULL && q != NULL && !from_arena(p))
            memcpy(q, p, n);
        return q;
    }
    if (note(n, 1))
        FAIL_RETURN(NULL);
    if (p == NULL && n > 0) {
        q = real_realloc(NULL, n);
        if (q != NULL)
            g_live++;
        return q;
    }
    if (p != NULL && n == 0) {
        g_live--;
        return real_realloc(p, 0);
    }
    return real_realloc(p, n);
}

void *aligned_alloc(size_t alignment, size_t n)
{
    void *p;

    if (real_malloc == NULL && !resolving)
        resolve();
    if (resolving || real_aligned_alloc == NULL)
        return NULL;
    if (note(n, 0))
        FAIL_RETURN(NULL);
    p = real_aligned_alloc(alignment, n);
    if (p != NULL)
        g_live++;
    return p;
}

int posix_memalign(void **memptr, size_t alignment, size_t n)
{
    if (real_malloc == NULL && !resolving)
        resolve();
    if (resolving || real_posix_memalign == NULL)
        return ENOMEM;
    if (note(n, 0))
        FAIL_RETURN(ENOMEM);
    {
        int rc = real_posix_memalign(memptr, alignment, n);

        if (rc == 0)
            g_live++;
        return rc;
    }
}

void *memalign(size_t alignment, size_t n)
{
    void *p;

    if (real_malloc == NULL && !resolving)
        resolve();
    if (resolving || real_memalign == NULL)
        return NULL;
    if (note(n, 0))
        FAIL_RETURN(NULL);
    p = real_memalign(alignment, n);
    if (p != NULL)
        g_live++;
    return p;
}

void free(void *p)
{
    if (p == NULL || from_arena(p))
        return;
    if (in_bt) {
        if (real_free != NULL)
            real_free(p);
        return;
    }
    if (real_malloc == NULL && !resolving)
        resolve();
    if (resolving || real_free == NULL)
        return;
    g_live--;
    real_free(p);
}
