/*
 * ct_rsa.c — DSO-bound ctgrind driver for the RSA private operation.
 *
 * Sibling of ct_bn.c, not a new instrument: same technique (build the operands
 * normally, mark the *secret* BIGNUM magnitude undefined with
 * VALGRIND_MAKE_MEM_UNDEFINED, run the primitive under memcheck), same BIGNUM
 * mirror, same "contents only" discipline.  The difference is the entry point:
 * this drives the C ABI private operation (RSA_private_encrypt with
 * RSA_NO_PADDING) so the taint run is bound to the loaded distribution DSO
 * rather than to an in-crate test binary.
 *
 * Modes (arg 1) and what they taint:
 *   crt         p, q, d, dmp1, dmq1   (the source-bound PFP-5 case, at the DSO)
 *   crt_exp     d, dmp1, dmq1         (carrier attribution: exponents only)
 *   crt_primes  p, q                  (residue attribution: primes only)
 *   crt_ctl     nothing               (arithmetic control; output must match)
 *   crt_dec         p, q, d, dmp1, dmq1   (RSA_private_decrypt; result is secret)
 *   crt_dec_exp     d, dmp1, dmq1         (decrypt, exponents only)
 *   crt_dec_primes  p, q                  (decrypt, primes only)
 *   crt_dec_ctl     nothing               (decrypt arithmetic control)
 *   noncrt      d                     (key rebuilt from n, e, d only)
 *   noncrt_ctl  nothing
 *
 * Blinding-off measurement modes (existing behaviour, unchanged):
 *   crt_blind, crt_dec_blind, noncrt_blind add the same taint sets as crt,
 *   crt_dec and noncrt but leave the built-in blinding ON (the calls to
 *   RSA_blinding_off are skipped).  The measured operation then includes the
 *   blinding convert/update pair, while the tainted operands are the same.
 *
 * Repeated-operation mode (new, does not change any mode above):
 *   crt_blind_repeat performs REPEAT_ROUNDS private operations on ONE RSA
 *   object with blinding ON, so the same BN_BLINDING is reused and
 *   BN_BLINDING_update runs between operations (round 0 takes the fresh
 *   convert_ex arm, rounds 1.. take the update arm).  The tainted operands and
 *   the printed word are the same as crt_blind; the result must be identical
 *   in every round, and the final ctrsa.out must equal crt_blind's.
 *
 * The BIGNUM header is detected at run time, not assumed.  The authority's
 * `struct bignum_st` is { BN_ULONG *d; int top; int dmax; int neg; int flags; }
 * while this crate's exported BIGNUM carries an 8-byte prefix before the limb
 * vector, so a hard-coded mirror silently reads top=0 on one of them.  The
 * harness allocates a two-limb probe BIGNUM, locates the one header word that
 * dereferences to the probe's limb pattern, reads top/dmax from the adjacent
 * words and caches the result.  If no layout can be established, or a non-zero
 * BIGNUM reports top 0, the harness aborts: it must never be able to mark
 * nothing while claiming to have run.  Only the magnitude limbs are tainted;
 * the length stays defined, so a report inside the ladder is a report about the
 * secret *value*, not its metadata.
 *
 * Blinding is off (RSA_blinding_off) so the DRBG is out of the path and the
 * operation is deterministic; the message stays defined.  Tainting changes only
 * memcheck's V-bits, not the bytes, so the signature must equal the untainted
 * control's.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
#include <dlfcn.h>

#include <valgrind/memcheck.h>

#include <openssl/bn.h>
#include <openssl/rsa.h>
#include <openssl/crypto.h>

/* Distinctive two-limb pattern for the layout probe.  BN_set_word cannot make a
 * multi-limb value, so shift the high word into limb 1 and add the low word. */
#define BN_PROBE_HI 0xA5A5A5A5A5A5A5A5ULL
#define BN_PROBE_LO 0x5A5A5A5A5A5A5A5AULL

struct bn_layout {
    size_t d_off;    /* byte offset of the limb pointer from BIGNUM * */
    size_t top_off;  /* byte offset of the `int top` (normalised length) */
    size_t dmax_off; /* byte offset of `int dmax` (informational) */
    int detected;
};

static struct bn_layout g_bn_layout;
static size_t g_marked_limbs;
static int g_taint_requested;
static volatile int g_sink;

/* A tainting harness that marks nothing must not run. */
static void ct_fail(const char *fmt, ...)
{
    va_list ap;

    fflush(stdout);
    fprintf(stderr, "ctrsa.FATAL: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
    fflush(stderr);
    abort();
}

/* Is the range mapped?  A header word that merely looks like a pointer (e.g.
 * the packed `neg|flags<<32` word) must not be dereferenced. */
static int addr_is_mapped(uintptr_t a, size_t n)
{
    long ps = sysconf(_SC_PAGESIZE);
    uintptr_t first, last;

    if (ps <= 0 || n == 0)
        return 0;
    first = a & ~((uintptr_t)ps - 1);
    last = (a + n - 1) & ~((uintptr_t)ps - 1);
    for (;;) {
        unsigned char vec = 0;

        if (mincore((void *)first, (size_t)ps, &vec) != 0)
            return 0;
        if (first == last)
            break;
        first += (uintptr_t)ps;
    }
    return 1;
}

static int probe_pointer_matches(const BIGNUM *b, size_t off, BN_ULONG want0,
                                 BN_ULONG want1)
{
    uintptr_t w = 0;
    const BN_ULONG *p;

    memcpy(&w, (const unsigned char *)b + off, sizeof w);
    if (w < 0x10000u || (w & (sizeof(BN_ULONG) - 1u)) != 0)
        return 0;
#if UINTPTR_MAX > 0xffffffffu
    if (w > (uintptr_t)0x00007fffffffffffull)
        return 0;
#endif
    if (!addr_is_mapped(w, 2 * sizeof(BN_ULONG)))
        return 0;
    p = (const BN_ULONG *)w;
    return p[0] == want0 && p[1] == want1;
}

static void detect_bn_layout(void)
{
    BIGNUM *probe = NULL, *hi = NULL;
    const BN_ULONG want0 = (BN_ULONG)BN_PROBE_LO;
    const BN_ULONG want1 = (BN_ULONG)BN_PROBE_HI;
    const int want_top = 2;
    size_t d_off = 0, top_off = 0, dmax_off = 0, off, k;
    int found = 0, dmax = 0;

    probe = BN_new();
    hi = BN_new();
    if (probe == NULL || hi == NULL)
        ct_fail("layout detection: BN_new failed");
    if (!BN_set_word(hi, (BN_ULONG)BN_PROBE_HI) ||
        !BN_lshift(probe, hi, (int)(sizeof(BN_ULONG) * 8)) ||
        !BN_add_word(probe, (BN_ULONG)BN_PROBE_LO))
        ct_fail("layout detection: cannot build the multi-limb probe");
    if (BN_num_bits(probe) != (int)(2 * sizeof(BN_ULONG) * 8))
        ct_fail("layout detection: probe is %d bits, expected %d",
                BN_num_bits(probe), (int)(2 * sizeof(BN_ULONG) * 8));

    /* The limb pointer is at 0 (authority) or one word in (crate); nothing
     * beyond that is a pointer candidate, and reading past the authority's
     * 24-byte struct is avoided entirely. */
    for (off = 0; off < 2 * sizeof(void *); off += sizeof(void *)) {
        if (!probe_pointer_matches(probe, off, want0, want1))
            continue;
        for (k = sizeof(void *); k <= 2 * sizeof(void *); k += sizeof(void *)) {
            int v;

            memcpy(&v, (const unsigned char *)probe + off + k, sizeof v);
            if (v != want_top)
                continue;
            d_off = off;
            top_off = off + k;
            memcpy(&dmax, (const unsigned char *)probe + top_off + sizeof(int),
                   sizeof dmax);
            dmax_off = top_off + sizeof(int);
            found = 1;
            break;
        }
        if (found)
            break;
    }

    if (!found)
        ct_fail("layout detection failed: probe_bits=%d, no limb pointer with an "
                "adjacent top=%d at offset 0 or %zu; refusing to run a harness "
                "that would mark nothing",
                BN_num_bits(probe), want_top, sizeof(void *));

    g_bn_layout.d_off = d_off;
    g_bn_layout.top_off = top_off;
    g_bn_layout.dmax_off = dmax_off;
    g_bn_layout.detected = 1;
    fprintf(stderr,
            "ctrsa.bn_layout=d_off=%zu top_off=%zu dmax_off=%zu top=%d dmax=%d probe_bits=%d\n",
            d_off, top_off, dmax_off, want_top, dmax, BN_num_bits(probe));
    BN_free(probe);
    BN_free(hi);
}

static void ensure_layout(void)
{
    if (!g_bn_layout.detected)
        detect_bn_layout();
}

static const BN_ULONG *limbs_of(const BIGNUM *b)
{
    const BN_ULONG *d = NULL;

    memcpy(&d, (const unsigned char *)b + g_bn_layout.d_off, sizeof d);
    return d;
}

static int top_of(const BIGNUM *b)
{
    int top = 0, bits;

    if (b == NULL)
        return -1;
    ensure_layout();
    memcpy(&top, (const unsigned char *)b + g_bn_layout.top_off, sizeof top);
    bits = BN_num_bits(b);
    if (top <= 0 && bits > 0)
        ct_fail("BIGNUM %p: BN_num_bits=%d but detected top=%d (d_off=%zu, "
                "top_off=%zu); refusing to taint nothing",
                (const void *)b, bits, top, g_bn_layout.d_off,
                g_bn_layout.top_off);
    return top;
}

static void mark_secret(const BIGNUM *b)
{
    const BN_ULONG *d;
    int top;

    if (b == NULL)
        ct_fail("mark_secret: NULL BIGNUM");
    g_taint_requested = 1;
    top = top_of(b);
    d = limbs_of(b);
    if (BN_num_bits(b) > 0 && d == NULL)
        ct_fail("BIGNUM %p: BN_num_bits=%d but limb pointer is NULL",
                (const void *)b, BN_num_bits(b));
    if (top > 0 && d != NULL) {
        VALGRIND_MAKE_MEM_UNDEFINED(d, (size_t)top * sizeof(BN_ULONG));
        g_marked_limbs += (size_t)top;
    }
}

static void unmark_secret(const BIGNUM *b)
{
    const BN_ULONG *d;
    int top;

    if (b == NULL)
        return;
    ensure_layout();
    memcpy(&top, (const unsigned char *)b + g_bn_layout.top_off, sizeof top);
    d = limbs_of(b);
    if (top > 0 && d != NULL)
        VALGRIND_MAKE_MEM_DEFINED(d, (size_t)top * sizeof(BN_ULONG));
}

static uint64_t fnv1a(const unsigned char *p, size_t n)
{
    uint64_t h = 1469598103934665603ULL;
    size_t i;

    for (i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static unsigned char *read_file(const char *path, long *len)
{
    FILE *f = fopen(path, "rb");
    unsigned char *b;
    long n;

    if (f == NULL) {
        perror(path);
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (*len = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    n = *len;
    b = malloc((size_t)n + 1);
    if (b != NULL && fread(b, 1, (size_t)n, f) != (size_t)n) {
        free(b);
        b = NULL;
    }
    fclose(f);
    return b;
}

static void fill_message(unsigned char *msg, int size)
{
    int i;

    memset(msg, 0, (size_t)size);
    msg[0] = 0x00;
    for (i = 1; i < size; i++)
        msg[i] = (unsigned char)(0x40 + (i & 0x3f));
}

/* CRT private operation on the DER key.  taint_exp / taint_primes select which
 * operands become secret, so a context can be attributed rather than guessed. */
static int run_crt(const char *der_path, int taint_exp, int taint_primes,
                   int decrypt, int blind)
{
    long len = 0;
    unsigned char *der = read_file(der_path, &len);
    const unsigned char *pp;
    RSA *rsa = NULL;
    const BIGNUM *n = NULL, *e = NULL, *d = NULL;
    const BIGNUM *p = NULL, *q = NULL, *dmp1 = NULL, *dmq1 = NULL, *iqmp = NULL;
    unsigned char msg[512], out[512];
    int size, rc = 0;
    uint64_t h = 0;

    if (der == NULL)
        return 0;
    pp = der;
    rsa = d2i_RSAPrivateKey(NULL, &pp, len);
    if (rsa == NULL) {
        fprintf(stderr, "ctrsa: d2i_RSAPrivateKey failed\n");
        free(der);
        return 0;
    }
    size = RSA_size(rsa);
    if (size <= 0 || size > (int)sizeof(msg)) {
        fprintf(stderr, "ctrsa: bad RSA_size %d\n", size);
        goto out;
    }
    RSA_get0_key(rsa, &n, &e, &d);
    RSA_get0_factors(rsa, &p, &q);
    RSA_get0_crt_params(rsa, &dmp1, &dmq1, &iqmp);
    if (n == NULL || e == NULL || d == NULL || p == NULL || q == NULL ||
        dmp1 == NULL || dmq1 == NULL) {
        fprintf(stderr, "ctrsa: key lacks CRT components\n");
        goto out;
    }
    fprintf(stderr,
            "ctrsa.operands=top p=%d q=%d d=%d dmp1=%d dmq1=%d iqmp=%d\n",
            top_of(p), top_of(q), top_of(d), top_of(dmp1), top_of(dmq1),
            top_of(iqmp));

    if (!blind)
        RSA_blinding_off(rsa);
    fprintf(stderr, "ctrsa.blinding=%s\n", blind ? "on" : "off");
    fill_message(msg, size);

    if (taint_exp) {
        mark_secret(d);
        mark_secret(dmp1);
        mark_secret(dmq1);
    }
    if (taint_primes) {
        mark_secret(p);
        mark_secret(q);
    }

    rc = decrypt
             ? RSA_private_decrypt(size, msg, out, rsa, RSA_NO_PADDING) == size
             : RSA_private_encrypt(size, msg, out, rsa, RSA_NO_PADDING) == size;

    if (taint_primes) {
        unmark_secret(p);
        unmark_secret(q);
    }
    if (taint_exp) {
        unmark_secret(dmq1);
        unmark_secret(dmp1);
        unmark_secret(d);
    }
    /* For decrypt the result is the secret plaintext; declassify only after the
     * operation has returned, so the digest is not counted as a taint report. */
    VALGRIND_MAKE_MEM_DEFINED(out, (size_t)size);
    h = fnv1a(out, (size_t)size);

out:
    RSA_free(rsa);
    free(der);
    fprintf(stderr, "ctrsa.out=%016llx\n", (unsigned long long)h);
    return rc;
}

/* Repeated private operation on ONE blinded RSA object.  Same taint set and
 * same printed word as run_crt(crt_blind); the difference is that the object
 * and its BN_BLINDING context survive between operations, so only round 0 is
 * fresh and rounds 1.. drive BN_BLINDING_update. */
#define REPEAT_ROUNDS 8

static int run_crt_repeat(const char *der_path)
{
    long len = 0;
    unsigned char *der = read_file(der_path, &len);
    const unsigned char *pp;
    RSA *rsa = NULL;
    const BIGNUM *n = NULL, *e = NULL, *d = NULL;
    const BIGNUM *p = NULL, *q = NULL, *dmp1 = NULL, *dmq1 = NULL, *iqmp = NULL;
    unsigned char msg[512], out[512];
    int size, rc = 0, round;
    uint64_t h = 0, first = 0;

    if (der == NULL)
        return 0;
    pp = der;
    rsa = d2i_RSAPrivateKey(NULL, &pp, len);
    if (rsa == NULL) {
        fprintf(stderr, "ctrsa: d2i_RSAPrivateKey failed\n");
        free(der);
        return 0;
    }
    size = RSA_size(rsa);
    if (size <= 0 || size > (int)sizeof(msg)) {
        fprintf(stderr, "ctrsa: bad RSA_size %d\n", size);
        goto out;
    }
    RSA_get0_key(rsa, &n, &e, &d);
    RSA_get0_factors(rsa, &p, &q);
    RSA_get0_crt_params(rsa, &dmp1, &dmq1, &iqmp);
    if (n == NULL || e == NULL || d == NULL || p == NULL || q == NULL ||
        dmp1 == NULL || dmq1 == NULL) {
        fprintf(stderr, "ctrsa: key lacks CRT components\n");
        goto out;
    }
    fprintf(stderr,
            "ctrsa.operands=top p=%d q=%d d=%d dmp1=%d dmq1=%d iqmp=%d\n",
            top_of(p), top_of(q), top_of(d), top_of(dmp1), top_of(dmq1),
            top_of(iqmp));
    fprintf(stderr, "ctrsa.blinding=on\nctrsa.rounds=%d\n", REPEAT_ROUNDS);
    fill_message(msg, size);

    mark_secret(d);
    mark_secret(dmp1);
    mark_secret(dmq1);
    mark_secret(p);
    mark_secret(q);

    for (round = 0; round < REPEAT_ROUNDS; round++) {
        rc = RSA_private_encrypt(size, msg, out, rsa, RSA_NO_PADDING) == size;
        if (!rc)
            break;
        VALGRIND_MAKE_MEM_DEFINED(out, (size_t)size);
        h = fnv1a(out, (size_t)size);
        if (round == 0)
            first = h;
        fprintf(stderr, "ctrsa.round=%d out=%016llx\n", round,
                (unsigned long long)h);
    }
    if (rc && h != first)
        fprintf(stderr, "ctrsa.repeat=DIFFER\n");
    else if (rc)
        fprintf(stderr, "ctrsa.repeat=identical\n");

    unmark_secret(p);
    unmark_secret(q);
    unmark_secret(dmq1);
    unmark_secret(dmp1);
    unmark_secret(d);

out:
    RSA_free(rsa);
    free(der);
    fprintf(stderr, "ctrsa.out=%016llx\n", (unsigned long long)h);
    return rc;
}

/* Non-CRT contrast: a key carrying only n, e and d, so the private operation is
 * a single modular exponentiation with the secret exponent d over public n. */
static int run_noncrt(const char *der_path, int taint_d, int blind)
{
    long len = 0;
    unsigned char *der = read_file(der_path, &len);
    const unsigned char *pp;
    RSA *rsa = NULL, *plain = NULL;
    const BIGNUM *n = NULL, *e = NULL, *d = NULL;
    BIGNUM *dn = NULL, *de = NULL, *dd = NULL;
    unsigned char msg[512], out[512];
    int size, rc = 0;
    uint64_t h = 0;

    if (der == NULL)
        return 0;
    pp = der;
    rsa = d2i_RSAPrivateKey(NULL, &pp, len);
    if (rsa == NULL) {
        free(der);
        return 0;
    }
    RSA_get0_key(rsa, &n, &e, &d);
    if (n == NULL || e == NULL || d == NULL) {
        RSA_free(rsa);
        free(der);
        return 0;
    }
    plain = RSA_new();
    dn = BN_dup(n);
    de = BN_dup(e);
    dd = BN_dup(d);
    if (plain == NULL || dn == NULL || de == NULL || dd == NULL ||
        !RSA_set0_key(plain, dn, de, dd)) {
        BN_free(dn);
        BN_free(de);
        BN_free(dd);
        if (plain != NULL)
            RSA_free(plain);
        RSA_free(rsa);
        free(der);
        return 0;
    }
    size = RSA_size(plain);
    if (!blind)
        RSA_blinding_off(plain);
    fprintf(stderr, "ctrsa.blinding=%s\n", blind ? "on" : "off");
    fill_message(msg, size);
    fprintf(stderr, "ctrsa.operands=top d=%d\n", top_of(dd));
    if (taint_d)
        mark_secret(dd);
    rc = RSA_private_encrypt(size, msg, out, plain, RSA_NO_PADDING) == size;
    if (taint_d)
        unmark_secret(dd);
    VALGRIND_MAKE_MEM_DEFINED(out, (size_t)size);
    h = fnv1a(out, (size_t)size);

    RSA_free(plain);
    RSA_free(rsa);
    free(der);
    fprintf(stderr, "ctrsa.out=%016llx\n", (unsigned long long)h);
    return rc;
}

/* Positive control: deliberately leaky comparison, early exit on the first
 * mismatching byte.  memcheck must report a conditional jump on the secret.
 * It uses no BIGNUM at all, so it exercises the instrument on the authority as
 * well as on the crate; if it stays silent the harness is still broken. */
static int do_cmpnaive(void)
{
    unsigned char *a = NULL, *b = NULL;
    volatile unsigned char acc = 0;
    int i, r = 0;

    if (posix_memalign((void **)&a, 64, 4096) != 0 ||
        posix_memalign((void **)&b, 64, 4096) != 0) {
        free(a);
        free(b);
        return 0;
    }
    memset(a, 0x5a, 4096);
    memset(b, 0x5a, 4096);
    b[4095] ^= 0x01;
    VALGRIND_MAKE_MEM_UNDEFINED(a, 4096);
    for (i = 0; i < 4096; i++) {
        if (a[i] != b[i]) {   /* branch on secret */
            r = 1;
            break;
        }
        acc = (unsigned char)(acc * 3u + b[i]);
    }
    VALGRIND_MAKE_MEM_DEFINED(a, 4096);
    g_sink = r + acc;
    free(a);
    free(b);
    return 1;
}

/* Negative control: a full-length constant-pattern compare must stay silent. */
static int do_cmpcmp(void)
{
    unsigned char *a = NULL, *b = NULL;
    int r;

    if (posix_memalign((void **)&a, 64, 4096) != 0 ||
        posix_memalign((void **)&b, 64, 4096) != 0) {
        free(a);
        free(b);
        return 0;
    }
    memset(a, 0x5a, 4096);
    memset(b, 0x5a, 4096);
    b[4095] ^= 0x01;
    VALGRIND_MAKE_MEM_UNDEFINED(a, 4096);
    r = CRYPTO_memcmp(a, b, 4096);
    VALGRIND_MAKE_MEM_DEFINED(a, 4096);
    g_sink = r;
    free(a);
    free(b);
    return 1;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    const char *der = argc > 2 ? argv[2] : "courts/phase18/timing/fixtures/rsa2048.der";
    int ok;

    {
        Dl_info di;
        if (dladdr((void *)RSA_private_encrypt, &di) != 0)
            fprintf(stderr, "ctrsa.base=%p rsa_private_encrypt=%p off=%#lx\n",
                    di.dli_fbase, (void *)RSA_private_encrypt,
                    (unsigned long)((char *)RSA_private_encrypt -
                                    (char *)di.dli_fbase));
        if (dladdr((void *)BN_mod_exp_mont_consttime, &di) != 0)
            fprintf(stderr, "ctrsa.consttime=%p off=%#lx\n",
                    (void *)BN_mod_exp_mont_consttime,
                    (unsigned long)((char *)BN_mod_exp_mont_consttime -
                                    (char *)di.dli_fbase));
        if (dladdr((void *)main, &di) != 0)
            fprintf(stderr, "ctrsa.exe_base=%p\n", di.dli_fbase);
    }

    if (strcmp(mode, "crt") == 0)
        ok = run_crt(der, 1, 1, 0, 0);
    else if (strcmp(mode, "crt_exp") == 0)
        ok = run_crt(der, 1, 0, 0, 0);
    else if (strcmp(mode, "crt_primes") == 0)
        ok = run_crt(der, 0, 1, 0, 0);
    else if (strcmp(mode, "crt_ctl") == 0)
        ok = run_crt(der, 0, 0, 0, 0);
    else if (strcmp(mode, "crt_dec") == 0)
        ok = run_crt(der, 1, 1, 1, 0);
    else if (strcmp(mode, "crt_dec_exp") == 0)
        ok = run_crt(der, 1, 0, 1, 0);
    else if (strcmp(mode, "crt_dec_primes") == 0)
        ok = run_crt(der, 0, 1, 1, 0);
    else if (strcmp(mode, "crt_dec_ctl") == 0)
        ok = run_crt(der, 0, 0, 1, 0);
    else if (strcmp(mode, "crt_blind") == 0)
        ok = run_crt(der, 1, 1, 0, 1);
    else if (strcmp(mode, "crt_exp_blind") == 0)
        ok = run_crt(der, 1, 0, 0, 1);
    else if (strcmp(mode, "crt_dec_blind") == 0)
        ok = run_crt(der, 1, 1, 1, 1);
    else if (strcmp(mode, "noncrt") == 0)
        ok = run_noncrt(der, 1, 0);
    else if (strcmp(mode, "noncrt_ctl") == 0)
        ok = run_noncrt(der, 0, 0);
    else if (strcmp(mode, "noncrt_blind") == 0)
        ok = run_noncrt(der, 1, 1);
    else if (strcmp(mode, "crt_blind_repeat") == 0)
        ok = run_crt_repeat(der);
    else if (strcmp(mode, "cmpnaive") == 0)
        ok = do_cmpnaive();
    else if (strcmp(mode, "cmpcmp") == 0)
        ok = do_cmpcmp();
    else {
        fprintf(stderr,
                "usage: %s crt|crt_exp|crt_primes|crt_ctl|crt_dec|crt_dec_exp|"
                "crt_dec_primes|crt_dec_ctl|noncrt|noncrt_ctl|"
                "crt_blind|crt_exp_blind|crt_dec_blind|noncrt_blind|"
                "crt_blind_repeat|cmpnaive|cmpcmp [rsa2048.der]\n",
                argv[0]);
        return 2;
    }
    if (g_taint_requested && g_marked_limbs == 0)
        ct_fail("taint was requested but no BIGNUM limbs were marked");
    fprintf(stderr, "ctrsa.%s.returned=%d\n", mode, ok);
    return ok ? 0 : 1;
}
