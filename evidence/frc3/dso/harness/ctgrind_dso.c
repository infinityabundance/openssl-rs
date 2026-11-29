/*
 * FRC-4/FRC-3 deployment-subject ctgrind harness.
 *
 * Subject: the retained stripped `libcrypto.so.3` (sha256 606b63c3..., build-id
 * a01fb203...), NOT a debug test binary.  Linked at build time with
 * `-l:libcrypto.so.3` against a symlink to the retained file; the runner pins
 * LD_LIBRARY_PATH so the same file is mapped at run time.  `select` prints
 * dladdr() and the /proc/self/maps path for the independent digest check.
 *
 * Technique: stock Valgrind memcheck plus client requests.  No crate seam, no
 * deterministic test RNG, no declassification helper from the crate: the taint
 * is introduced by this harness with VALGRIND_MAKE_MEM_UNDEFINED and reaches the
 * crate's storage only through the public C ABI (BN_bin2bn and
 * EC_KEY_set_private_key / ECDSA_do_sign[_ex]).
 *
 * Populations (mode):
 *   sign KEY DLEN      complete ECDSA_do_sign, private scalar tainted through
 *                      BN_bin2bn + EC_KEY_set_private_key; key construction
 *                      reporting suppressed, sign counted.
 *   sign_full KEY DLEN the same, with key-construction reporting counted too.
 *   ex KEY DLEN        ECDSA_do_sign_ex with a tainted caller-supplied kinv;
 *                      the private scalar stays defined (isolates the inverse).
 *   exd KEY DLEN       ECDSA_do_sign_ex with tainted kinv AND tainted d.
 *   digest KEY DLEN    ECDSA_do_sign with the (public in the standard model)
 *                      message digest tainted and the key defined.
 *   probe              taint-propagation qualification: does taint applied to
 *                      the input bytes survive BN_bin2bn and
 *                      EC_KEY_set_private_key into the stored scalar?  Reports
 *                      via VALGRIND_CHECK_MEM_IS_DEFINED, not by poking structs.
 *   cmpcmp             negative control: CRYPTO_memcmp on a tainted buffer.
 *   cmpnaive           positive control: early-exit comparison; MUST fire.
 *
 * Declassification boundary: only a *successfully returned* signature is
 * declassified, and only by serialising its public (r,s) and re-parsing them
 * into defined BIGNUMs.  Error reporting is disabled for that boundary and for
 * ECDSA_SIG_free, then re-enabled; the signing call itself is never inside a
 * disabled region.  Nothing else is declassified.
 *
 * Key population: 0 = 1, 1 = 0x5a..5a (canonical-looking, < n),
 * 2 = n-1.  Digest lengths 32 and 48.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

#include <valgrind/memcheck.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

static volatile int g_sink;

/* n - 1 for P-256 (n = FFFFFFFF 00000000 FFFFFFFF FFFFFFFF BCE6FAAD
 * A7179E84 F3B9CAC2 FC632551). */
static const unsigned char P256_N1[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x50,
};

static void fill_priv(int idx, unsigned char out[32])
{
    memset(out, 0, 32);
    if (idx == 0) {
        out[31] = 1;                       /* small */
    } else if (idx == 1) {
        memset(out, 0x5a, 32);             /* canonical random-looking, < n */
    } else {
        memcpy(out, P256_N1, 32);          /* near n-1 */
    }
}

static void fill_digest(int dlen, unsigned char *out)
{
    int i;
    for (i = 0; i < dlen; i++)
        out[i] = (unsigned char)(0x40u + 0x11u * (unsigned)(i + 1));
}

/* A defined key with a defined public point.  Used for verification and as the
 * defined-key base of the ex/digest populations. */
static EC_KEY *make_defined_key(const unsigned char priv[32])
{
    EC_KEY *k = NULL;
    BIGNUM *d = NULL;
    EC_POINT *p = NULL;
    BN_CTX *ctx = NULL;
    const EC_GROUP *g;
    int ok = 0;

    k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (k == NULL)
        goto out;
    d = BN_bin2bn(priv, 32, NULL);
    if (d == NULL || !EC_KEY_set_private_key(k, d))
        goto out;
    g = EC_KEY_get0_group(k);
    p = EC_POINT_new(g);
    ctx = BN_CTX_new();
    if (p == NULL || ctx == NULL)
        goto out;
    if (!EC_POINT_mul(g, p, d, NULL, NULL, ctx))
        goto out;
    if (!EC_KEY_set_public_key(k, p))
        goto out;
    ok = 1;
out:
    BN_free(d);
    EC_POINT_free(p);
    BN_CTX_free(ctx);
    if (!ok) {
        EC_KEY_free(k);
        k = NULL;
    }
    return k;
}

/* Copy the public components of a returned signature into defined bytes and
 * verify them with a defined key.  The caller brackets this with
 * VALGRIND_DISABLE_ERROR_REPORTING / ENABLE, so the declassification boundary
 * is not counted as signing leakage.  Returns 1 on a successful verify. */
static int verify_returned(ECDSA_SIG *sig, const unsigned char *dgst, int dlen,
                           EC_KEY *vk)
{
    const BIGNUM *r = NULL, *s = NULL;
    unsigned char rb[32], sb[32];
    BIGNUM *rr = NULL, *ss = NULL;
    ECDSA_SIG *clean = NULL;
    int ok = 0;

    ECDSA_SIG_get0(sig, &r, &s);
    if (r == NULL || s == NULL)
        return 0;
    if (BN_bn2binpad(r, rb, 32) != 32 || BN_bn2binpad(s, sb, 32) != 32)
        return 0;

    /* Declassification boundary: (r,s) is the published signature.  Mark the
     * serialised output defined and re-parse it; the tainted BIGNUMs are not
     * reused. */
    VALGRIND_MAKE_MEM_DEFINED(rb, 32);
    VALGRIND_MAKE_MEM_DEFINED(sb, 32);

    rr = BN_bin2bn(rb, 32, NULL);
    ss = BN_bin2bn(sb, 32, NULL);
    clean = ECDSA_SIG_new();
    if (rr == NULL || ss == NULL || clean == NULL)
        goto out;
    if (!ECDSA_SIG_set0(clean, rr, ss))
        goto out;
    rr = ss = NULL; /* owned by clean now */
    ok = (ECDSA_do_verify(dgst, dlen, clean, vk) == 1);
out:
    BN_free(rr);
    BN_free(ss);
    ECDSA_SIG_free(clean);
    return ok;
}

/* Complete ECDSA_do_sign with a tainted private scalar.  count_setup == 0
 * suppresses reports for the taint construction and counts only the sign. */
static int run_sign(int keyidx, int dlen, int count_setup)
{
    unsigned char priv[32], tb[32], dgst[48];
    EC_KEY *vk = NULL, *eck = NULL;
    BIGNUM *tbn = NULL;
    ECDSA_SIG *sig = NULL;
    int ok = 0;

    if (dlen != 32 && dlen != 48) {
        fprintf(stderr, "ctgrind_dso: unsupported dlen %d\n", dlen);
        return 2;
    }
    fill_priv(keyidx, priv);
    fill_digest(dlen, dgst);

    vk = make_defined_key(priv);
    if (vk == NULL) {
        fprintf(stderr, "ctgrind_dso.sign: defined key failed\n");
        return 2;
    }

    memcpy(tb, priv, 32);
    if (!count_setup)
        VALGRIND_DISABLE_ERROR_REPORTING;
    VALGRIND_MAKE_MEM_UNDEFINED(tb, 32);
    tbn = BN_bin2bn(tb, 32, NULL);
    eck = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (tbn == NULL || eck == NULL ||
        !EC_KEY_set_public_key(eck, EC_KEY_get0_public_key(vk)) ||
        !EC_KEY_set_private_key(eck, tbn)) {
        if (!count_setup)
            VALGRIND_ENABLE_ERROR_REPORTING;
        fprintf(stderr, "ctgrind_dso.sign: tainted key construction failed\n");
        ok = -1;
        goto out;
    }
    if (!count_setup)
        VALGRIND_ENABLE_ERROR_REPORTING;

    /* The counted region. */
    sig = ECDSA_do_sign(dgst, dlen, eck);

    if (sig == NULL) {
        fprintf(stderr, "ctgrind_dso.sign: signer rejected\n");
        ok = 0;
    } else {
        VALGRIND_DISABLE_ERROR_REPORTING;
        ok = verify_returned(sig, dgst, dlen, vk);
        ECDSA_SIG_free(sig);
        VALGRIND_ENABLE_ERROR_REPORTING;
    }
out:
    BN_free(tbn);
    EC_KEY_free(eck);
    EC_KEY_free(vk);
    return ok == 1 ? 1 : 2;
}

/* ECDSA_do_sign_ex with a caller-supplied, tainted nonce inverse.  taint_d also
 * taints the private scalar (the exd population). */
static int run_ex(int keyidx, int dlen, int taint_d)
{
    unsigned char priv[32], dgst[48], kbytes[32], kinvb[32];
    EC_KEY *vk = NULL, *eck = NULL;
    BIGNUM *tbn = NULL, *k = NULL, *r = NULL, *rx = NULL, *kinv = NULL;
    BIGNUM *tkinv = NULL;
    EC_POINT *R = NULL;
    BN_CTX *ctx = NULL;
    const EC_GROUP *g;
    const BIGNUM *order;
    ECDSA_SIG *sig = NULL;
    int ok = 0;

    if (dlen != 32 && dlen != 48) {
        fprintf(stderr, "ctgrind_dso: unsupported dlen %d\n", dlen);
        return 2;
    }
    fill_priv(keyidx, priv);
    fill_digest(dlen, dgst);
    /* A distinct canonical, nonzero nonce per key index. */
    memset(kbytes, (int)(0x6b + 0x11 * keyidx), 32);

    vk = make_defined_key(priv);
    if (vk == NULL) {
        fprintf(stderr, "ctgrind_dso.ex: defined key failed\n");
        return 2;
    }

    if (taint_d) {
        VALGRIND_DISABLE_ERROR_REPORTING;
        memcpy(kinvb, priv, 32);
        VALGRIND_MAKE_MEM_UNDEFINED(kinvb, 32);
        tbn = BN_bin2bn(kinvb, 32, NULL);
        eck = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
        if (tbn == NULL || eck == NULL ||
            !EC_KEY_set_public_key(eck, EC_KEY_get0_public_key(vk)) ||
            !EC_KEY_set_private_key(eck, tbn)) {
            VALGRIND_ENABLE_ERROR_REPORTING;
            ok = -1;
            goto out;
        }
        VALGRIND_ENABLE_ERROR_REPORTING;
    } else {
        eck = make_defined_key(priv);
        if (eck == NULL) {
            fprintf(stderr, "ctgrind_dso.ex: signing key failed\n");
            return 2;
        }
    }

    g = EC_KEY_get0_group(eck);
    order = EC_GROUP_get0_order(g);
    ctx = BN_CTX_new();
    k = BN_bin2bn(kbytes, 32, NULL);
    rx = BN_new();
    r = BN_new();
    kinv = BN_new();
    R = EC_POINT_new(g);
    if (ctx == NULL || k == NULL || rx == NULL || r == NULL || kinv == NULL ||
        R == NULL)
        goto out;
    if (!EC_POINT_mul(g, R, k, NULL, NULL, ctx))
        goto out;
    if (!EC_POINT_get_affine_coordinates(g, R, rx, NULL, ctx))
        goto out;
    if (!BN_nnmod(r, rx, order, ctx))
        goto out;
    if (BN_mod_inverse(kinv, k, order, ctx) == NULL)
        goto out;
    if (BN_bn2binpad(kinv, kinvb, 32) != 32)
        goto out;

    /* Taint the supplied inverse; suppress the conversion itself. */
    VALGRIND_DISABLE_ERROR_REPORTING;
    VALGRIND_MAKE_MEM_UNDEFINED(kinvb, 32);
    tkinv = BN_bin2bn(kinvb, 32, NULL);
    VALGRIND_ENABLE_ERROR_REPORTING;
    if (tkinv == NULL)
        goto out;

    /* The counted region. */
    sig = ECDSA_do_sign_ex(dgst, dlen, tkinv, r, eck);

    if (sig == NULL) {
        fprintf(stderr, "ctgrind_dso.ex: signer rejected\n");
        ok = 0;
    } else {
        VALGRIND_DISABLE_ERROR_REPORTING;
        ok = verify_returned(sig, dgst, dlen, vk);
        ECDSA_SIG_free(sig);
        VALGRIND_ENABLE_ERROR_REPORTING;
    }
out:
    BN_free(tkinv);
    BN_free(kinv);
    BN_free(r);
    BN_free(rx);
    BN_free(k);
    BN_free(tbn);
    EC_POINT_free(R);
    BN_CTX_free(ctx);
    EC_KEY_free(eck);
    EC_KEY_free(vk);
    return ok == 1 ? 1 : 2;
}

/* Message-digest population: key defined, digest tainted. */
static int run_digest(int keyidx, int dlen)
{
    unsigned char priv[32], dgst[48], dgst_def[48];
    EC_KEY *vk = NULL;
    ECDSA_SIG *sig = NULL;
    int ok = 0;

    if (dlen != 32 && dlen != 48) {
        fprintf(stderr, "ctgrind_dso: unsupported dlen %d\n", dlen);
        return 2;
    }
    fill_priv(keyidx, priv);
    fill_digest(dlen, dgst);
    memcpy(dgst_def, dgst, (size_t)dlen);

    vk = make_defined_key(priv);
    if (vk == NULL)
        return 2;

    VALGRIND_MAKE_MEM_UNDEFINED(dgst, (size_t)dlen);
    /* The counted region. */
    sig = ECDSA_do_sign(dgst, dlen, vk);

    if (sig == NULL) {
        fprintf(stderr, "ctgrind_dso.digest: signer rejected\n");
        ok = 0;
    } else {
        VALGRIND_DISABLE_ERROR_REPORTING;
        ok = verify_returned(sig, dgst_def, dlen, vk);
        ECDSA_SIG_free(sig);
        VALGRIND_ENABLE_ERROR_REPORTING;
    }
    EC_KEY_free(vk);
    return ok == 1 ? 1 : 2;
}

/* Qualification: does taint on the input bytes reach the stored scalar through
 * the public ABI?  Prints the CHECK results; the memcheck reports it generates
 * (if any) are part of the probe and are retained. */
static int run_probe(void)
{
    unsigned char in[32], out1[32], out2[32];
    EC_KEY *k = NULL;
    BIGNUM *b = NULL;
    const BIGNUM *stored;
    int u1, u2;

    memset(in, 0x33, sizeof(in));
    memset(out1, 0, sizeof(out1));
    memset(out2, 0, sizeof(out2));

    VALGRIND_MAKE_MEM_UNDEFINED(in, sizeof(in));
    b = BN_bin2bn(in, sizeof(in), NULL);
    if (b == NULL)
        return 2;
    if (BN_bn2binpad(b, out1, 32) != 32)
        return 2;
    u1 = VALGRIND_CHECK_MEM_IS_DEFINED(out1, sizeof(out1));

    k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (k == NULL || !EC_KEY_set_private_key(k, b))
        return 2;
    stored = EC_KEY_get0_private_key(k);
    if (stored == NULL || BN_bn2binpad(stored, out2, 32) != 32)
        return 2;
    u2 = VALGRIND_CHECK_MEM_IS_DEFINED(out2, sizeof(out2));

    printf("probe.bn_bin2bn_bytes_undefined=%d\n", u1 != 0);
    printf("probe.stored_private_key_undefined=%d\n", u2 != 0);
    /* Mark the observable output defined so the probe's own report is bounded. */
    VALGRIND_MAKE_MEM_DEFINED(out1, sizeof(out1));
    VALGRIND_MAKE_MEM_DEFINED(out2, sizeof(out2));
    BN_free(b);
    EC_KEY_free(k);
    return (u1 != 0 && u2 != 0) ? 1 : 3;
}

static int do_cmpcmp(void)
{
    unsigned char *a = NULL, *b = NULL;
    int r;
    if (posix_memalign((void **)&a, 64, 4096) != 0 ||
        posix_memalign((void **)&b, 64, 4096) != 0)
        return 0;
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

static int do_cmpnaive(void)
{
    unsigned char *a = NULL, *b = NULL;
    volatile unsigned char acc = 0;
    int i, r = 0;
    if (posix_memalign((void **)&a, 64, 4096) != 0 ||
        posix_memalign((void **)&b, 64, 4096) != 0)
        return 0;
    memset(a, 0x5a, 4096);
    memset(b, 0x5a, 4096);
    b[4095] ^= 0x01;
    VALGRIND_MAKE_MEM_UNDEFINED(a, 4096);
    for (i = 0; i < 4096; i++) {
        if (a[i] != b[i]) {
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

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    int key = argc > 2 ? atoi(argv[2]) : 0;
    int dlen = argc > 3 ? atoi(argv[3]) : 32;
    int rc;

    {
        Dl_info di;
        if (dladdr((void *)ECDSA_do_sign, &di) != 0)
            fprintf(stderr,
                    "ctgrind_dso.base=%p ecdsa_do_sign=%p off=%#lx fname=%s\n",
                    di.dli_fbase, (void *)ECDSA_do_sign,
                    (unsigned long)((char *)ECDSA_do_sign - (char *)di.dli_fbase),
                    di.dli_fname ? di.dli_fname : "(null)");
    }

    if (strcmp(mode, "sign") == 0)
        rc = run_sign(key, dlen, 0);
    else if (strcmp(mode, "sign_full") == 0)
        rc = run_sign(key, dlen, 1);
    else if (strcmp(mode, "ex") == 0)
        rc = run_ex(key, dlen, 0);
    else if (strcmp(mode, "exd") == 0)
        rc = run_ex(key, dlen, 1);
    else if (strcmp(mode, "digest") == 0)
        rc = run_digest(key, dlen);
    else if (strcmp(mode, "probe") == 0)
        rc = run_probe();
    else if (strcmp(mode, "cmpcmp") == 0)
        rc = do_cmpcmp() ? 1 : 2;
    else if (strcmp(mode, "cmpnaive") == 0)
        rc = do_cmpnaive() ? 1 : 2;
    else {
        fprintf(stderr,
                "usage: %s sign|sign_full|ex|exd|digest|probe|cmpcmp|cmpnaive "
                "[key] [dlen]\n", argv[0]);
        return 2;
    }
    fprintf(stderr, "ctgrind_dso.mode=%s key=%d dlen=%d rc=%d\n", mode, key,
            dlen, rc);
    return rc == 1 ? 0 : rc == 3 ? 3 : 2;
}
