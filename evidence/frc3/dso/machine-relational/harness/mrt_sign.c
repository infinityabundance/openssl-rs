/*
 * FRC-3 machine-relational timing harness.
 *
 * Subject: the retained deployment DSO
 *   stripped libcrypto.so.3 sha256
 *     642d3e74955112149bf0a74eb6968a9f74106cf0242943c12133690e3098bb52
 *   GNU build-id d4d2ffc5e70e2ee0fc6e7f4123c5ef84c9eabf35
 *   source commit df5952ee512fc09400c4b36dbc6ac386002cbd87
 *
 * Question: two executions that differ only in a *secret* input (the private
 * scalar d, or the caller-supplied nonce k) do execute the *same instructions*,
 * at the per-instruction-address level, not merely the same total count.
 *
 * The class is a command-line argument, so the SAME binary is used for every
 * class.  Each run performs exactly K signing operations inside a Callgrind
 * instrumentation region; key construction, nonce derivation and validation all
 * happen before CALLGRIND_START_INSTRUMENTATION, so the region contains only the
 * signing workload.
 *
 * usage:
 *   mrt_sign bench EXP CLASS K
 *   mrt_sign selfcheck EXP CLASS
 *   mrt_sign describe EXP CLASS
 *
 * EXP:
 *   limbs    CLASS 0..3 selects d = 2^(64*(CLASS+1)-1) + 1: 1, 2, 3, 4
 *            significant 64-bit limbs, Hamming weight 2 in every class.
 *   weight   CLASS 0..2 selects Hamming weight 2, 64, 129 at matched bit
 *            length 256 (the top byte is below the order's 0xFF every time).
 *   nonce    CLASS 0..4 selects the caller-supplied nonce operands: 0-2 vary
 *            the nonce k's range (2^63+1 one limb, 2^191+1 three limbs,
 *            n-2 high range); 3-4 supply a short secret nonce inverse
 *            kinv (one and three limbs, with k = kinv^-1) so the
 *            normalised limb count of the secret operand actually consumed
 *            varies while r stays a full-width residue.  d is fixed.
 *   digest   CLASS 0..3 varies only the PUBLIC message digest: 0x03.., 0x40..,
 *            0x7f.. (all four limbs and < n), and a one-limb 0x..01.  d and k
 *            are fixed.  This is a public-data control, not a secret class.
 *   calib    CLASS 0 signs P-256, CLASS 1 signs P-384.  Must differ: a
 *            deliberately different code path / curve, the calibration pair.
 *   negctl   CLASS 0 and CLASS 1 are the same EC_KEY object, same d, same
 *            nonce, same digest: the harness negative control.
 *
 * Fixed nonce: ECDSA_do_sign_ex consumes a caller-supplied nonce only when both
 * in_kinv and in_r are non-NULL (src/ec/ecdsa_ossl.rs).  We compute
 * k, kinv = k^-1 mod n and r = x(k*G) mod n once per class, outside the
 * instrumented region, and supply the pair to every sign.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

#include <valgrind/callgrind.h>

#define MAXB 48

enum exp { E_LIMBS, E_WEIGHT, E_NONCE, E_DIGEST, E_CALIB, E_NEGCTL };

struct cls_spec {
    int nid;              /* curve NID */
    int dlen;
    unsigned char d[MAXB];
    int klen;
    unsigned char k[MAXB];
    int k_near_order;     /* k = n - 2 instead of the k bytes */
    int k_from_kinv;      /* derive k = kinv^-1 from the supplied kinv */
    int kinv_len;
    unsigned char kinv[MAXB];
    int msglen;
    unsigned char msg[64];
};

static const char *exp_name(enum exp e)
{
    switch (e) {
    case E_LIMBS:  return "limbs";
    case E_WEIGHT: return "weight";
    case E_NONCE:  return "nonce";
    case E_DIGEST: return "digest";
    case E_CALIB:  return "calib";
    case E_NEGCTL: return "negctl";
    }
    return "?";
}

static const char *curve_name(int nid)
{
    switch (nid) {
    case NID_X9_62_prime256v1: return "P-256";
    case NID_secp384r1:        return "P-384";
    }
    return "?";
}

static void set_bit(unsigned char *buf, int len, int bit)
{
    int byte = len - 1 - bit / 8;
    if (byte < 0)
        return;
    buf[byte] |= (unsigned char)(1u << (bit % 8));
}

/* 2^bit + 1 in a big-endian buffer of dlen bytes. */
static void scalar_pow2_plus1(unsigned char *buf, int dlen, int bit)
{
    memset(buf, 0, (size_t)dlen);
    set_bit(buf, dlen, bit);
    buf[dlen - 1] |= 1u;
}

static void fixed_msg(unsigned char msg[32])
{
    int i;
    for (i = 0; i < 32; i++)
        msg[i] = (unsigned char)((i * 7u + 3u) & 0xffu);
}

static void fill_digest(unsigned char msg[32], int cls)
{
    fixed_msg(msg);
    switch (cls) {
    case 0:
        break;                       /* 0x03.. four limbs, < n */
    case 1:
        msg[0] = 0x40;               /* four limbs, < n */
        break;
    case 2:
        msg[0] = 0x7f;               /* four limbs, < n */
        break;
    case 3:
        memset(msg, 0, 32);
        msg[31] = 0x01;              /* one limb */
        break;
    }
}

static void fill_nonce_k(unsigned char k[32], int cls)
{
    switch (cls) {
    case 0: scalar_pow2_plus1(k, 32, 63);  break;   /* one limb  */
    case 1: scalar_pow2_plus1(k, 32, 191); break;   /* three limbs */
    default: break;                                 /* n-2 handled later */
    }
}

static int fill_spec(enum exp e, int cls, struct cls_spec *s)
{
    int i;

    memset(s, 0, sizeof(*s));
    s->nid = NID_X9_62_prime256v1;
    s->dlen = 32;
    s->klen = 32;
    s->msglen = 32;
    fixed_msg(s->msg);
    memset(s->k, 0x5a, 32);

    switch (e) {
    case E_LIMBS:
        if (cls < 0 || cls > 3)
            return 0;
        scalar_pow2_plus1(s->d, 32, 64 * (cls + 1) - 1);
        break;
    case E_WEIGHT:
        if (cls < 0 || cls > 2)
            return 0;
        s->d[0] = 0x80;
        if (cls == 0) {
            s->d[31] |= 1u;                 /* weight 2 */
        } else if (cls == 1) {
            for (i = 25; i < 32; i++)
                s->d[i] = 0xff;             /* 56 bits */
            s->d[24] = 0x7f;                /* 7 bits, total 64 */
        } else {
            s->d[0] = 0xd5;                 /* 5 bits */
            for (i = 1; i < 32; i++)
                s->d[i] = 0x55;             /* 4 bits each, total 129 */
        }
        break;
    case E_NONCE:
        if (cls < 0 || cls > 4)
            return 0;
        scalar_pow2_plus1(s->d, 32, 255);   /* d fixed: 2^255+1 */
        if (cls == 2) {
            memset(s->k, 0, 32);
            s->k_near_order = 1;
        } else if (cls == 3) {
            /* A short (one-limb) secret nonce inverse: k = kinv^-1. */
            s->k_from_kinv = 1;
            s->kinv_len = 32;
            scalar_pow2_plus1(s->kinv, 32, 63);
        } else if (cls == 4) {
            /* A three-limb secret nonce inverse. */
            s->k_from_kinv = 1;
            s->kinv_len = 32;
            scalar_pow2_plus1(s->kinv, 32, 191);
        } else {
            fill_nonce_k(s->k, cls);
        }
        break;
    case E_DIGEST:
        if (cls < 0 || cls > 3)
            return 0;
        scalar_pow2_plus1(s->d, 32, 255);   /* d fixed */
        fill_digest(s->msg, cls);
        break;
    case E_CALIB:
        if (cls == 0) {
            scalar_pow2_plus1(s->d, 32, 255);
        } else if (cls == 1) {
            s->nid = NID_secp384r1;
            s->dlen = 48;
            s->klen = 48;
            scalar_pow2_plus1(s->d, 48, 383); /* 2^383+1 */
            memset(s->k, 0x5a, 48);
        } else {
            return 0;
        }
        break;
    case E_NEGCTL:
        if (cls < 0 || cls > 1)
            return 0;
        scalar_pow2_plus1(s->d, 32, 255);
        break;
    }
    return 1;
}

static EC_KEY *key_from_be(int nid, const unsigned char *dbe, int dlen)
{
    EC_KEY *k = NULL;
    BIGNUM *d = NULL;
    EC_POINT *p = NULL;
    BN_CTX *ctx = NULL;
    const EC_GROUP *g;
    int ok = 0;

    k = EC_KEY_new_by_curve_name(nid);
    if (k == NULL)
        goto out;
    d = BN_bin2bn(dbe, dlen, NULL);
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
    BN_clear_free(d);
    EC_POINT_free(p);
    BN_CTX_free(ctx);
    if (!ok) {
        EC_KEY_free(k);
        return NULL;
    }
    return k;
}

struct cls_ctx {
    EC_KEY *key;
    BIGNUM *kinv;
    BIGNUM *r;
    BIGNUM *k_used;
    struct cls_spec spec;
};

/* Derive the class's fixed (kinv, r) outside the instrumented region. */
static int setup_nonce(struct cls_ctx *c)
{
    const EC_GROUP *g = EC_KEY_get0_group(c->key);
    const BIGNUM *order = EC_GROUP_get0_order(g);
    BN_CTX *ctx = NULL;
    BIGNUM *k = NULL;
    BIGNUM *x = NULL;
    EC_POINT *p = NULL;
    int ok = 0;

    ctx = BN_CTX_new();
    x = BN_new();
    p = EC_POINT_new(g);
    if (ctx == NULL || x == NULL || p == NULL || order == NULL)
        goto out;

    if (c->spec.k_from_kinv) {
        c->kinv = BN_bin2bn(c->spec.kinv, c->spec.kinv_len, NULL);
        if (c->kinv == NULL || BN_cmp(c->kinv, order) >= 0 || BN_is_zero(c->kinv))
            goto out;
        k = BN_mod_inverse(NULL, c->kinv, order, ctx);
        if (k == NULL || BN_is_zero(k))
            goto out;
    } else {
        if (c->spec.k_near_order) {
            k = BN_dup(order);
            if (k == NULL || !BN_sub_word(k, 2))
                goto out;
        } else {
            k = BN_bin2bn(c->spec.k, c->spec.klen, NULL);
            if (k == NULL)
                goto out;
        }
        if (BN_cmp(k, order) >= 0 || BN_is_zero(k))
            goto out;
        c->kinv = BN_mod_inverse(NULL, k, order, ctx);
        if (c->kinv == NULL)
            goto out;
    }
    c->k_used = BN_dup(k);
    if (c->k_used == NULL)
        goto out;
    if (!EC_POINT_mul(g, p, k, NULL, NULL, ctx))
        goto out;
    if (!EC_POINT_get_affine_coordinates(g, p, x, NULL, ctx))
        goto out;
    c->r = BN_new();
    if (c->r == NULL)
        goto out;
    if (BN_nnmod(c->r, x, order, ctx) == 0)
        goto out;
    ok = 1;
out:
    BN_clear_free(k);
    BN_clear_free(x);
    EC_POINT_free(p);
    BN_CTX_free(ctx);
    return ok;
}

static ECDSA_SIG *sign_with(const struct cls_ctx *c)
{
    return ECDSA_do_sign_ex(c->spec.msg, c->spec.msglen, c->kinv, c->r, c->key);
}

static void print_bn(const char *tag, const BIGNUM *b)
{
    char *h = b ? BN_bn2hex(b) : NULL;
    printf("%s=%s\n", tag, h ? h : "?");
    OPENSSL_free(h);
}

static void print_hex(const char *tag, const unsigned char *p, int n)
{
    int i;
    printf("%s=", tag);
    for (i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

static void describe(const struct cls_ctx *c, enum exp e, int cls)
{
    printf("mrt.exp=%s mrt.class=%d mrt.curve=%s\n",
           exp_name(e), cls, curve_name(c->spec.nid));
    print_hex("mrt.d", c->spec.d, c->spec.dlen);
    printf("mrt.dlen=%d\n", c->spec.dlen);
    if (c->spec.k_near_order)
        printf("mrt.k=<order-2>\n");
    else if (c->spec.k_from_kinv)
        printf("mrt.k=<kinv^-1>\n");
    else
        print_hex("mrt.k", c->spec.k, c->spec.klen);
    print_bn("mrt.k_used", c->k_used);
    print_hex("mrt.msg", c->spec.msg, c->spec.msglen);
    print_bn("mrt.r", c->r);
    print_bn("mrt.kinv", c->kinv);
}

static int parse_exp(const char *s, enum exp *e)
{
    if (strcmp(s, "limbs") == 0)  { *e = E_LIMBS;  return 1; }
    if (strcmp(s, "weight") == 0) { *e = E_WEIGHT; return 1; }
    if (strcmp(s, "nonce") == 0)  { *e = E_NONCE;  return 1; }
    if (strcmp(s, "digest") == 0) { *e = E_DIGEST; return 1; }
    if (strcmp(s, "calib") == 0)  { *e = E_CALIB;  return 1; }
    if (strcmp(s, "negctl") == 0) { *e = E_NEGCTL; return 1; }
    return 0;
}

int main(int argc, char **argv)
{
    enum exp e;
    int cls;
    struct cls_ctx c[2];

    if (argc < 4) {
        fprintf(stderr,
                "usage: %s bench|selfcheck|describe EXP CLASS [K]\n", argv[0]);
        return 2;
    }
    if (!parse_exp(argv[2], &e)) {
        fprintf(stderr, "bad EXP\n");
        return 2;
    }
    cls = (int)strtol(argv[3], NULL, 10);

    memset(c, 0, sizeof(c));

    /* For negctl the two classes are the same object. */
    if (e == E_NEGCTL) {
        struct cls_spec s;
        if (!fill_spec(e, 0, &s))
            return 2;
        c[0].spec = s;
        c[0].key = key_from_be(s.nid, s.d, s.dlen);
        if (c[0].key == NULL || !setup_nonce(&c[0])) {
            fprintf(stderr, "mrt: setup failed\n");
            return 2;
        }
        c[1].spec = s;
        c[1].key = c[0].key;      /* aliased deliberately */
        c[1].kinv = c[0].kinv;
        c[1].r = c[0].r;
        if (cls != 0 && cls != 1) {
            fprintf(stderr, "negctl CLASS must be 0|1\n");
            return 2;
        }
    } else {
        struct cls_spec s;
        if (!fill_spec(e, cls, &s)) {
            fprintf(stderr, "bad CLASS for this EXP\n");
            return 2;
        }
        c[0].spec = s;
        c[0].key = key_from_be(s.nid, s.d, s.dlen);
        if (c[0].key == NULL || !setup_nonce(&c[0])) {
            fprintf(stderr, "mrt: setup failed\n");
            return 2;
        }
    }

    /* Validate one representative outside the timing region. */
    {
        ECDSA_SIG *s = sign_with(&c[0]);
        int v = 0;
        if (s != NULL) {
            v = (ECDSA_do_verify(c[0].spec.msg, c[0].spec.msglen, s, c[0].key) == 1);
            ECDSA_SIG_free(s);
        }
        printf("mrt.validate.exp=%s class=%d curve=%s ok=%d\n",
               exp_name(e), cls, curve_name(c[0].spec.nid), v);
        if (!v) {
            fprintf(stderr, "mrt: sign/verify sanity failed\n");
            return 2;
        }
    }

    if (strcmp(argv[1], "describe") == 0) {
        describe(&c[0], e, cls);
        return 0;
    }

    if (strcmp(argv[1], "selfcheck") == 0)
        return 0;

    if (strcmp(argv[1], "bench") == 0) {
        unsigned long k = 0, failures = 0;
        unsigned long j;

        if (argc < 5) {
            fprintf(stderr, "bench needs K\n");
            return 2;
        }
        k = strtoul(argv[4], NULL, 10);
        if (k == 0)
            return 2;

        CALLGRIND_ZERO_STATS;
        CALLGRIND_START_INSTRUMENTATION;
        for (j = 0; j < k; j++) {
            ECDSA_SIG *s = sign_with(&c[0]);
            if (s == NULL)
                failures++;
            else
                ECDSA_SIG_free(s);
        }
        CALLGRIND_STOP_INSTRUMENTATION;
        CALLGRIND_DUMP_STATS;
        printf("mrt.bench.exp=%s class=%d curve=%s k=%lu failures=%lu\n",
               exp_name(e), cls, curve_name(c[0].spec.nid), k, failures);
        return failures == 0 ? 0 : 3;
    }

    fprintf(stderr, "unknown command %s\n", argv[1]);
    return 2;
}
