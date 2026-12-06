/*
 * kexprobe — cross-implementation ECDH / finite-field DH witness.
 *
 * Built twice: once against the candidate libcrypto, once against the pinned
 * OpenSSL authority prefix. Each build prints (on stdout, in hex) either the
 * SPKI DER of the public key derived from a fixed private scalar, or the shared
 * secret derived against a peer SPKI DER. Feed identical inputs to both builds
 * and compare the outputs byte for byte.
 *
 *   kexprobe version
 *   kexprobe pub    <group> <privhex> [<outfile.der>]
 *   kexprobe derive <group> <privhex> <peer_spki.der>
 *
 * <group> is an EC group name ("P-256", "P-384", "P-521") or a DH group name
 * ("modp_2048", i.e. RFC 3526 group 14). The private value is a hex big-endian
 * integer; for EC it is the scalar, for DH the private exponent.
 *
 * The public value is computed by the linked library itself (EC_POINT_mul for
 * EC, BN_mod_exp for DH) from the fixed private value, then both private and
 * public are handed to EVP_PKEY_fromdata, so key agreement and encoding run
 * through the provider path under test.
 *
 * This program exercises only public OpenSSL APIs; it is a probe, not part of
 * the crate. It performs no error injection and no writes outside <outfile.der>.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/decoder.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/opensslv.h>
#include <openssl/x509.h>

static void die(const char *msg)
{
    fprintf(stderr, "kexprobe: %s\n", msg);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static int is_ec(const char *group)
{
    return strncmp(group, "P-", 2) == 0;
}

static const char *alg_for(const char *group)
{
    if (is_ec(group))
        return "EC";
    if (strncmp(group, "modp", 4) == 0 || strncmp(group, "ffdhe", 5) == 0)
        return "DH";
    die("unknown group name");
    return NULL;
}

static int ec_nid_for(const char *group)
{
    if (strcmp(group, "P-256") == 0)
        return NID_X9_62_prime256v1;
    if (strcmp(group, "P-384") == 0)
        return NID_secp384r1;
    if (strcmp(group, "P-521") == 0)
        return NID_secp521r1;
    die("unknown EC group");
    return NID_undef;
}

static unsigned char *hex2bin(const char *hex, size_t *outlen)
{
    size_t n = strlen(hex);
    size_t i;
    unsigned char *buf;

    if (n % 2 != 0)
        die("odd-length hex");
    *outlen = n / 2;
    buf = malloc(*outlen == 0 ? 1 : *outlen);
    if (buf == NULL)
        die("out of memory");
    for (i = 0; i < *outlen; i++) {
        unsigned int v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1)
            die("bad hex digit");
        buf[i] = (unsigned char)v;
    }
    return buf;
}

static void printhex(const unsigned char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        printf("%02x", b[i]);
    printf("\n");
}

/*
 * Compute the public value for <group> from the private BIGNUM <priv>, using
 * this library's point multiplication / modular exponentiation. Returns the
 * encoded form required by OSSL_PKEY_PARAM_PUB_KEY:
 *   - EC:  uncompressed SEC1 point, as an octet string;
 *   - DH:  the public exponent g^priv mod p, as a big-endian integer.
 */
static unsigned char *make_pub(const char *group, const BIGNUM *priv, size_t *publen)
{
    if (is_ec(group)) {
        EC_GROUP *g;
        EC_POINT *pt;
        unsigned char *buf = NULL;
        int nid = ec_nid_for(group);

        g = EC_GROUP_new_by_curve_name(nid);
        if (g == NULL)
            die("EC_GROUP_new_by_curve_name");
        pt = EC_POINT_new(g);
        if (pt == NULL)
            die("EC_POINT_new");
        if (EC_POINT_mul(g, pt, priv, NULL, NULL, NULL) <= 0)
            die("EC_POINT_mul");
        *publen = (size_t)EC_POINT_point2buf(g, pt, POINT_CONVERSION_UNCOMPRESSED,
                                             &buf, NULL);
        if (buf == NULL || *publen == 0)
            die("EC_POINT_point2buf");
        EC_POINT_free(pt);
        EC_GROUP_free(g);
        return buf;
    } else {
        BIGNUM *p, *g, *pub;
        BN_CTX *ctx;
        unsigned char *buf;
        size_t n;

        p = BN_get_rfc3526_prime_2048(NULL);
        g = BN_new();
        pub = BN_new();
        ctx = BN_CTX_new();
        if (p == NULL || g == NULL || pub == NULL || ctx == NULL)
            die("out of memory (DH group)");
        BN_set_word(g, 2);
        if (BN_mod_exp(pub, g, priv, p, ctx) <= 0)
            die("BN_mod_exp");
        /* OSSL_PARAM_BN payloads are native-endian, not big-endian. */
        n = (size_t)BN_num_bytes(pub);
        buf = malloc(n + 1);
        if (buf == NULL)
            die("out of memory (DH pub)");
        if (BN_bn2nativepad(pub, buf, (int)n) < 0)
            die("BN_bn2nativepad");
        *publen = n;
        BN_free(p);
        BN_free(g);
        BN_free(pub);
        BN_CTX_free(ctx);
        return buf;
    }
}

static EVP_PKEY *make_priv(const char *group, const unsigned char *priv,
                           size_t privlen)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[4];
    BIGNUM *bn;
    unsigned char *pub, *privbuf;
    size_t publen, privbuflen;
    char *gname = (char *)group;

    bn = BN_bin2bn(priv, (int)privlen, NULL);
    if (bn == NULL)
        die("BN_bin2bn");
    pub = make_pub(group, bn, &publen);
    privbuflen = (size_t)BN_num_bytes(bn);
    privbuf = malloc(privbuflen == 0 ? 1 : privbuflen);
    if (privbuf == NULL)
        die("out of memory (priv)");
    if (BN_bn2nativepad(bn, privbuf, (int)privbuflen) < 0)
        die("BN_bn2nativepad (priv)");

    ctx = EVP_PKEY_CTX_new_from_name(NULL, alg_for(group), NULL);
    if (ctx == NULL)
        die("EVP_PKEY_CTX_new_from_name");
    if (EVP_PKEY_fromdata_init(ctx) <= 0)
        die("EVP_PKEY_fromdata_init");
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                 gname, 0);
    params[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY,
                                        privbuf, privbuflen);
    if (is_ec(group))
        params[2] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                      pub, publen);
    else
        params[2] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PUB_KEY, pub, publen);
    params[3] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0)
        die("EVP_PKEY_fromdata(keypair)");
    EVP_PKEY_CTX_free(ctx);
    free(pub);
    free(privbuf);
    BN_free(bn);
    return pkey;
}

static unsigned char *read_file(const char *path, size_t *len)
{
    FILE *f;
    unsigned char *buf = NULL;
    size_t cap = 0, used = 0;
    int c;

    f = fopen(path, "rb");
    if (f == NULL)
        die("cannot open peer SPKI file");
    while ((c = fgetc(f)) != EOF) {
        if (used == cap) {
            unsigned char *nb;
            cap = cap == 0 ? 4096 : cap * 2;
            nb = realloc(buf, cap);
            if (nb == NULL)
                die("out of memory");
            buf = nb;
        }
        buf[used++] = (unsigned char)c;
    }
    if (ferror(f))
        die("read error on peer SPKI file");
    fclose(f);
    *len = used;
    return buf;
}

/*
 * Load a peer public key from SPKI DER. The decoder path is used (rather than
 * d2i_PUBKEY) so the peer is a provider-native key of the library under test,
 * which is what EVP_PKEY_derive_set_peer can export to the key-exchange
 * provider.
 */
static EVP_PKEY *load_pub(const char *path)
{
    size_t len;
    unsigned char *der = read_file(path, &len);
    BIO *bio;
    EVP_PKEY *peer = NULL;
    OSSL_DECODER_CTX *dctx;

    bio = BIO_new_mem_buf(der, (int)len);
    if (bio == NULL)
        die("BIO_new_mem_buf");
    dctx = OSSL_DECODER_CTX_new_for_pkey(&peer, "DER", NULL, NULL,
                                         EVP_PKEY_PUBLIC_KEY, NULL, NULL);
    if (dctx == NULL)
        die("OSSL_DECODER_CTX_new_for_pkey");
    if (OSSL_DECODER_from_bio(dctx, bio) <= 0)
        die("OSSL_DECODER_from_bio(peer)");
    OSSL_DECODER_CTX_free(dctx);
    BIO_free(bio);
    free(der);
    if (peer == NULL)
        die("decoder produced no key");
    return peer;
}

static void write_file(const char *path, const unsigned char *b, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL)
        die("cannot open output file");
    if (fwrite(b, 1, n, f) != n)
        die("short write");
    if (fclose(f) != 0)
        die("close failed");
}

static void usage(void)
{
    fprintf(stderr,
            "usage: kexprobe version\n"
            "       kexprobe pub    <group> <privhex> [<outfile.der>]\n"
            "       kexprobe derive <group> <privhex> <peer_spki.der>\n");
    exit(2);
}

static void dump_pub(const char *label, EVP_PKEY *k)
{
    unsigned char buf[2048];
    size_t len = 0;
    BIGNUM *bn = NULL;

    if (EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, buf,
                                        sizeof(buf), &len) > 0) {
        fprintf(stderr, "%s pub[%zu]: ", label, len);
        printhex(buf, len);
    } else if (EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_PUB_KEY, &bn) > 0) {
        fprintf(stderr, "%s pub(bn): %s\n", label, BN_bn2hex(bn));
        BN_free(bn);
    } else {
        fprintf(stderr, "%s pub: <unavailable>\n", label);
    }
}

int main(int argc, char **argv)
{
    if (argc < 2)
        usage();

    if (strcmp(argv[1], "version") == 0) {
        printf("%s\n", OpenSSL_version(OPENSSL_VERSION));
        return 0;
    }

    if (strcmp(argv[1], "pub") == 0) {
        unsigned char *priv, *der = NULL;
        size_t privlen;
        int derlen;
        EVP_PKEY *k;

        if (argc < 4)
            usage();
        priv = hex2bin(argv[3], &privlen);
        k = make_priv(argv[2], priv, privlen);
        derlen = i2d_PUBKEY(k, &der);
        if (derlen <= 0)
            die("i2d_PUBKEY");
        printhex(der, (size_t)derlen);
        if (argc >= 5)
            write_file(argv[4], der, (size_t)derlen);
        OPENSSL_free(der);
        EVP_PKEY_free(k);
        free(priv);
        return 0;
    }

    if (strcmp(argv[1], "derive") == 0) {
        unsigned char *priv, *secret;
        size_t privlen, seclen = 0;
        EVP_PKEY *k, *peer;
        EVP_PKEY_CTX *d;

        if (argc != 5)
            usage();
        priv = hex2bin(argv[3], &privlen);
        k = make_priv(argv[2], priv, privlen);
        peer = load_pub(argv[4]);
        if (getenv("KEXPROBE_DEBUG") != NULL) {
            dump_pub("privkey", k);
            dump_pub("peer", peer);
        }
        d = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
        if (d == NULL)
            die("EVP_PKEY_CTX_new_from_pkey");
        if (EVP_PKEY_derive_init(d) <= 0)
            die("EVP_PKEY_derive_init");
        if (EVP_PKEY_derive_set_peer(d, peer) <= 0)
            die("EVP_PKEY_derive_set_peer");
        if (EVP_PKEY_derive(d, NULL, &seclen) <= 0)
            die("EVP_PKEY_derive(length)");
        secret = malloc(seclen == 0 ? 1 : seclen);
        if (secret == NULL)
            die("out of memory");
        if (EVP_PKEY_derive(d, secret, &seclen) <= 0)
            die("EVP_PKEY_derive");
        printhex(secret, seclen);
        free(secret);
        EVP_PKEY_CTX_free(d);
        EVP_PKEY_free(peer);
        EVP_PKEY_free(k);
        free(priv);
        return 0;
    }

    usage();
    return 2;
}
