/*
 * ecprobe.c -- Wycheproof ECDSA-verify / ECDH vectors through the same EVP
 * provider path OpenSSH uses.
 *
 * Built once per arm against that arm's install prefix.  Reads cases on stdin,
 * one per line, and writes exactly one verdict line per case on stdout:
 *
 *   V <md> <spki_hex> <sig_hex> <msg_hex>
 *       ECDSA one-shot EVP_DigestVerify.  Prints "ok" (accepted) or "rej".
 *       <msg_hex> may be empty (the line ends after the space).
 *
 *   D <pkcs8_hex> <peer_spki_hex>
 *       ECDH EVP_PKEY_derive (provider path).  "ok:<shared_hex>" or "rej".
 *
 *   L <pkcs8_hex> <peer_spki_hex>
 *       ECDH ECDH_compute_key (legacy path; this is what OpenSSH kexecdh calls).
 *       "ok:<shared_hex>" or "rej".
 *
 * No OpenSSL error text is printed; the driver only needs accept/reject and
 * the derived secret.  This is a test instrument, not production code.
 */
#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

static int
hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode hex into a fresh buffer.  Empty input yields a 1-byte buffer, len 0. */
static unsigned char *
unhex(const char *s, size_t *lenp)
{
    size_t n = strlen(s), i;
    unsigned char *out;

    if ((n & 1) != 0) return NULL;
    out = malloc(n / 2 + 1);
    if (out == NULL) return NULL;
    for (i = 0; i < n / 2; i++) {
        int hi = hexval((unsigned char)s[2 * i]);
        int lo = hexval((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(out); return NULL; }
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    *lenp = n / 2;
    return out;
}

static int
do_verify(const char *mdname, const unsigned char *spki, size_t spkilen,
    const unsigned char *sig, size_t siglen,
    const unsigned char *msg, size_t msglen)
{
    const unsigned char *p = spki;
    EVP_PKEY *pk = NULL;
    EVP_MD_CTX *ctx = NULL;
    const EVP_MD *md;
    int ok = 0;

    pk = d2i_PUBKEY(NULL, &p, (long)spkilen);
    if (pk == NULL) goto out;
    md = EVP_get_digestbyname(mdname);
    if (md == NULL) goto out;
    ctx = EVP_MD_CTX_new();
    if (ctx == NULL) goto out;
    if (EVP_DigestVerifyInit(ctx, NULL, md, NULL, pk) != 1) goto out;
    ok = EVP_DigestVerify(ctx, sig, siglen, msg, msglen) == 1;
 out:
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pk);
    return ok;
}

static int
do_derive(const unsigned char *pk8, size_t pk8len,
    const unsigned char *peer_spki, size_t peerlen,
    unsigned char **secretp, size_t *secretlenp)
{
    const unsigned char *p = pk8, *q = peer_spki;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    EVP_PKEY *sk = NULL, *peer = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char *buf = NULL;
    size_t len = 0;
    int ok = 0;

    p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)pk8len);
    if (p8 == NULL) goto out;
    sk = EVP_PKCS82PKEY(p8);
    if (sk == NULL) goto out;
    peer = d2i_PUBKEY(NULL, &q, (long)peerlen);
    if (peer == NULL) goto out;
    ctx = EVP_PKEY_CTX_new(sk, NULL);
    if (ctx == NULL) goto out;
    if (EVP_PKEY_derive_init(ctx) != 1) goto out;
    if (EVP_PKEY_derive_set_peer(ctx, peer) != 1) goto out;
    if (EVP_PKEY_derive(ctx, NULL, &len) != 1 || len == 0) goto out;
    buf = malloc(len);
    if (buf == NULL) goto out;
    if (EVP_PKEY_derive(ctx, buf, &len) != 1) goto out;
    *secretp = buf;
    *secretlenp = len;
    buf = NULL;
    ok = 1;
 out:
    free(buf);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(sk);
    PKCS8_PRIV_KEY_INFO_free(p8);
    return ok;
}

/* The legacy EC_KEY path, matching OpenSSH's kexecdh.c ECDH_compute_key. */
static int
do_derive_legacy(const unsigned char *pk8, size_t pk8len,
    const unsigned char *peer_spki, size_t peerlen,
    unsigned char **secretp, size_t *secretlenp)
{
    const unsigned char *p = pk8, *q = peer_spki;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    EVP_PKEY *sk = NULL, *peerpkey = NULL;
    EC_KEY *priv = NULL, *peer = NULL;
    const EC_POINT *peer_point = NULL;
    const EC_GROUP *group = NULL;
    unsigned char *buf = NULL;
    int degree, outlen, got;
    int ok = 0;

    p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)pk8len);
    if (p8 == NULL) goto out;
    sk = EVP_PKCS82PKEY(p8);
    if (sk == NULL) goto out;
    priv = EVP_PKEY_get1_EC_KEY(sk);
    if (priv == NULL) goto out;
    peerpkey = d2i_PUBKEY(NULL, &q, (long)peerlen);
    if (peerpkey == NULL) goto out;
    peer = EVP_PKEY_get1_EC_KEY(peerpkey);
    if (peer == NULL) goto out;
    group = EC_KEY_get0_group(priv);
    peer_point = EC_KEY_get0_public_key(peer);
    if (group == NULL || peer_point == NULL) goto out;
    degree = EC_GROUP_get_degree(group);
    if (degree <= 0) goto out;
    outlen = (degree + 7) / 8;
    buf = malloc((size_t)outlen);
    if (buf == NULL) goto out;
    got = ECDH_compute_key(buf, (size_t)outlen, peer_point, priv, NULL);
    if (got != outlen) goto out;
    *secretp = buf;
    *secretlenp = (size_t)outlen;
    buf = NULL;
    ok = 1;
 out:
    free(buf);
    EC_KEY_free(peer);
    EC_KEY_free(priv);
    EVP_PKEY_free(peerpkey);
    EVP_PKEY_free(sk);
    PKCS8_PRIV_KEY_INFO_free(p8);
    return ok;
}

/*
 * Split off the next space-delimited token in *pp.  Returns NULL only when
 * there is no token at all.  An empty remainder yields an empty token instead
 * of NULL, so an empty message survives.
 */
static char *
tok(char **pp)
{
    char *p = *pp, *s;

    if (p == NULL) return NULL;
    s = p;
    while (*p != '\0' && *p != ' ') p++;
    if (*p == ' ') { *p = '\0'; *pp = p + 1; }
    else *pp = NULL;
    return s;
}

int
main(void)
{
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;

    while ((n = getline(&line, &cap, stdin)) > 0) {
        char *p, *op, *a, *b, *c, *msg;
        unsigned char *u1 = NULL, *u2 = NULL, *u3 = NULL;
        size_t l1 = 0, l2 = 0, l3 = 0;

        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        if (line[0] == '#' || line[0] == '\0') continue;

        p = line;
        op = tok(&p);
        if (op == NULL) continue;

        if (strcmp(op, "V") == 0) {
            char *md = tok(&p);
            char *spki = tok(&p);
            char *sig = tok(&p);
            char *m = tok(&p);
            if (md == NULL || spki == NULL || sig == NULL || m == NULL) {
                puts("rej");
                goto next;
            }
            u1 = unhex(spki, &l1);
            u2 = unhex(sig, &l2);
            u3 = unhex(m, &l3);
            if (u1 == NULL || u2 == NULL || u3 == NULL) puts("rej");
            else puts(do_verify(md, u1, l1, u2, l2, u3, l3) ? "ok" : "rej");
        } else if (strcmp(op, "D") == 0 || strcmp(op, "L") == 0) {
            int legacy = op[0] == 'L';
            char *pk8 = tok(&p);
            char *peer = tok(&p);
            unsigned char *secret = NULL;
            size_t secretlen = 0, i;
            if (pk8 == NULL || peer == NULL) { puts("rej"); goto next; }
            u1 = unhex(pk8, &l1);
            u2 = unhex(peer, &l2);
            if (u1 == NULL || u2 == NULL) { puts("rej"); goto next; }
            if (!(legacy ? do_derive_legacy(u1, l1, u2, l2, &secret, &secretlen)
                         : do_derive(u1, l1, u2, l2, &secret, &secretlen))) {
                puts("rej");
                goto next;
            }
            fputs("ok:", stdout);
            for (i = 0; i < secretlen; i++) printf("%02x", secret[i]);
            putchar('\n');
            free(secret);
        } else {
            puts("rej");
        }
 next:
        free(u1); free(u2); free(u3);
        ERR_clear_error();
        fflush(stdout);
    }
    free(line);
    return 0;
}
