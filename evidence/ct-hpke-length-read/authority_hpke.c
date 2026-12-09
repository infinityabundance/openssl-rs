/* CT-HPKE-LENGTH-READ authority differential. Fixed inputs,
 * P-256 / HKDF-SHA256 / AES-128-GCM base mode. Prints the recipient public
 * key, the encapsulation, the exporter secret and a sealed ciphertext as
 * lowercase hex. No address or timing is printed. */
#include <openssl/hpke.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

static void hex(const char *k, const unsigned char *p, size_t n)
{
    size_t i;
    printf("%s=", k);
    for (i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

int main(void)
{
    OSSL_HPKE_SUITE s = { OSSL_HPKE_KEM_ID_P256,
                          OSSL_HPKE_KDF_ID_HKDF_SHA256,
                          OSSL_HPKE_AEAD_ID_AES_GCM_128 };
    unsigned char recikm[32], ikme[32], info[] = "ct-hpke-length-read";
    unsigned char recpub[65], enc[65];
    size_t recpublen = sizeof(recpub), enclen = sizeof(enc);
    unsigned char senexp[32], recexp[32], pt[32], ct[48];
    size_t ctlen = sizeof(ct), outlen = sizeof(pt), ptlen = sizeof(pt);
    EVP_PKEY *recip = NULL;
    OSSL_HPKE_CTX *sctx = NULL, *rctx = NULL;
    int ok = 0;

    memset(recikm, 0x5a, sizeof(recikm));
    memset(ikme, 0x11, sizeof(ikme));
    for (size_t i = 0; i < sizeof(pt); i++)
        pt[i] = (unsigned char)i;

    if (OSSL_HPKE_keygen(s, recpub, &recpublen, &recip,
                         recikm, sizeof(recikm), NULL, NULL) != 1)
        goto end;
    hex("pub", recpub, recpublen);

    sctx = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, s,
                             OSSL_HPKE_ROLE_SENDER, NULL, NULL);
    if (sctx == NULL || OSSL_HPKE_CTX_set1_ikme(sctx, ikme, sizeof(ikme)) != 1)
        goto end;
    if (OSSL_HPKE_encap(sctx, enc, &enclen, recpub, recpublen,
                        info, sizeof(info) - 1) != 1)
        goto end;
    hex("enc", enc, enclen);
    if (OSSL_HPKE_export(sctx, senexp, sizeof(senexp), NULL, 0) != 1)
        goto end;
    hex("senexp", senexp, sizeof(senexp));
    if (OSSL_HPKE_seal(sctx, ct, &ctlen, NULL, 0, pt, ptlen) != 1)
        goto end;
    hex("ct", ct, ctlen);

    rctx = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, s,
                             OSSL_HPKE_ROLE_RECEIVER, NULL, NULL);
    if (rctx == NULL
        || OSSL_HPKE_decap(rctx, enc, enclen, recip,
                           info, sizeof(info) - 1) != 1)
        goto end;
    if (OSSL_HPKE_export(rctx, recexp, sizeof(recexp), NULL, 0) != 1)
        goto end;
    hex("recexp", recexp, sizeof(recexp));
    if (OSSL_HPKE_open(rctx, pt, &outlen, NULL, 0, ct, ctlen) != 1)
        goto end;
    hex("open", pt, outlen);
    ok = 1;
end:
    if (!ok)
        fprintf(stderr, "authority hpke failed\n");
    OSSL_HPKE_CTX_free(sctx);
    OSSL_HPKE_CTX_free(rctx);
    EVP_PKEY_free(recip);
    return ok ? 0 : 1;
}
