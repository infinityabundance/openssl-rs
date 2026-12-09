/*
 * verify_cb_asid_probe.c -- FRC-5 adjudication of the `verify_cb`
 * `unwrap_unchecked` finding in `x509::v3_asid::asid_validate_path_internal`.
 *
 * The inventory (NON-KERNEL-INVENTORY-libssl-adc238f3.md §7) records that the
 * application verify callback is invoked through `unwrap_unchecked()` and calls
 * the non-NULL precondition "an external-ABI obligation ... retained, not
 * proven". This probe drives the *entry* axis a hostile-but-C-valid caller can
 * reach through the exported ABI:
 *
 *   1. build a real `X509_STORE_CTX` whose `chain` is populated (via
 *      `X509_verify_cert`), so `X509v3_asid_validate_path` passes its own
 *      chain NULL/empty guards and actually reaches its `verify_cb` check;
 *   2. clear the callback with `X509_STORE_CTX_set_verify_cb(ctx, NULL)` -- a
 *      documented operation that the authority performs as a plain assignment;
 *   3. call `X509v3_asid_validate_path`.
 *
 * Expected on BOTH the candidate and the pinned authority: the call answers 0
 * (the same early guard the authority takes at v3_asid.c:848) and does NOT
 * crash. That is the point: the entry precondition is enforced identically, so
 * a NULL `verify_cb` reaching `validation_err` via the entry axis is *not* a
 * defect. (The real defect is a *mid-walk* callback that clears itself between
 * two errors; that path cannot be built from the opaque C ABI because the
 * cached `rfc3779_asid` field is internal, and the authority calls through the
 * NULL slot there -- so a C differential cannot distinguish it. That axis is
 * witnessed by the crate regression test
 * `x509::v3_asid::tests::validation_err_after_the_callback_clears_itself_uses_the_default`.)
 *
 * Build once against the candidate headers, run twice with LD_LIBRARY_PATH
 * pointing at each prefix (see run_verify_cb_asid_probe.sh).
 */
#include <stdio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

static int cb_calls = 0;

static int counting_cb(int ok, X509_STORE_CTX *ctx)
{
    (void)ctx;
    cb_calls++;
    return ok;
}

int main(int argc, char **argv)
{
    const char *certpath = argc > 1 ? argv[1] : "probe-cert.pem";
    FILE *fp;
    X509 *cert;
    X509_STORE *store;
    X509_STORE_CTX *ctx;
    STACK_OF(X509) *chain;
    int init, vr, ar_null, ar_live;

    fp = fopen(certpath, "r");
    if (fp == NULL) {
        perror("fopen");
        return 2;
    }
    cert = PEM_read_X509(fp, NULL, NULL, NULL);
    fclose(fp);
    if (cert == NULL) {
        fprintf(stderr, "PEM_read_X509 failed\n");
        return 2;
    }

    store = X509_STORE_new();
    if (store == NULL || X509_STORE_add_cert(store, cert) != 1) {
        fprintf(stderr, "store setup failed\n");
        return 2;
    }

    ctx = X509_STORE_CTX_new();
    if (ctx == NULL) {
        fprintf(stderr, "X509_STORE_CTX_new failed\n");
        return 2;
    }

    init = X509_STORE_CTX_init(ctx, store, cert, NULL);
    printf("init=%d\n", init);

    /* Populate ctx->chain so the ASID entry reaches its verify_cb guard. */
    vr = X509_verify_cert(ctx);
    chain = X509_STORE_CTX_get0_chain(ctx);
    printf("verify_cert=%d chain_len=%d verify_cb_before=%s\n",
           vr, chain != NULL ? sk_X509_num(chain) : -1,
           X509_STORE_CTX_get_verify_cb(ctx) != NULL ? "set" : "NULL");

    /* Hostile-but-C-valid: clear the callback, then drive the ASID path. */
    X509_STORE_CTX_set_verify_cb(ctx, NULL);
    printf("verify_cb_after_clear=%s\n",
           X509_STORE_CTX_get_verify_cb(ctx) != NULL ? "set" : "NULL");
    ar_null = X509v3_asid_validate_path(ctx);
    printf("asid_with_null_cb=%d\n", ar_null);

    /* Control: a live callback must not be invoked when the leaf has no ASID
     * extension (the walk returns success without reporting an error). */
    X509_STORE_CTX_set_verify_cb(ctx, counting_cb);
    cb_calls = 0;
    ar_live = X509v3_asid_validate_path(ctx);
    printf("asid_with_live_cb=%d cb_calls=%d\n", ar_live, cb_calls);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(cert);
    printf("done\n");
    return 0;
}
