/*
 * bridge_layout_probe.c — measure the default-context field offsets that the
 * cross-DSO bridge (`src/runtime/dso_shared.rs`, `src/context/mod.rs`) either
 * reads directly or routes through an exported accessor.
 *
 * It answers one question from the artifacts: is the `#[repr(C)]` `OsslLibCtx`
 * layout identical to the process-global libcrypto's `ossl_lib_ctx_st`?
 *
 * Build once per prefix, exactly as a consumer links (-lcrypto, rpath). Writes
 * nothing. Exit status 0; the measured deltas are the output.
 */
#include <stdio.h>
#include <stddef.h>
#include <openssl/crypto.h>

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_get0_global_default();
    int i;

    printf("ctx=%p\n", (void *)ctx);
    if (ctx == NULL)
        return 0;
    /* Index 21 (OSSL_LIB_CTX_COMP_METHODS) is the one arm that answers the
     * address of a field, so (answer - ctx) is that field's byte offset. */
    for (i = 0; i <= 22; i++) {
        void *p = OSSL_LIB_CTX_get_data(ctx, i);
        if (p != NULL)
            printf("idx %2d delta=%ld\n", i, (long)((char *)p - (char *)ctx));
    }
    printf("comp_methods_offset=%ld\n",
           (long)((char *)OSSL_LIB_CTX_get_data(ctx, 21) - (char *)ctx));
    printf("conf_diagnostics=%d\n",
           OSSL_LIB_CTX_get_conf_diagnostics(ctx));
    return 0;
}
