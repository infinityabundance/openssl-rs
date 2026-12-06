/*
 * asn1_item_court.c -- FRC-5 adjudication of the `ASN1_ITEM` dispatch family.
 *
 * The inventory (NON-KERNEL-INVENTORY-libssl-adc238f3.md) records 11 indirect
 * sites under the label `ASN1_ITEM.funcs` and leaves them NOT_RUN, with the gate
 * "a caller-supplied ASN1_ITEM reaching ASN1_item_*". Disassembly of the frozen
 * candidate shows every one of the 11 is actually a call through
 * `ASN1_TEMPLATE.item` -- the `ASN1_ITEM_EXP` accessor (`utl::call_item_exp`),
 * not an `ASN1_ITEM.funcs` member. This probe drives that contract through the
 * exported C ABI, the only way a caller can supply an ASN1_ITEM.
 *
 * Mode "valid" builds an ASN1_ITEM *in the application* with the documented
 * macros and runs ASN1_item_new / _i2d / _d2i / _free / _print over it. The
 * value carries every template shape whose interpreter calls `call_item_exp`:
 *   - an ANY DEFINED BY selector first, with an ADB value (do_adb);
 *   - SIMPLE fields (item_embed_new/template_new, d2i, i2d, free, print);
 *   - an OPTIONAL field (template_clear from template_new);
 *   - a SEQUENCE OF field (the SK element dispatch in d2i/i2d/free/print).
 * The candidate and the pinned authority must produce identical DER, a clean
 * d2i roundtrip and identical print output. That is the deciding case for
 * EXTERNAL_ABI_CONTRACT_SATISFIED.
 *
 * Modes "extern_i2d" / "extern_d2i" drive an ASN1_ITYPE_EXTERN item whose
 * ASN1_EXTERN_FUNCS leaves the *required* hooks (asn1_ex_i2d / asn1_ex_d2i)
 * NULL. The authority dereferences those slots with no NULL guard
 * (tasn_enc.c:141-144, tasn_dec.c:284-290) and faults; the candidate guards them
 * and returns an error (i2d.rs:311-321, d2i.rs:1714-1749). That input is
 * ABI-invalid in both, so it does not make the 11 valid sites a defect -- it
 * shows the candidate does not reproduce the authority's UB (AGENTS.md 17).
 * Each mode runs as its own process so a fault is an observable exit status.
 *
 * Build once against the candidate headers, run against each prefix; see
 * run_asn1_item_court.sh.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/asn1.h>
#include <openssl/asn1t.h>
#include <openssl/bio.h>
#include <openssl/objects.h>

/* The ADB pseudo-template has offset 0, so the selector must be field 0. */
typedef struct {
    ASN1_OBJECT *sel;            /* ANY DEFINED BY selector */
    ASN1_TYPE *val;              /* the ANY DEFINED BY value */
    ASN1_INTEGER *n;
    ASN1_OCTET_STRING *s;
    ASN1_INTEGER *opt;           /* ASN1_OPT: absent in the value */
    STACK_OF(ASN1_INTEGER) *st;  /* SEQUENCE OF */
} COURT_SEQ;

ASN1_ADB(COURT_SEQ) = {
    ADB_ENTRY(NID_commonName, ASN1_SIMPLE(COURT_SEQ, val, ASN1_ANY))
} ASN1_ADB_END(COURT_SEQ, 0, sel, 0, NULL, NULL);

ASN1_SEQUENCE(COURT_SEQ) = {
    ASN1_SIMPLE(COURT_SEQ, sel, ASN1_OBJECT),
    ASN1_ADB_OBJECT(COURT_SEQ),
    ASN1_SIMPLE(COURT_SEQ, n, ASN1_INTEGER),
    ASN1_SIMPLE(COURT_SEQ, s, ASN1_OCTET_STRING),
    ASN1_OPT(COURT_SEQ, opt, ASN1_INTEGER),
    ASN1_SEQUENCE_OF(COURT_SEQ, st, ASN1_INTEGER)
} ASN1_SEQUENCE_END(COURT_SEQ)

static void hexdump(const unsigned char *p, int len)
{
    int i;
    for (i = 0; i < len; i++)
        printf("%02x", p[i]);
}

static int run_valid(void)
{
    const ASN1_ITEM *it = COURT_SEQ_it();
    COURT_SEQ *v, *w;
    ASN1_TYPE *t;
    ASN1_PCTX *pctx;
    BIO *mb;
    unsigned char *der = NULL, *der2 = NULL;
    const unsigned char *pp;
    char *dat = NULL;
    long pl;
    int dl, dl2, pr;

    v = (COURT_SEQ *)ASN1_item_new(it);
    if (v == NULL) {
        printf("new=NULL\n");
        return 3;
    }
    v->sel = OBJ_nid2obj(NID_commonName);
    ASN1_INTEGER_set(v->n, 42);
    ASN1_STRING_set(v->s, "abc", 3);
    /* v->opt stays NULL: the OPTIONAL field is absent. */
    t = ASN1_TYPE_new();
    ASN1_TYPE_set(t, V_ASN1_INTEGER, ASN1_INTEGER_dup(v->n));
    v->val = t;
    sk_ASN1_INTEGER_push(v->st, ASN1_INTEGER_dup(v->n));

    dl = ASN1_item_i2d((const ASN1_VALUE *)v, &der, it);
    printf("i2d_len=%d der=", dl);
    if (dl > 0)
        hexdump(der, dl);
    printf("\n");

    pp = der;
    w = (COURT_SEQ *)ASN1_item_d2i(NULL, &pp, dl, it);
    printf("d2i=%s consumed=%ld\n", w != NULL ? "ok" : "null",
           (long)(pp - der));

    if (w != NULL) {
        dl2 = ASN1_item_i2d((const ASN1_VALUE *)w, &der2, it);
        printf("re_i2d_len=%d same=%d\n", dl2,
               dl == dl2 && der != NULL && der2 != NULL
                   && memcmp(der, der2, (size_t)dl) == 0);
    }

    mb = BIO_new(BIO_s_mem());
    pctx = ASN1_PCTX_new();
    ASN1_PCTX_set_flags(pctx,
                        ASN1_PCTX_FLAGS_SHOW_FIELD_STRUCT_NAME
                            | ASN1_PCTX_FLAGS_SHOW_SEQUENCE
                            | ASN1_PCTX_FLAGS_SHOW_SSOF);
    pr = ASN1_item_print(mb, (const ASN1_VALUE *)v, 0, it, pctx);
    pl = BIO_get_mem_data(mb, &dat);
    printf("print_ret=%d print_len=%ld print=", pr, pl);
    if (pl > 0)
        fwrite(dat, 1, (size_t)pl, stdout);
    printf("\n");

    BIO_free(mb);
    ASN1_PCTX_free(pctx);
    OPENSSL_free(der);
    OPENSSL_free(der2);
    ASN1_item_free((ASN1_VALUE *)v, it);
    if (w != NULL)
        ASN1_item_free((ASN1_VALUE *)w, it);
    return 0;
}

/* An EXTERN item whose required hooks are all NULL. */
static const ASN1_EXTERN_FUNCS bad_ef = {
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};
static const ASN1_ITEM bad_item = {
    ASN1_ITYPE_EXTERN, 0, NULL, 0, &bad_ef, 0, "court-bad-extern"
};

static int run_extern_i2d(void)
{
    int dummy = 0;
    unsigned char *out = NULL;
    int r = ASN1_item_i2d((const ASN1_VALUE *)&dummy, &out, &bad_item);
    printf("extern_i2d_ret=%d out=%p\n", r, (void *)out);
    OPENSSL_free(out);
    return 0;
}

static int run_extern_d2i(void)
{
    /* 02 01 2a: a valid INTEGER TLV, so any early tag check passes. */
    static const unsigned char data[] = { 0x02, 0x01, 0x2a };
    const unsigned char *p = data;
    ASN1_VALUE *r = ASN1_item_d2i(NULL, &p, (long)sizeof(data), &bad_item);
    printf("extern_d2i_ret=%s consumed=%ld\n", r != NULL ? "nonnull" : "null",
           (long)(p - data));
    return 0;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "valid";

    setvbuf(stdout, NULL, _IONBF, 0);

    if (strcmp(mode, "valid") == 0)
        return run_valid();
    if (strcmp(mode, "extern_i2d") == 0)
        return run_extern_i2d();
    if (strcmp(mode, "extern_d2i") == 0)
        return run_extern_d2i();

    fprintf(stderr, "unknown mode: %s\n", mode);
    return 2;
}
