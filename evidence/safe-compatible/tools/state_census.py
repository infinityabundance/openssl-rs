#!/usr/bin/env python3
"""Classify the enumerated crypto-half globals and emit the state census.

Reads the JSON produced by `state_census_extract.py`, applies the classification
rules below, and writes:
  evidence/safe-compatible/state-census.json
  evidence/safe-compatible/STATE-CENSUS.md

Read-only with respect to `src/`.  No build, no network.
"""
import json
import os
import re
import sys
from collections import Counter, defaultdict

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
RAW = os.environ.get("CENSUS_RAW", "/tmp/census/raw5.json")
OUT_JSON = os.path.join(ROOT, "evidence/safe-compatible/state-census.json")
OUT_MD = os.path.join(ROOT, "evidence/safe-compatible/STATE-CENSUS.md")

# Files whose declaration is cfg(test) but whose module name differs from the
# file stem (`#[path = "..."] mod release_model_tests;`).
TEST_ONLY_FILES = {"src/runtime/bio/owned_ctx_model.rs"}

# Modules with no path from src/ssl (caller-graph witness).  See STATE-CENSUS.md
# for the exact inbound-edge evidence for each.
NOT_REACHED = {"apps", "async", "sm3"}


def kind(x):
    t = x["type"]
    if x["mutable"]:
        return "static_mut"
    if re.search(r"Atomic", t):
        return "atomic"
    if re.search(r"\b(Mutex|RwLock|Condvar|Barrier|OnceLock|OnceCell|LazyLock|Once)\b", t):
        return "lock_once"
    if re.search(r"\b(Cell|RefCell|UnsafeCell)\b", t) or "SyncCell" in t:
        return "cell"
    # Project-local interior-mutability / synchronisation wrappers.
    if any(s in t for s in ("SyncCtx", "KeyCell", "UnsafeCell")):
        return "cell"
    if "LazySymbol" in t:
        return "lock_once"
    if "EngineTableSlot" in t:
        return "atomic"
    if re.search(r"\*\s*(mut|const)", t):
        return "rawptr"
    if "StaticCipher" in t or "StaticMd" in t:
        return "dispatch"
    if "OsslDispatch" in t:
        return "dispatch"
    if re.search(r"(Method|DispatchTable|Dispatch)", t):
        return "dispatch"
    if re.search(r"Sync(Aux|Adb)", t):
        return "asn1_schema"
    if re.match(r"^(\[?Asn)", t):
        return "asn1_schema"
    return "data"


def module_of(x):
    parts = x["file"].split("/")
    return parts[1] if len(parts) > 2 else parts[-1]


# --- classification rules -------------------------------------------------
# Each rule: (predicate, family, class, consequence, witness).  First match wins.
# Use `None` for consequence when the class needs none.

def r(module=None, file=None, name=None, family="", cls="", cons="", wit=""):
    if file:
        if file.endswith(".rs") and not file.startswith("(?:"):
            file = r"(?:^|/)" + file + r"$"
        file = re.compile(file)
    return {
        "module": module,
        "file": file,
        "name": re.compile(name) if name else None,
        "family": family,
        "class": cls,
        "consequence": cons,
        "witness": wit,
    }


W_ALLOC = ("dso_shared::shared_crypto_{malloc,realloc,free} route every funnel allocation; "
           "foreign frees 36/36 -> 0/0 (LIBSSL-EMBEDDED-COPY.md §2/§5)")
W_ERR = ("ERR_STATE reached through dso_shared::err_state_ptr(); libssl-raised records read "
         "back through libcrypto identically (LIBSSL-EMBEDDED-COPY.md §2/§9)")
W_INIT = ("libssl's OPENSSL_init_ssl / ERR_load_SSL_strings route through "
          "dso_shared::openssl_init_crypto (ssl/ssl_init.rs:76, ssl/ssl_err_legacy.rs:31); "
          "post-cleanup init_ssl 1->0 measured (LIBSSL-EMBEDDED-COPY.md §2)")
W_LIBCTX = ("shared_default_lib_ctx / shared_lib_ctx_get_data resolve the sibling's "
            "OSSL_LIB_CTX_get0_global_default / OSSL_LIB_CTX_get_data (context/mod.rs:429-433); "
            "DRBG-primary delta 0->4 and provider-fallback witnesses measured "
            "(LIBSSL-EMBEDDED-COPY.md §2a)")
W_CONFSSL = ("conf_ssl_name_find/get/get_cmd routed through libcrypto (ssl/ssl_mcnf.rs:107-177); "
             "SSL_CTX_config reads libcrypto's ssl_conf store (LIBSSL-EMBEDDED-COPY.md §5)")
W_TEST = "inside #[cfg(test)]/cfg(all(test,...)); the item is not compiled into libssl.so.3"

RULES = [
    # runtime::dso_shared — the bridge machinery itself.
    r(module="runtime", file=r"dso_shared\.rs", family="dso_shared mechanism", cls="BRIDGED",
      wit="the dso_shared route itself: provenance-checked LazySymbol cache (dso_shared.rs:714)"),

    # allocator table
    r(module="runtime", file=r"(?:^|/)mem\.rs$", family="allocator table", cls="BRIDGED", wit=W_ALLOC),

    # error state
    r(module="runtime", file=r"(?:^|/)err\.rs$", name=r"STATE_|PENDING_|GENERIC_LOADED|LIB_LOADED",
      family="error state / string-loaded bits", cls="BRIDGED", wit=W_ERR),
    r(module="runtime", file=r"(?:^|/)err\.rs$", name=r"NEXT_LIB", family="ERR_get_next_error_library counter",
      cls="UNREACHABLE_FROM_LIBSSL",
      wit="only ERR_get_next_error_library (err.rs:2229) reads/writes it; no src/ssl caller; the exported name binds to libcrypto"),

    # init / stopped
    r(module="runtime", file=r"init\.rs", family="init / stopped state", cls="BRIDGED", wit=W_INIT),

    # ex_data
    r(module="runtime", file=r"ex_data\.rs", family="ex_data registry", cls="DUPLICATED",
      cons=("CRYPTO_get_ex_new_index and the free callbacks registered through libcrypto are absent "
            "from libssl's REGISTRY. An ex_data free callback registered for SSL/SSL_CTX objects is "
            "not invoked by libssl's SSL_free/SSL_CTX_free (ssl_lib.rs:3211 uses libssl's "
            "CRYPTO_free_ex_data), and independently allocated indices can collide."),
      wit="ex_data.rs:195 REGISTRY; ssl/ssl_lib.rs:78-79 imports the local CRYPTO_*_ex_data"),

    # OID / name database
    r(module="runtime", file=r"obj\.rs", family="OBJ database / name registry", cls="DUPLICATED",
      cons=("OBJ_create / OBJ_add_sigid / OBJ_NAME_add through libcrypto are invisible to libssl's "
            "embedded OBJ/X509 code. A consumer-added cipher/digest name is not found by "
            "SSL_CTX_set_cipher_list; a custom OID/NID or sigid pair resolves differently on the TLS "
            "path. Both NEXT_NID counters start at NUM_NID, so independently created objects take "
            "colliding NID numbers."),
      wit="obj.rs:427-431,1799,2037; ssl_cert/ssl_ciph use crate::runtime::obj directly"),

    # secure heap
    r(module="runtime", file=r"secure\.rs", family="secure heap", cls="DUPLICATED",
      cons=("CRYPTO_secure_malloc_init through libcrypto initialises libcrypto's HEAP only. libssl's "
            "embedded secure allocations (EVP PEM bridge, ECX private scalars) fall back to the "
            "ordinary allocator: CRYPTO_secure_used() under-reports, and the secure-heap "
            "locking/zeroisation property does not cover libssl's 'secure' buffers."),
      wit="secure.rs:218; evp/pem_bridge.rs:125,204; ec/ecx_key.rs:43"),

    # thread-local master key
    r(module="runtime", file=r"threads_common\.rs", family="CRYPTO_THREAD_LOCAL master key",
      cls="DUPLICATED",
      cons=("Each DSO creates its own pthread_key_t for the master key. CRYPTO_THREAD_LOCAL values "
            "stored through libcrypto are not visible to libssl (and vice versa). This is the "
            "mechanism behind the per-DSO secondary DRBGs and the per-DSO thread-default libctx."),
      wit="threads_common.rs:266-278; rand/rand_lib.rs:1336 uses the key via CRYPTO_THREAD_get_local_ex"),

    # thread events
    r(module="runtime", file=r"thread_events\.rs", family="thread-event registry", cls="DUPLICATED",
      cons=("Thread-stop handlers registered by a provider initialised in one DSO are not run by the "
            "other DSO's OPENSSL_thread_stop. No difference for stock consumers; a provider's "
            "per-thread teardown depends on which DSO initialised it."),
      wit="thread_events.rs:167-273; init.rs:1122 calls libssl's OPENSSL_thread_stop from libssl's local cleanup only"),

    # cpu decisions
    r(module="runtime", file=r"cpu\.rs", family="OPENSSL_ia32cap decision cache", cls="DUPLICATED",
      cons=("Conditional: OPENSSL_ia32cap is parsed and cached separately per DSO. It is a "
            "documented set-before-init interface, so a consumer that follows that order sees "
            "identical decisions; a post-init change is observed by only one DSO."),
      wit="cpu.rs:195-208 reads std::env per DSO; no shared symbol"),

    # allocator recursion guard
    r(module="runtime", file=r"alloc\.rs", family="allocator recursion guard", cls="DUPLICATED",
      cons="none observable: a per-thread recursion guard for this DSO's own allocation shim.",
      wit="alloc.rs:39-41"),

    # BIO type index
    r(module="runtime", file=r"bio/mod\.rs", name=r"^NEXT$", family="BIO_get_new_index counter",
      cls="UNREACHABLE_FROM_LIBSSL",
      wit="BIO_get_new_index has no caller in src/ outside its own definition; the exported name binds to libcrypto"),

    # conf_ssl (bridged)
    r(module="runtime", file=r"conf/conf_ssl\.rs", family="ssl_conf command table", cls="BRIDGED", wit=W_CONFSSL),

    # CONF module registry and method: reachable only if libssl runs its own
    # context_init/ossl_config_int (normal pair: it does not; poisoned/static
    # bridge: it does).  Not established either way.
    r(module="runtime", file=r"conf/sap\.rs", family="OPENSSL_config once flag",
      cls="UNREACHABLE_FROM_LIBSSL",
      wit="only OPENSSL_config/OPENSSL_no_config (sap.rs:113-158) touch it; no src/ssl caller; the export binds to libcrypto"),
    r(module="runtime", file=r"confmod/", family="CONF dynamic-module registry",
      cls="UNKNOWN",
      cons=("If libssl's registry is entered (fallback/local link shape), dynamic CONF modules "
            "registered through libcrypto are absent from it and a custom provider/EVP config "
            "module is not run on the libssl side."),
      wit=("settle with a counter in libssl's CONF_module_add and a libcrypto-registered dynamic "
           "module under SSL_CTX_new_ex / SSL_CTX_config; normal pair routes init to libcrypto, "
           "so it may never run")),
    r(module="runtime", file=r"conf/", family="CONF method / once flag",
      cls="UNKNOWN",
      cons=("If libssl runs its own CONF path, NCONF_default()/CONF_modules_load use libssl's "
            "method-pointer and once flag; whether that path runs depends on the same condition."),
      wit="settle with the same CONF-entry counter; normal pair routes OPENSSL_init_crypto to libcrypto"),

    # ffi instrumentation
    r(module="ffi", file=r"mod\.rs", family="panic-guard counter", cls="DUPLICATED",
      cons="none observable: a per-DSO count of panics caught at the FFI guard.",
      wit="ffi/mod.rs:48"),

    # engine: list, per-type tables, locks, ex_data index
    r(module="engine", family="ENGINE list / per-type table / locks", cls="DUPLICATED",
      cons=("An ENGINE registered or loaded through libcrypto (ENGINE_add/ENGINE_by_id, the default "
            "engine APIs) is absent from libssl's ENGINE list and per-type tables. libssl uses an "
            "ENGINE only when a caller passes one explicitly to SSL_CTX_set_client_cert_engine; "
            "ENGINE_init/finish then run libssl's engine code with libssl's DYNAMIC_EX_DATA_IDX and "
            "locks. TLS default-engine lookup through libssl finds no engine."),
      wit="engine/eng_list.rs:60-66, eng_table.rs:188, eng_lib.rs:347-965, eng_cnf.rs:63-74, eng_dyn.rs:301"),

    # context
    r(module="context", name=r"DEFAULT_CONTEXT$", family="default OSSL_LIB_CTX", cls="BRIDGED", wit=W_LIBCTX),
    r(module="context", name=r"DEFAULT_CONTEXT_INIT|DEFAULT_CONTEXT_INITED",
      family="default-context once guard", cls="BRIDGED",
      wit="once guard for the bridged identity; the object resolved is libcrypto's (" + W_LIBCTX + ")"),
    r(module="context", name=r"DEFAULT_CONTEXT_THREAD_LOCAL", family="thread-default libctx",
      cls="DUPLICATED",
      cons=("OSSL_LIB_CTX_set0_default through libcrypto sets libcrypto's per-thread key; libssl's "
            "get_thread_default_context reads its own key. A thread default set through libcrypto is "
            "not observed by libssl (the global default is)."),
      wit="context/mod.rs:403,1024-1108; the key lives in the per-DSO master key"),
    r(module="context", name=r"LIVE_CONTEXTS", family="context liveness registry", cls="DUPLICATED",
      cons=("A non-default OSSL_LIB_CTX created by libcrypto is not in libssl's registry; "
            "lib_ctx_get_data returns NULL for it (context/mod.rs:1593-1600), so "
            "SSL_CTX_new_ex(ctx, ...) does not see the caller's provider/DRBG/method-store "
            "configuration."),
      wit="context/mod.rs:1131,1593; LIBSSL-EMBEDDED-COPY.md §5 'foreign heap libctx'"),

    # rand
    r(module="rand", file=r"rand_lib\.rs", name=r"RAND_INIT|RAND_INIT_RET|RAND_INITED",
      family="RAND init-once", cls="DUPLICATED",
      cons=("No behavioural difference: each DSO runs its own RAND init-once; the primary DRBG is "
            "the shared default-libctx slot, so the flags themselves have no separate "
            "consumer-visible effect."),
      wit="rand/rand_lib.rs:277-281"),
    r(module="rand", file=r"rand_lib\.rs", name=r"RAND_METH_LOCK|RAND_ENGINE_LOCK",
      family="RAND method/engine locks", cls="DUPLICATED",
      cons="No behavioural difference: they guard the per-DSO method/engine pointer.",
      wit="rand/rand_lib.rs:283-287"),
    r(module="rand", file=r"rand_lib\.rs", name=r"DEFAULT_RAND_METH", family="RAND_METHOD table",
      cls="DUPLICATED",
      cons=("RAND_set_rand_method through libcrypto does not reach libssl's RAND_bytes. A "
            "consumer-installed RAND_METHOD is not used by TLS nonce/key generation."),
      wit="rand/rand_lib.rs:285,724; LIBSSL-EMBEDDED-COPY.md §5"),
    r(module="rand", file=r"rand_lib\.rs", name=r"FUNCT_REF", family="RAND engine reference",
      cls="DUPLICATED",
      cons="RAND_set_rand_engine through libcrypto does not reach libssl; an engine-backed RAND is not used by TLS.",
      wit="rand/rand_lib.rs:291"),
    r(module="rand", file=r"rand_lib\.rs", name=r"OSSL_RAND_METH|RAND_METHOD_TABLE",
      family="RAND_METHOD object", cls="DUPLICATED",
      cons=("Identity only: RAND_OpenSSL()/RAND_get_rand_method return a different table address per "
            "DSO; the table contents are identical and it is immutable. libssl's copy is not "
            "consumer-reachable."),
      wit="rand/rand_lib.rs:2330"),
    r(module="rand", file=r"unix\.rs", family="OS entropy device cache", cls="DUPLICATED",
      cons="none observable: each DSO keeps its own /dev/urandom cache; both read the same OS source.",
      wit="rand/unix.rs:120-131"),

    # bn named-group / constant caches
    r(module="bn", family="named-group / constant BIGNUM cache", cls="DUPLICATED",
      cons=("Identity only: lazily built BIGNUM constants (RFC 3526/7919 primes, curve primes) are "
            "cached per DSO; BN_get_rfc3526_prime_* / BN_get_rfc7919_* return a different pointer "
            "per DSO. The values are identical, the objects must not be mutated or freed by "
            "callers, and libssl's copies are not consumer-reachable."),
      wit="bn/dh.rs:88-398, bn/srp.rs:542-651, bn/primes.rs:154-463, bn/rsa_fips186_4.rs:76"),

    # ec
    r(module="ec", name=r"DEFAULT_EC_KEY_METHOD", family="EC_KEY method", cls="DUPLICATED",
      cons=("EC_KEY_set_method/EC_KEY_OpenSSL through libcrypto are not seen by libssl's EC "
            "operations; a consumer-installed EC_KEY_METHOD is bypassed on the TLS ECDHE/ECDSA path."),
      wit="ec/kmeth.rs:262"),
    r(module="ec", name=r"SELECTED", family="P-256 backend selection cache", cls="DUPLICATED",
      cons="none observable: per-DSO cache of the P-256 backend selected from the same CPU/environment.",
      wit="ec/p256.rs:1133"),
    r(module="ec", name=r"MONT_TABLE", family="P-256 Montgomery table cache", cls="DUPLICATED",
      cons="none observable: immutable computed table, one per DSO; values identical.",
      wit="ec/p256/fixed_base.rs:361"),

    # rsa
    r(module="rsa", name=r"DEFAULT_RSA_METH", family="RSA method", cls="DUPLICATED",
      cons=("RSA_set_default_method / RSA_PKCS1_OpenSSL through libcrypto are not used by libssl's "
            "RSA signing/decryption; a custom/default RSA_METHOD is bypassed for TLS keys."),
      wit="rsa/ossl.rs:347"),
    r(module="rsa", name=r"EXT_KDK_STORE|EXT_KDK_STORE_CV", family="external-KDK secret side table",
      cls="DUPLICATED",
      cons=("The per-RSA external-KDK secret side table is per DSO and keyed by the RSA address. The "
            "same external RSA object used through libcrypto and through libssl derives two "
            "different KDK secrets, so KDK-based external-key operations can disagree depending on "
            "the call path."),
      wit="rsa/ossl.rs:1548-1561,1358"),

    # dh / dsa
    r(module="dh", name=r"DEFAULT_DH_METHOD", family="DH method", cls="DUPLICATED",
      cons="a consumer-installed/default DH method through libcrypto is not used by libssl's DH operations.",
      wit="dh/key.rs:370"),
    r(module="dsa", name=r"DEFAULT_DSA_METHOD", family="DSA method", cls="DUPLICATED",
      cons="a consumer-installed/default DSA method through libcrypto is not used by libssl's DSA operations.",
      wit="dsa/ossl.rs:147"),

    # evp registries
    r(module="evp", file=r"evp_pbe\.rs", family="PBE algorithm registry", cls="DUPLICATED",
      cons=("EVP_PBE_alg_add through libcrypto is invisible to libssl's PEM/EVP key decryption. A "
            "custom PBE scheme is not used when TLS loads an encrypted key via "
            "SSL_CTX_use_PrivateKey_file."),
      wit="evp/evp_pbe.rs:503-511"),
    r(module="evp", file=r"pkey_asn1\.rs", family="EVP_PKEY_ASN1 app methods", cls="DUPLICATED",
      cons=("EVP_PKEY_asn1_add0 through libcrypto is not visible to libssl's EVP_PKEY ASN.1 "
            "dispatch; a custom key type's ASN.1 method is not used in TLS key parsing/printing."),
      wit="evp/pkey_asn1.rs:373"),
    r(module="evp", file=r"pkey_ctx\.rs", name=r"APP_PKEY_METHODS", family="EVP_PKEY_meth app methods",
      cls="DUPLICATED",
      cons=("EVP_PKEY_meth_add0 through libcrypto is not visible to libssl; a custom "
            "EVP_PKEY_METHOD is not used for TLS signing/derivation."),
      wit="evp/pkey_ctx.rs:2094"),
    r(module="evp", file=r"p_legacy\.rs", family="legacy passphrase prompt buffer", cls="DUPLICATED",
      cons="none observable: a static prompt buffer used only by the deprecated PEM passphrase prompt; one per DSO.",
      wit="evp/p_legacy.rs:141"),

    # provider
    r(module="provider", file=r"seeding\.rs", family="provider core entropy/nonce callbacks",
      cls="DUPLICATED",
      cons=("No behavioural difference: core-dispatch entropy/nonce function pointers are stored per "
            "DSO. Only the copy of the DSO that initialised the provider instance is set; the "
            "provider instance itself is shared through the default libctx."),
      wit="provider/seeding.rs:98-105,167-205"),
    r(module="provider", file=r"cipher\.rs", name=r"EXPORTED_CIPHERS", family="exported-cipher name table",
      cls="DUPLICATED",
      cons="No behavioural difference: the table is generated per DSO from identical provider tables; no mutable state.",
      wit="provider/cipher.rs:15046-15078"),
    r(module="provider", file=r"file_store_any2obj\.rs", family="any-to-obj algorithm table",
      cls="DUPLICATED",
      cons="Identity only: an immutable OsslAlgorithm table (declared mut as in the authority), one copy per DSO.",
      wit="provider/file_store_any2obj.rs:782"),

    # store
    r(module="store", family="OSSL_STORE loader registry", cls="DUPLICATED",
      cons=("OSSL_STORE loader registrations through libcrypto are absent from libssl's registry. "
            "SSL_CTX_load_verify_locations / add_uris_recursive (ssl_cert.rs:725-737) call libssl's "
            "OSSL_STORE_open, so a consumer-registered loader for a custom URI scheme is not used on "
            "the TLS certificate-store path."),
      wit="store/store_register.rs:139-146; ssl/ssl_cert.rs:725"),

    # asn1 string table
    r(module="asn1", file=r"a_strnid\.rs", family="ASN1_STRING_TABLE registry", cls="DUPLICATED",
      cons=("ASN1_STRING_TABLE_add through libcrypto is invisible to libssl's X509 string "
            "handling/printing; a custom string-table constraint does not apply on the TLS path."),
      wit="asn1/a_strnid.rs:196-205"),

    # property cache seed
    r(module="property", name=r"GLOBAL_SEED", family="property cache fallback seed", cls="DUPLICATED",
      cons="none observable: a fallback xorshift seed for the property-definition cache; cache contents are identical.",
      wit="property/store.rs:971"),

    # gcm width / ffc / srp tables
    r(module="modes", name=r"WIDTH", family="GCM hardware-width cache", cls="DUPLICATED",
      cons="none observable: per-DSO cache of the hardware GCM width.", wit="modes/gcm.rs:571"),
    r(module="ffc", name=r"TABLE", family="named-group table cache", cls="DUPLICATED",
      cons="none observable: immutable named-group table cache.", wit="ffc/dh.rs:171"),
    r(module="srp", name=r"TABLE", family="SRP group table cache", cls="DUPLICATED",
      cons="none observable: immutable group table cache.", wit="srp/srp_lib.rs:704"),

    # ui
    r(module="ui", file=r"ui_openssl\.rs", family="UI method / terminal state", cls="DUPLICATED",
      cons=("The default UI_METHOD and terminal state are per DSO. UI_set_default_method through "
            "libcrypto does not change the method libssl uses for a PEM passphrase prompt; two "
            "concurrent prompts from the two DSOs do not share termios/signal bookkeeping."),
      wit="ui/ui_openssl.rs:99-124,587-651; UI_new reaches UI_get_default_method (ui_lib.rs:440)"),
    r(module="ui", file=r"ui_util\.rs", family="UI ex_data index", cls="DUPLICATED",
      cons=("The ex_data index used for UI-method data is allocated per DSO; a UI_METHOD created "
            "through libcrypto and used by libssl would use a different data slot."),
      wit="ui/ui_util.rs:133-139"),

    # digest one-shot static buffers
    r(module="digest", family="one-shot static output buffer", cls="DUPLICATED",
      cons=("Identity only: the one-shot static output buffer used by SHA1()/MD5()/... when the "
            "caller passes a NULL output pointer is per DSO. A consumer reading libcrypto's buffer "
            "is unaffected; libssl's copy is not consumer-reachable (and the authority's buffer is "
            "not thread-safe either)."),
      wit="digest/*.rs static mut STATIC_MD; mac/hmac.rs:59; des/mod.rs:1812"),
    r(module="mac", file=r"hmac\.rs", family="one-shot static output buffer", cls="DUPLICATED",
      cons="Identity only: same as the digest one-shot buffer; one per DSO.", wit="mac/hmac.rs:59"),
    r(module="des", family="DES_crypt static buffer", cls="DUPLICATED",
      cons=("Identity only: the 14-byte static DES_crypt buffer is per DSO; not shared (and not "
            "thread-safe in the authority)."),
      wit="des/mod.rs:1812"),

    # apps (never on the SSL path)
    r(module="apps", family="CLI global flags", cls="UNREACHABLE_FROM_LIBSSL",
      wit="src/apps has no caller from src/ssl; the flags belong to the openssl CLI dispatcher; both DSOs localise the symbols"),

    # async (SSL only reads ASYNC_WAIT_CTX accessors)
    r(module="async", family="ASYNC job/stack machinery", cls="UNREACHABLE_FROM_LIBSSL",
      wit="src/ssl calls only ASYNC_WAIT_CTX_get_* (ssl_lib.rs:9858-9906); it never calls ASYNC_start_job or the stack allocator"),

    # sm3 (no inbound edge)
    r(module="sm3", family="SM3 method table", cls="UNREACHABLE_FROM_LIBSSL",
      wit="no `crate::sm3` reference anywhere in src/; the module is whole-archived but never entered"),
]


def dispatch_rule(x):
    t = x["type"]
    if "StaticCipher" in t or "StaticMd" in t:
        return ("legacy EVP method object", "DUPLICATED",
                ("Identity only: an immutable compile-time EVP_CIPHER/EVP_MD method object, one per "
                 "DSO. The address differs, but the EVP_* exports bind to libcrypto, so a consumer "
                 "does not obtain libssl's copy; there is no mutable state and no behavioural "
                 "difference."),
                "evp/cipher.rs:393-397 and per-algorithm tables; EVP_* exported from libcrypto only")
    if "OsslDispatch" in t or "CoreDispatchTable" in t:
        return ("provider algorithm dispatch table", "DUPLICATED",
                ("Identity only: an immutable OSSL_DISPATCH table, one per DSO. The provider instance "
                 "in the shared default-libctx store is initialised by one DSO, so only that copy "
                 "runs; no mutable state and no behavioural difference."),
                "provider/*.rs; provider store slot 1 is shared (LIBSSL-EMBEDDED-COPY.md §2a)")
    if "BioMethod" in t:
        return ("BIO method table", "DUPLICATED",
                ("Identity only: an immutable BIO_METHOD table. BIO_* exports bind to libcrypto; "
                 "libssl's copy serves libssl-internal BIOs. Method pointer identity differs across "
                 "DSOs; no behavioural difference in the tested paths."),
                "runtime/bio/*, evp/bio_*, asn1/bio_asn1.rs")
    if "EvpPkeyMethod" in t or "EvpPkeyAsn1Method" in t:
        return ("EVP PKEY method table", "DUPLICATED",
                ("Identity only: a legacy EVP_PKEY_METHOD / EVP_PKEY_ASN1_METHOD table, "
                 "selected/registered per DSO; pointer identity differs. Consumer-registered methods "
                 "are the separate APP_PKEY_METHODS / APP_METHODS rows."),
                "evp/pkey_ctx.rs, */pmeth.rs, */ameth.rs")
    if "ConfMethodCell" in t:
        return ("CONF method table", "DUPLICATED",
                ("Identity only: NCONF_default() returns a different address per DSO; CONF module "
                 "code that compares the method pointer sees per-DSO identity."),
                "runtime/conf/def.rs:809-823")
    if "X509V3ExtMethod" in t:
        return ("X.509 v3 extension method table", "DUPLICATED",
                ("Identity only: an immutable X509V3_EXT_METHOD table; libssl's X.509 copy uses its "
                 "own. The global X509V3_EXT_add registry lives in the x509 layer, outside this "
                 "census."),
                "ct/ct_x509v3.rs, ocsp/v3_ocsp.rs")
    return ("method dispatch table", "DUPLICATED",
            ("Identity only: an immutable method table, one per DSO; address identity differs, "
             "behaviour identical."),
            "source declaration")


def classify(x):
    if x.get("_test") or x["file"] in TEST_ONLY_FILES:
        return ("test-only state", "UNREACHABLE_FROM_LIBSSL", "", W_TEST)
    for rule in RULES:
        if rule["module"] and rule["module"] != module_of(x):
            continue
        if rule["file"] and not rule["file"].search(x["file"]):
            continue
        if rule["name"] and not rule["name"].search(x["name"]):
            continue
        return (rule["family"], rule["class"], rule["consequence"], rule["witness"])
    k = kind(x)
    if k == "dispatch":
        fam, cls, cons, wit = dispatch_rule(x)
        if module_of(x) in NOT_REACHED:
            return (fam, "UNREACHABLE_FROM_LIBSSL", "",
                    "module has no caller from the SSL layer; see the reachability note")
        return (fam, cls, cons, wit)
    return ("UNCLASSIFIED", "UNKNOWN", "",
            "classification rule missing; inspect the declaration before relying on this row")


def main():
    data = json.load(open(RAW))
    for x in data:
        x["_test"] = x["test_only"] or x["file"] in TEST_ONLY_FILES
        x["module"] = module_of(x)
        x["kind"] = kind(x)

    included = [x for x in data if x["kind"] not in ("data", "asn1_schema")]
    excluded = [x for x in data if x["kind"] in ("data", "asn1_schema")]

    rows = []
    for x in included:
        fam, cls, cons, wit = classify(x)
        rows.append({
            "module": x["module"],
            "file": x["file"],
            "line": x["line"],
            "symbol": x["name"],
            "kind": x["kind"] + ("/thread_local" if x["thread_local"] else ""),
            "test_only": x["_test"],
            "family": fam,
            "class": cls,
            "consequence": cons,
            "witness": wit,
        })

    # Derived state carriers that are not a `static` declaration of their own.
    # The per-thread secondary DRBGs live under the per-DSO master key; the mission
    # names them, so each key is an explicit row rather than hidden in the key row.
    secondary_drbg = {
        "family": "per-thread secondary DRBG",
        "class": "DUPLICATED",
        "consequence": (
            "libssl's handshake and libcrypto's RAND_bytes draw from different per-thread "
            "secondary DRBG children of the shared primary. A consumer-visible consequence is that "
            "RAND_get0_public(NULL)/RAND_get0_private(NULL) through libcrypto name a child that the "
            "libssl path does not use, and a reseed/state read on that child does not describe the "
            "stream TLS drew from. Measured: the shared primary advances across a ClientHello "
            "(delta 4; authority 6), while the child streams remain distinct "
            "(LIBSSL-EMBEDDED-COPY.md §2a/§5)."),
        "witness": (
            "rand_lib.rs:1338,1346 / 1683,1762 / 1835,1858 call "
            "CRYPTO_THREAD_{get,set}_local_ex with DRBG_PUB_KEY/DRBG_PRIV_KEY (ids 1/2); the table "
            "is the per-DSO master key (threads_common.rs:266-278)"),
    }
    for sym, line, key in (("DRBG_PUB_SLOT", 1338, "DRBG_PUB_KEY (id 2)"),
                           ("DRBG_PRIV_SLOT", 1346, "DRBG_PRIV_KEY (id 1)")):
        rows.append({
            "module": "rand",
            "file": "src/rand/rand_lib.rs",
            "line": line,
            "symbol": sym,
            "kind": "thread-local slot (%s)" % key,
            "test_only": False,
            "family": secondary_drbg["family"],
            "class": secondary_drbg["class"],
            "consequence": secondary_drbg["consequence"],
            "witness": secondary_drbg["witness"],
        })

    counts = Counter(r["class"] for r in rows)
    prod_rows = [r for r in rows if not r["test_only"]]
    prod_counts = Counter(r["class"] for r in prod_rows)
    fam_counts = Counter(r["family"] for r in prod_rows)

    # Report unmatched/unknown loudly.
    for r in rows:
        if r["family"] == "UNCLASSIFIED":
            sys.stderr.write("UNRESOLVED %s:%s %s (%s) -> %s\n" % (r["file"], r["line"], r["symbol"], r["kind"], r["class"]))

    out = {
        "schema": "openssl-rs/state-census/v1",
        "source_commit": "9ec3e0415",
        "scope": {
            "included_modules": "every top-level src/ module except src/ssl/ and src/x509/",
            "excluded_modules": ["src/ssl", "src/x509"],
            "included_kinds": ["static", "static mut", "thread_local!", "Atomic*", "Mutex/RwLock/Once/OnceLock/LazyLock", "Cell/RefCell/UnsafeCell", "raw-pointer statics", "function-pointer dispatch tables"],
            "excluded_kinds": ["immutable non-dispatch data tables", "ASN.1 item/template/aux/adb schema descriptors"],
        },
        "enumeration": {
            "tool": "evidence/safe-compatible/tools/state_census_extract.py",
            "patterns": ["^\\s*(pub(\\([^)]*\\))?\\s+)?static(\\s+mut)?\\s+NAME\\s*:", "thread_local!\\s*\\{", "OnceLock|LazyLock|OnceCell|lazy_static!|Once", "Atomic(Bool|Usize|Isize|U8..U64|I8..I64|Ptr)"],
            "raw_entries": len(data),
            "included_entries": len(rows),
            "excluded_entries": len(excluded),
            "excluded_breakdown": Counter(x["kind"] for x in excluded),
            "test_only_included": sum(1 for r in rows if r["test_only"]),
        },
        "counts": {
            "all_included": dict(counts),
            "production_only": dict(prod_counts),
            "families_production": dict(fam_counts),
        },
        "symbols": rows,
    }
    with open(OUT_JSON, "w") as f:
        json.dump(out, f, indent=1)
        f.write("\n")

    write_markdown(rows, prod_rows, prod_counts, excluded, data)
    sys.stderr.write("included=%d production=%d excluded=%d\n" % (len(rows), len(prod_rows), len(excluded)))


def esc(s):
    return s.replace("|", "\\|").replace("\n", " ")


def write_markdown(rows, prod_rows, prod_counts, excluded, data):
    test_rows = [r for r in rows if r["test_only"]]
    state_families = {"allocator table", "error state / string-loaded bits", "init / stopped state",
                      "ex_data registry", "OBJ database / name registry", "secure heap",
                      "CRYPTO_THREAD_LOCAL master key", "thread-event registry",
                      "OPENSSL_ia32cap decision cache", "allocator recursion guard",
                      "BIO_get_new_index counter", "ssl_conf command table",
                      "panic-guard counter", "default OSSL_LIB_CTX", "default-context once guard",
                      "thread-default libctx", "context liveness registry", "RAND init-once",
                      "RAND method/engine locks", "RAND_METHOD table", "RAND engine reference",
                      "RAND_METHOD object", "OS entropy device cache",
                      "named-group / constant BIGNUM cache", "EC_KEY method",
                      "P-256 backend selection cache", "P-256 Montgomery table cache", "RSA method",
                      "external-KDK secret side table", "DH method", "DSA method",
                      "PBE algorithm registry", "EVP_PKEY_ASN1 app methods",
                      "EVP_PKEY_meth app methods", "legacy passphrase prompt buffer",
                      "provider core entropy/nonce callbacks", "exported-cipher name table",
                      "any-to-obj algorithm table", "OSSL_STORE loader registry",
                      "ASN1_STRING_TABLE registry", "property cache fallback seed",
                      "GCM hardware-width cache", "named-group table cache", "SRP group table cache",
                      "UI method / terminal state", "UI ex_data index",
                      "one-shot static output buffer", "DES_crypt static buffer",
                      "ERR_get_next_error_library counter", "CLI global flags",
                      "ASYNC job/stack machinery", "SM3 method table",
                      "ENGINE list / per-type table / locks",
                      "OPENSSL_config once flag", "CONF dynamic-module registry",
                      "CONF method / once flag",
                      "per-thread secondary DRBG"}

    lines = []
    lines.append("# Crypto-half global state census\n")
    lines.append("**Source identity:** `staging` HEAD `9ec3e0415` (clean tree). Read-only analysis; "
                 "no `src/` change. This census exists to decide whether the `dso_shared` bridge can "
                 "be declared finished.\n")
    lines.append("## 1. Method\n")
    lines.append("Enumerated by walking every `.rs` file under `src/` except `src/ssl/` and "
                 "`src/x509/` (the SSL/X.509 protocol layer), matching:\n")
    lines.append("- `^\\s*(pub(\\([^)]*\\))?\\s+)?static(\\s+mut)?\\s+NAME\\s*:`")
    lines.append("- `thread_local! {` blocks (their inner statics are reported individually)")
    lines.append("- `OnceLock` / `LazyLock` / `OnceCell` / `lazy_static!` / `Once`")
    lines.append("- `Atomic{Bool,Usize,Isize,U8..U64,I8..I64,Ptr}`\n")
    lines.append("A symbol is included when it is a **state carrier** (mutable, atomic, lock/once, "
                 "cell, raw pointer) or a **function-pointer dispatch table** (the mission's "
                 "`RAND_METHOD` / `EC_METHOD` / provider-table clause). It is excluded when it is "
                 "immutable non-dispatch data (S-boxes, OID/param tables) or an ASN.1 `ITEM`/"
                 "`TEMPLATE`/`AUX`/`ADB` schema descriptor: those carry no runtime state and cannot "
                 "differ between two copies. Excluded counts are reported below so the omission is "
                 "explicit, not quiet.\n")
    lines.append("Reproduce with:\n")
    lines.append("```sh")
    lines.append("python3 evidence/safe-compatible/tools/state_census_extract.py > /tmp/census.json")
    lines.append("CENSUS_RAW=/tmp/census.json python3 evidence/safe-compatible/tools/state_census.py")
    lines.append("```\n")
    lines.append("The classifier's rules are in `state_census.py`; every rule cites a source or "
                 "evidence witness. `#[cfg(test)]` items (including multi-line `cfg(all(test, ...))` "
                 "and `#[path]` test modules) are reported with class "
                 "`UNREACHABLE_FROM_LIBSSL` because they are not compiled into `libssl.so.3`.\n")

    lines.append("## 2. Counts\n")
    lines.append("| set | symbols |")
    lines.append("|---|---:|")
    lines.append("| raw static/thread-local entries | %d |" % len(data))
    lines.append("| included (state + dispatch) | %d |" % len(rows))
    lines.append("| of which production | %d |" % len(prod_rows))
    lines.append("| of which test-only | %d |" % len(test_rows))
    lines.append("| excluded immutable data / ASN.1 schema | %d |" % len(excluded))
    lines.append("")
    lines.append("**Production classes:**\n")
    lines.append("| class | production | all (incl. test-only) |")
    lines.append("|---|---:|---:|")
    for cls in ("BRIDGED", "UNREACHABLE_FROM_LIBSSL", "DUPLICATED", "UNKNOWN"):
        lines.append("| %s | %d | %d |" % (cls, sum(1 for r in prod_rows if r["class"] == cls),
                                           sum(1 for r in rows if r["class"] == cls)))
    lines.append("")
    # excluded breakdown
    eb = Counter(x["kind"] for x in excluded)
    lines.append("Excluded: %s.\n" % ", ".join("%s %d" % (k, v) for k, v in sorted(eb.items())))

    lines.append("## 3. State carriers (production)\n")
    lines.append("Each symbol has its own row; the **family** column names the shared rule, whose "
                 "full witness and consequence are in the family legend below and verbatim in "
                 "`state-census.json`. `kind` is the declaration form.\n")
    # Build the family legend from the production rows.
    fam_text = {}
    fam_classes = defaultdict(set)
    for r in prod_rows:
        fam_classes[r["family"]].add(r["class"])
        if r["family"] not in fam_text:
            txt = r["witness"]
            if r["consequence"]:
                txt += " — " + r["consequence"]
            fam_text[r["family"]] = txt
    lines.append("### Family legend\n")
    lines.append("| family | class(es) | witness / consequence |")
    lines.append("|---|---|---|")
    for fam in sorted(fam_text):
        lines.append("| %s | %s | %s |" % (esc(fam), ", ".join(sorted(fam_classes[fam])), esc(fam_text[fam])))
    lines.append("")
    lines.append("### Carrier rows\n")
    lines.append("| module | symbol | file:line | kind | class | family |")
    lines.append("|---|---|---|---|---|---|")
    for r in sorted(prod_rows, key=lambda r: (r["module"], r["file"], r["line"])):
        if r["family"] not in state_families:
            continue
        lines.append("| %s | `%s` | %s:%d | %s | **%s** | %s |" % (
            r["module"], r["symbol"], r["file"], r["line"], r["kind"], r["class"], esc(r["family"])))

    lines.append("\n## 4. Dispatch tables (production)\n")
    lines.append("Immutable function-pointer tables, one row per static. They are duplicated code, "
                 "not mutable state; the family legend above carries the consequence. The "
                 "load-bearing *selectable* members of these families (`DEFAULT_RAND_METH`, "
                 "`DEFAULT_RSA_METH`, `DEFAULT_EC_KEY_METHOD`, `DEFAULT_DH_METHOD`, "
                 "`DEFAULT_DSA_METHOD`, engine slots) are in §3.\n")
    lines.append("| module | symbol | file:line | class | family |")
    lines.append("|---|---|---|---|---|")
    for r in sorted(prod_rows, key=lambda r: (r["module"], r["file"], r["line"])):
        if r["family"] in state_families:
            continue
        lines.append("| %s | `%s` | %s:%d | **%s** | %s |" % (
            r["module"], r["symbol"], r["file"], r["line"], r["class"], esc(r["family"])))

    # DUPLICATED with a stated consequence, split by strength
    lines.append("\n## 5. `DUPLICATED` families and what a consumer can observe\n")
    lines.append("Two kinds of consequence are reported separately, because the campaign must "
                 "not treat pointer-identity drift as a behavioural defect: **behavioural** (a "
                 "consumer can observe different results/state) and **identity-only / no "
                 "difference** (only an address comparison is possible, or nothing at all).\n")
    seen = set()
    behavioural = []
    identity_only = []
    for r in sorted(prod_rows, key=lambda r: (r["module"], r["file"], r["line"])):
        if r["class"] != "DUPLICATED" or not r["consequence"]:
            continue
        key = r["consequence"]
        if key in seen:
            continue
        seen.add(key)
        syms = sorted({s["symbol"] for s in prod_rows if s["consequence"] == r["consequence"]})
        item = (r["family"], syms, r["file"], r["consequence"])
        if (r["consequence"].startswith("Identity only") or r["consequence"].startswith("No behavioural difference")
                or r["consequence"].startswith("none observable")):
            identity_only.append(item)
        else:
            behavioural.append(item)

    def emit(items):
        for fam, syms, file_, cons in items:
            shown = ", ".join("`%s`" % s for s in syms[:8])
            if len(syms) > 8:
                shown += ", … (%d symbols)" % len(syms)
            lines.append("- **%s** — %s (%s). %s" % (fam, shown, file_, cons))

    lines.append("### 5.1 Behavioural consequence\n")
    emit(behavioural)
    lines.append("\n### 5.2 Identity-only / no observable difference\n")
    emit(identity_only)

    lines.append("\n## 6. Can bridging finish?\n")
    lines.append("Every `DUPLICATED` family is covered below: whether a `dso_shared` bridge is "
                 "(a) possible through the existing mechanism, (b) impossible, or (c) itself a new "
                 "protocol — and therefore whether the archive split is the only terminus.\n")
    verdicts = [
        ("ex_data registry",
         "**Possible, but not through `LazySymbol` alone.** A bridge is one exported-owner route for "
         "`CRYPTO_get_ex_new_index`/`CRYPTO_free_ex_data` (and the class registry behind them), with "
         "the same provenance check. It is a state *protocol* (indices allocated in one DSO must be "
         "valid in both, and callbacks must be invoked exactly once), so it is more than a pointer "
         "substitution. The split is not the only terminus, but the bridge is a protocol."),
        ("OBJ database / name registry",
         "**Possible but invasive.** `OBJ_*` mutates three containers (`OBJ_DB`, `NAME`, `SIG_ADDED`) "
         "and a counter; routing every mutation and every read through libcrypto's exported `OBJ_*` "
         "entry points is a full re-entrant protocol, not a symbol alias. The archive split is the "
         "clean terminus."),
        ("secure heap",
         "**Impossible without changing allocation ownership.** The heap is a process-global arena "
         "with its own bounds and locking; libssl's block must be allocated by the same arena or not "
         "call itself 'secure'. A `dso_shared` route for `CRYPTO_secure_malloc` is possible, but it "
         "changes every secure-allocation site in libssl into a cross-DSO call. The split is the "
         "terminus that removes the question."),
        ("CRYPTO_THREAD_LOCAL master key",
         "**Impossible as a per-DSO bridge.** A `pthread_key_t` is process-global; two DSOs cannot "
         "both own the same key without one creating it and the other importing it. Routing every "
         "`CRYPTO_THREAD_*` call through libcrypto is possible and would make the key namespace "
         "shared, but it is a new protocol (all thread-local accessor semantics move). The split is "
         "the only terminus that makes the keys trivially one."),
        ("thread-default libctx",
         "**Possible only as part of the master-key bridge.** The thread default is one value in the "
         "per-thread table; if the key namespace is split, the value is split. Routing "
         "`OSSL_LIB_CTX_set0_default` through libcrypto is possible once the key is shared. The split "
         "is the terminus."),
        ("context liveness registry",
         "**Bridgeable for the global default only; the general case is a new protocol.** Accepting a "
         "foreign, non-default `OSSL_LIB_CTX` requires cross-DSO lifetime/ownership validation (the "
         "registry would have to be shared or both registries consulted), which is a protocol. The "
         "archive split removes it."),
        ("RAND_METHOD table",
         "**Possible through a direct route, but semantically a protocol.** `RAND_set_rand_method` "
         "must write the same pointer both DSOs read, and the method object itself belongs to the "
         "caller or to one DSO; forwarding the pointer alone is not enough because the method's "
         "callbacks run in the installing DSO. The split is the terminus that makes the table one."),
        ("RAND engine reference",
         "**Possible as part of the RAND_METHOD bridge; otherwise a protocol.** It is a reference to "
         "the engine that owns the method; sharing the method without sharing the engine reference "
         "leaks or double-releases. Split is the terminus."),
        ("external-KDK secret side table",
         "**Impossible to bridge safely as data.** The table is keyed by object address and owns "
         "secret bytes; sharing it across DSOs would mean one DSO releasing another's secret under a "
         "foreign lock. Making both DSOs consult one store is a new ownership protocol. The split is "
         "the only terminus that makes the table one."),
        ("PBE algorithm registry",
         "**Possible through the existing method-registry route if the registry becomes shared; "
         "otherwise a protocol.** As with the other EVP registries, a caller-registered object's "
         "lifetime is the caller's, so the bridge must not own it. Split is the terminus."),
        ("EVP_PKEY_ASN1 app methods",
         "**Same as the PBE registry**: a caller-owned method registry; sharing it is a protocol, the "
         "split is the terminus."),
        ("EVP_PKEY_meth app methods",
         "**Same as the PBE registry**: a caller-owned method registry; sharing it is a protocol, the "
         "split is the terminus."),
        ("OSSL_STORE loader registry",
         "**Possible as a pointer route; a protocol for lifetime.** The loader objects are "
         "caller-owned; sharing the registry means shared ownership/lifetime rules. Split is the "
         "terminus."),
        ("ASN1_STRING_TABLE registry",
         "**Possible but invasive.** `ASN1_STRING_TABLE_add` mutates a stack of caller-owned rows; "
         "routing add/get through libcrypto is a protocol with shared ownership. Split is the "
         "terminus."),
        ("UI method / terminal state",
         "**Possible for the method pointer; the terminal state is inherently per-process.** "
         "`UI_set_default_method` could be routed; `TTY_*`/`SIGSAVE` are process-global terminal "
         "state and cannot be per-DSO at all. Split is the terminus."),
        ("UI ex_data index",
         "**Same as the ex_data registry**: an index allocation protocol. Split is the terminus."),
        ("one-shot static output buffer",
         "**Impossible to share safely.** The buffer is returned to the caller by pointer; two DSOs "
         "sharing one buffer is correct, but the buffer would have to be owned by one DSO and the "
         "other's `STATIC_MD` removed. That is the archive split. No bridge is needed for "
         "compatibility, but there is no sound bridge that keeps two copies."),
        ("EC_KEY method", "**Same as RAND_METHOD**: a caller-installed method pointer; sharing it is a protocol. Split is the terminus."),
        ("RSA method", "**Same as RAND_METHOD**: a caller-installed method pointer; sharing it is a protocol. Split is the terminus."),
        ("DH method", "**Same as RAND_METHOD**: a caller-installed method pointer; sharing it is a protocol. Split is the terminus."),
        ("DSA method", "**Same as RAND_METHOD**: a caller-installed method pointer; sharing it is a protocol. Split is the terminus."),
    ]
    vmap = dict(verdicts)
    vmap.update({
        "BIO method table": "**No bridge required for compatibility.** Identity-only; the split is the terminus that removes the second copy.",
        "EVP PKEY method table": "**No bridge required for compatibility.** Identity-only; caller-owned method selection is the separate registry rows.",
        "legacy EVP method object": "**No bridge required for compatibility.** Identity-only; the split is the terminus.",
        "X.509 v3 extension method table": "**No bridge required for compatibility.** Identity-only; the registration registry is in the x509 layer.",
        "provider algorithm dispatch table": "**No bridge required for compatibility.** Identity-only; the shared provider instance selects one copy.",
        "method dispatch table": "**No bridge required for compatibility.** Identity-only; the split is the terminus.",
        "named-group / constant BIGNUM cache": "**No bridge required for compatibility.** Identity-only; the values are identical and the objects must not be mutated.",
        "RAND_METHOD object": "**No bridge required for compatibility.** Identity-only; the selected pointer is the separate RAND_METHOD table row.",
        "RAND init-once": "**No bridge required for compatibility.** No behavioural difference; the primary DRBG is already shared.",
        "RAND method/engine locks": "**No bridge required for compatibility.** No behavioural difference; they guard the per-DSO method pointer.",
        "one-shot static output buffer": "**No bridge required for compatibility.** Identity-only; libssl's buffer is not consumer-reachable. The split removes the duplicate; there is no sound bridge that keeps two copies.",
        "DES_crypt static buffer": "**No bridge required for compatibility.** Identity-only; the split removes the duplicate.",
        "OPENSSL_ia32cap decision cache": "**No bridge required when the documented order is followed; a late change is a recorded divergence.** Sharing would require reading the environment once in libcrypto and forwarding the decisions, which is a new protocol. The split is the terminus.",
        "thread-event registry": "**Would itself be a new protocol.** Thread-stop handlers are per DSO and registered by whichever DSO initialised the provider; sharing them needs a shared registry with cross-DSO destructor ordering. The split is the terminus.",
        "per-thread secondary DRBG": "**Impossible piecewise; it inherits the master-key namespace.** The two children are stored under the per-DSO thread key, so sharing them means sharing that key table (see `CRYPTO_THREAD_LOCAL master key`). Routing every secondary-DRBG access through libcrypto is possible but is the same new protocol, and it would move the per-thread DRBG lifetime across the DSO boundary. The split is the terminus.",
        "any-to-obj algorithm table": "**No bridge required for compatibility.** Identity-only.",
        "provider core entropy/nonce callbacks": "**No bridge required for compatibility.** No behavioural difference; the provider instance is shared.",
        "ENGINE list / per-type table / locks": "**Possible through a shared registry, but it is a protocol.** Engine objects are caller-owned; sharing the list and per-type tables means shared lifetime and callback ordering. The split is the terminus that makes the tables one.",
    })
    dup_fams = sorted({r["family"] for r in prod_rows if r["class"] == "DUPLICATED"})
    for fam in dup_fams:
        if fam in vmap:
            text = vmap[fam]
        else:
            cons = next((r["consequence"] for r in prod_rows
                         if r["family"] == fam and r["consequence"]), "")
            if (not cons) or cons.startswith("Identity only") or cons.startswith("No behavioural difference") or cons.startswith("none observable"):
                text = ("**No bridge required for compatibility.** The copy is per-DSO but the "
                        "consumer contract does not distinguish the two; the archive split is the "
                        "terminus.")
            else:
                text = ("**Would itself be a new ownership/lifetime protocol, not a pointer alias; "
                        "the archive split is the terminus.** " + cons)
        lines.append("- **%s** — %s" % (fam, text))
    lines.append("\n**Verdict in three sentences.** Six families are genuinely bridged and measured "
                 "(allocator table, init/`stopped`, error queue, default lib ctx, DRBG primary, "
                 "provider store); the remaining consumer-visible splits are per-DSO registries and "
                 "caller-owned method tables, and almost none of them can be fixed by the existing "
                 "pointer-alias `dso_shared` pattern — each would be a new ownership/lifetime protocol "
                 "over caller-owned objects. The per-thread secondary DRBG, the `RAND_METHOD` table, "
                 "the thread-default lib ctx, the ex_data registry and the per-DSO thread-key "
                 "namespace form one interlocking cluster that cannot be bridged piecewise. "
                 "Therefore the split archive (compile the SSL tree against libcrypto's crypto "
                 "surface, as the authority does) is the only terminus that makes the state "
                 "trivially single-owner; the current bridge is a correct partial mitigation, not a "
                 "completable one.\n")

    lines.append("## 7. Obligations\n")
    lines.append("- **Discharged by this unit:** the census itself (the six bridged families are "
                 "confirmed against the `dso_shared` code paths, not against the exported API names); "
                 "no bridge claim is made from a name.")
    lines.append("- **Retained:** every `DUPLICATED` row above; the archive-split project "
                 "(`evidence/safe-compatible/BRIDGE-SINGLE-OWNER-DECISION.md`); the existing "
                 "`SAFE_COMPATIBLE` blockers.")
    lines.append("- **Newly introduced:** none — this unit changes no source and adds no runtime "
                 "mechanism.")
    lines.append("- **Hidden:** **0**. Every row has an explicit class and witness; no unsafe "
                 "assumption was introduced.\n")

    with open(OUT_MD, "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
