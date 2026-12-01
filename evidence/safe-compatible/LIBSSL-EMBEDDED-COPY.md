# libssl's embedded crypto copy — two independent states?

**Verdict: (a) defect, consumer-visible through the public C API and latent for
stock curl.** The candidate `libssl.so.3` carries a second, private copy of the
crypto implementation. The project's `runtime::dso_shared` layer deliberately
re-joins **four** state families to `libcrypto`'s exported owners (error queue,
the error-ring allocator pair, `OPENSSL_init_crypto`, `ssl_conf`); it does **not**
re-join the general allocator table, the DRBG, the library context / provider
registry, or the init `stopped` flag. Two of those omissible-but-omitted states
were measured as consumer-observable divergences:

- a `CRYPTO_set_mem_functions` hook is **not applied** to libssl's own
  allocations, and an `X509` allocated inside libssl is **freed through
  libcrypto's hooked table** (36/36 cross-allocator frees, vs 0 on the authority);
- after `OPENSSL_cleanup`, the candidate's `OPENSSL_init_ssl` returns 1 and
  `SSL_CTX_new` succeeds, where the authority returns 0 / NULL.

Neither is exercised by stock curl, so the curl `SAFE_COMPATIBLE` blocker is
unchanged — but the campaign's allocation-failure instrument **is** a
`CRYPTO_set_mem_functions` shim, so it cannot observe or inject on libssl's
embedded-copy allocations. That is a STOP-class finding for the instrument, not
a new curl functional failure.

Identity (re-measured here):

| object | sha256 (16) | build-id |
|---|---|---|
| candidate `libssl.so.3` | `adc238f399dae2c1` | `9d99245edb5d200b3e9224b4dc03a04e677bc673` |
| candidate `libcrypto.so.3` | `2ec587d7bfe34413` | `9ec9249d7f40ba2a7e6491cc8489e16964759aa0` |
| authority `libssl.so.3` | `c25b910e51116973` | `9e49c7d55568c223796b43e796c1f3a74cdac610` |
| authority `libcrypto.so.3` | `611e511db4273c4b` | `5b4871ce9d78edeafc96f143d7d6697d943ad804` |

The candidate source commit is `d6b0c395…`; the installed source is `2ec587d7…`
(libcrypto) / `adc238f3…` (libssl), matching `GAP-curl.md`.

## 1. Structural proof (from the artifacts, not the source)

- Candidate `libssl.so.3` is **12,134,216 bytes**; the authority is **1,267,144**
  (9.6×). Candidate `libcrypto.so.3` is 12,421,144; authority 7,295,816.
- Candidate `.symtab` (unstripped, ~36 k symbols) contains **3,768 local
  (`t`) crypto-prefixed definitions**, including `ERR_get_state`,
  `ERR_new`/`ERR_set_error`, `OSSL_ERR_STATE_*`, `RAND_*`, `CRYPTO_malloc/free/
  zalloc/realloc`, `CRYPTO_set_mem_functions`, `OPENSSL_init_crypto`,
  `OPENSSL_cleanup`, `EVP_MD_fetch`, `OSSL_PROVIDER_load`, and the statically
  linked provider initialisers `ossl_base_provider_init` **and**
  `ossl_legacy_provider_init`. They are `STB_LOCAL`: **not** in `.dynsym`, so
  there is no interposition surface.
- Defined dynamic exports are **identical** to the authority (608 each; the
  non-`SSL_` set is byte-for-byte the same, and the only names shared with
  `libcrypto` are the `OPENSSL_3.x` version-node names, not symbols). The ABI is
  unchanged.
- `DT_NEEDED` includes `libcrypto.so.3`, but evaluation of `.gnu.version_r`
  shows **zero versioned references** to it (files: `ld-linux`, `libgcc_s`,
  `libc`). The five "libssl → libcrypto" bindings in
  `curl/call-witness/libssl.dyn-to-libcrypto.txt` are therefore **`dlsym`
  lookups**, not ELF relocations.
- `DT_FLAGS_1`: candidate **none**; authority **`NODELETE`**.

Per-symbol classification (`dyn` = defined in `.dynsym`, `local` = defined in
`.symtab` with local binding, `imp` = undefined/imported):

| symbol | candidate libssl | authority libssl | net state |
|---|---|---|---|
| `ERR_get_state` | local | neither | bridged by `dso_shared` |
| `ERR_new`, `ERR_set_error` | local | imported | bridged |
| `OSSL_ERR_STATE_new/save` | local | imported | bridged |
| `RAND_bytes/status/seed/get0_primary` | local | neither | **duplicated** |
| `OPENSSL_init_crypto` | local | imported | bridged at `SSL_CTX_new`; **local at `OPENSSL_init_ssl`** |
| `OPENSSL_cleanup` | local | neither | **duplicated `stopped` flag** |
| `CRYPTO_set_mem_functions` | local | neither | app's call reaches libcrypto only |
| `CRYPTO_malloc/free/zalloc/realloc` | local | imported | **duplicated table** (error ring bridged; objects not) |
| `OPENSSL_ia32cap_P` | neither | neither | n/a (Rust CPU dispatch) |
| `OSSL_PROVIDER_load` | local | neither | **duplicated registry** |
| `EVP_MD_fetch` | local | imported | **duplicated registry** |

`src/runtime/dso_shared.rs:1-31` states the design: the distribution shell links
the crate archive `--whole-archive` into both DSOs, so each carries its own
globals; the bridge resolves libcrypto's exported owners at first use
(`dlsym(RTLD_DEFAULT, …)`, cached in `LazySymbol`). The four bridged families are
`err_state_ptr` (`err.rs:1143`), `crypto_malloc/realloc/free` (error-ring slots,
`err.rs:663/711/745/1476`), `openssl_init_crypto` (`ssl_lib.rs:3141`), and
`conf_ssl_*` (`ssl_mcnf.rs:30-32`). General object allocation instead uses the
**local** seam `runtime::mem::CRYPTO_malloc` (`mem.rs:275`, `616`, `633`), which
`x509/*.rs` and `ssl/*.rs` call directly; `SSL_CTX_new` uses it too.

## 2. Behavioural differential

Built by `tools/run_libssl_copy_probe.sh` inside the court, exactly as curl links
(`-lssl -lcrypto`, rpath to the prefix lib), once per prefix. Raw output:
`tools/libssl-copy-probe-output.txt`. Identity is confirmed by `ldd` in that
output; each run resolves to its own prefix's pair.

| test | candidate | authority | verdict |
|---|---|---|---|
| **error queue**, real raise (`SSL_CTX_use_certificate_file` on a malformed PEM) read via libcrypto `ERR_peek_error`/`ERR_get_error` | `0x4800064` (lib 9) then `0xa080009` (lib 20, "PEM lib") | identical two records, same order and strings | **indistinguishable** — queue is shared |
| **mixed queue** (libcrypto `BIO_new_file` raise + libssl `SSL_CTX_set_cipher_list` raise) | 2 records (both libcrypto) | 3 records (both libcrypto **+** `0xa0000b9` SSL) | **distinguished, but not a queue split** — see §4: the candidate path raises nothing (incidental gap) |
| **allocator hook reach** (`CRYPTO_set_mem_functions`, then `SSL_CTX_new`, `SSL_new`) | `ctx_new=48`, `ssl_new=0`, total 200, reallocs 0 | `ctx_new=332`, `ssl_new=16`, total 9,428, reallocs 208 | **distinguished** — libssl allocations bypass the hook |
| **cross-DSO free under the hook** (`X509` parsed by libssl, released via libcrypto `X509_free`) | `frees_during=36`, `foreign_during=36`, `foreign_total=36` | `frees_during=295`, `foreign_during=0`, `foreign_total=0` | **distinguished** — 36 blocks freed by a table that did not allocate them |
| **RAND / DRBG** (`RAND_status`, two `RAND_bytes`, status after) | status 1→1, both buffers differ | identical | **indistinguishable in the tested API** (structural duplication, see §5) |
| **init / teardown** (`OPENSSL_cleanup`, then `OPENSSL_init_ssl`, then `SSL_CTX_new`) | `init_ssl=1`; `SSL_CTX_new` = non-NULL; survived | `init_ssl=0`; `SSL_CTX_new` = NULL; survived | **distinguished** |
| **unload** (link libcrypto only, `dlopen`/`dlclose` libssl, format queued records) | peek `0x4800064`; `dlclose`=0; `mapped_after=1`; formatted both records; survived | same | **indistinguishable** in this configuration (neither DSO unloads; no UAF reached) |

Notes that keep the table honest:

- The candidate's `frees_during == foreign_during == 36` means every free in that
  window went through the hook and none of the 36 pointers had been allocated by
  it. The authority's 295 frees were all hook-allocated. With a hook that simply
  wraps `malloc`/`free` this is benign (the local seam's default is libc
  `malloc`, `mem.rs:211`); with jemalloc/mimalloc/a pool/`CRYPTO_dbg` it is an
  invalid free.
- Both DSOs stayed mapped after `dlclose`: the authority has `DF_1_NODELETE`, the
  candidate has none but glibc retained it (TLS/atexit bookkeeping). So the
  stale-file-pointer hazard for a *genuinely unloaded* libssl was **not
  reached**; it is a hypothetical, not a measurement.

## 3. Consumer consequence (curl 8.22.0)

Stock curl does **not** call `CRYPTO_set_mem_functions` and does not re-init after
`OPENSSL_cleanup`, so the two distinguished cases are **not on its path**:

- Failed chain verification surfaces through `ERR_*` normally, and the reason
  strings are byte-identical because both builds format from the same libcrypto
  tables (`UNLOAD: error_string_before` matches; the `RAISE` records match
  exactly). Curl's error text is therefore not changed by the embedded copy.
- The embedded copy **is** observable to any consumer that installs an allocator
  via the documented `CRYPTO_set_mem_functions`, and to any consumer that treats
  post-`OPENSSL_cleanup` re-initialisation as refused.

An authority-linked curl differential was **NOT RUN** (consistent with
`GAP-curl.md` item 12); building a second curl is out of this bounded unit.

## 4. Incidental findings (measured, out of scope — not the copy defect)

These are candidate source gaps independent of the link shape; recorded so they
are not lost, **not** folded into the verdict:

1. `SSL_CTX_set_cipher_list` returns 0 **without raising** on a list that matches
   no cipher (`src/ssl/ssl_lib.rs:11287-11289`, the `// SSL_R_NO_CIPHER_MATCH`
   marker). Measured: candidate `ERR_peek_error` = 0 / empty drain; authority
   `0xa0000b9` "no cipher match". `ssl_create_cipher_list` contains no
   `NO_CIPHER_MATCH` raise. Consumer-visible if curl is given `--ciphers`.
2. `SSL_CTX_use_certificate_file` returns 0 **without raising** when the file
   cannot be opened (`src/ssl/ssl_rsa.rs`, the `in_.is_null()` arm). Source
   review only; the authority raises `ERR_R_SYS_LIB`. **Not measured** against
   the authority here.
3. `raise_ssl`'s `__FILE__` string is `ssl/ssl_rsa.c`, so
   `ERR_print_errors_fp` prints a shorter path than the authority's
   `../../src/openssl-3.6.4/ssl/ssl_rsa.c` (visible in the unload output).
   Cosmetic error-text divergence.

## 5. What the verdict rests on, and what it does not

Established by measurement:

- The error queue, the error-ring allocator pair, `OPENSSL_init_crypto` (at
  `SSL_CTX_new`) and `ssl_conf` **are** shared with libcrypto; a libssl-raised
  error is read through libcrypto exactly as on the authority.
- The **general allocator table** and the **init `stopped` flag** are **not**
  shared, with the consequences in §2.
- The provider registry, the default `OSSL_LIB_CTX`, and the DRBG are
  **structurally** duplicated (local copies, no bridge). No public-API test in
  this unit distinguished them (`RAND_status`/`RAND_bytes` are
  indistinguishable); the duplicate DRBG is therefore **latent and
  unmeasured**, not proven harmless.

Not tested (state the gate, do not read as pass):

- whether the handshake's client random draws from libssl's DRBG independently of
  libcrypto's `RAND_bytes` (needs client-random capture across a handshake);
- `OSSL_PROVIDER_load`/`EVP_MD_fetch` divergence (the candidate install ships no
  loadable `ossl-modules/`, so a behavioural provider test is not available at
  this prefix);
- a non-libc allocator actually crashing on the cross-allocator free (the
  tracking hook records the foreign free without manufacturing UB);
- authority-linked curl differential; ASan/Miri/sanitizer runs; a genuine
  unload of libssl.

## 6. Smallest correct fix

**Root cause:** the distribution shell links the single crate archive
`--whole-archive` into both DSOs, so `libssl.so.3` contains the crypto
implementation instead of importing it. The bridge in `dso_shared` is a partial
re-join of that duplication.

**Correct fix:** build `libssl.so.3` to import the crypto implementation from
`libcrypto.so.3` as the authority does (do not whole-archive the crypto half into
libssl; link libssl's SSL-facing objects against the libcrypto DSO). This
restores one allocator table, one DRBG, one lib ctx / provider registry, one
`stopped` flag — and makes `dso_shared` unnecessary. Cost: a distribution-shell /
build-system change plus a crate split (SSL surface vs crypto archive), a
re-freeze of the pair, and a re-run of the L7/curl and safety evidence. It is
**not** a self-contained build-config edit; **not implemented here**.

**Narrower mitigation** (if the relink is infeasible): extend `dso_shared` to
route the whole allocator seam (`runtime::mem::CRYPTO_malloc/realloc/free/zalloc`)
and the `stopped`/init check through libcrypto, as the error ring is already
routed. Cost: a `src/` change in `runtime/mem.rs` and `ssl/ssl_init.rs`, a
per-allocation resolved-indirection, and bootstrap/recursion care (the seam's
fallback is the same function). Also **not** a build-config-only change; **not
implemented**.

No FAST gate was run because no `src/`, build, or configuration file was changed;
this unit added only evidence (a Markdown finding, two C probes, one shell
script, one captured output) and a `docs/CHECKPOINT.json` update.

## 7. Obligations

- **Discharged:** none newly. (The error-queue family's bridge is *confirmed*,
  which upgrades a design claim to a measured one, but it discharges no
  memory-safety obligation.)
- **Retained:** the `GAP-curl.md` `SAFE_COMPATIBLE` blocker (#8 executed-library
  identity, #9 closure, #10 FRC-6); FRC-5 0/99.
- **Newly introduced:** (i) the **allocator-table duplication** with a
  witness-level cross-allocator free (36 blocks); (ii) the **post-cleanup
  re-init divergence**; (iii) the **provider/DRBG duplication** (structural, no
  behavioural witness yet).
- **Hidden:** **0**. Every state family above is classified as bridged,
  duplicated-and-observed, or duplicated-and-untested (§5 names the untested).

## 8. Reproduction

```
# inside the court (OOM-capped, one command at a time)
docker/openssl-rs-court.sh exec sh \
  /work/evidence/safe-compatible/tools/run_libssl_copy_probe.sh both
```

Files: `tools/libssl_copy_probe.c` (in-process tests), `tools/unload_probe.c`
(dlopen/dlclose), `tools/run_libssl_copy_probe.sh` (build both prefixes + run),
`tools/libssl-copy-probe-output.txt` (captured result). The probe writes only
under `/court/libssl-copy-probe`; the certificate is a throwaway P-256
self-signed generated in that directory.
