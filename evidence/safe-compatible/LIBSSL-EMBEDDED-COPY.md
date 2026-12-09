# libssl's embedded crypto copy — two independent states?

**Verdict: (a) defect, consumer-visible through the public C API and latent for
stock curl.** The candidate `libssl.so.3` carries a second, private copy of the
crypto implementation. The project's `runtime::dso_shared` layer re-joins state
families to `libcrypto`'s exported owners rather than un-whole-archiving the
crate. When this document was first written it bridged **four** families (error
queue, the error-ring allocator pair, `OPENSSL_init_crypto`, `ssl_conf`) and did
**not** bridge the general allocator table, the init `stopped` flag, the DRBG, or
the library context / provider registry. The first two were fixed at the root in
commit `df7c6387e`; **this unit** adds the last two through the same mechanism.

All six families are now shared. The measured divergences, and the two this unit
closed, are:

- commit `df7c6387e`: a `CRYPTO_set_mem_functions` hook is now applied to
  libssl's own allocations and a block allocated in libssl is freed through the
  same table (foreign frees 36/36 → 0/0), and after `OPENSSL_cleanup` the
  candidate's `OPENSSL_init_ssl` returns 0 and `SSL_CTX_new` fails as the
  authority does (`init_ssl` 1 → 0);
- **this unit**: libssl's handshake now draws from the *same* primary DRBG that
  `RAND_get0_primary(NULL)` through libcrypto names (`RAND_seed`/`RAND_add` through
  libcrypto seed the primary the TLS path descends from), and a provider or
  fallback configuration applied through libcrypto now reaches libssl's fetch path
  (`ssl_ctx_after_legacy_only` non-NULL → NULL, matching the authority).

What is **not** fixed, and is stated plainly rather than implied: `libssl.so.3`
still contains the crypto **code** (`RAND_*`, `EVP_*`, the providers). This unit
shares *state*; it does not split the archive. Two state pieces remain per-DSO
because they are separate mechanisms from the default context: the public/private
**secondary** DRBGs (stored in each DSO's own per-context thread-local registry,
so the secondaries are children of the one shared primary but are not the same
object in both DSOs) and the `RAND_METHOD` table (`RAND_set_rand_method`). Neither
is measured here; both are named in §5 and §7.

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
| `OSSL_PROVIDER_load` | local | neither | **duplicated registry** (see §2a) |
| `EVP_MD_fetch` | local | imported | **duplicated registry** (see §2a) |

This table classifies the **frozen** artifact `adc238f3`. In the pair built by
this unit the symbols are still `local` definitions in `libssl` (the archive is
still whole-archived), but the DRBG primary and provider store they reach are now
libcrypto's through the default-context bridge; §2a measures the change and §5
lists what is still duplicated.

`src/runtime/dso_shared.rs` states the design: the distribution shell links
the crate archive `--whole-archive` into both DSOs, so each carries its own
globals; the bridge resolves libcrypto's exported owners at first use
(`dlsym(RTLD_DEFAULT, …)`, cached in `LazySymbol`). The bridged families are
`err_state_ptr`, `crypto_malloc/realloc/free` (the error ring and the general
`runtime::mem` funnels), `openssl_init_crypto`, `conf_ssl_*`, and — from this unit
— the default `OSSL_LIB_CTX` identity and slot registry (`shared_default_lib_ctx`,
`shared_lib_ctx_get_data`, `shared_lib_ctx_{get,set}_conf_diagnostics`). The
allocator and `stopped` rows above were closed by commit `df7c6387e`; the DRBG and
provider rows by this unit's `src/context/mod.rs` change, which routes the default
context's slot reads through libcrypto's exported `OSSL_LIB_CTX_get_data`. A
single forwarding point therefore governs RAND (slot 5) and the provider registry
(slot 1), rather than a check copied into each entry point. The embedded crypto
**code** is still whole-archived into `libssl.so.3`; sharing state does not split
the archive.

## 2. Behavioural differential

Built by `tools/run_libssl_copy_probe.sh` inside the court, exactly as curl links
(`-lssl -lcrypto`, rpath to the prefix lib), once per prefix. Raw output:
`tools/libssl-copy-probe-output.txt`. Identity is confirmed by `ldd` in that
output; each run resolves to its own prefix's pair.

| test | candidate (frozen `adc238f3`) | authority | verdict |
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

### 2a. RAND / DRBG and provider registry — this unit's pair vs authority

The frozen pair predates both the allocator/`stopped` fix and this unit. To
separate "this unit changed it" from "an earlier fix did", the probe was run on
three candidate pairs plus the authority. New pair (this unit):
`install-64e8a439-99d2b637` — libcrypto `64e8a439` (sha256 `64e8a439f4f87999…`,
build-id `691d1c60…`), libssl `99d2b637` (sha256 `99d2b637ed3fb776…`, build-id
`27c15933…`), built from HEAD `df7c6387e` plus the `src/context/mod.rs` and
`src/runtime/dso_shared.rs` edits, phase-2 courts `all_pass=True`. Prior pair:
`install-3ddeb977cdf80d62-64f3447a0a303a41` (the `df7c6387e` build: allocator and
`stopped` shared, RAND and provider not). Frozen pair: `install-2ec587d7-adc238f3`.
Raw output: `tools/libssl-copy-probe-output.txt`.

| test | frozen `adc238f3` | prior `64f3447a` | new `99d2b637` | authority | verdict |
|---|---|---|---|---|---|
| **RAND primary shared** — `reseed_requests=1` on `RAND_get0_primary(NULL)`, then read its `reseed_counter` before/after a ClientHello (fresh process) | delta 0 | delta 0 | **delta 4** | delta 6 | **distinguished**: before the fix libssl's handshake does not advance libcrypto's primary; after it, it does. Both fixed values are `> 0`; the exact count differs with the TLS1.3 draws and is not the claim. |
| **RAND positive control** — same counter around libcrypto `RAND_bytes` | delta 2 | delta 2 | delta 2 | delta 2 | instrument fires in every build (this row is not a family claim) |
| **RAND add/seed status** (`RAND_status`, two `RAND_bytes`, status after) | 1→1, buffers differ | same | same | same | **indistinguishable in this API** — not evidence; the primary-state witness above is what distinguishes |
| **provider registry** — load **only** `legacy` through libcrypto (a named load disables fallback), then `SSL_CTX_new` | NOT_RUN (no module) | `SSL_CTX_new` **non-NULL** | `SSL_CTX_new` **NULL** | `SSL_CTX_new` **NULL** | **distinguished**: the caller's provider configuration now reaches libssl's fetch path. The prior pair built a context because its private store auto-loaded `default`. |
| **provider positive control** — load `default`+`legacy`, then libcrypto `EVP_MD_fetch("MD4")`, `EVP_CIPHER_fetch("DES-EDE3-CBC"/"RC4")` | NOT_RUN (no module) | all present | all present | all present | the module loaded and libcrypto sees its algorithms in every prefix that ships it |
| **legacy TLS cipher** — `SSL_CTX_set_cipher_list("DES-CBC3-SHA"/"RC4-SHA")` after loading `legacy` | NOT_RUN | 0 / 0 | 0 / 0 | 0 / 0 | **indistinguishable, and not evidence**: the authority is built with `no-weak-ssl-ciphers`, so no legacy-only cipher is reachable through a TLS cipher list on either side. Reported so the 0s are not mistaken for a registry miss. |

The RAND witness is deterministic (it reads a counter, not random bytes): walking
one ClientHello instantiates libssl's per-thread public child from the primary it
resolved, and a child instantiated from a DRBG makes that DRBG generate seed
material. If libssl used a private `RAND_GLOBAL`, the libcrypto primary's counter
cannot move, which is exactly the delta 0 the two pre-fix pairs show.

## 3. Consumer consequence (curl 8.22.0)

Stock curl does **not** call `CRYPTO_set_mem_functions`, does not re-init after
`OPENSSL_cleanup`, and does not set a custom `RAND` method or a thread-default
libctx, so the divergences this document measured are **not on its path**:

- Failed chain verification surfaces through `ERR_*` normally, and the reason
  strings are byte-identical because both builds format from the same libcrypto
  tables (`UNLOAD: error_string_before` matches; the `RAISE` records match
  exactly). Curl's error text is therefore not changed by the embedded copy.
- The allocator-hook and post-`OPENSSL_cleanup` divergences that were observable
to a consumer installing `CRYPTO_set_mem_functions` or re-initialising after
`OPENSSL_cleanup` **are fixed** (commit `df7c6387e`): the hook now sees libssl's
allocations and the re-init is refused as on the authority. The DRBG-primary and
provider-registry divergences are fixed for the state they cover (this unit).
- What remains is the embedded crypto **code** in `libssl.so.3` and the per-DSO
pieces in §5 (secondary DRBG thread-locals, `RAND_METHOD`, libctx thread default).
None of those is exercised by stock curl.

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
- The **general allocator table** and the **init `stopped` flag** **are** shared
  since commit `df7c6387e`: foreign frees 0/0, libssl allocations reach the hook,
  and post-`OPENSSL_cleanup` init refuses as the authority does (§2).
- The **default `OSSL_LIB_CTX`**, and with it the **primary DRBG** (slot 5) and the
  **provider store** (slot 1), **are** shared since this unit (§2a). The RAND
  witness is a counter, not random bytes: a ClientHello makes libssl instantiate
  its public child from whatever primary it resolved, and a child instantiated from
  a DRBG makes that DRBG generate. The libcrypto primary's counter moves after a
  libssl handshake (delta 4; authority 6) and does not move before the fix
  (delta 0). The provider witness is the fallback configuration: a `legacy`-only
  load through libcrypto leaves libssl with no default provider and `SSL_CTX_new`
  fails, matching the authority; the pre-fix pair built a context from its private
  store.

Still duplicated (functional, named rather than hidden):

- the embedded crypto **code** in `libssl.so.3`; this unit shares state, it does
  not split the archive;
- the public/private **secondary** DRBGs. Each DSO stores them under its own
  per-context thread-local master key, so they are instantiated from the one shared
  primary but are not the same object in both DSOs: a `RAND_bytes` through
  libcrypto and a libssl handshake draw from different child streams. The entropy
  *state* (primary and seed) is shared; the per-thread secondary streams are not.
  Bridging them would mean bridging the whole `threads_common` per-context
  thread-local family, which is a different mechanism and outside this unit;
- the `RAND_METHOD` table (`RAND_set_rand_method`): a per-DSO static, so a method
  installed through libcrypto does not reach libssl's `RAND_bytes`;
- the libctx **thread-default** registry (`OSSL_LIB_CTX_set0_default`): a per-DSO
  thread-local key, so a thread default set through libcrypto is not observed by
  libssl. The common NULL / global-default case is shared;
- a **foreign heap libctx** created by libcrypto and passed to libssl is still
  rejected by libssl's liveness registry. Only the shared global default is
  forwarded; explicit non-default libctx sharing is not attempted here.

Not tested (state the gate, do not read as pass):

- provider visibility through a **legacy-only TLS algorithm**: the authority is
  built with `no-weak-ssl-ciphers`, so no such cipher is reachable through a TLS
  cipher list on either side; the libcrypto-side fetch controls prove the module
  loaded, but this path is not evidence about the registry (§2a);
- a non-libc allocator actually crashing on the cross-allocator free, ASan/Miri/
  sanitizer runs, a genuine unload of libssl, and an authority-linked curl
  differential (`GAP-curl.md` item 12).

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

**Narrower mitigation** (if the relink is infeasible) — now **implemented in two
steps**: commit `df7c6387e` routed the whole allocator seam
(`runtime::mem::CRYPTO_malloc/realloc/free/zalloc`) and the `stopped`/init check
through libcrypto; this unit adds the default `OSSL_LIB_CTX` identity and slot
registry (`src/context/mod.rs`) and the four `dso_shared` bridges, so the DRBG
primary and provider store are libcrypto's. Cost paid: a per-call resolved
indirection and bootstrap/recursion care in `context_init`, and a documented
layout-identity contract for the one foreign field read that cannot be routed
(the context's `lock`, in `ctx_lock`). The residual duplication is the
secondary-DRBG thread-local family, the `RAND_METHOD` table, the libctx
thread-default registry, and the embedded code itself (§5). The **correct fix**
above (import the crypto implementation, un-whole-archive libssl) is still **not
implemented**.

## 7. Obligations

- **Relocated (this unit):** the cross-DSO default-context state access. The four
  new `dso_shared` bridges (`shared_default_lib_ctx`, `shared_lib_ctx_get_data`,
  `shared_lib_ctx_{get,set}_conf_diagnostics`) are each an identity-checked
  `foreign_symbol` route with a `# Safety` contract; the one unsafe operation that
  cannot be routed — reading the shared context's `lock` — is confined to
  `ctx_lock` with a layout-identity contract. The mechanism is *relocated* into
  these named boundaries, not eliminated; no exported signature, SONAME or
  `#[repr(C)]` layout changed.
- **Discharged (state-sharing, not memory safety):** the DRBG-primary and
  provider-store duplication now has a measured, deterministic witness in each
  direction (§2a), where before it was structural and unmeasured.
- **Retained:** the `GAP-curl.md` `SAFE_COMPATIBLE` blocker (#8 executed-library
  identity, #9 closure, #10 FRC-6); FRC-5 0/99; and the §5 residuals — the
  secondary-DRBG thread-local family, the `RAND_METHOD` table, the libctx
  thread-default registry, and the foreign heap libctx path.
- **Newly introduced:** no hidden obligation. Every new unsafe operation (the
  four bridges, `ctx_lock`) has an explicit precondition contract; the residual
  divergences above are functional and enumerated.
- **Hidden:** **0**.

## 8. Reproduction

```
# inside the court (OOM-capped, one command at a time)
docker/openssl-rs-court.sh exec sh \
  /work/evidence/safe-compatible/tools/run_libssl_copy_probe.sh both

# this unit's pair (untracked, artifacts/install-64e8a439-99d2b637):
docker/openssl-rs-court.sh exec sh -c 'cd /work && \
  CAND=/work/artifacts/install-64e8a439-99d2b637 \
  sh evidence/safe-compatible/tools/run_libssl_copy_probe.sh both'
```

Files: `tools/libssl_copy_probe.c` (in-process tests plus the `randshare`,
`providershare` and `providerfallback` modes), `tools/unload_probe.c`
(dlopen/dlclose), `tools/run_libssl_copy_probe.sh` (build the prefixes and run),
`tools/libssl-copy-probe-output.txt` (captured result for the frozen, prior and
new pairs). The probe writes only under `/court/libssl-copy-probe`; the
certificate is a throwaway P-256 self-signed generated there.

## 9. Reviewer checks on the frozen identity (`adc238f3`)

A reviewer asked three checks on the **frozen** `libssl.so.3` (`adc238f3`),
because in a dynamic link `libcrypto.so.3` appears twice if a whole archive is
relinked into both DSOs, so every process global would be duplicated — the
predicted symptom being an SSL failure whose `ERR_get_error()` returns nothing.
These checks were re-run on the frozen artifact itself (not the later pair); the
identity was re-confirmed by the probe capture:

| object | sha256 (16) |
|---|---|
| candidate `libssl.so.3` | `adc238f399dae2c1` |
| candidate `libcrypto.so.3` | `2ec587d7bfe34413` |
| authority `libssl.so.3` | `c25b910e51116973` |
| authority `libcrypto.so.3` | `611e511db4273c4b` |

### Check 1 — `readelf -d libssl.so.3`

Command (per prefix, rpath to `<prefix>/lib`):

```
readelf -d libssl.so.3 | grep -E 'NEEDED|SONAME|FLAGS'
readelf -V  libssl.so.3 | sed -n '/Version needs/,$p'      # versioned refs
nm -D libssl.so.3 | grep -c ' U EVP_'                       # imports
nm -D libssl.so.3 | grep -c ' U ERR_'
```

| | candidate | authority |
|---|---|---|
| `NEEDED libcrypto.so.3` | **present** | present |
| `.gnu.version_r` `File:` entries | `ld-linux-x86-64.so.2`, `libgcc_s.so.1`, `libc.so.6` — **no `libcrypto.so.3`** | `libc.so.6` **and** `libcrypto.so.3` (Cnt 6: `OPENSSL_3.0.0/3.0.3/3.2.0/3.3.0/3.4.0/3.6.0`) |
| undefined `EVP_` imports (`U EVP_`) | **0** | **142** |
| undefined `ERR_` imports (`U ERR_`) | **0** | **11** |
| extra `NEEDED` | `libgcc_s.so.1`, `ld-linux-x86-64.so.2` (Rust std) | — |

**Verdict: passes the letter, fails the intent.** `NEEDED libcrypto.so.3` is
present, but it is *vestigial*: the candidate binds no crypto symbol to it (zero
versioned references, zero undefined `EVP_`/`ERR_`). The authority genuinely
imports 142 `EVP_` and 11 `ERR_` symbols from libcrypto; the candidate defines
them itself. A `readelf -d` that only greps for `NEEDED` reads a duplicate-globals
defect as a pass.

### Check 2 — `nm -D --defined-only libssl.so.3 | grep -c ' T EVP_'`

```
nm -D --defined-only libssl.so.3 | grep -c ' T EVP_'   # the asked check
nm -D --defined-only libssl.so.3 | grep -c ' t EVP_'   # local, as asked
nm --defined-only    libssl.so.3 | grep -c ' [tT] EVP_' # full symtab (context)
```

| | candidate | authority |
|---|---|---|
| ` T EVP_` (`-D`, defined) | **0** | **0** |
| ` t EVP_` (`-D`, defined) | **0** | **0** |
| ` [tT] EVP_` (full `.symtab`) | **920**, all `t` (local) | **0** (stripped; no `.symtab`) |
| ` U EVP_` in dynsym | **0** | **142** |

**Verdict: passes for the wrong reason — the symbols are present, localised by
the version script, not absent.** The candidate's `.symtab` defines 920
`EVP_` symbols with local (`t`) binding, including `ERR_get_state`, `ERR_new`,
`RAND_bytes`, `CRYPTO_malloc`, `OPENSSL_cleanup`, `EVP_MD_fetch`,
`ossl_base_provider_init` and `ossl_legacy_provider_init`. They do not appear in
`.dynsym` because the export map localises them, so `nm -D` cannot see them.

The `t` sub-check as written is **definitionally vacuous**: `nm -D` reads
`.dynsym`, which by construction contains no local (`t`) symbols, so a zero is
produced whether or not the code is embedded. The authority's `0` is also
confounded by stripping (it has no `.symtab`). The discriminator that is not
vacuous is the pair **(0 undefined `EVP_` and 920 local `EVP_` in the candidate)
vs (142 undefined `EVP_` and no embedded `EVP_` in the authority)**, plus the
size (`12,134,216` vs `1,267,144` bytes, 9.6×).

### Check 3 — force an SSL failure, read it back through libcrypto

Probe `tools/libssl_errq_probe.c`, linked exactly as curl links
(`-lssl -lcrypto`, rpath to the prefix lib). Raw output (both prefixes), captured
in `tools/libssl-errq-probe-output.txt`:

```
cd /work && LD_LIBRARY_PATH=$P/lib ./probe $OUT/does-not-exist-cert.pem $OUT/junk.pem
```

| case | candidate `adc238f3` | authority | verdict |
|---|---|---|---|
| **MISSING_CTX** `SSL_CTX_use_certificate_file(missing)`, reviewer's example | 3 records: `0x80000002` (lib 2), `0x10080002` (lib 32 "system lib"), `0xa080002` (lib 20 "system lib") | **identical** 3 records | **indistinguishable** — symptom does not occur |
| **MISSING_SSL** `SSL_use_certificate_file(missing)` | identical 3 records | identical 3 records | **indistinguishable** |
| **REVERSE** libcrypto `BIO_new_file` raise, then two SSL calls, then read | `0x80000002` + `0x10000080` ("no such file") | **identical** | **indistinguishable** — SSL calls neither clear nor divert the queue |
| **HANDSHAKE_ALERT** fatal TLS alert processed *inside* the handshake | `0xa000410` lib 20 "ssl/tls alert handshake failure" | **identical** `0xa000410` | **indistinguishable** — handshake-internal raise is visible |
| **HANDSHAKE_PAIR** client TLS1.3 / server TLS1.2 over a BIO pair | `0xa000410` lib 20 (handshake failure) | `0xa00042e` lib 20 (protocol version) | both raise, both readable; **reason differs** (see below) |
| **RAISE_POS** malformed PEM (positive control) | `0x4800064` (lib 9) + `0xa080009` (lib 20) | **identical** | **indistinguishable** |

Every **terminal** failure tested — including the reviewer's exact missing-path
example and a raise that occurs inside the handshake — produces a `lib=20`
(libssl-origin) record that the application's `ERR_get_error()` (libcrypto) reads
back. The predicted "SSL failure then empty queue" does **not** occur.

**Two observations that are not the queue split, recorded rather than folded
in:**

1. **HANDSHAKE_EARLY_CERT** — a `Certificate` handshake message sent as the first
   server message: candidate returns `SSL_connect=-1`, `SSL_ERROR_WANT_READ`
   with an **empty** queue; authority returns `SSL_ERROR_SSL` and raises
   `0xa0000f4` "unexpected message". Nothing was raised by the candidate (the
   record is consumed, `BIO_CTRL_PENDING=0`, and the return is a *retry*, not a
   terminal failure), so the empty queue is faithful — this is a
   handshake-error-classification divergence, **not** a queue-visibility
   failure. It is not adjudicated here and needs targeted follow-up.
2. **HANDSHAKE_PAIR** — the protocol-mismatch handshake raises on both sides,
   but the candidate reports `handshake failure` where the authority reports
   `protocol version`. Both are fatal `lib=20` records; the reason/alert choice
   differs.

This section supersedes the source-review note in §4 item 2 ("returns 0 without
raising when the file cannot be opened"): **measured**, the frozen candidate
raises three records on a missing path, identical to the authority.

### Per-family state of the frozen identity

The frozen pair predates both `df7c6387e` (allocator/`stopped`) and the
default-libctx unit (§2a), so "all six shared" does **not** describe `adc238f3`:

| family | frozen `adc238f3` | witness |
|---|---|---|
| error queue | **shared (one)** | §9 check 3: `0xa080002`/`0xa000410`/`0xa080009` read via libcrypto |
| RNG / DRBG primary | **duplicated (two)** | `RANDSHARE[ssl]` delta **0** vs authority **6** (control delta 2 both) |
| provider registry | **untested behaviourally** (no `ossl-modules` in the frozen prefix), **structurally duplicated** | `providershare`/`providerfallback` `NOT_RUN`; `OSSL_PROVIDER_load`/`EVP_MD_fetch` are local `t` |
| ex_data indexes | **untested** (no probe) | — |
| init / `stopped` | **duplicated (two)** | `CLEANUP: init_ssl_after_cleanup=1` vs authority **0**; `SSL_CTX_new` after cleanup non-NULL vs NULL |
| locks | **untested** (no probe) | — |
| allocator table (extra) | **duplicated (two)** | `X509 foreign_total=36` vs authority **0**; `ALLOC ctx_new=48, ssl_new=0` vs `332,16` |

### Decision

- **The reviewer's predicted defect is refuted for this identity.** The error
  queue is one shared object; libssl-origin raises (`0xa080002`, `0xa000410`,
  `0xa080009`) are read back through libcrypto's `ERR_get_error()` in the
  context-loading direction, the reverse direction, and inside the handshake.
  The mechanism is `src/runtime/dso_shared.rs`'s bridged ERR state
  (`err_state_ptr` resolves libcrypto's exported `ERR_get_state`).
- **It is not "evidence-identity only" either.** The frozen artifact still has
  real consumer-visible divergences in the allocator table, init/`stopped`, the
  DRBG primary (and, structurally, the provider registry; ex_data and locks are
  untested) — see the table above. Those belong to the earlier families, not to
  the error queue, and the "all six shared" statement in §2a is about the *new*
  pair `99d2b637`, not `adc238f3`. Reporting the new pair's family results as if
  they held for the frozen identity would be exactly the §22 identity error.
- **No STOP on the predicted symptom.** The one divergence that could be a
  compatibility defect is HANDSHAKE_EARLY_CERT (candidate does not raise on an
  early `Certificate`), which is a protocol-error-classification issue, not a
  queue split, and is queued for targeted follow-up.

### Residual (what still differs from a dynamically-linked libssl)

Even with every bridge, the frozen identity differs in: the embedded crypto
**code** (920 local `EVP_` definitions, both provider initialisers, 9.6× size);
a vestigial `DT_NEEDED libcrypto.so.3` with zero versioned references; the
allocator table, init/`stopped` and DRBG primary (two objects each); the
provider registry, ex_data indexes and locks (structurally two; behaviourally
untested here); and, per §5, the secondary-DRBG thread-locals, `RAND_METHOD`,
and the libctx thread-default.

**Measurement consequence:** if the archive is never split, each of those
families must remain individually re-measured against the *exact* frozen
identity; no result from `99d2b637` (or from a rebuilt pair) can be inherited by
`adc238f3`, and no `SAFE_COMPATIBLE` claim bound to `adc238f3` may cite the
newer pair's family evidence. Splitting the archive (`libssl` importing crypto
from `libcrypto`) is the only change that removes the family-by-family
re-measurement burden.
