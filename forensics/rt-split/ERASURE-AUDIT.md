# Erasure audit — `evp_leaf` / `x509_leaf` typed-accessor surface

Status: **audit complete, no memory-safety DEFECT found.** Read-only inspection
at `42231f6a5`; nothing was built or run (host `available` ~16 GiB, no test/build).

Scope: every field the leaf split rewrote from a concrete non-leaf type to
`*mut c_void` / `*const c_void`, plus the `pub(crate)` accessor that casts it
back. Fields that were *already* `void *` in the authority (`app_data`,
`cipher_data`, `algctx`, `keydata`, `op.*.algctx`, `param`'s siblings, etc.) and
were not erased by the split are excluded.

## 1. The contract the split claims

`src/evp_leaf.rs:1-17` and `src/x509_leaf.rs:1-18` state the model: each erased
field was already a pointer (`*mut OsslProvider`, `*const EvpCipher`, or
`Option<unsafe extern "C" fn ...>`), pointer-width and pointer-aligned, and
`Option<fn>` uses the null niche — so size, alignment and offsets are preserved.
Each field is then reached through **one** typed accessor in the owning module.
The per-struct `const _: () = { assert!(offset_of!(...)) }` blocks pin the layout.

## 2. Enumerated erased fields (50)

`E` = erased by the split; `OB` = class OBLIGATION. All others are `SOUND`.
Column "real type" is the type the accessor casts to; "writers" lists every
store to the field.

| # | file:line | struct.field | real type | accessor | writers | class |
|---|---|---|---|---|---|---|
| 1 | evp_leaf.rs:178 | `EvpCipher.prov` | `*mut OsslProvider` | `cipher.rs:256/262` | `set_provider` at `cipher.rs:937,2112` | SOUND |
| 2 | :184,186,194,196,206,208,210,212,214,216,218,220 | 12 `EvpCipher` fn slots (`einit`,`dinit`,`p_einit`,`p_dinit`,`get_params`,`get_ctx_params`,`set_ctx_params`,`gettable_params`,`gettable_ctx_params`,`settable_ctx_params`,`einit_skey`,`dinit_skey`) | `Option<*Fn>` | `cipher.rs:269-453` | typed `set_*` from `entry_function::<F>` (`cipher.rs:826-883`); `None`→null | SOUND |
| 3 | :240,290 | `EvpCipherCtx.cipher`,`fetched_cipher` | `*const/*mut EvpCipher` | `cipher_ctx.rs:250,263` (+set) | `cipher_ctx.rs:257,270` | SOUND |
| 4 | :389,395,411,413,415,417,419,421 | 8 `EvpMd` slots (`prov`,`dinit`,`get_params`,`set_ctx_params`,`get_ctx_params`,`gettable_params`,`settable_ctx_params`,`gettable_ctx_params`) | `*mut OsslProvider` / `Option<*Fn>` | `digest.rs:328-446` | typed setters, `digest.rs:763-836` | SOUND |
| 5 | :445 | `EvpMdCtx.pctx` | `*mut EvpPkeyCtx` | `digest.rs:1846/1853` | typed setter | SOUND |
| 6 | :486,488,490,508 | `EvpPkey.ameth`,`engine`,`pmeth_engine`,`keymgmt` | `*mut EvpPkeyAsn1Method`,`*mut Engine`,`*mut Engine`,`*mut EvpKeyMgmt` | `pkey.rs:263,276,288,301` | typed setters; null resets | SOUND |
| 7 | :552,556,560,564,568,584,587,597 | `EvpPkeyCtx.keymgmt`,`op_kex_exchange`,`op_sig_signature`,`op_ciph_cipher`,`op_encap_kem`,`pmeth`,`engine`,`rsa_pubexp` | `*mut EvpKeyMgmt`,`*mut EvpKeyExch`,`*mut EvpSignature`,`*mut EvpAsymCipher`,`*mut EvpKem`,`*const EvpPkeyMethod`,`*mut Engine`,`*mut BigNum` | `pkey_ctx.rs:373-466` | typed setters (one per field) | SOUND |
| 8 | :692 | `EvpKeyExch.prov` | `*mut OsslProvider` | `exchange.rs:236` | typed setter | SOUND |
| 9 | :821 | `EvpSignature.prov` | `*mut OsslProvider` | `signature.rs:202` | typed setter | SOUND |
| 10 | :1120 | `Dh.meth` | `*const DhMethod` | `dh/mod.rs:256` | typed setter | SOUND |
| 11 | :1110 | `Dh.method_mont_p` | `*mut MontCtx` | `dh/mod.rs:268` | typed setter **plus** raw address escape `method_mont_p_addr` (`dh/mod.rs:280`, used `dh/key.rs:192,713`) | **OB** |
| 12 | x509_leaf.rs:92 | `X509Name.entries` | `*mut OpenSslStack` | `x_name.rs:133/138` | typed setters | SOUND |
| 13 | x509_leaf.rs:181 | `X509Cinf.key` | `*mut X509Pubkey` | **none** — doc link `X509Cinf::key_ptr` (`:180`) is dangling | reads cast directly: `v3_skid.rs:240`, `x509_cmp.rs:666,682`, `x509_set.rs:392,619`, `x_pubkey.rs:1114`; writer `x509_set.rs:528` via `*mut *mut X509Pubkey` | **OB** |
| 14 | :237,239,241,243,245,253 | `X509.akid`,`policy_cache`,`crldp`,`altname`,`nc`,`aux` | `*mut AuthorityKeyid`,`*mut X509PolicyCache`,`*mut OpenSslStack`,`*mut OpenSslStack`,`*mut NameConstraints`,`*mut X509CertAux` | **none** — direct `.cast::<T>()` at use sites | typed only by site convention; init null (`x_x509.rs:315-323`), typed writers (`v3_purp.rs:1703-1709`, `pcy_cache.rs:309`, `x_x509a.rs:238`) | **OB** |
| 15 | :662 | `X509StoreCtx.param` | `*mut X509VerifyParam` | **none** — direct `.cast::<T>()` | `x509_lu.rs:1285`, `x509_vfy.rs:2447,5437`; ~20 consistent read sites | **OB** |
| 16 | :708 | `X509StoreCtx.current_crl` | `*mut X509Crl` | `x509_lu.rs:156/161` | typed setter | SOUND |

`X509.rfc3779_addr` (:247), `rfc3779_asid` (:249) and `libctx` (:261) are
`*mut c_void` but are **not** marked erased and are consistently cast to
`*mut OpenSslStack`; they are pre-existing raw fields, not this batch's cost.

## 3. Counts (the reviewer's number)

- **Erased fields: 50** (40 in `evp_leaf`, 10 in `x509_leaf`).
- **SOUND: 41. OBLIGATION: 9. DEFECT: 0.**

## 4. Could a writer store a different type?

No. Every field with a typed accessor has either one typed setter or direct
stores all of the same concrete type; the multiple "writers" are a typed setter
plus a `null` reset. Checked specifically for the dangerous case — a shared
setter receiving a *different* provider/engine/keymgmt/operation type:

- `prov` appears on `EvpCipher`, `EvpMd`, `EvpKeyExch`, `EvpSignature`, but each
  is a **distinct field with its own typed setter** taking `*mut OsslProvider`.
- `EvpPkeyCtx.op_*` are flattened union members spelled as **separate fields**,
  each with exactly one typed setter (`set_op_kex_exchange`, etc.). No writer
  stores, say, an `EvpKem` through `op_sig_signature`.
- `engine`/`pmeth_engine` casts are all `*mut Engine`. (`Engine` is itself a leaf
  type at `evp_leaf.rs:968`, so these erasures are unnecessary but harmless.)
- `key` is written only through `*mut *mut X509Pubkey` (`x509_set.rs:528`) and
  read only as `X509Pubkey`.

The 9 OBLIGATIONs are not "wrong type today"; they are fields whose type
discipline rests on convention rather than one audited accessor — several direct
`.cast::<T>()` sites must all agree, and `method_mont_p_addr` hands the slot's
address to a callback that may write it.

## 5. `Option<fn>` / `transmute` niche check

All callback slots are read with
`transmute::<*mut c_void, Option<F>>` (`cipher.rs:272,286,...`; `digest.rs:344,...`).
The crate **does** guarantee the stored value is null or a valid `F`:

1. Every non-null store is a typed `set_*` whose parameter is `Option<F>` for
   exactly the accessor's `F`; it stores `None` as `null` and `Some(f)` as the
   function pointer (`cipher.rs:278,292,...`; `digest.rs:350,...`).
2. The only producer of that `Option<F>` is `entry_function::<F>` in
   `src/context/dispatch.rs:182-203`, which returns `None` for a null entry/function
   and checks `size_of::<F>() == size_of::<*mut c_void>()` before
   `transmute_copy`.
3. No direct non-null write to any callback slot exists; the direct field writes
   (`(*x).prov =`, `(*x).engine =`) are `prov`/`engine`, not fn slots. Slots in a
   zero-initialised struct begin as `null` → `None`.

Residual obligation (dispatch boundary, not the erased field):
`entry_function`'s `# Safety` makes the `function_id`↔signature match the
caller's responsibility — "casting an entry to the wrong signature is the
caller's error" (`dispatch.rs:178-181`), the same limitation as the C macro. That
is a pre-existing contract at the dispatch-table read, not introduced by erasure.

## 6. Verdict

- **No DEFECT.** The reviewer's worry — a writer storing a different provider /
  engine / keymgmt type through the same setter, or a transmute seeing a non-null
  non-fn — does **not** occur in the landed code.
- **Cost of the technique as implemented:** 50 erased fields, 9 of which are
  OBLIGATION-class rather than self-contained:
  - `X509Cinf.key` has **no** accessor despite the leaf doc claiming one (the
    `[X509Cinf::key_ptr]` link at `x509_leaf.rs:180` is dangling) — 6 read sites
    and 1 raw-pointer write rely on convention;
  - `X509.akid/policy_cache/crldp/altname/nc/aux` and `X509StoreCtx.param` have
    many direct casts instead of one accessor;
  - `Dh::method_mont_p_addr` is a deliberate address escape.
- **Documentation defect (not memory-safety):** the dangling `key_ptr` link.
  Fixing it (add the accessor or correct the link) would move field 13 to SOUND.
- **Generalising the pattern** should first close those 9: give each erased field
  one accessor and delete the direct `.cast::<T>()` sites. Until then, the
  per-field proof is "all sites happen to agree", which is exactly the surface
  the reviewer warned about — real, but bounded to 9 fields and currently sound.
