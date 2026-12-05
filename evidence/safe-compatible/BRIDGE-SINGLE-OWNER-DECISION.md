# Decision memo — can `libssl.so.3` import crypto from `libcrypto.so.3` without a second crate?

Status: architecture investigation (part 2 of the bridge-skew unit). **Not a
conversion receipt.** Every number below was measured in `openssl-rs-court`
(cap 4 GiB) from the archive built at source HEAD `10eb7e092` plus the part-1
provenance/skew changes; the archive sha256 was
`48540071539e42a59b4341c7108fc1e75381b811c77b873608be83bb0c9634c0`
(45,372,532 bytes). Raw transcript: `court/arch-bridge/summary.txt` (ignored
scratch; reproducible with `court/arch-bridge/linkexp.sh` and
`linksummary.sh`).

## 1. What `docs/CUSTODIAN_CONTRACT.md` §2 actually forbids

Verbatim, the whole of §2's constraint:

> The project is **one Cargo package with one first-party Rust implementation
> crate**. There are no implementation workspaces and no component crates.
> Internal modules may be arbitrarily numerous; that is expected.

and, immediately after:

> The single implementation crate **must still emit the multiple runtime
> artifacts that the distribution contract requires**:
>
> ```
> libcrypto.so.3     libssl.so.3     static archives
> ...
> ```
>
> `libcrypto` and `libssl` are never collapsed into one shared library with
> aliases.

**It forbids a second *crate*** (no workspace, no `openssl-core` /
`openssl-ssl` / component crate). **It does not forbid a second *artifact*** —
it *mandates* `libcrypto.so.3` and `libssl.so.3` as separate DSOs. The earlier
unit's premise (a), "a second crate target is forbidden", is therefore a
misstatement of the rule: a second crate is forbidden; a second DSO built from
the same crate is required. Compiling one crate under two `cfg` configurations
to emit two archives/DSOs is not a second crate.

The real blocker is (b), and it is empirical, not legal.

## 2. The link-line experiment (measured)

Setup: link `libssl.so.3` from the release archive with **no**
`--whole-archive`, `-Wl,--no-as-needed -lcrypto`, and
`-Wl,--undefined=<sym>` for all **608** SSL exports the authority's
`libssl.so.3` defines. Import target: the frozen candidate
`artifacts/phase2/libcrypto.so.3` (`836b3675…`, same layout). The authority's
`libcrypto.so.3` exports 5,906 names; the archive defines 5,898 of them.

| measure | link-line-only (import) | whole-archive (current shape) | frozen `libssl.so.3` | authority `libssl.so.3` |
|---|---:|---:|---:|---:|
| `DT_NEEDED` `libcrypto.so.3` | **yes** | yes | yes | yes |
| crypto names **imported** (undefined) | **0** | 0 | 0 | **561** |
| crypto **definitions in `.symtab`** | **5,898** | 5,901 | 5,901 | **5** |
| of those, local / hidden | 5,893 | — | — | — |
| crypto names in `.dynsym` | 0 (the 5 counted are version nodes) | 0 | 0 | 0 |
| size (bytes) | 15,953,432 | 16,911,696 | 17,078,536 | 1,267,144 |

**Result: the link-line route does not split anything.** Forcing the 608 SSL
exports pulls archive members that transitively define 5,898 crypto symbols —
every implemented crypto export. The DSO is only ~1.0 MB smaller than the
whole-archive build and 12.6× the authority's `libssl`. `-lcrypto` contributes a
`DT_NEEDED` but **zero** imported crypto symbols.

Where it comes from: the release archive has 60 members with definitions; the
5,898 dragged-in crypto definitions come from **18** of them — the 16 codegen
CGUs `cgu.00`–`cgu.15` plus two others. Per-CGU crypto-definition counts are
`cgu.06` 616, `cgu.02` 608, `cgu.04` 577, `cgu.10` 546, `cgu.07` 480, `cgu.05`
379, `cgu.15` 372, `cgu.13` 357, `cgu.03` 354, `cgu.09` 353, `cgu.12` 319,
`cgu.00` 248, `cgu.11` 190, `cgu.01` 189, `cgu.14` 149, … Each CGU mixes SSL and
crypto, exactly the failure the earlier unit predicted — now with evidence. The
archive is one strongly-connected component; "no whole-archive" is whole-archive
in disguise.

## 3. Smallest compile-time partition that would work

**Route:** two builds of the *same* crate under different `cfg`/features:
crypto-artifact compiles the crypto tree; ssl-artifact compiles only the SSL
tree and declares the crypto surface `extern`. Two archives (or one archive
plus stubs) feed the existing shell/version-script machinery. This is legal
under §2 as read in §1.

**Measured size of the extern surface** (from `src/`, this candidate):

- SSL tree: **44** `.rs` files under `src/ssl/`; crate total 900 files / 62
  top-level modules.
- **339** `use crate::…` lines in those files name a non-SSL module, and there
  are **~707** fully-qualified `crate::module::item` references.
- **21** non-SSL module roots are referenced and would need an extern
  declaration surface: `runtime` (131 use-lines), `x509` (36), `evp` (27),
  `ffi` (19), `asn1` (9), `pem` (5), `packet` (5), `engine` (4), `context` (3),
  `srp`, `rsa`, `rand`, `mac`, `bn` (2 each), `dh`, `ct`, `crypto_async`,
  `digest`, `ec`, `params`, `store` (1 each via path refs).
- Beyond call sites, SSL code holds and manipulates crypto **types** by value
  (`EVP_PKEY`, `X509`, `ASN1_*`, …) and reads their fields; those types would
  have to become opaque handles with an accessor for every field/method used.
  That is the bulk of the work and it is not countable as "function shims".

**Symbol/ABI problem:** cross-boundary callees are Rust-mangled today. Making
them importable means `#[no_mangle] extern "C"` entry points (one per item, or
one dispatch table), which adds names to `libcrypto.so.3`'s dynamic symbol
table. A private version node — or a single dispatch symbol carrying a vtable —
keeps the *authority-named* public set unchanged, but still adds `.dynsym`
entries, and the ABI-SYMBOL court compares the exported set exactly. That court
(and the "no symbol is added to either ABI" statement in the bridge doc) would
have to be amended by a recorded decision.

**Cost / risk:** two crate compiles instead of one (the whole-crate release
build is ~22 s warm in the court; the crypto build is the bulk, so expect
roughly 1.5–2× compile plus two links and a reworked distribution step), and a
large, high-risk rewrite: every cross-partition call becomes an FFI edge with
its own unsafe contract, re-expressing the exact type coupling the monolithic
crate exists to avoid. Regression surface is the whole `src/ssl/` tree (44
files) and the 21 callee modules.

## 4. Recommendation

Do **not** pursue the link-line route: it is measured to be whole-archive in
disguise (0 imports, 5,898 crypto definitions dragged in). For *soundness*, the
runtime bridge is sufficient and now has what it was missing — per-symbol
provenance against the sibling `libcrypto.so.3`, a runtime layout witness
(`OSSL_LIB_CTX_get_data(ctx, 21)` vs `COMP_METHODS_OFFSET`), fail-closed
poisoning, and a compile-time `offset_of!(lock) == 0` assertion. For *true
single-owner elimination* (no crypto copy in `libssl` at all), the only viable
route is the compile-time partition in §3, which is a separate, explicitly
gated project: one crate, two `cfg` builds, an internal dispatch surface in a
private symbol namespace, and an amended ABI court. It is not justified by the
measured risk today; it should be taken only if the campaign requires the
duplication to be eliminated rather than shared.

**If it is taken, re-measure afterwards:** the exact `libssl` crypto-import
count (target ≈ the authority's 561 plus our implemented subset, and 0 local
crypto definitions), the public `libcrypto.so.3` symbol set against the
authority (no new names outside the private node), `DT_NEEDED`, both DSO sizes,
the full L4 build/link and L7 downstream courts, build reproducibility, and the
bridge provenance in three shapes (real sibling → trusted; `LD_PRELOAD`
interposer → poisoned/local; same-SONAME replacement → still trusted, the
recorded residual).
