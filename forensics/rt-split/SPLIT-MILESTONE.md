# Split milestone — 2026-12-06 — libssl links and loads with no crypto implementation

Source `c9eac5264` (the commit that put the two build changes described below
into the tree). This corrects an earlier header that named `795f7586f`: that
commit predates `c9eac5264`, which adds the 71 module gates to `src/lib.rs` and
the adapter gates to `build.rs`, so the cited digest `3dbc6e45…` cannot be
bound to `795f7586f`. The gates were originally applied in a throwaway copy of
`795f7586f`; committing them at `c9eac5264` is what makes the artifact
reproduce from the branch. Later commits are measurement points only — their
build inputs (`src/`, `build.rs`, `Cargo.toml`, `Cargo.lock`) are unchanged
from `c9eac5264` through `HEAD`.

## Result

**CLEAN SPLIT LINKED.**

| measurement | split libssl | default (monolithic) libssl |
|---|---|---|
| size | **6,999,760 B** | 17,065,872 B |
| `DT_NEEDED` | **`libcrypto.so.3`**, libgcc_s, libc, ld-linux | (same pair) |
| undefined symbols | 519; 334 resolve against libcrypto; 185 libc/system; **0 unresolved** | n/a |
| previously-duplicated symbols still defined | **0 of 11** (`BIO_{printf,snprintf,vprintf,vsnprintf}`, `ERR_{add_error_data,add_error_vdata,set_error,vset_error}`, `EVP_PKEY_Q_keygen`, `OSSL_STORE_{ctrl,vctrl}`) | 11 |
| cryptographic implementations defined | **0** — no `SHA256`, `HMAC`, `HKDF` body | present |
| `RTLD_NOW` load | **OK** | n/a |
| `dlsym` `TLS_method`, `SSL_CTX_new`, `SSL_new`, `SSL_free` | **all OK** | n/a |
| smoke | `openssl version` via the split pair OK; `TLS_method`→`SSL_CTX_new`→`SSL_new`→`SSL_free` OK | n/a |

## What made it clean

Two committed build changes, both inert unless the artifact cfg is set:

1. `build.rs` — under `ossl_rs_artifact_ssl`, skip compiling six C-variadic
   adapter files (`err_variadic.c`, `bio_variadic.c`, `bio_va.c`,
   `pkey_q_keygen_variadic.c`, `store_lib_variadic.c`, `dir_posix.c`) so the
   SSL artifact **imports** those symbols instead of defining them.
   `async_ucontext.c` is deliberately **kept**: it defines none of the 18
   symbols and `async/arch/async_posix.rs`, which is not crypto-only, calls it.
2. `src/lib.rs` — `apps` is now included only under
   `all(not(ossl_rs_artifact_crypto), not(ossl_rs_artifact_ssl))`.

The build script learns the cfg through `CARGO_CFG_OSSL_RS_ARTIFACT_SSL`
(observed on cargo 1.98.1, not assumed; `CARGO_ENCODED_RUSTFLAGS` carried
`--cfg ossl_rs_artifact_ssl` and plain `RUSTFLAGS` was absent).

No `INTERNAL_EXPORTS` additions were needed: all seven `openssl_rs_*` helpers
are defined in crypto-only Rust and were referenced only by the adapters now
confined to libcrypto, so they are same-DSO-internal rather than
cross-artifact — the split link confirms 0 unresolved.

## Default build is unaffected

`cargo fmt --check` 0, clippy `-D warnings` 0 errors, suite **2833 passed /
0 failed / 56 ignored**, `docs_consistency` 0, `internal_export_check` 0
(14 declared internal), `build_phase2.sh` → `all_pass=True`, libcrypto
17,352,848 B / libssl 17,065,872 B — the same sizes as before the change.

## The gap that must close before this is evidence (superseded 2026-12-06)

> **Superseded by the resolution below. Retained as history; the gap it records
> is closed.**

**The 71 module gates are still a scratch-only transformation.** They are
applied by rewriting module declarations in a throwaway copy of the tree
(`court/rt-split-scratch-…`, gitignored). The committed source does not contain
them, so the split build above is **not reproducible from a clean checkout**.

Until the gating is a committed, declarative build mode — for example
`#[cfg(not(ossl_rs_artifact_ssl))]` on the 71 crypto-only `mod` declarations in
`src/lib.rs`, which is inert in every default build — this milestone is a
demonstration, not evidence. The next dispatch must close that gap and then
re-run this measurement from a clean tree.

## Resolution — 2026-12-06: the gates are committed source

**The gap is closed.** The 71 crypto-only module declarations in `src/lib.rs`
now carry `#[cfg(not(ossl_rs_artifact_ssl))]` **in the committed tree**: 71 new
attributes, 77 gate lines in total including the six pre-existing `*_abi` gates
(one further textual occurrence is the explanatory comment, not a gate).
Nothing inside those modules changed. The gates are inert in every default
build, which sets neither artifact cfg. The list is the same 71-name set used by
the scratch transformation (`court/rt-split-gate.py`,
`court/rt_split_link_gate.py`); the two `build.rs` adapter gates and the `apps`
gate described above are unchanged.

The split was then rebuilt from a **pristine `git archive` of the working tree**
(snapshot commit `80e07388917d`; no source rewriting, no scratch tree). That
object is a stash merge object, not an ancestor of `staging`, so it is **not a
checkoutable identity**; it is recorded only as provenance for the archive. Its
build inputs (`src/`, `Cargo.toml`, `Cargo.lock`, `build.rs`) are byte-identical
to `c9eac5264`, the commit that made the 71 module gates part of source, and
therefore the reproducible identity is **`c9eac5264`**:

```
RUSTFLAGS="--cfg ossl_rs_artifact_ssl" cargo build --release       # in the archive
cc -shared -o libssl.so.3 \
  -Wl,--whole-archive target/release/libopenssl_rs.a -Wl,--no-whole-archive \
  court/phase2/libssl.shell.o \
  -Wl,--version-script=artifacts/phase2/libssl.ld -Wl,-soname,libssl.so.3 \
  -Wl,--allow-multiple-definition -Wl,--no-as-needed \
  -Lartifacts/phase2 -lcrypto -Wl,--as-needed -lpthread -ldl -lm -lrt -lutil
```

Observed from that build (authority `openssl-3.6.4-production`):

| measurement | clean-archive split | milestone | verdict |
|---|---|---|---|
| size | **6,999,760 B** | 6,999,760 B | **match** |
| `DT_NEEDED` | `libcrypto.so.3`, libgcc_s, libc, ld-linux | same | **match** |
| undefined | 519; 334 libcrypto; 185 libc/system; **0 unresolved** | same | **match** |
| 11 watched symbols still defined | **0** | 0 | **match** |
| `SHA256` / `HMAC` / `HKDF` bodies | **none** | none | **match** |
| `RTLD_NOW` load | **OK** | OK | **match** |
| `dlsym` `TLS_method`, `SSL_CTX_new`, `SSL_new`, `SSL_free` | **all OK** | all OK | **match** |
| TLS object smoke | **`TLS_method`→`SSL_CTX_new`→`SSL_new`→`SSL_free` OK** | OK | **match** |
| `openssl version` with the split DSO preloaded | **OK**; `LD_DEBUG` confirms `libssl.so.3` init | OK | **match** |

### Default build: behaviour unchanged; byte size is not source-invariant

`cargo fmt --check`, `clippy --all-targets -- -D warnings`, `cargo test --lib`
(**2833 passed / 0 failed / 56 ignored**), `docs_consistency.py`,
`internal_export_check.py` (14 declared internal) and `phase2_courts.py`
(`all_pass=True`) all pass on the gated source.

The default pair rebuilds at **17,358,200 B** (libcrypto) and **17,071,224 B**
(libssl), i.e. **+5,352 B each** against the 17,352,848 / 17,065,872 recorded
above. This is **not** a misplaced gate: every ELF section size and the symbol
count are identical between the unmodified-HEAD and gated builds; only
`.strtab` differs, because Rust symbol names carry a hash that changes with the
crate source. A one-line no-op comment on unmodified HEAD produces the same
class of delta (+3,672 B each), so byte size was never a source-invariant
property. The default build's exports, code/data layout and courts are
unchanged. Recorded here rather than "fixed": no gate placement can make a
hash-derived string table source-invariant.

## The milestone properties now have a running check

The five ELF-level properties above were originally measured once, by hand.
`forensics/tools/split_artifact_check.py` now recomputes them with
`readelf`/`nm` from the artifacts and exits 0 only when all applicable
assertions pass:

- `needed-libcrypto` — `DT_NEEDED` includes `libcrypto.so.3`;
- `no-unresolved` — every undefined dynamic symbol resolves against the paired
  libcrypto or a libc/system dependency;
- `no-crypto-implementation` — the artifact defines none of a watched set
  derived from the authority libcrypto export list through 11 documented
  regexes (`SHA256*` … `OPENSSL_sk_*`; 645 symbols in the 3.6.4 list), read
  from the full `.symtab` so a version-script-LOCAL body is still caught;
- `authority-surface` — exports equal the authority libssl set (603, 0 missing,
  0 extra);
- `no-duplicate-definitions` — the count of libssl definitions that libcrypto
  also exports, with the top 10 names (the property
  `--allow-multiple-definition` can hide).

Controls (2026-12-06): the split pair (`3dbc6e45…` libssl + phase2 libcrypto)
passes 5/5 (exit 0); the monolithic `artifacts/phase2/libssl.so.3`
(`0b1f22b8…`) fails `no-crypto-implementation` (all 645 watched symbols
defined) and `no-duplicate-definitions` (5,910), exit 1 — the negative control
that proves the assertion has teeth.

The split `libssl.so.3` is now tracked at `artifacts/split/libssl.so.3`, in
line with the built DSOs already tracked under `artifacts/`, with a digest
manifest beside it (`artifacts/split/IDENTITY.json`: sha256, size, source
identity `c9eac5264`, the committed gating and `RUSTFLAGS`, the link recipe,
and **both** libcrypto partners, labelled: the provenance partner
(`147b7b72…`, the gitignored artifact the link was measured against) and the
tracked gate partner (`0ba5490f…`,
`artifacts/phase2/install/lib/libcrypto.so.3`)).
`split_artifact_check.py --identity` compares the artifact's actual digest
against that manifest before running any assertion; a mismatch is the distinct `identity-mismatch` failure (exit 1) and
the assertions do not run, so the tracked bytes cannot silently drift.

> **This binary is a build product.** It is committed for provenance, not as a
> source artefact. A rebuild changes the digest and therefore requires updating
> `IDENTITY.json` deliberately; never retarget the gate silently.

It is wired into `forensics/tools/docs_consistency.py` as
`split-artifact-link`, running at full `--scope split` against
`artifacts/split/libssl.so.3` paired with the **tracked**
`artifacts/phase2/install/lib/libcrypto.so.3` and pinned by
`--identity artifacts/split/IDENTITY.json`. All five assertions are
now enforced on every gate run, including on a clean checkout; the two
split-only assertions are no longer `NOT_RUN`. The previous monolithic-scope
run over the `artifacts/phase2` pair is replaced: that pair's `libssl` is
gitignored (not a committed build output), and the full-scope split run covers
the three pair-independent assertions as well as the two that only a split
artifact satisfies.

**Why the gate partner is not the provenance partner.** The milestone link was
measured against `artifacts/phase2/libcrypto.so.3` (`147b7b72…`), but that path
is gitignored (`.gitignore:41`, `/artifacts/phase2/*.so.*`) and is absent from a
clean checkout, so a gate naming it reported `NOT_RUN` instead of enforcing the
split properties. The tracked install-prefix copy
`artifacts/phase2/install/lib/libcrypto.so.3` (`0ba5490f…`) is a **different
artifact**; pairing it with the same tracked split libssl passes all five
assertions (`needed-libcrypto`; `no-unresolved` 0; `no-crypto-implementation`
0/645; `authority-surface` 603/603; `no-duplicate-definitions` 0), exit 0
(measured 2026-12-06 at HEAD `0e4097560`). It is not the artifact the link
measurement used, so `IDENTITY.json` labels the two roles separately rather than
implying they are the same bytes; `--identity` still pins only the libssl
digest. If the tracked partner is ever rebuilt, update its labelled digest
rather than retargeting the gate silently.

This is a link-property check, not a functional, safety or cryptographic
result; it adds nothing to the three non-claims below.

## What this does not establish

- **Not a functional product.** `openssl version` and TLS object construction
  exercise symbol resolution and basic allocation, not protocol behaviour. No
  handshake, test suite, or downstream consumer ran against the split pair at
  the time of this link/smoke milestone.

> **Superseding note 2026-12-06.** The non-claim above was true of this
> link/smoke milestone only. `SPLIT-L7.md` now records an unmodified curl
> 8.22.0 completing three RFC 10024 hybrid TLS 1.3 handshakes against a
> distribution OpenSSL 4.1.1 peer through this same split `libssl.so.3`
> (`3dbc6e45…`): PASS 4/4, `SUMMARY failures=0`. The milestone result itself
> remains link/load only; the functional result is recorded separately.
- **Not a safety, constant-time, or compatibility result.** Nothing here
  discharges an ownership obligation, and no cryptographic evidence transfers
  to the split artifact's execution identity.
- **Not `SAFE_COMPATIBLE`.** Two consumers being functionally rebound to the
  monolithic 0.0.65 pair says nothing about a split pair.

Closing the reproducibility gap changes none of the three non-claims above: a
reproducible link and a successful dynamic load are still not functional,
memory-safety, constant-time or `SAFE_COMPATIBLE` results.
