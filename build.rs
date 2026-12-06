//! Build script for the openssl-rs implementation crate.
//!
//! Its job in Phase 0/1 is to **bind the product to its evidence**. A build that
//! cannot see its admitted authority is a build whose claims cannot be checked,
//! so it fails rather than silently producing an unattributed binary.
//!
//! Specifically this script:
//!
//!   1. requires the Phase 0 constitution and the Phase 1 authority registry to
//!      be present, and fails with an actionable message otherwise;
//!   2. reads the admitted production authority identity and the verified
//!      archive hash from `forensics/authorities/AUTHORITIES.json` and exposes
//!      them to the crate as `OPENSSL_RS_AUTHORITY_*` compile-time environment
//!      variables, so evidence can always name the authority it was produced
//!      against;
//!   3. re-runs when the registry or the constitution changes;
//!   4. compiles the C-variadic ABI adapters (`src/runtime/err_variadic.c`) into
//!      the crate, because Rust cannot define a C-variadic function on stable
//!      and those three entry points therefore have to be built from C. The
//!      compiled archive is a *crate artifact*, not a link-time afterthought: a
//!      Rust consumer of this crate gets the same symbol set the distribution
//!      artifacts get.
//!
//! It deliberately does NOT embed wall-clock time or host paths.
//!
//! The registry is parsed by a tiny, dependency-free reader below rather than by
//! a JSON crate: adding a dependency purely for build metadata would itself be a
//! supply-chain decision, and this project's dependency surface is a contract
//! (`Cargo.toml`, `docs/CUSTODIAN_CONTRACT.md` §3).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Documents that must exist before any product code is built.
///
/// Phase 0 is "constitution before implementation" (`docs/RELEASE_GATES.md` §1).
/// Enforcing it here makes the ordering a compile-time fact rather than a
/// convention someone can forget.
const REQUIRED_CONSTITUTION: &[&str] = &[
    "docs/CUSTODIAN_CONTRACT.md",
    "docs/PARITY_MODEL.md",
    "docs/AUTHORITY_POLICY.md",
    "docs/SECURITY_DIVERGENCE_POLICY.md",
    "docs/OWNERSHIP_MODEL.md",
    "docs/ABI_POLICY.md",
    "docs/PROVIDER_MODEL.md",
    "docs/FIPS_CLAIMS.md",
    "docs/CONCURRENCY_MODEL.md",
    "docs/RELEASE_GATES.md",
    "docs/NON_CLAIMS.md",
    "docs/REPRODUCIBILITY.md",
    "docs/UNSAFE.md",
];

const PRODUCTION_AUTHORITY: &str = "openssl-3.6.4-production";

/// The admitted authority's ten ML-KEM vector files, embedded by `src/ml_kem/tests.rs` with
/// `include_str!`.
///
/// They are authority inputs, not crate sources: `forensics/authorities/src/**` is excluded
/// from the package (`Cargo.toml`), so a packaged crate cannot compile those `include_str!`s.
/// The build script emits `ossl_rs_authority_vectors` only when every one of these is present,
/// and the tests that embed them are gated on that cfg. In a full checkout the full corpus
/// runs; in a packaged crate the embedding tests are omitted and the source still compiles.
/// All-or-nothing is deliberate: a partial set is not a smaller corpus, it is a different one,
/// and the gate embeds the files as a unit.
const AUTHORITY_ML_KEM_VECTORS: &[&str] = &[
    "forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_512_keygen.txt",
    "forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_768_keygen.txt",
    "forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_1024_keygen.txt",
    "forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_512_encap.txt",
    "forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_768_encap.txt",
    "forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_1024_encap.txt",
    "forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_512_decap.txt",
    "forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_768_decap.txt",
    "forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_1024_decap.txt",
    "forensics/authorities/src/openssl-3.6.4/test/recipes/30-test_evp_data/evppkey_ml_kem_encap_decap.txt",
];

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("openssl-rs build error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    // The conditional-configuration names this crate may read. Phase 23.7's compatibility
    // selection is set by this build; Phase 25.12's `kani` is set by the external Kani harness
    // when it drives the proof targets. Declaring each keeps `unexpected_cfgs` from firing in
    // the code that reads it.
    println!("cargo:rustc-check-cfg=cfg(openssl_rs_compat_facades)");
    println!("cargo:rustc-check-cfg=cfg(kani)");
    // Set below only when the authority's ML-KEM vector files are all present; see
    // `AUTHORITY_ML_KEM_VECTORS`.
    println!("cargo:rustc-check-cfg=cfg(ossl_rs_authority_vectors)");

    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").map_err(|_| "CARGO_MANIFEST_DIR is not set")?);

    for rel in REQUIRED_CONSTITUTION {
        let p = manifest_dir.join(rel);
        if !p.is_file() {
            return Err(format!(
                "required constitution document is missing: {rel}\n\
                 Phase 0 must precede implementation (docs/RELEASE_GATES.md)."
            ));
        }
        println!("cargo:rerun-if-changed={}", p.display());
    }

    let registry_path = manifest_dir.join("forensics/authorities/AUTHORITIES.json");
    println!("cargo:rerun-if-changed={}", registry_path.display());

    let registry = fs::read_to_string(&registry_path).map_err(|e| {
        format!(
            "cannot read the authority registry at {}: {e}\n\
             Run, inside the court container:\n\
             \x20 python3 forensics/tools/authority_acquire.py --all",
            registry_path.display()
        )
    })?;

    let authority = enclosing_object(&registry, &format!("\"id\": \"{PRODUCTION_AUTHORITY}\""))
        .ok_or_else(|| {
            format!(
                "the production authority {PRODUCTION_AUTHORITY} is not admitted in \
                 forensics/authorities/AUTHORITIES.json"
            )
        })?;

    let version = string_field(authority, "version")
        .ok_or_else(|| "production authority record has no version".to_string())?;

    // `sha256` also appears inside the nested `source_tree` object; we want the
    // artifact digest, so search the `artifact` sub-object explicitly.
    let artifact = enclosing_object(authority, "\"artifact\"")
        .ok_or_else(|| "production authority record has no artifact object".to_string())?;
    let archive_sha256 = string_field(artifact, "sha256")
        .ok_or_else(|| "production authority artifact has no sha256".to_string())?;

    let source_tree = enclosing_object(authority, "\"source_tree\"")
        .ok_or_else(|| "production authority record has no source_tree object".to_string())?;
    let source_root_hash = string_field(source_tree, "root_hash")
        .ok_or_else(|| "production authority source_tree has no root_hash".to_string())?;

    if archive_sha256.len() != 64 || !archive_sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "production authority archive sha256 is not a 64-hex digest: {archive_sha256:?}"
        ));
    }

    println!("cargo:rustc-env=OPENSSL_RS_AUTHORITY_ID={PRODUCTION_AUTHORITY}");
    println!("cargo:rustc-env=OPENSSL_RS_AUTHORITY_VERSION={version}");
    println!("cargo:rustc-env=OPENSSL_RS_AUTHORITY_ARCHIVE_SHA256={archive_sha256}");
    println!("cargo:rustc-env=OPENSSL_RS_AUTHORITY_SOURCE_ROOT_HASH={source_root_hash}");

    // Compile-time inputs that are NOT part of the git tree.
    //
    // `src/ml_kem/tests.rs`, `src/slh_dsa/tests.rs` and `src/provider/kdf.rs` embed the
    // admitted authority's own vector files with `include_str!`. The authority source tree
    // (`forensics/authorities/src/openssl-3.6.4`) is gitignored and reproducible from
    // `AUTHORITIES.json`, so a pristine `git archive` alone cannot build the *test* profile
    // (the reviewer's finding: this input was unnamed). The declaration lists the files with
    // their sha256 and binds the whole tree by its `root_hash`; each is declared here so it
    // is a declared, content-addressed build input rather than something that happens to
    // exist on a developer's disk.
    //
    // A published-crate build has no authority source tree (it is excluded from the package)
    // and the *release* library does not read these files, so an absent tree is recorded, not
    // required. A tree that is present but missing a declared input is a build error: that is
    // a partially populated checkout, and the test profile would embed a different file or
    // fail to compile.
    let authority_inputs =
        manifest_dir.join("forensics/authorities/AUTHORITY_BUILD_INPUTS.3.6.4.txt");
    println!("cargo:rerun-if-changed={}", authority_inputs.display());
    if let Ok(text) = fs::read_to_string(&authority_inputs) {
        let tree = manifest_dir.join("forensics/authorities/src/openssl-3.6.4");
        let tree_present = tree.is_dir();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // `<sha256>  <path relative to the source tree>` (sha256sum's text format).
            let Some((_sha256, rel)) = line.split_once("  ") else {
                continue;
            };
            let path = tree.join(rel);
            if path.is_file() {
                println!("cargo:rerun-if-changed={}", path.display());
            } else if tree_present {
                return Err(format!(
                    "the admitted authority source tree is present but the declared \
                     compile-time build input {rel} is missing; the ML-KEM/SLH-DSA/Argon2 \
                     tests would embed a different file or fail to compile. Regenerate the \
                     declaration with `python3 forensics/tools/authority_source_check.py \
                     --write`."
                ));
            }
        }
    }

    // The ten ML-KEM vector files are `include_str!`d by `src/ml_kem/tests.rs`. They live in the
    // authority source tree, which is excluded from the published crate, so that embedding cannot
    // be compiled from a package. Emit the cfg only when every one is present at its expected
    // path: then the in-repo KATs run, and a packaged source compiles without them.
    let vectors_present = AUTHORITY_ML_KEM_VECTORS.iter().all(|rel| {
        let path = manifest_dir.join(rel);
        let present = path.is_file();
        if present {
            println!("cargo:rerun-if-changed={}", path.display());
        }
        present
    });
    if vectors_present {
        println!("cargo:rustc-cfg=ossl_rs_authority_vectors");
    }

    // The compiled-in modules directory, which `provider_init` uses when a provider module is
    // loaded by name and neither the store's search path nor `OPENSSL_MODULES` answers one.
    //
    // A *distribution* fact rather than an authority one: the authority bakes its own
    // configure-time `MODULESDIR` into the library, and a substitute has a different one, so
    // the two strings can never be equal and the value is not compared by any court. An unset
    // variable emits the empty string, which `crate::runtime::defaults` reads as "no
    // compiled-in directory" and answers NULL for -- a state `provider_init` already has to
    // handle. Injecting a fabricated path would send `dlopen` somewhere the distribution never
    // intended, which is worse than admitting there is no default.
    // A NUL would make the value unrepresentable as a C string, and `clippy::panic` is denied
    // in this crate including its build script -- so the refusal is a `Result` reported the
    // way the build script's other refusals are.
    let modulesdir = std::env::var("OPENSSL_RS_MODULESDIR").unwrap_or_default();
    if modulesdir.contains('\0') {
        eprintln!("error: OPENSSL_RS_MODULESDIR must not contain a NUL byte");
        std::process::exit(1);
    }
    println!("cargo:rustc-env=OPENSSL_RS_MODULESDIR={modulesdir}");
    println!("cargo:rerun-if-env-changed=OPENSSL_RS_MODULESDIR");

    // The compiled-in OpenSSL installation directory (`OPENSSLDIR`) that the four
    // `X509_get_default_*` path functions build their answers from: `X509_CERT_AREA` itself and
    // its `/certs`, `/cert.pem` and `/private` children (`include/internal/common.h:83-86`).
    //
    // A *distribution* fact rather than an authority one, exactly like MODULESDIR above: the
    // authority bakes its own configure-time `OPENSSLDIR` into the library
    // (`…/prefix/openssl-3.6.4-production/ssl`), a substitute is installed somewhere else, and
    // the two strings can never be equal, so no court compares them. An unset variable emits the
    // empty string, which `crate::x509::x509_def` reads as "no compiled-in openssldir" and
    // answers an empty C string for -- the same honest degradation `ossl_get_modulesdir` makes
    // with NULL. Injecting a fabricated path would have `X509_STORE` open the authority's `/certs`
    // or `/cert.pem`, which is worse than admitting there is no default.
    // A NUL would make the value unrepresentable as a C string, and `clippy::panic` is denied
    // in this crate including its build script -- so the refusal is reported the way the other
    // refusals above are.
    let openssldir = std::env::var("OPENSSL_RS_OPENSSLDIR").unwrap_or_default();
    if openssldir.contains('\0') {
        eprintln!("error: OPENSSL_RS_OPENSSLDIR must not contain a NUL byte");
        std::process::exit(1);
    }
    println!("cargo:rustc-env=OPENSSL_RS_OPENSSLDIR={openssldir}");
    println!("cargo:rerun-if-env-changed=OPENSSL_RS_OPENSSLDIR");

    // The compiled-in engines directory (`ENGINESDIR`), the last half of `crypto/defaults.c` the
    // registry reads: `ENGINE_by_id` falls back to it when `OPENSSL_ENGINES` is unset and the id
    // is not found in the list, and hands it to the dynamic engine's `DIR_ADD`. Like MODULESDIR
    // and OPENSSLDIR it is a *distribution* fact rather than an authority one -- the authority
    // bakes its own configure-time `ENGINESDIR` in, a substitute installs its engines elsewhere --
    // so no court compares the two strings. An unset variable emits the empty string, which
    // `crate::runtime::defaults` reads as "no compiled-in directory" and answers NULL for, exactly
    // as `ossl_get_modulesdir` degrades. A fabricated path would point `dlopen` at a directory the
    // distribution never intended.
    // A NUL would make the value unrepresentable as a C string, and `clippy::panic` is denied in
    // this crate including its build script -- so the refusal is reported the way the others are.
    let enginesdir = std::env::var("OPENSSL_RS_ENGINESDIR").unwrap_or_default();
    if enginesdir.contains('\0') {
        eprintln!("error: OPENSSL_RS_ENGINESDIR must not contain a NUL byte");
        std::process::exit(1);
    }
    println!("cargo:rustc-env=OPENSSL_RS_ENGINESDIR={enginesdir}");
    println!("cargo:rerun-if-env-changed=OPENSSL_RS_ENGINESDIR");

    // Phase 23.7 — the compatibility selection (`docs/PHASE-23-MULTITRACK-SUBPHASES.md` section 2,
    // row 23.7; `src/compat/policy.rs`).
    //
    // The selection is an **explicit, singular build parameter**, never a Cargo feature per
    // authority (D534). It is read from `OPENSSL_RS_COMPAT`; an unset variable resolves through
    // the committed alias `forensics/multitrack/default-authority.json` — never the catalogue's
    // newest release — and any other value than the committed default or the historical
    // 0.9.8zh authority is refused rather than guessed. The resolved selection and the committed
    // default are exposed to the crate as compile-time constants, and the historical ABI façades
    // are compiled (`openssl_rs_compat_facades`) **only** when the selection is historical, so the
    // default 3.6.4 production candidate carries none of them.
    let compat = std::env::var("OPENSSL_RS_COMPAT").unwrap_or_default();
    let alias_path = manifest_dir.join("forensics/multitrack/default-authority.json");
    println!("cargo:rerun-if-changed={}", alias_path.display());
    let alias_text = fs::read_to_string(&alias_path).map_err(|e| {
        format!(
            "cannot read the committed default-authority alias at {}: {e}",
            alias_path.display()
        )
    })?;
    let default_authority = string_field(&alias_text, "authority_id").ok_or_else(|| {
        format!(
            "the committed default-authority alias {} names no authority_id",
            alias_path.display()
        )
    })?;
    // The one non-default compatibility generation the façades exist for, alongside the default.
    const HISTORICAL_COMPAT_SELECTION: &str = "openssl-0.9.8zh-historical";
    let selection = if compat.is_empty() {
        default_authority.clone()
    } else {
        compat
    };
    if selection != default_authority && selection != HISTORICAL_COMPAT_SELECTION {
        return Err(format!(
            "OPENSSL_RS_COMPAT={selection:?} is not a compatibility selection this build \
             understands; it must be the committed default authority ({default_authority}) or \
             {HISTORICAL_COMPAT_SELECTION}. Authority selection is explicit and singular \
             (docs/AUTHORITY_POLICY.md, D534)."
        ));
    }
    println!("cargo:rustc-env=OPENSSL_RS_DEFAULT_AUTHORITY={default_authority}");
    println!("cargo:rustc-env=OPENSSL_RS_COMPAT_SELECTION={selection}");
    println!("cargo:rerun-if-env-changed=OPENSSL_RS_COMPAT");
    if selection != default_authority {
        println!("cargo:rustc-cfg=openssl_rs_compat_facades");
    }
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir
            .join("forensics/multitrack/abi-facades.json")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir
            .join("src/compat/layout_generated.rs")
            .display()
    );

    build_c_adapters(&manifest_dir)?;

    Ok(())
}

/// Compile the C-side ABI shims and make them part of this crate.
///
/// Two unrelated needs put code here, and both are ABI constraints rather than
/// behaviour:
///
/// * `ERR_set_error`, `ERR_add_error_data` and `ERR_add_error_vdata` are
///   printf-style C-variadic functions, which stable Rust cannot define. They are
///   argument-marshalling shims in C that call back into the Rust core
///   (`src/runtime/err.rs`); no behaviour lives in the C. The same constraint is
///   already documented in `docs/UNSAFE.md` and the module docs.
/// * `struct dirent` and `struct stat` are read through the platform's own
///   headers (`src/runtime/dir_posix.c`), so that no field offset is assumed.
///
/// The archive is linked as a *static* library so that the archive-form crate
/// output (`staticlib`) contains those symbols, and so that `cargo test` links
/// them too. `build_phase2.sh` then only has to compile the scaffolds.
fn build_c_adapters(manifest_dir: &Path) -> Result<(), String> {
    // Each entry is (source, object stem). All of them exist for the same
    // reason: a C-variadic function of the public ABI cannot be defined in
    // stable Rust, so only the argument marshalling is written in C and every
    // behavioural decision is made by the Rust core it calls back into.
    let sources = [
        ("src/runtime/err_variadic.c", "openssl_rs_err_variadic"),
        ("src/runtime/bio/bio_variadic.c", "openssl_rs_bio_variadic"),
        ("src/runtime/bio/bio_va.c", "openssl_rs_bio_va"),
        // `EVP_PKEY_Q_keygen` is C-variadic for the same reason the BIO printf
        // surface is: stable Rust cannot define one, so the shim reads the
        // arguments and the Rust half does everything else.
        (
            "src/evp/pkey_q_keygen_variadic.c",
            "openssl_rs_pkey_q_keygen_variadic",
        ),
        // `OSSL_STORE_ctrl` is C-variadic and `OSSL_STORE_vctrl` takes a `va_list`,
        // so both public symbols are the shim's; every decision is `store_lib.rs`'s
        // `openssl_rs_store_vctrl`, including the one conditional `va_arg` pull.
        (
            "src/store/store_lib_variadic.c",
            "openssl_rs_store_lib_variadic",
        ),
        // Not a variadic adapter: `struct dirent` and `struct stat` are read on
        // the C side of the ABI so that no field offset is assumed. See the
        // file's own header.
        ("src/runtime/dir_posix.c", "openssl_rs_dir_posix"),
        // Not a variadic adapter either: `ucontext_t`'s layout and the stack
        // fields inside it are the platform's business, so the ASYNC fibre's
        // `getcontext`/`makecontext`/`swapcontext` calls are made on the C side
        // of the ABI. Every behavioural decision -- the stack size, the
        // substitutable allocators, the failure policy -- is in
        // `src/async/arch/async_posix.rs`. See the file's own header.
        (
            "src/async/arch/async_ucontext.c",
            "openssl_rs_async_ucontext",
        ),
    ];

    // RT-SPLIT: the SSL artifact must import the variadic ABI surface from
    // libcrypto instead of defining it, and must not compile helpers whose only
    // callers are crypto-only modules. This six-file set is exactly that surface:
    // five files define public symbols libcrypto exports (BIO_*printf/snprintf,
    // ERR_set_error/vset_error and the ERR_add_error_* pair, EVP_PKEY_Q_keygen,
    // OSSL_STORE_ctrl/vctrl), and every `openssl_rs_*` callback they call is
    // defined by a crypto-only Rust module the SSL artifact does not compile.
    // `dir_posix.c` defines no public ABI symbol, but its only consumers
    // (`runtime::dir`, `x509::by_dir`) are crypto-only, so it is dead here too.
    // `async_ucontext.c` deliberately stays: its consumer
    // `async/arch/async_posix.rs` is not crypto-only, and excluding it would make
    // the SSL artifact reference `openssl_rs_ucontext_*` definitions it lacks.
    // Cargo exposes this cfg (set by `--cfg` in RUSTFLAGS) to build scripts as
    // `CARGO_CFG_*`; the default and crypto-artifact builds compile every file
    // unchanged.
    let ssl_artifact = env::var_os("CARGO_CFG_OSSL_RS_ARTIFACT_SSL").is_some();
    const SSL_EXCLUDED_ADAPTERS: [&str; 6] = [
        "src/runtime/err_variadic.c",
        "src/runtime/bio/bio_variadic.c",
        "src/runtime/bio/bio_va.c",
        "src/evp/pkey_q_keygen_variadic.c",
        "src/store/store_lib_variadic.c",
        "src/runtime/dir_posix.c",
    ];

    let out_dir = PathBuf::from(env::var("OUT_DIR").map_err(|_| "OUT_DIR is not set")?);
    // `CC`/`AR` are honoured so a cross build can point at its own toolchain;
    // the defaults match every platform this project admits so far.
    let cc = env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let ar = env::var("AR").unwrap_or_else(|_| "ar".to_string());
    // The toolchain selection is an input: a different compiler or archiver changes the
    // archive, so a rebuild must notice a changed `CC`/`AR` rather than reusing a stale one.
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=AR");

    let archive = out_dir.join("libopenssl_rs_c_adapters.a");
    let mut objects: Vec<PathBuf> = Vec::new();
    for (rel, stem) in sources {
        if ssl_artifact && SSL_EXCLUDED_ADAPTERS.contains(&rel) {
            continue;
        }
        let src = manifest_dir.join(rel);
        println!("cargo:rerun-if-changed={}", src.display());
        let obj = out_dir.join(format!("{stem}.o"));
        run_tool(
            &cc,
            &[
                "-c",
                "-O2",
                "-fPIC",
                "-fno-strict-aliasing",
                "-o",
                &obj.to_string_lossy(),
                &src.to_string_lossy(),
            ],
        )
        .map_err(|e| format!("compiling {} failed: {e}", src.display()))?;
        objects.push(obj);
    }

    // One archive with every adapter: the archive-form crate output must contain
    // the same symbol set the distribution artifacts get.
    let mut ar_args: Vec<String> = vec!["crs".into(), archive.to_string_lossy().into_owned()];
    for obj in &objects {
        ar_args.push(obj.to_string_lossy().into_owned());
    }
    run_tool(&ar, &ar_args.iter().map(String::as_str).collect::<Vec<_>>())
        .map_err(|e| format!("archiving {} failed: {e}", archive.display()))?;

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=openssl_rs_c_adapters");
    Ok(())
}

fn run_tool(program: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("cannot execute {program}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{program} exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Return the `{...}` object that *encloses* the first occurrence of `needle`.
///
/// A plain "find the next `{` after the needle" is wrong here, because JSON keys
/// are nested: the first `{` after `"id": "..."` is a *child* object
/// (`source_tree`), not the enclosing authority object. This walks forward
/// tracking brace depth and string state, so it identifies the object actually
/// containing the needle.
fn enclosing_object<'a>(text: &'a str, needle: &str) -> Option<&'a str> {
    let target = text.find(needle)?;
    let bytes = text.as_bytes();

    // Pass 1: find the start of the innermost object open at `target`.
    let mut stack: Vec<usize> = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut start = None;
    for (i, &b) in bytes.iter().enumerate() {
        let c = b as char;
        if i == target {
            start = stack.last().copied();
            break;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
        } else if c == '{' {
            stack.push(i);
        } else if c == '}' {
            stack.pop();
        }
    }
    let start = start?;

    // Pass 2: brace-match from `start` to find the object's end.
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate().skip(start) {
        let c = b as char;
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
        } else if c == '{' {
            depth += 1;
        } else if c == '}' {
            depth -= 1;
            if depth == 0 {
                return Some(&text[start..=i]);
            }
        }
    }
    None
}

/// Extract the string value of the first top-level `"key": "value"` in `text`.
///
/// Only the *first* occurrence is returned, and callers restrict `text` to the
/// object of interest first, so nested identically-named keys cannot shadow the
/// intended field.
fn string_field(text: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let at = text.find(&pat)?;
    let rest = text[at + pat.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}
