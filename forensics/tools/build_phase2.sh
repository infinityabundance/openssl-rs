#!/usr/bin/env bash
# Agent interlock (docs/AGENT-INTERLOCK.md). Heavy work runs only inside a
# subagent; the orchestrator may run git, cargo publish and gh api, nothing else.
# CI is exempt because it is the environment, not an agent.
if [ "${OPENSSL_RS_SUBAGENT:-}" != "1" ] && [ "${GITHUB_ACTIONS:-}" != "true" ]; then
  echo "[AGENT-INTERLOCK] refused: build_phase2.sh is project work and must run" \
       "in a subagent (set OPENSSL_RS_SUBAGENT=1 there)." >&2
  exit 99
fi
# openssl-rs — build the Phase 2 distribution / ABI shell and run its courts.
#
# Runs inside the forensic court container; nothing executes on the host.
#
#     bash docker/openssl-rs-court.sh exec bash forensics/tools/build_phase2.sh
#
# The shell is SCAFFOLDED by construction (docs/CUSTODIAN_CONTRACT.md §5): every
# unimplemented symbol aborts when called. Passing these courts is NOT parity.
#
# Two things changed when Phase 3 began, and both matter:
#
#   * The crate is built FIRST, and its static archive is linked into
#     libcrypto.so.3. Implemented symbols therefore come from the implementation,
#     not from a scaffold, and the shell generator excludes them (it reads
#     forensics/atlas/implemented-surface.json, derived from that archive).
#
#   * The scaffolds are compiled with `--emit=obj` rather than as a second Rust
#     `staticlib`. A second staticlib would bundle a second copy of `core`/`std`
#     and the link would fail with thousands of duplicate definitions; a bare
#     object contributes only the shell's own symbols and lets the crate archive
#     provide the one Rust runtime this DSO gets.
set -euo pipefail

# The release is always built with crate DWARF (`debug = 2`). The distribution
# DSO is then split (below): the file installed and shipped is the stripped
# same-link DSO, while the unstripped debug-bearing file and the detached DWARF
# sidecar are retained beside it. A release identity is therefore the stripped
# file, and the unstripped sibling exists so `build_equivalence.py` can prove the
# two share executable sections. Set the profile variable explicitly rather than
# relying on a `Cargo.toml` default: both cargo invocations below must agree, and
# a caller may only raise this for a specific experiment -- never lower it, or
# there would be no DWARF to split.
export CARGO_PROFILE_RELEASE_DEBUG="${CARGO_PROFILE_RELEASE_DEBUG:-2}"

# Nothing runs on the host (docs/REPRODUCIBILITY.md §1). Enforced, not assumed.
. "$(dirname "$0")/require_court.sh"

cd /work

OBJ=/work/court/phase2
# The court purges host-written dev-profile artifacts before running (D62); the
# release artifacts are always the court's own, and `target/release` is where the
# crate archive the shell links against lives.
CRATE=/work/target/release/libopenssl_rs.a
mkdir -p "$OBJ"

# Artifact configuration. The canonical build emits the split pair: libcrypto is
# linked from the full crate archive, libssl from a second, ssl-gated crate build
# that imports the variadic ABI from libcrypto. A single `cargo build` compiles
# exactly one of `ossl_rs_artifact_{crypto,ssl}` (src/lib.rs), so the two
# archives are two invocations into separate target directories.
#
# Both configurations use the `std` shell: libcrypto already did, and libssl now
# uses it too (`--libssl-std`). The `std` libssl scaffold defines no
# `#[panic_handler]`, so its `rust_begin_unwind` cannot collide with the
# archive's `std` copy and the link needs no `--allow-multiple-definition`. The
# duplicate-definition check below still proves the split artifact carries no
# libcrypto duplication.
#
# `OPENSSL_RS_MONOLITHIC=1` restores the previous one-archive build exactly: both
# DSOs from the full archive. It is the comparison/rollback escape hatch, not a
# supported product configuration.
MONOLITHIC=${OPENSSL_RS_MONOLITHIC:-0}
case "$MONOLITHIC" in
  1) ARTIFACT_CONFIG=monolithic ;;
  0) ARTIFACT_CONFIG=split ;;
  *) echo "build_phase2: OPENSSL_RS_MONOLITHIC must be 0 or 1 (got '$MONOLITHIC')" >&2
     exit 2 ;;
esac
# A target directory inside `court/` scratch, not the default `target/`: the
# crypto archive in `target/release` stays the one the shell was derived from.
SSL_TARGET=$OBJ/ssl-target
SSL_CRATE=$SSL_TARGET/release/libopenssl_rs.a

# GNU ar in this image loads the LLVM gold plugin and emits one harmless
# "failed to create LTO module" diagnostic per Rust object it scans. Those lines
# are noise, but they arrive on stderr -- exactly where a genuine archive failure
# would also arrive. So capture stderr and re-emit it only when ar fails: the
# exit status still decides, and no diagnostic is discarded on the failure path.
ar_quiet() {
  local err rc=0
  err="$(ar "$@" 2>&1)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    printf '%s\n' "$err" >&2
    return "$rc"
  fi
}

echo "=== [1/4] build the implementation crate (rlib + staticlib) ==="
cargo build --release

if [ "$ARTIFACT_CONFIG" = split ]; then
  echo
  echo "=== [1b/4] build the ssl-gated crate (crate config 2) ==="
  # The proven split recipe (forensics/tools/split_build.sh): a second cargo
  # invocation with the artifact cfg and its own target directory. The crypto
  # archive is already built and is what the shell is derived from below.
  RUSTFLAGS="--cfg ossl_rs_artifact_ssl" CARGO_TARGET_DIR="$SSL_TARGET" \
    cargo build --release
  if [ ! -f "$SSL_CRATE" ]; then
    echo "build_phase2: ssl-gated build produced no '$SSL_CRATE'" >&2
    exit 1
  fi
fi

echo
echo "=== [2/4] derive the implemented surface, then generate the shell ==="
# The order is the point: the scaffold set is computed from what the crate
# actually defines, so no generator keeps a second opinion about what is done.
python3 forensics/tools/implemented_surface.py
# libssl uses the `std` shell (`--libssl-std`), so its scaffold defines no
# `#[panic_handler]` and the link needs no permissive flag; libcrypto already
# used the `std` shell.
python3 forensics/tools/phase2_shell.py --libssl-std

echo
echo "=== [3/4] build the distribution artifacts ==="
cd /work/artifacts/phase2
for lib in libcrypto libssl; do
  echo "--- $lib.so.3 ---"

  # Compile the scaffold set to a single relocatable object.
  #
  # libcrypto links the full crate archive. libssl links the archive for the
  # artifact configuration -- the ssl-gated archive in split (which compiles the
  # SSL implementation but no crypto bodies, so libssl imports them from
  # libcrypto), or the same full archive as libcrypto in monolithic.
  #
  # libcrypto uses the `std` shell with no permissive flag. libssl uses the
  # `std` shell too (`--libssl-std`): it defines no `#[panic_handler]`, so no
  # `rust_begin_unwind` collides with the archive's `std` copy and the link
  # needs no `--allow-multiple-definition`. The post-link duplicate check still
  # proves the split artifact carries no libcrypto duplication.
  #
  # The version script's `local: *;` keeps the crate's non-ABI definitions from
  # being exported by either DSO.
  if [ "$lib" = "libssl" ]; then
    if [ "$ARTIFACT_CONFIG" = split ]; then
      crate=$SSL_CRATE
    else
      crate=$CRATE
    fi
    rustc --edition 2021 --emit=obj --crate-type lib -O \
      --crate-name "${lib}_shell" -o "$OBJ/$lib.shell.o" "shell/$lib.shell.rs"
    inputs="-Wl,--whole-archive $crate -Wl,--no-whole-archive $OBJ/$lib.shell.o"
    ldflags=""
    # --no-as-needed is what actually creates DT_NEEDED libcrypto.so.3: in the
    # split the ssl archive references libcrypto's variadic ABI, and a scaffold
    # *references* libcrypto only when it aborts, so without this the linker
    # drops the dependency -- and the authority declares it
    # (docs/CUSTODIAN_CONTRACT.md §2).
    depflags="-Wl,--no-as-needed -L$PWD -lcrypto -Wl,--as-needed"
    # The split pair is a relocatable distribution: libssl's DT_NEEDED
    # libcrypto.so.3 must resolve to the sibling that ships beside it, not to
    # whatever the system loader happens to find. `$ORIGIN` is the DSO's own
    # directory in both this build tree and install/lib; DT_RUNPATH
    # (`--enable-new-dtags`) keeps LD_LIBRARY_PATH able to override it, which
    # the ABI-SUBSTITUTION court relies on.
    rpathflags="-Wl,--enable-new-dtags -Wl,-rpath,\$ORIGIN"
  else
    rustc --edition 2021 --emit=obj --crate-type lib -O \
      --crate-name "${lib}_shell" -o "$OBJ/$lib.shell.o" "shell/$lib.shell.rs"
    # --whole-archive on the crate archive: implemented `#[no_mangle]` entry
    # points are referenced by nothing, so the linker would otherwise discard
    # them. The version script's `local: *;` keeps the Rust runtime's thousands
    # of symbols from being exported.
    inputs="-Wl,--whole-archive $CRATE -Wl,--no-whole-archive $OBJ/$lib.shell.o"
    ldflags=""
    depflags="-Wl,--as-needed"
    rpathflags=""
  fi

  cc -shared -o "$lib.so.3" $inputs \
    -Wl,--version-script="$PWD/$lib.ld" \
    -Wl,-soname,"$lib.so.3" \
    $ldflags \
    $rpathflags \
    $depflags \
    -lpthread -ldl -lm -lrt -lutil
  echo "  built $(stat -c %s "$lib.so.3") bytes, NEEDED: $(readelf -d "$lib.so.3" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p' | tr '\n' ' ')"
done

# --- split the DWARF out of the shipped DSOs ---------------------------------
# One build, two views. `split_strip.py` moves the crate DWARF into a detached
# sidecar and strips the deployment file, then proves the split *is* a split:
# every retained section (including every executable section) is byte-identical,
# the only removals are debug sections, and the GNU build-id is the same in the
# unstripped file, the stripped file and the sidecar. The file installed and
# shipped below is the stripped one; the unstripped debug-bearing file and the
# sidecar are retained beside it so the executable-section equality can be
# re-checked and the DWARF can still be attributed. Each split report records the
# shipped digest, the sidecar digest, the build-id, and a digest of every
# executable section (`executable_section_set_digest`).
echo "--- split DWARF; ship the stripped DSO ---"
SPLIT_DIR="$PWD/split"
mkdir -p "$SPLIT_DIR"
for lib in libcrypto libssl; do
  # Retain the debug-bearing same-link file first, then split *that* file. The
  # report therefore describes the exact bytes kept beside the sidecar, rather
  # than a transient copy made inside the splitter.
  cp -p "$PWD/$lib.so.3" "$SPLIT_DIR/$lib.so.3.unstripped"
  python3 /work/evidence/frc4/split_strip.py "$SPLIT_DIR/$lib.so.3.unstripped" \
    --out-dir "$SPLIT_DIR" \
    --report "$SPLIT_DIR/$lib.split-report.json"
  cp -p "$SPLIT_DIR/$lib.so.3.stripped" "$PWD/$lib.so.3"
  echo "  shipped $lib.so.3 = stripped $(sha256sum "$PWD/$lib.so.3" | cut -d' ' -f1)"
done

# Post-link duplicate-definition detection (ID-LINK-PERMISSIVE). The libssl link
# no longer carries `--allow-multiple-definition`, so the count is checked on the
# artifact just linked as a positive assertion. In the split configuration libssl
# must define none of libcrypto's bodies, so a duplicate is a failure (`split`,
# no baseline) -- this is what proves the link carries no libcrypto duplication.
# In the monolithic configuration libssl was linked from the same whole archive
# and legitimately defines every body it carries, so the helper reports the
# count and fails only if it grows beyond the recorded baseline (`monolithic`).
# Inability to run prints NOT_RUN and aborts (fail-closed) under `set -e`.
. /work/forensics/tools/post_link_duplicate_check.sh
post_link_duplicate_check "$PWD/libssl.so.3" "$PWD/libcrypto.so.3" "$ARTIFACT_CONFIG" \
  /work/forensics/tools/split_artifact_check.py

# --- static archives ----------------------------------------------------------
# The authority ships libcrypto.a / libssl.a. Each is the crate archive for that
# artifact configuration plus that library's scaffolds. Both are Rust
# staticlibs, so each carries the Rust runtime it was built with; in the split
# configuration they carry different object graphs, as the shared pair does.
echo "--- static archives ---"
cp "$CRATE" "$OBJ/libcrypto.a"
ar_quiet rcs "$OBJ/libcrypto.a" "$OBJ/libcrypto.shell.o"
# In the split configuration `libssl.a` carries the ssl-gated archive (SSL
# implementation, no crypto bodies); a static consumer must also link
# libcrypto.a, exactly as with the shared pair. In the monolithic configuration
# both archives carry the same object graph -- the recorded divergence.
if [ "$ARTIFACT_CONFIG" = split ]; then
  cp "$SSL_CRATE" "$OBJ/libssl.a"
else
  cp "$CRATE" "$OBJ/libssl.a"
fi
ar_quiet rcs "$OBJ/libssl.a" "$OBJ/libssl.shell.o"

# --- provider module (legacy.so) ---------------------------------------------
# The authority's module exports exactly OSSL_provider_init and declares
# NEEDED libcrypto.so.3. Since 16.1 the provider engine is the crate's own
# legacy provider (`src/provider/legacyprov.rs`), and `shell/legacy.shell.rs`
# defines the module's one exported symbol and forwards to the crate's
# `ossl_legacy_provider_init`. The shell is compiled to an object (not a
# staticlib) so it contributes no second `std`, exactly as the libssl scaffold
# is; the crate archive supplies the engine. The version script keeps every other
# crate symbol from being exported, so the module's ABI is the authority's one
# symbol.
#
# --no-as-needed plus -lcrypto is what creates the dependency: without it the
# linker drops the library (nothing is referenced) and the module would load
# WITHOUT the dependency the authority declares, which a provider-loading court
# would catch.
#
# The module is installed at `lib/ossl-modules/legacy.so`, so `$ORIGIN/..` is the
# install's own `lib`.  Without a RUNPATH the loader searches the system paths
# for `libcrypto.so.3` and, whenever the loading process has not already mapped a
# libcrypto with that SONAME, picks the host's copy -- a second libcrypto with
# its own allocator and provider state.  The install tree is a drop-in prefix,
# not `/usr`, so the sibling dependency must be named explicitly.  When the
# process *has* already loaded the candidate libcrypto (the ordinary consumer
# case, e.g. an executable linked against this install), the dynamic loader's
# SONAME match keeps that mapping; the RUNPATH governs the un-preloaded case and
# makes it resolve the same file rather than the host's.  `--enable-new-dtags`
# emits `DT_RUNPATH` so `LD_LIBRARY_PATH` can still override it, exactly as the
# ABI-SUBSTITUTION court relies on.
echo "--- legacy.so ---"
rustc --edition 2021 --emit=obj --crate-type lib -O -C panic=abort \
  --crate-name legacy_shell -o "$OBJ/legacy.shell.o" shell/legacy.shell.rs
printf '%s\n' '{' '    global: OSSL_provider_init;' '    local: *;' '};' > legacy.ld
cc -shared -o legacy.so \
  -Wl,--whole-archive "$CRATE" -Wl,--no-whole-archive "$OBJ/legacy.shell.o" \
  -Wl,--version-script="$PWD/legacy.ld" \
  -Wl,--enable-new-dtags -Wl,-rpath,'$ORIGIN/..' \
  -Wl,--no-as-needed -L"$PWD" -lcrypto -lpthread -ldl -lm -lrt -lutil

# --- executables --------------------------------------------------------------
# Since 16.4 the CLI is the crate's (`src/apps/`), so the `openssl` executable
# links the crate rlib rather than a standalone std scaffold. rustc resolves the
# crate by `--extern`, and `-L dependency` carries any transitive crates (there
# are none: Cargo.toml has no [dependencies]).
echo "--- openssl executable ---"
rustc --edition 2021 -O --crate-name openssl_shell -o openssl shell/openssl.shell.rs \
  --extern openssl_rs=/work/target/release/libopenssl_rs.rlib \
  -L dependency=/work/target/release/deps
cp shell/c_rehash.sh c_rehash && chmod +x c_rehash

# --- install layout -----------------------------------------------------------
# Mirrors the authority's install tree: bin/, include/openssl/, lib/ with the
# SOs, their development symlinks, the static archives, the provider module and
# pkg-config metadata. The layout is itself an observable contract (a consumer's
# build system, pkg-config and `dlopen("legacy")` all depend on it).
echo "--- install layout ---"
rm -rf install
mkdir -p install/bin install/lib/ossl-modules install/lib/pkgconfig install/include
cp -a include/. install/include/
cp libcrypto.so.3 libssl.so.3 install/lib/
cp libcrypto.so libssl.so install/lib/
cp "$OBJ/libcrypto.a" install/lib/libcrypto.a
cp "$OBJ/libssl.a" install/lib/libssl.a
cp legacy.so install/lib/ossl-modules/legacy.so

# --- pkg-config metadata ------------------------------------------------------
# `pkg-config --libs openssl` is how autoconf/cmake find a prefix, so the
# metadata is part of the install contract, not a convenience. The authority
# ships lib/pkgconfig/{openssl,libssl,libcrypto}.pc and a consumer that only
# gets PKG_CONFIG_PATH must get the same answers, including the `openssl`
# meta-package (which has no Libs of its own: its two -l flags come from
# `Requires`, exactly as the authority's does).
#
# The templates reproduce the authority's field set verbatim, including
# `Requires.private`/`Libs.private` and the bare `#` first line; only `prefix`
# differs, and it is this install root rather than an absolute host path, so the
# same tree resolves wherever the court mounts it. `${...}` in the templates are
# pkg-config variables, not shell ones: `sed` is used precisely because it does
# not expand them and needs no escaping (no `$`, no `&` in the replacement).
#
# `phase2_shell.py` still emits pkgconfig/*.pc, and those hashes are in its
# receipt. They are NOT installed and NOT overwritten here: they name themselves
# `libcrypto`/`libssl` rather than the authority's `OpenSSL-libcrypto`/`-libssl`,
# hardcode `prefix=/usr/local`, and omit `openssl.pc`. Overwriting them in place
# would invalidate a receipt that was already written, so the install tree is
# generated from the templates instead. Superseded generator output recorded as
# a divergence in docs/PHASE-14-SUBPHASES.md.
pkgconfig_templates=/work/forensics/tools/templates/pkgconfig
install_prefix="$PWD/install"
# Single source of truth for the version: the value the generator derived from
# the authority, not a literal repeated here.
version="$(sed -n 's/^Version: //p' pkgconfig/libcrypto.pc)"
if [ -z "$version" ]; then
  echo "install layout: no Version in pkgconfig/libcrypto.pc" >&2
  exit 1
fi
for pc in openssl libssl libcrypto; do
  sed -e "s|@PREFIX@|$install_prefix|g" -e "s|@VERSION@|$version|g" \
    "$pkgconfig_templates/$pc.pc.in" > "install/lib/pkgconfig/$pc.pc"
done

# The metadata is only a fix if it resolves against this tree, so the resolution
# is part of the build rather than of the report: `--exists` follows Requires and
# Requires.private, which is what catches a missing libssl/libcrypto pair.
if command -v pkg-config >/dev/null 2>&1; then
  PKG_CONFIG_PATH="$install_prefix/lib/pkgconfig" \
    pkg-config --exists openssl libssl libcrypto
  echo "  pkg-config: openssl libssl libcrypto $(PKG_CONFIG_PATH="$install_prefix/lib/pkgconfig" pkg-config --modversion openssl)"
fi

cp openssl c_rehash install/bin/
chmod +x install/bin/openssl install/bin/c_rehash
cd /work

echo
echo "=== [4/4] run the Phase 2 courts ==="
python3 forensics/tools/phase2_courts.py

echo
echo "phase 2 shell built ($ARTIFACT_CONFIG)."
