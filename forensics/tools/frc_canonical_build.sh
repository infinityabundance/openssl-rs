#!/usr/bin/env bash
# openssl-rs — the canonical FRC candidate build, which emits its own receipt.
#
# This is the tracked build entry point.  It reproduces the recorded canonical
# procedure (release profile, `debug = 2`, remapped source and target prefixes,
# `cc -ffile-prefix-map`, deterministic `ar "${op}D"`, `SOURCE_DATE_EPOCH`) and,
# as the last step of the same invocation, emits the candidate receipt from the
# artifacts it just wrote.  There is no later transcription step: the receipt's
# source identity, three input families, toolchain/configuration, artifact
# digests with sizes, executable-section hashes, build-id and reproduction slot
# are all computed by `forensics/tools/frc_candidate_receipt.py` from bytes on
# disk.
#
# Usage:
#   frc_canonical_build.sh <TAG> <OUT_DIR> <TARGET_DIR> [options]
#
#     TAG          log/file prefix for this build
#     OUT_DIR      fresh output root (refused if it already holds a build)
#     TARGET_DIR   fresh cargo target directory
#
#   --receipt-dir DIR      where CANDIDATE-<id>.{json,md} is written (default OUT_DIR)
#   --reproduce-of FILE    compare this build to a recorded receipt and fill its
#                          reproduction slot (the second identical build)
#   --reproduce-out DIR    where REPRODUCTION-<id>.json is written (default: the
#                          recorded receipt's directory)
#
# One heavy command (the cargo build) per invocation; nothing here runs
# concurrently.  OOM protection is the court's, not this script's: run it as
#
#     bash docker/openssl-rs-court.sh exec bash forensics/tools/frc_canonical_build.sh ...
#
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [ "${OPENSSL_RS_SUBAGENT:-}" != "1" ] && [ "${GITHUB_ACTIONS:-}" != "true" ]; then
  echo "[AGENT-INTERLOCK] refused: frc_canonical_build.sh is project work and must" \
       "run in a subagent (set OPENSSL_RS_SUBAGENT=1 there)." >&2
  exit 99
fi

# Nothing executes on the host (docs/REPRODUCIBILITY.md §1). Enforced, not assumed.
. "$(dirname "$0")/require_court.sh"

ROOT=${OPENSSL_RS_ROOT:-/work}
TAG=${1:?usage: frc_canonical_build.sh <TAG> <OUT_DIR> <TARGET_DIR> [options]}
OUT=${2:?out dir}
TARGET=${3:?target dir}
shift 3

RECEIPT_DIR=""
REPRODUCE_OF=""
REPRODUCE_OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --receipt-dir) RECEIPT_DIR=${2:?--receipt-dir needs a directory}; shift 2 ;;
    --reproduce-of) REPRODUCE_OF=${2:?--reproduce-of needs a file}; shift 2 ;;
    --reproduce-out) REPRODUCE_OUT=${2:?--reproduce-out needs a directory}; shift 2 ;;
    *) echo "frc_canonical_build.sh: unknown argument '$1'" >&2; exit 2 ;;
  esac
done
[ -n "$RECEIPT_DIR" ] || RECEIPT_DIR=$OUT

SHELLDIR=$OUT/shell
DEST=$OUT/candidate
LOGS=$OUT/logs
SDE=${SOURCE_DATE_EPOCH:-1609459200}
JOBS=${CARGO_BUILD_JOBS:-4}
[ "$JOBS" -le 4 ] || JOBS=4
PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
CARGO_HOME_DIR=${CARGO_HOME:-/usr/local/cargo}

# Refuse to reuse a directory: a receipt from a previous run must never point at
# bytes that a later run overwrote (the mech01fix-target precedent).
if [ -e "$OUT/.frc-build-complete" ] || [ -e "$DEST/libcrypto.so.3" ]; then
  echo "frc_canonical_build.sh: '$OUT' already holds a build; use a fresh OUT_DIR" >&2
  exit 2
fi

mkdir -p "$LOGS" "$OUT"/home "$OUT"/tmp "$SHELLDIR" "$DEST" "$OUT"/lib "$RECEIPT_DIR"

printf '#!/bin/sh\nexec cc -ffile-prefix-map=%s=/build/src "$@"\n' "$ROOT" >"$OUT/cc.sh"
printf '#!/bin/sh\nop=$1; shift; exec ar "${op}D" "$@"\n' >"$OUT/ar.sh"
chmod +x "$OUT/cc.sh" "$OUT/ar.sh"

# The vendored cargo-index is a declared input family (F1).  Install it so an
# otherwise empty cargo cache can resolve the locked `loom` dev-dependency
# offline; the family's root is derived from the same vendored tree.
if [ -d "$ROOT/forensics/repro/crates-index/registry/index" ]; then
  if [ -z "$(find "$CARGO_HOME_DIR/registry/index" -type f 2>/dev/null | head -1)" ]; then
    mkdir -p "$CARGO_HOME_DIR"
    cp -a "$ROOT/forensics/repro/crates-index/registry" "$CARGO_HOME_DIR/"
  fi
fi

# Peak-memory recording rule (AGENTS.md §6.1; docs/CHECKPOINT.json hygiene_items).
#
# `memory.peak` is a monotonic cgroup high-water mark.  This court mounts
# /sys/fs/cgroup read-only, so it cannot be reset and no child cgroup can be
# created: after the first run the counter is a stale ceiling equal to the cap,
# not this run's working set.  A reading is therefore attributable only when the
# reset is observed to take effect (the counter reads back as 0 after the write),
# which in practice needs a fresh court container or a writable cgroup.
#
# When it is not attributable, the run's peak is the sampled high-water of
# `memory.current` at the interval below.  Both figures are *aggregate cgroup*
# usage (they include reclaimable page cache) and neither is per-process RSS;
# sampling can miss a spike that falls between samples, so the sampled figure
# can under-report.  Never report a stale peak as this run's peak.
SAMPLING_INTERVAL_S=0.5
peak_before=$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo unknown)
peak_reset=unknown
peak_reset_ok=no
if [ -w /sys/fs/cgroup/memory.peak ]; then
  if printf '0' >/sys/fs/cgroup/memory.peak 2>/dev/null; then
    peak_reset=$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo unknown)
    if [ "$peak_reset" = "0" ]; then peak_reset_ok=yes; fi
  fi
fi
( while sleep "$SAMPLING_INTERVAL_S"; do cat /sys/fs/cgroup/memory.current; done ) \
  >"$LOGS/$TAG.mem" 2>/dev/null &
sampler=$!
trap 'kill $sampler 2>/dev/null || true' EXIT

echo "== identity"
cd "$ROOT"
{ git rev-parse HEAD; git rev-parse 'HEAD^{tree}'; git status --porcelain=v1; } >"$LOGS/$TAG.git"
cat "$LOGS/$TAG.git"
sha256sum Cargo.toml Cargo.lock build.rs rust-toolchain.toml >>"$LOGS/$TAG.git"
echo "== toolchain"
{ rustc --version; cargo --version; cc --version | sed -n 1p; ld --version | sed -n 1p; } \
  >"$LOGS/$TAG.toolchain" 2>&1
cat "$LOGS/$TAG.toolchain"

echo "== build (release, debug=2, remapped root)"
set +e
(
  cd "$ROOT"
  env -i \
    PATH="$PATH" \
    HOME="$OUT/home" \
    CARGO_HOME="$CARGO_HOME_DIR" \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_TARGET_DIR="$TARGET" \
    CARGO_BUILD_JOBS="$JOBS" \
    CARGO_PROFILE_RELEASE_DEBUG=2 \
    RUSTFLAGS="--remap-path-prefix=$ROOT=/build/src --remap-path-prefix=$TARGET=/build/target" \
    CC="$OUT/cc.sh" AR="$OUT/ar.sh" \
    LC_ALL=C.UTF-8 LANG=C.UTF-8 TMPDIR="$OUT/tmp" HOSTNAME="frc4-$TAG" \
    SOURCE_DATE_EPOCH="$SDE" \
    cargo build --release --lib --offline
) >"$LOGS/$TAG.build.log" 2>&1
rc=$?
set -e
kill $sampler 2>/dev/null || true
trap - EXIT
peak_after=$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo unknown)
sampled_max=$(sort -n "$LOGS/$TAG.mem" 2>/dev/null | tail -1)
if [ "$peak_reset_ok" = yes ]; then
  peak_attributable=yes
  peak_bytes=$peak_after
  peak_source="cgroup memory.peak (reset observed at ${SAMPLING_INTERVAL_S}s sampler start)"
else
  peak_attributable=no
  peak_bytes=${sampled_max:-none}
  peak_source="sampled memory.current every ${SAMPLING_INTERVAL_S}s"
fi
{
  echo "peak_attributable=$peak_attributable"
  echo "peak_bytes=$peak_bytes"
  echo "peak_source=$peak_source"
  echo "peak_caveat=aggregate cgroup usage including reclaimable page cache, not per-process RSS; a sampled high-water can miss a spike between samples"
  echo "peak_before=$peak_before"
  echo "peak_reset=$peak_reset"
  echo "peak_after=$peak_after"
  echo "sampled_max=${sampled_max:-none}"
  echo "sampling_interval_s=$SAMPLING_INTERVAL_S"
} | tee "$LOGS/$TAG.peak"
echo "build_rc=$rc peak_before=$peak_before peak_reset=$peak_reset peak_after=$peak_after peak_attributable=$peak_attributable peak_bytes=$peak_bytes sampled_max=${sampled_max:-none}"
echo "memory.events:"; cat /sys/fs/cgroup/memory.events
tail -5 "$LOGS/$TAG.build.log"
if [ "$rc" -ne 0 ]; then
  echo "FRC_BUILD_FAILED rc=$rc"
  exit "$rc"
fi

ARCHIVE=$TARGET/release/libopenssl_rs.a
{
  ls -l "$ARCHIVE" "$TARGET/release/libopenssl_rs.rlib"
  sha256sum "$ARCHIVE" "$TARGET/release/libopenssl_rs.rlib"
} | tee "$LOGS/$TAG.archive"

# Capture the three input families now: before the packaging step regenerates the
# implemented-surface seed, so the packaging family addresses the declared seed.
echo "== build-input identity (three families)"
python3 "$ROOT/forensics/tools/frc_candidate_receipt.py" --capture-inputs \
  --root "$ROOT" --target-dir "$TARGET" --profile release \
  --out-file "$LOGS/$TAG.build-inputs.json" | tee "$LOGS/$TAG.build-inputs.log"

echo "== shell (derived from the new archive)"
python3 "$ROOT/forensics/tools/implemented_surface.py" --archive "$ARCHIVE" \
  >"$LOGS/$TAG.surface.log" 2>&1
cp "$ROOT/forensics/atlas/implemented-surface.json" "$LOGS/$TAG.implemented-surface.json"
python3 "$ROOT/forensics/tools/phase2_shell.py" --emit-shell "$SHELLDIR" \
  >"$LOGS/$TAG.shell.log" 2>&1
python3 "$ROOT/forensics/tools/phase2_shell.py" --emit-version-scripts "$SHELLDIR" \
  >>"$LOGS/$TAG.shell.log" 2>&1
cp "$ROOT/artifacts/phase2/libcrypto.ld" "$SHELLDIR/"

echo "== shell objects + link (libcrypto and libssl from one archive)"
cd "$SHELLDIR"
rustc --edition 2021 --emit=obj --crate-type lib -O \
  --remap-path-prefix="$SHELLDIR"=/build/src \
  --crate-name libcrypto_shell -o libcrypto.shell.o libcrypto.shell.rs \
  >"$LOGS/$TAG.shell-rustc.log" 2>&1
cc -shared -o "$DEST/libcrypto.so.3" \
  -Wl,--whole-archive "$ARCHIVE" -Wl,--no-whole-archive "$SHELLDIR/libcrypto.shell.o" \
  -Wl,--version-script="$SHELLDIR/libcrypto.ld" \
  -Wl,-soname,libcrypto.so.3 \
  -Wl,--as-needed \
  -lpthread -ldl -lm -lrt -lutil

# The distribution is a pair. `libssl.so.3` is linked from the same archive and
# source tree as `libcrypto.so.3`, with the same shell/version-map procedure; its
# `DT_NEEDED` names `libcrypto.so.3` but the TLS handshake primitives remain in
# libssl's own whole-archive copy (the recorded divergence). Freezing both makes
# the copy an identified artefact instead of an anonymous one.
ln -sf libcrypto.so.3 "$DEST/libcrypto.so"
rustc --edition 2021 --emit=obj --crate-type lib -O -C panic=abort \
  --remap-path-prefix="$SHELLDIR"=/build/src \
  --crate-name libssl_shell -o libssl.shell.o libssl.shell.rs \
  >>"$LOGS/$TAG.shell-rustc.log" 2>&1
cc -shared -o "$DEST/libssl.so.3" \
  -Wl,--whole-archive "$ARCHIVE" -Wl,--no-whole-archive "$SHELLDIR/libssl.shell.o" \
  -Wl,--version-script="$SHELLDIR/libssl.ld" \
  -Wl,-soname,libssl.so.3 \
  -Wl,--allow-multiple-definition \
  -Wl,--no-as-needed -L"$DEST" -lcrypto -Wl,--as-needed \
  -lpthread -ldl -lm -lrt -lutil

# Post-link duplicate-definition detection (ID-LINK-PERMISSIVE). The link flag
# still masks a duplicate, so the count is checked on the artifact just linked,
# before any receipt or downstream measurement binds to it. This is a monolithic
# build: duplicates are expected, so the helper reports the count and fails only
# if it grows beyond the recorded baseline. Inability to run prints NOT_RUN and
# aborts (fail-closed) under `set -e`.
. "$ROOT/forensics/tools/post_link_duplicate_check.sh"
post_link_duplicate_check "$DEST/libssl.so.3" "$DEST/libcrypto.so.3" monolithic \
  "$ROOT/forensics/tools/split_artifact_check.py"

# Restore the tracked seed the packaging step regenerated; it is not a product of
# this build and both builds must see the same declared seed.
( cd "$ROOT" && git checkout -- forensics/atlas/implemented-surface.json )

{
  ls -l "$DEST/libcrypto.so.3" "$DEST/libssl.so.3"
  sha256sum "$DEST/libcrypto.so.3" "$DEST/libssl.so.3"
  readelf -n "$DEST/libcrypto.so.3" | sed -n 's/.*Build ID: //p'
  readelf -n "$DEST/libssl.so.3" | sed -n 's/.*Build ID: //p'
} | tee "$LOGS/$TAG.dso"

echo "== split and strip (both DSOs)"
python3 "$ROOT/evidence/frc4/split_strip.py" "$DEST/libcrypto.so.3" --out-dir "$DEST" \
  >"$LOGS/$TAG.split.log" 2>&1
python3 "$ROOT/evidence/frc4/split_strip.py" "$DEST/libssl.so.3" --out-dir "$DEST" \
  --report "$DEST/split-report-libssl.json" >>"$LOGS/$TAG.split.log" 2>&1
cat "$LOGS/$TAG.split.log"
cp "$DEST/libcrypto.so.3.stripped" "$OUT/lib/libcrypto.so.3"
cp "$DEST/libssl.so.3.stripped" "$OUT/lib/libssl.so.3"
sha256sum "$OUT/lib/libcrypto.so.3" "$OUT/lib/libssl.so.3" | tee "$LOGS/$TAG.stripped"
readelf -n "$OUT/lib/libcrypto.so.3" | sed -n 's/.*Build ID: //p' | tee -a "$LOGS/$TAG.stripped"
readelf -n "$OUT/lib/libssl.so.3" | sed -n 's/.*Build ID: //p' | tee -a "$LOGS/$TAG.stripped"

echo "== build configuration (recorded from the values this build used)"
python3 - "$LOGS/$TAG.build-config.json" "$OUT/cc.sh" "$OUT/ar.sh" \
  "$SHELLDIR/libcrypto.ld" "$SHELLDIR/libssl.ld" "$LOGS/$TAG.implemented-surface.json" \
  "$ROOT" "$TARGET" "$SHELLDIR" "$SDE" "$JOBS" "$OUT/tmp" "frc4-$TAG" <<'PY'
import json
import sys

(out, cc, ar, version_script, libssl_version_script, surface, root, target, shell,
 sde, jobs, tmpdir, hostname) = sys.argv[1:14]
document = {
    "profile": "release",
    "debug": "2",
    "incremental": "false (cargo release default; CARGO_INCREMENTAL unset)",
    "overflow_checks": True,
    "panic": "unwind (crate default)",
    "features": [],
    "dependencies": [],
    "remap": [
        f"{root}=/build/src",
        f"{target}=/build/target",
        f"{shell}=/build/src",
    ],
    "offline": True,
    "source_date_epoch": sde,
    "cargo_build_jobs": jobs,
    "env": {
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "HOSTNAME": hostname,
        "TMPDIR": tmpdir,
    },
    "cc_wrapper_path": cc,
    "ar_wrapper_path": ar,
    "version_script": version_script,
    "libssl_version_script": libssl_version_script,
    "implemented_surface_used_for_link": surface,
}
with open(out, "w", encoding="utf-8") as handle:
    json.dump(document, handle, indent=1)
    handle.write("\n")
PY

echo "== emit the candidate receipt (from the artifacts just written)"
EMIT=(--write --root "$ROOT" --target-dir "$TARGET" --out-dir "$DEST"
      --inputs "$LOGS/$TAG.build-inputs.json" --config "$LOGS/$TAG.build-config.json"
      --receipt-dir "$RECEIPT_DIR")
if [ -n "$REPRODUCE_OF" ]; then
  EMIT+=(--reproduce-of "$REPRODUCE_OF")
  if [ -n "$REPRODUCE_OUT" ]; then
    EMIT+=(--reproduce-out "$REPRODUCE_OUT")
  fi
fi
python3 "$ROOT/forensics/tools/frc_candidate_receipt.py" "${EMIT[@]}" \
  | tee "$LOGS/$TAG.receipt.log"

touch "$OUT/.frc-build-complete"
echo "FRC_BUILD_OK tag=$TAG"
