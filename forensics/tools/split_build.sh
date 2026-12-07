#!/bin/sh
# split_build.sh — reproduce the tracked split libssl.so.3.
#
# STATUS: UNVERIFIED TRANSCRIPTION. This script transcribes, without running it,
# the manual commands recorded in:
#
#   * forensics/rt-split/SPLIT-MILESTONE.md  (the canonical clean split)
#   * forensics/rt-split/SPLIT-LINK-ATTEMPT.md (the earlier, superseded attempt)
#
# It has NOT been executed end-to-end. Its only checked property is that it
# parses (`sh -n`). Treat a successful run as one data point to be recorded, not
# as a certificate.
#
# RUNNING REQUIRES THE MEMORY ADMISSION FLOOR. This compiles and links a Rust
# crate. Do not run it on the host. Use the court container and satisfy
# AGENTS.md §6.1 and §24: read `free -g` first, derive the cap from live
# availability, run one heavy command at a time, and refuse to start if the
# floor is not met.
#
# A REBUILD CHANGES THE ARTIFACT DIGEST. The tracked bytes are pinned by
# artifacts/split/IDENTITY.json (sha256, size, source identity). Running this
# script therefore makes that manifest stale. Do not retarget the gate silently:
# after a deliberate rebuild, regenerate IDENTITY.json and record the new
# digest, size and source identity in a receipt.
#
# Deliberately NOT included: no optimisation flag beyond what is recorded, no
# change to `--allow-multiple-definition`, no extra linker option, no
# `-C panic=abort` change. The link line is the recorded one with only the
# output path parameterised.
#
# The shell object. The split receipts assumed court/phase2/libssl.shell.o
# already existed and did not record a command producing it; its recorded
# producer is the libssl branch of forensics/tools/build_phase2.sh. This script
# now BUILDS that object itself (step 2) from the recorded invocation, rather
# than consuming it from the gitignored court/ tree:
#
#   rustc --edition 2021 --emit=obj --crate-type lib -O -C panic=abort \
#     --crate-name libssl_shell -o court/phase2/libssl.shell.o \
#     shell/libssl.shell.rs
#
# The recorded working directory is artifacts/phase2, so from the repo root the
# source is artifacts/phase2/shell/libssl.shell.rs. `-C panic=abort` is
# transcribed as recorded -- it is the object's recorded mode, not a decision
# made by this script. That shell source is itself a generated, gitignored
# artifact (forensics/tools/phase2_shell.py); this script requires it to exist
# and fails loudly if it does not.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

# Paths, all relative to the repo root. ARCHIVE and SHELL_OBJ are produced by
# this script (steps 1 and 2); only VERSION_SCRIPT and LIBCRYPTO must pre-exist.
ARCHIVE="target/release/libopenssl_rs.a"
SHELL_OBJ="court/phase2/libssl.shell.o"
SHELL_SRC="artifacts/phase2/shell/libssl.shell.rs"
VERSION_SCRIPT="artifacts/phase2/libssl.ld"
LIBCRYPTO="artifacts/phase2/libcrypto.so.3"

usage() {
	cat >&2 <<'EOF'
usage: forensics/tools/split_build.sh <output-directory>
       forensics/tools/split_build.sh --check-inputs

The output directory must not exist, or must be empty. The script writes
<output-directory>/libssl.so.3 and prints its sha256, size, DT_NEEDED and
unresolved count. --check-inputs exits 2 if a recorded prerequisite is absent.
EOF
}

check_inputs() {
	missing=0
	# Only what the script does not build itself: the version script and the
	# pinned libcrypto the link resolves against.
	for rel in "$VERSION_SCRIPT" "$LIBCRYPTO"; do
		if [ -f "$ROOT/$rel" ]; then
			printf 'ok      %s\n' "$rel"
		else
			printf 'MISSING %s\n' "$rel" >&2
			missing=1
		fi
	done
	if [ "$missing" -ne 0 ]; then
		echo "refusing: recorded build prerequisites are absent; not starting a partial build" >&2
		exit 2
	fi
}

case "${1:-}" in
--check-inputs)
	check_inputs
	exit 0
	;;
-h | --help)
	usage
	exit 0
	;;
"")
	usage
	exit 2
	;;
esac

if [ "$#" -ne 1 ]; then
	usage
	exit 2
fi

OUT=$1

check_inputs

if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null || true)" ]; then
	echo "refusing: output directory '$OUT' exists and is non-empty" >&2
	exit 1
fi
mkdir -p "$OUT"

cd "$ROOT"

# --- Step 1: build the SSL-gated archive -----------------------------------
# Verbatim from SPLIT-MILESTONE.md line 94. The gates are committed source
# (src/lib.rs + build.rs), so no scratch tree rewriting is involved.
RUSTFLAGS="--cfg ossl_rs_artifact_ssl" cargo build --release

# --- Step 2: build the libssl shell object ---------------------------------
# Verbatim from the libssl branch of forensics/tools/build_phase2.sh (lines
# 87-89), whose working directory is artifacts/phase2; hence the source path
# below. Same flags, same -C panic=abort, same source. This object is an input
# of the recorded link, not a link flag, so it is built here rather than taken
# from a gitignored court/ path.
mkdir -p court/phase2
if [ ! -f "$SHELL_SRC" ]; then
	echo "refusing: shell source '$SHELL_SRC' is absent" >&2
	echo "generate it with: python3 forensics/tools/implemented_surface.py &&" >&2
	echo "                  python3 forensics/tools/phase2_shell.py" >&2
	exit 1
fi
if ! rustc --edition 2021 --emit=obj --crate-type lib -O -C panic=abort \
	--crate-name libssl_shell -o "$SHELL_OBJ" "$SHELL_SRC"; then
	echo "refusing: rustc failed to build the libssl shell object" >&2
	exit 1
fi
if [ ! -f "$SHELL_OBJ" ]; then
	echo "refusing: rustc produced no '$SHELL_OBJ'" >&2
	exit 1
fi

# --- Step 3: link the split DSO --------------------------------------------
# Verbatim from SPLIT-MILESTONE.md lines 95-101. Only the -o target is
# parameterised; every flag is as recorded.
cc -shared -o "$OUT/libssl.so.3" \
	-Wl,--whole-archive "$ARCHIVE" -Wl,--no-whole-archive \
	"$SHELL_OBJ" \
	-Wl,--version-script=artifacts/phase2/libssl.ld -Wl,-soname,libssl.so.3 \
	-Wl,--allow-multiple-definition -Wl,--no-as-needed \
	-Lartifacts/phase2 -lcrypto -Wl,--as-needed -lpthread -ldl -lm -lrt -lutil

# --- Step 4: verification ---------------------------------------------------
# Instruments as recorded in the split receipts:
#   readelf -d        DT_NEEDED      (build_phase2.sh echo; MILESTONE)
#   ldd -r            unresolved     (SPLIT-OWNERSHIP.md line 22)
#   readelf -sW       full symtab    (BINARY-STATE-INVENTORY.md lines 16-22)
#   nm -C --defined-only            (BINARY-STATE-INVENTORY.md line 165)
#   split_artifact_check.py         (SPLIT-MILESTONE.md lines 137-171)
ART="$OUT/libssl.so.3"

echo
echo "artifact: $ART"
echo "size: $(stat -c %s "$ART") bytes"
echo "sha256: $(sha256sum "$ART" | cut -d' ' -f1)"
echo "DT_NEEDED:"
readelf -d "$ART" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p'

echo "readelf -sW (symbol summary):"
readelf -sW "$ART" | sed -n '1,4p'

echo "nm -C --defined-only count: $(nm -C --defined-only "$ART" | wc -l)"

# Resolve the pinned libcrypto in-prefix (SPLIT-OWNERSHIP.md: DT_NEEDED
# "resolving in-prefix"). ldd -r can exit non-zero on an unresolved symbol;
# record the output either way and let the final count decide.
LDD_OUT=$(mktemp)
if LD_LIBRARY_PATH="$ROOT/artifacts/phase2${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
	ldd -r "$ART" >"$LDD_OUT" 2>&1; then
	:
else
	echo "note: 'ldd -r' reported a non-zero status (see output below)" >&2
fi

unresolved=$(grep -c 'undefined symbol' "$LDD_OUT" || true)
echo "unresolved (ldd -r, 'undefined symbol' lines): $unresolved"
if [ "$unresolved" -ne 0 ]; then
	grep 'undefined symbol' "$LDD_OUT" >&2
fi
rm -f "$LDD_OUT"

# The five link properties, recomputed from the built artifact. This is the
# recorded instrument; it independently re-derives DT_NEEDED, unresolved,
# crypto-implementation, authority-surface and duplicate-definition counts.
# NOTE: no --identity here, because a rebuild intentionally produces a new
# digest; IDENTITY.json must be regenerated deliberately afterwards.
# A split libssl must define none of libcrypto's bodies, so a duplicate is a
# failure; the tool exits 1 on one and `set -e` aborts. Inability to run is also
# fail-closed: it prints NOT_RUN naming what was skipped and aborts, never a pass.
if [ -f "forensics/tools/split_artifact_check.py" ] && [ -f "$LIBCRYPTO" ]; then
	python3 forensics/tools/split_artifact_check.py \
		--libssl "$ART" --libcrypto "$LIBCRYPTO"
else
	echo "split_artifact_check.py: NOT_RUN — WARNING: duplicate-definition (and the other four link properties) NOT verified on $ART: tool or pinned libcrypto absent; not a pass" >&2
	exit 2
fi
