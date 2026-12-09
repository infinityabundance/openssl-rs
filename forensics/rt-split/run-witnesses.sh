#!/bin/sh
# run-witnesses.sh — build and run the seven rt-split runtime witnesses against
# one lib directory, recording the 0/1/77 exit-status contract per case.
#
# usage: run-witnesses.sh <libdir> <label> [outdir]
#
#   0  every applicable assertion passed
#   1  an applicable assertion failed (or the child died)
#  77  nothing applicable (all probes N/A by construction)
#
# A witness verdict is a runtime-state observation, not a safety result.
set -u

LIB=${1:?usage: run-witnesses.sh <libdir> <label> [outdir]}
LABEL=${2:?usage: run-witnesses.sh <libdir> <label> [outdir]}
OUT=${3:-/tmp/witness-$LABEL}
CC=${CC:-gcc}
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
MODULES=${OPENSSL_MODULES:-/work/artifacts/phase2/install/lib/ossl-modules}
SHIM="$OUT/crypto-shim.so"

mkdir -p "$OUT" || exit 1

build() {
    name=$1; shift
    "$CC" -O0 -g -std=gnu11 -Wall -Wextra -Wno-unused-parameter \
        -o "$OUT/$name" "$@" -ldl 2>"$OUT/$name.build"
    rc=$?
    [ $rc -eq 0 ] || echo "BUILD FAILED $name (see $OUT/$name.build)" >&2
    return $rc
}

run_case() {
    case=$1; wname=$2; shift 2
    "$@" >"$OUT/$case.log" 2>&1
    rc=$?
    n_a=$(grep -c "N/A by construction" "$OUT/$case.log" 2>/dev/null || true)
    printf '%s\t%s\t%s\t%s\n' "$LABEL" "$case" "$rc" "${n_a:-0}"
}

build runtime        "$SRC/runtime-witness.c"           || exit 1
build allocator      "$SRC/allocator-witness.c"         || exit 1
build obj            "$SRC/obj-witness.c"               || exit 1
build rng            "$SRC/rng-witness.c"               || exit 1
build provider       "$SRC/provider-witness.c"          || exit 1
build init-thread    "$SRC/init-thread-witness.c"       || exit 1
build interposition  "$SRC/interposition-probe.c"       || exit 1
"$CC" -O0 -g -shared -fPIC -o "$SHIM" "$SRC/crypto-interposer.c" 2>"$OUT/shim.build" \
    || { echo "BUILD FAILED crypto-shim" >&2; exit 1; }

export LD_LIBRARY_PATH="$LIB"
export WITNESS_LIB="$LIB"
export OPENSSL_MODULES="$MODULES"

printf '# witness\tverdict-run\texit\tn_a_lines\n'
run_case runtime        runtime        "$OUT/runtime"
run_case allocator-default allocator   "$OUT/allocator" default
run_case allocator-install allocator   "$OUT/allocator" install
run_case obj            obj             "$OUT/obj"
run_case rng            rng             "$OUT/rng"
run_case provider       provider        "$OUT/provider"
run_case init-thread    init-thread     "$OUT/init-thread"
run_case interposition-control interposition "$OUT/interposition" control
( export LD_PRELOAD="$SHIM"; run_case interposition-shim interposition "$OUT/interposition" shim )
