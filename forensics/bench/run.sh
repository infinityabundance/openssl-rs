#!/bin/sh
# Build + run the EVP microbenchmark against a chosen libcrypto/headers pair.
#
# Usage: run.sh <libdir> <incdir> [label] [sha_iter] [aes_iter] [ecdsa_iter] [rsa_iter]
#
#   <libdir>  directory containing libcrypto.so.3 (and/or libcrypto.so)
#   <incdir>  directory such that <incdir>/openssl/evp.h exists
#   [label]   free-form label printed as a comment (defaults to <libdir>)
#   [*_iter]  optional per-op iteration counts, forwarded to the binary
#
# The binary is built into a throwaway temp directory and deleted on exit; no
# built artefact is written into the repository. compile and run happen in the
# caller's environment (the orchestrator wraps this call in a memory-capped
# systemd scope).
set -eu

if [ "$#" -lt 2 ]; then
    echo "usage: $0 <libdir> <incdir> [label] [sha_iter] [aes_iter] [ecdsa_iter] [rsa_iter]" >&2
    exit 2
fi

libdir="$1"
incdir="$2"
shift 2

label="$libdir"
if [ "$#" -gt 0 ]; then
    label="$1"
    shift
fi

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if [ ! -f "$here/microbench.c" ]; then
    echo "run.sh: microbench.c not found next to script ($here)" >&2
    exit 2
fi
if [ ! -f "$incdir/openssl/evp.h" ]; then
    echo "run.sh: missing $incdir/openssl/evp.h" >&2
    exit 2
fi

tmp=$(mktemp -d "${TMPDIR:-/var/tmp}/mb.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

CC="${CC:-cc}"
echo "# label=$label"
echo "# libdir=$libdir"
echo "# incdir=$incdir"
echo "# cc=$($CC --version 2>/dev/null | head -1)"

# Resolve the actual shared object. Linking via -lcrypto requires a
# libcrypto.so link; a versioned-only directory (e.g. libcrypto.so.3) would
# otherwise silently fall back to a system libcrypto. Link the concrete file
# so the intended library is recorded as DT_NEEDED.
libfile=""
for cand in libcrypto.so.3 libcrypto.so.4 libcrypto.so; do
    if [ -e "$libdir/$cand" ]; then
        libfile="$libdir/$cand"
        break
    fi
done
if [ -z "$libfile" ]; then
    echo "run.sh: no libcrypto.{so,so.3,so.4} in $libdir" >&2
    exit 2
fi
echo "# libfile=$libfile"

# -Wl,-rpath is absolute so the intended libcrypto is resolved at run time.
"$CC" -O2 -I"$incdir" "$here/microbench.c" \
    "$libfile" -Wl,-rpath,"$libdir" \
    -o "$tmp/microbench"

if [ "$#" -gt 0 ]; then
    "$tmp/microbench" "$@"
else
    "$tmp/microbench"
fi
