#!/bin/sh
#
# openssl-rs — build an UNMODIFIED curl 8.10.1 against the candidate install,
# as the consumer identity the curl closure analyses.
#
# This mirrors build_openssh_closure.sh: the recipe that produced the analysed
# binary lives in a tracked path so the artefact identity is reproducible.
# The curl consumer is its **shared libcurl** (`lib/.libs/libcurl.so.4.8.0`),
# not the `curl` tool; the closure analyses the DSO that imports the candidate
# libssl/libcrypto symbols.
#
# Everything runs inside the court container:
#
#   bash docker/openssl-rs-court.sh exec \
#     sh /work/forensics/tools/build_curl_closure.sh closure-<run-id>
#
# usage: build_curl_closure.sh <role-tag>
#
# The role tag is an identity label for the tree that receives the build
# (court/tmp/curl-closure/<role-tag>/curl-<version>), not a different recipe.
#
# Pinned source: curl 8.10.1 release tarball.  The digest is the one the repo
# already records for `recipe:curl:8.10.1`
# (forensics/downstream/build-link-atlas.json recipe catalogue and
# forensics/tools/downstream_census.py):
#   source:https://curl.se/download/curl-8.10.1.tar.gz#d15ebab765d793e2e96db090f0e172d127859d78ca6f6391d7eafecfd894bbc0
# It is verified before extraction; a mismatch aborts.
#
# The configure flags are the recipe's own (forensics/tools/downstream_census.py,
# `family: curl, version: 8.10.1`), minus the harness-injected `{prefix}` which
# here is the candidate install, plus `--prefix` for the build's install tree.
# The recipe does not pass --disable-shared/--disable-static: curl builds its
# shared libcurl by default, and that DSO is the consumer under test.
# CPPFLAGS/LDFLAGS bind the candidate include/lib directories and put the
# candidate lib directory on the run path, matching the Phase-17 downstream
# recipe (courts/phase17/downstream/git/build.sh, which builds a shared libcurl
# against the same candidate).
set -eu

CURL_VERSION=${CURL_VERSION:-8.10.1}
CURL_SHA256=${CURL_SHA256:-d15ebab765d793e2e96db090f0e172d127859d78ca6f6391d7eafecfd894bbc0}
CURL_URL=${CURL_URL:-https://curl.se/download/curl-$CURL_VERSION.tar.gz}

CANDIDATE=${CANDIDATE:-/work/artifacts/phase2/install}
WORK=${WORK:-/work/court/tmp/curl-closure}
TAG=${1:?usage: build_curl_closure.sh <role-tag>}

if [ ! -f "$CANDIDATE/lib/libcrypto.so.3" ] || [ ! -f "$CANDIDATE/lib/libssl.so.3" ]; then
    echo "build_curl_closure.sh: '$CANDIDATE' does not hold libcrypto.so.3/libssl.so.3" >&2
    exit 2
fi
if [ ! -f "$CANDIDATE/include/openssl/ssl.h" ]; then
    echo "build_curl_closure.sh: '$CANDIDATE' does not hold include/openssl/ssl.h" >&2
    exit 2
fi

mkdir -p "$WORK/dl"
cd "$WORK/dl"
if [ ! -f "curl-$CURL_VERSION.tar.gz" ]; then
    echo "build_curl_closure.sh: fetching $CURL_URL"
    curl -fsSL -o "curl-$CURL_VERSION.tar.gz" "$CURL_URL"
fi
echo "$CURL_SHA256  curl-$CURL_VERSION.tar.gz" | sha256sum -c -

ROOT="$WORK/$TAG"
rm -rf "$ROOT"
mkdir -p "$ROOT"
cd "$ROOT"
tar xf "$WORK/dl/curl-$CURL_VERSION.tar.gz"
SRC="$ROOT/curl-$CURL_VERSION"
PREFIX="$ROOT/install"

cd "$SRC"
export CPPFLAGS="-I$CANDIDATE/include ${CPPFLAGS:-}"
export LDFLAGS="-L$CANDIDATE/lib -Wl,-rpath,$CANDIDATE/lib ${LDFLAGS:-}"
./configure \
    --prefix="$PREFIX" \
    --with-openssl="$CANDIDATE" \
    --without-libpsl \
    --without-zstd \
    --without-brotli \
    --disable-ldap \
    --disable-ldaps \
    --without-libidn2 \
    --without-nghttp2 \
    --silent \
    > "$ROOT/configure.log" 2>&1
grep -iE "SSL:|OpenSSL|libcurl version|built with one SSL backend" \
    "$ROOT/configure.log" | head -20 || true

make -j"$(nproc)" > "$ROOT/make.log" 2>&1
make install > "$ROOT/install.log" 2>&1

# The shared libcurl is the consumer.  The pinned curl 8.10.1 libtool version
# produces exactly lib/.libs/libcurl.so.4.8.0; a different name is a different
# recipe and must fail loudly rather than analyse the wrong file.
ARTIFACT="$SRC/lib/.libs/libcurl.so.4.8.0"
if [ ! -f "$ARTIFACT" ]; then
    echo "build_curl_closure.sh: expected artifact '$ARTIFACT' is absent" >&2
    ls -l "$SRC/lib/.libs" >&2 || true
    exit 3
fi
ARTIFACT_REAL=$(readlink -f "$ARTIFACT")
ARTIFACT_SHA=$(sha256sum "$ARTIFACT_REAL" | cut -d' ' -f1)

# The candidate install as the closure's --install path spells it (repo-relative
# in the court, where the checkout is /work).  The receipt compares this against
# its own rel(install, repo) and refuses a mismatch.
case "$CANDIDATE" in
    /work/*) CANDIDATE_REL=${CANDIDATE#/work/} ;;
    *) CANDIDATE_REL=$CANDIDATE ;;
esac

# A build record binds the analysed DSO's digest and the candidate prefix to the
# closure receipt (consumer_closure.py --build-record).  It is written next to
# the build tree, never committed; the workflow passes it by repo-relative path.
python3 - "$ROOT/build-record.json" "$CANDIDATE_REL" "$CANDIDATE" \
    "$ARTIFACT_REAL" "$ARTIFACT_SHA" "$CURL_URL" "$CURL_SHA256" <<'PY'
import json
import subprocess
import sys

(out, candidate_rel, candidate_abs, artifact, artifact_sha,
 source_url, source_sha256) = sys.argv[1:8]


def dynamic(field):
    try:
        proc = subprocess.run(["readelf", "-d", artifact],
                              capture_output=True, text=True)
    except OSError:
        return []
    values = []
    for line in proc.stdout.splitlines():
        if field in line and "[" in line and "]" in line:
            values.append(line.split("[", 1)[1].rsplit("]", 1)[0])
    return values


record = {
    "schema": "openssl-rs/closure-build-record/v1",
    "family": "curl",
    "recipe_id": "recipe:curl:8.10.1",
    "source_url": source_url,
    "source_sha256": source_sha256,
    "artifact_path": artifact,
    "artifact_sha256": artifact_sha,
    "install_prefix": candidate_rel,
    "candidate_install": candidate_abs,
    "dt_needed": dynamic("(NEEDED)"),
    "runpath": dynamic("(RUNPATH)") + dynamic("(RPATH)"),
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(record, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY

echo "build_curl_closure.sh: --- curl -V ---"
LD_LIBRARY_PATH="$PREFIX/lib" "$PREFIX/bin/curl" -V || true
echo "build_curl_closure.sh: --- ldd ---"
ldd "$ARTIFACT_REAL" | grep -E "libcrypto|libssl" || true
echo "build_curl_closure.sh: --- dynamic section ---"
readelf -d "$ARTIFACT_REAL" | grep -E "NEEDED|RPATH|RUNPATH" || true
echo "build_curl_closure.sh: --- digests ---"
sha256sum "$ARTIFACT_REAL"
echo "build_curl_closure.sh: artifact=$ARTIFACT_REAL sha256=$ARTIFACT_SHA"
echo "build_curl_closure.sh: build_record=$ROOT/build-record.json source=$SRC prefix=$PREFIX"
