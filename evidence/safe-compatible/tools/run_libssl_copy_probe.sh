#!/bin/sh
#
# run_libssl_copy_probe.sh — build and run the embedded-copy probes.
#
# Runs INSIDE the court container (docker/openssl-rs-court.sh exec), because it
# compiles and executes. Writes only under /court/libssl-copy-probe.
#
# For each prefix it builds the probe with the same link line curl uses
# (-lssl -lcrypto, rpath to the prefix lib) and runs the in-process tests, the
# cleanup mode, and the dlopen/dlclose probe.
#
# usage: sh run_libssl_copy_probe.sh [candidate|authority|both]
#
set -eu

# `CAND` may be overridden to point at a freshly built pair (a new
# `artifacts/install-<id>` directory) without editing the frozen default. The
# authority is fixed by the frozen authority prefix.
CAND=${CAND:-/work/artifacts/install-2ec587d7-adc238f3}
AUTH=/work/forensics/authorities/prefix/openssl-3.6.4-production
OUT=/court/libssl-copy-probe
SRC=/work/evidence/safe-compatible/tools
WHICH=${1:-both}

mkdir -p "$OUT"
# A file that exists but is not a certificate: parsing fails and libssl raises.
printf -- '-----BEGIN CERTIFICATE-----\nnotbase64\n-----END CERTIFICATE-----\n' >"$OUT/junk.pem"

if [ ! -f "$OUT/cert.pem" ]; then
    # The frozen prefix ships no ssl/openssl.cnf; req needs a config.
    cat >"$OUT/req.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = libssl-copy-probe
[v3]
basicConstraints = critical,CA:TRUE
EOF
    if ! LD_LIBRARY_PATH="$AUTH/lib" "$AUTH/bin/openssl" req -x509 \
        -config "$OUT/req.cnf" \
        -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$OUT/key.pem" -out "$OUT/cert.pem" -days 1 \
        -subj /CN=libssl-copy-probe >/dev/null 2>&1; then
        echo "cert generation failed" >&2
        exit 2
    fi
fi

build() {
    tag=$1
    prefix=$2
    cc -O0 -g -o "$OUT/probe-$tag" "$SRC/libssl_copy_probe.c" \
        -I"$prefix/include" -L"$prefix/lib" \
        -Wl,-rpath,"$prefix/lib" -Wl,-rpath-link,"$prefix/lib" \
        -lssl -lcrypto
    # The unload probe links libcrypto only, so dlclose(libssl) can unload it.
    cc -O0 -g -o "$OUT/unload-$tag" "$SRC/unload_probe.c" \
        -I"$prefix/include" -L"$prefix/lib" \
        -Wl,-rpath,"$prefix/lib" -Wl,-rpath-link,"$prefix/lib" \
        -lcrypto -ldl
}

run_case() {
    tag=$1
    prefix=$2
    echo "================ $tag ================"
    echo "-- resolved objects --"
    LD_LIBRARY_PATH="$prefix/lib" ldd "$OUT/probe-$tag" | \
        grep -E 'libssl|libcrypto' || true
    echo "-- in-process --"
    LD_LIBRARY_PATH="$prefix/lib" "$OUT/probe-$tag" "$OUT/cert.pem" "$OUT/junk.pem" || \
        echo "PROBE EXIT=$?"
    echo "-- cleanup --"
    LD_LIBRARY_PATH="$prefix/lib" "$OUT/probe-$tag" cleanup || \
        echo "PROBE EXIT=$?"
    echo "-- reinit after cleanup --"
    LD_LIBRARY_PATH="$prefix/lib" "$OUT/probe-$tag" reinit || \
        echo "PROBE EXIT=$?"
    echo "-- unload (dlopen/dlclose libssl) --"
    LD_LIBRARY_PATH="$prefix/lib" "$OUT/unload-$tag" "$prefix/lib/libssl.so.3" "$OUT/junk.pem" || \
        echo "PROBE EXIT=$?"
    # RAND: a fresh process per invocation. `ssl` drives libssl's RAND path (a
    # ClientHello); `crypto` is the positive control that the observed
    # `reseed_counter` moves when the public child is instantiated from the
    # primary. A non-zero `ssl` delta means libssl drew from the primary this
    # libcrypto's `RAND_get0_primary(NULL)` names.
    echo "-- randshare ssl (does libssl's handshake advance libcrypto's primary?) --"
    LD_LIBRARY_PATH="$prefix/lib" "$OUT/probe-$tag" randshare ssl || \
        echo "PROBE EXIT=$?"
    echo "-- randshare crypto (positive control: libcrypto RAND_bytes) --"
    LD_LIBRARY_PATH="$prefix/lib" "$OUT/probe-$tag" randshare crypto || \
        echo "PROBE EXIT=$?"
    # PROVIDER: the module directory is the only place a loadable provider can
    # live. A prefix without it cannot run this case at all; that is NOT_RUN, not
    # a pass.
    if [ -d "$prefix/lib/ossl-modules" ]; then
        echo "-- providershare (legacy loaded through libcrypto) --"
        OPENSSL_MODULES="$prefix/lib/ossl-modules" LD_LIBRARY_PATH="$prefix/lib" \
            "$OUT/probe-$tag" providershare || echo "PROBE EXIT=$?"
        echo "-- providerfallback (legacy-only disables fallback; does libssl share the store?) --"
        OPENSSL_MODULES="$prefix/lib/ossl-modules" LD_LIBRARY_PATH="$prefix/lib" \
            "$OUT/probe-$tag" providerfallback || echo "PROBE EXIT=$?"
    else
        echo "-- providershare: NOT_RUN (no $prefix/lib/ossl-modules) --"
        echo "-- providerfallback: NOT_RUN (no $prefix/lib/ossl-modules) --"
    fi
}

case "$WHICH" in
candidate) build candidate "$CAND"; run_case candidate "$CAND" ;;
authority) build authority "$AUTH"; run_case authority "$AUTH" ;;
both)
    build candidate "$CAND"
    build authority "$AUTH"
    run_case candidate "$CAND"
    run_case authority "$AUTH"
    ;;
*) echo "unknown selector: $WHICH" >&2; exit 2 ;;
esac
