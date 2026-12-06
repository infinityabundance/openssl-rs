#!/bin/sh
#
# DS-CURL-HYBRID: a real RFC 10024 hybrid TLS 1.3 handshake with the
# candidate-linked unmodified curl as CLIENT and the distribution OpenSSL 4.1.1
# peer as SERVER. One hybrid group per run (no classical fallback available).
#
# Run inside the court after build_candidate.sh and the curl build.sh:
#   sh docker/openssl-rs-court.sh exec sh /work/court/curl-hybrid/hybrid_probe.sh
#
set -u

B=/work/court/hybrid-interop/peer-bundle
CURL=${CURL:-/work/court/curl-hybrid/curl/curl-8.22.0/src/curl}
WORK=${WORK:-/work/court/curl-hybrid/probe}
GROUPS=${GROUPS:-"X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024"}
NEG_PEER_GROUP=${NEG_PEER_GROUP:-curveSM2MLKEM768}
NEG_CURL_GROUP=${NEG_CURL_GROUP:-X25519MLKEM768}
BASE_PORT=${BASE_PORT:-9451}

rm -rf "$WORK"; mkdir -p "$WORK"; cd "$WORK"

peer() { "$B/ld.so" --library-path "$B/lib" "$B/bin/openssl" "$@"; }

[ -x "$CURL" ] || { echo "PROBE FAIL: curl not found at $CURL" >&2; exit 2; }
[ -x "$B/ld.so" ] || { echo "PROBE FAIL: peer bundle missing" >&2; exit 2; }

echo "=== identity ==="
"$CURL" -V
ldd "$CURL" | grep -E 'libssl|libcrypto'
peer version -a | sed -n '1,2p'
sha256sum "$B/bin/openssl" "$B/lib/libssl.so.4" "$B/lib/libcrypto.so.4"

# Throwaway CA + server certificate, server cert SAN IP:127.0.0.1.
peer req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 7 \
    -subj "/CN=DS-CURL-HYBRID test CA" -addext "basicConstraints=critical,CA:TRUE" \
    >/dev/null 2>&1
peer req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
    -subj "/CN=127.0.0.1" >/dev/null 2>&1
printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' \
    > server.ext
peer x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days 7 -extfile server.ext >/dev/null 2>&1

fail=0
port=$BASE_PORT
for g in $GROUPS; do
    echo "=== group $g (port $port) ==="
    ( exec "$B/ld.so" --library-path "$B/lib" "$B/bin/openssl" s_server \
        -accept "$port" -cert server.crt -key server.key \
        -tls1_3 -groups "$g" -www -trace ) > "srv.$g.log" 2>&1 &
    srv=$!
    sleep 2
    if grep -q "Address already in use" "srv.$g.log"; then
        echo "PROBE FAIL: port $port already in use"; fail=$((fail + 1)); continue
    fi

    "$CURL" -v --cacert ca.crt --tlsv1.3 --tls-max 1.3 --curves "$g" \
        -o "body.$g" \
        -w 'curl_exit_marker http_code=%{http_code} size_download=%{size_download} ssl_verify=%{ssl_verify_result}\n' \
        "https://127.0.0.1:$port/" > "curl.$g.out" 2> "curl.$g.err"
    rc=$?

    kill "$srv" 2>/dev/null || true
    wait "$srv" 2>/dev/null || true

    code=$(awk '{for(i=1;i<=NF;i++){if($i ~ /^http_code=/){sub("http_code=","",$i);print $i}}}' "curl.$g.out")
    size=$(awk '{for(i=1;i<=NF;i++){if($i ~ /^size_download=/){sub("size_download=","",$i);print $i}}}' "curl.$g.out")
    verify=$(awk '{for(i=1;i<=NF;i++){if($i ~ /^ssl_verify=/){sub("ssl_verify=","",$i);print $i}}}' "curl.$g.out")
    bytes=$(wc -c < "body.$g" 2>/dev/null || echo 0)

    curl_group=$(sed -n 's/^\* SSL connection using .* \/ \([^/]*\) \/.*$/\1/p' "curl.$g.err" | head -1 | sed 's/ *$//')
    peer_group=$(awk '/ServerHello,/{f=1} f&&/NamedGroup: /{sub(/^ +/,"");print;exit}' "srv.$g.log")
    start_ok=0; end_ok=0
    grep -q '<HTML><BODY BGCOLOR="#ffffff">' "body.$g" && start_ok=1
    grep -q '</pre></BODY></HTML>' "body.$g" && end_ok=1

    echo "curl_exit=$rc http_code=$code size_download=$size body_bytes=$bytes ssl_verify=$verify"
    echo "curl_reports_group='$curl_group'"
    echo "peer_witness='$peer_group'"
    echo "body_start_marker=$start_ok body_end_marker=$end_ok"

    ok=1
    [ "$rc" -eq 0 ] || ok=0
    [ "$code" = 200 ] || ok=0
    [ "$size" = "$bytes" ] || ok=0
    [ "$curl_group" = "$g" ] || ok=0
    [ -n "$peer_group" ] || ok=0
    [ "$start_ok" = 1 ] || ok=0
    [ "$end_ok" = 1 ] || ok=0
    if [ "$ok" = 1 ]; then echo "RESULT $g PASS"; else echo "RESULT $g FAIL"; fail=$((fail + 1)); fi

    port=$((port + 1))
done

# Negative control: the peer offers ONLY a hybrid the candidate does not
# implement; curl is pinned to X25519MLKEM768. The handshake must fail cleanly.
echo "=== negative control: peer=$NEG_PEER_GROUP only, curl --curves $NEG_CURL_GROUP ==="
( exec "$B/ld.so" --library-path "$B/lib" "$B/bin/openssl" s_server \
    -accept "$port" -cert server.crt -key server.key \
    -tls1_3 -groups "$NEG_PEER_GROUP" -www -trace ) > "srv.neg.log" 2>&1 &
srv=$!
sleep 2
if grep -q "Address already in use" "srv.neg.log"; then
    echo "PROBE FAIL: port $port already in use"; fail=$((fail + 1))
fi
"$CURL" -v --cacert ca.crt --tlsv1.3 --tls-max 1.3 --curves "$NEG_CURL_GROUP" \
    -o "body.neg" \
    -w 'http_code=%{http_code} size_download=%{size_download}\n' \
    "https://127.0.0.1:$port/" > "curl.neg.out" 2> "curl.neg.err"
negrc=$?
kill "$srv" 2>/dev/null || true
wait "$srv" 2>/dev/null || true
if [ -f body.neg ]; then negbody=$(wc -c < body.neg); else negbody=0; fi
negpeer=$(grep -o 'error:0A000065:SSL routines:final_key_share:no suitable key share:ssl/statem/extensions.c:[0-9]*' "srv.neg.log" | head -1)
negsent=$(grep -m1 "NamedGroup: $NEG_CURL_GROUP" "srv.neg.log" | sed 's/^ *//')
negerr=$(grep -m1 -E "alert handshake failure|no suitable key share" "curl.neg.err" | sed 's/^ *//')
echo "neg_curl_exit=$negrc neg_body_bytes=$negbody"
echo "neg_curl_sent='${negsent:-<none>}'"
echo "neg_peer_error='${negpeer:-<none>}'"
echo "neg_curl_error='${negerr:-<none>}'"
sed -n '1,6p' "curl.neg.err"
negok=1
[ "$negrc" -ne 0 ] || negok=0
[ "$negbody" -eq 0 ] || negok=0
[ -n "$negsent" ] || negok=0
[ -n "$negpeer" ] || negok=0
if [ "$negok" = 1 ]; then echo "RESULT negative PASS"; else echo "RESULT negative FAIL"; fail=$((fail + 1)); fi

echo "SUMMARY failures=$fail"
[ "$fail" -eq 0 ] || exit 1
echo "hybrid_probe.sh: OK"
