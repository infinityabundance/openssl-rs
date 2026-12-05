#!/bin/sh
#
# Run OpenSSH's own regress/unittests binaries, one per process, from an
# unmodified tree built by courts/phase17/downstream/openssh/build.sh.
#
# This is the unit-test binary suite (what `make unit` would run), not the
# network regress suite.  Mirrors courts/phase17/downstream/openssh/regress_unit.sh
# but parameterised by tree and log directory so the candidate and authority
# arms can be run side by side with identical driver logic.
#
# Usage:
#   SRC=<openssh source dir> LOG=<output dir> sh run-unittests.sh
#
set -u

SRC=${SRC:?set SRC to the extracted openssh source tree}
LOG=${LOG:?set LOG to an output directory}
TMO=${TMO:-180}
U="$SRC/regress/unittests"

mkdir -p "$LOG"
NAMES="sshbuf sshkey kex hostkeys crypto sshsig authopt bitmap conversion match misc servconf utf8"

pass=0; fail=0; missing=0
: > "$LOG/summary.tsv"
: > "$LOG/binaries.sha256"
for n in $NAMES; do
    bin="$U/$n/test_$n"
    [ -x "$bin" ] && sha256sum "$bin" >> "$LOG/binaries.sha256"
    if [ ! -x "$bin" ]; then
        printf '%s\tMISSING\t-\t-\n' "$n" >> "$LOG/summary.tsv"
        missing=$((missing+1))
        continue
    fi
    set --
    case $n in
        sshkey|sshsig|authopt|hostkeys|crypto) set -- -d "$U/$n/testdata" ;;
    esac
    timeout "$TMO" "$bin" "$@" >"$LOG/$n.log" 2>&1
    rc=$?
    counts=$(grep -oE '[0-9]+ tests ok' "$LOG/$n.log" | tail -1)
    if [ "$rc" = 0 ]; then
        status=PASS; pass=$((pass+1))
    else
        status=FAIL; fail=$((fail+1))
    fi
    printf '%s\t%s\t%s\t%s\n' "$n" "$status" "$rc" "${counts:-none}" >> "$LOG/summary.tsv"
    printf '%s %s (rc=%s, %s)\n' "$n" "$status" "$rc" "${counts:-no-count}"
done

echo "SUMMARY pass=$pass fail=$fail missing=$missing"
