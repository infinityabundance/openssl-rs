#!/bin/sh
# Re-run the FRC-3/FRC-4 deployment ctgrind populations against candidate
# 2ec587d7 (stripped DSO 2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb,
# build-id 9ec9249d7f40ba2a7e6491cc8489e16964759aa0).
#
# Same harness source (evidence/frc3/dso/harness/ctgrind_dso.c) and the same
# populations/cases as evidence/frc3/dso/scripts/run_ctgrind.sh.  The harness is
# relinked against this candidate and the run-time DSO is resolved through
# court/frc4/ctgrind-2ec587d7/lib/libcrypto.so.3 (a symlink to the candidate's
# stripped file).  One valgrind process at a time.
#
# Runs inside the court (tools image).  Does not modify the subject.
set -u
cd /work
OUT=/work/evidence/frc3/dso/ctgrind-2ec587d7
BIN=/work/court/frc4/ctgrind-2ec587d7/build/ctgrind_dso
LB=/work/court/frc4/ctgrind-2ec587d7/lib
SUBJ=/work/court/frc4/u1d6b0/candidate/libcrypto.so.3.stripped
VG="valgrind --error-limit=no --track-origins=yes --num-callers=40 --xml=yes --leak-check=no --show-leak-kinds=none"
export LD_LIBRARY_PATH=$LB

mkdir -p "$OUT/raw" "$OUT/logs"
: >"$OUT/raw/cases.txt"

{
  echo "== subject before"
  sha256sum "$SUBJ"
  readelf -n "$SUBJ" | sed -n 's/.*Build ID: //p'
  echo "== resolved run-time object"
  readlink -f "$LB/libcrypto.so.3"
  sha256sum "$(readlink -f "$LB/libcrypto.so.3")"
  echo "== harness"
  sha256sum "$BIN"
  echo "== started"
  date -u +%Y-%m-%dT%H:%M:%SZ
} | tee "$OUT/logs/run.before.txt"

run() {
    name=$1
    shift
    echo "== $name : $*" | tee -a "$OUT/raw/cases.txt"
    $VG --xml-file="$OUT/raw/$name.xml" "$BIN" "$@" \
        >"$OUT/raw/$name.out" 2>"$OUT/raw/$name.err"
    rc=$?
    echo "rc=$rc" >>"$OUT/raw/$name.err"
    echo "   rc=$rc"
}

# P1: complete ECDSA_do_sign, tainted d, construction reporting suppressed.
for k in 0 1 2; do
    for d in 32 48; do
        run "sign_k${k}_d${d}" sign "$k" "$d"
    done
done
# P1b: same, construction counted.
run sign_full_k1_d32 sign_full 1 32
# P2: ECDSA_do_sign_ex, tainted caller-supplied kinv, d defined.
for k in 0 1 2; do
    for d in 32 48; do
        run "ex_k${k}_d${d}" ex "$k" "$d"
    done
done
# P2b: tainted kinv and tainted d.
for k in 0 1 2; do
    for d in 32 48; do
        run "exd_k${k}_d${d}" exd "$k" "$d"
    done
done
# P3: public digest tainted, key defined.
for k in 0 1 2; do
    for d in 32 48; do
        run "digest_k${k}_d${d}" digest "$k" "$d"
    done
done
# Qualification probe and calibration controls.
run probe probe
run cmpcmp cmpcmp
run cmpnaive cmpnaive

{
  echo "== subject after"
  sha256sum "$SUBJ"
  readelf -n "$SUBJ" | sed -n 's/.*Build ID: //p'
  sha256sum "$(readlink -f "$LB/libcrypto.so.3")"
  echo "== finished"
  date -u +%Y-%m-%dT%H:%M:%SZ
  echo "== cgroup"
  cat /sys/fs/cgroup/memory.peak
  grep -E '^(oom|oom_kill) ' /sys/fs/cgroup/memory.events
} | tee "$OUT/logs/run.after.txt"

echo CTGRIND_2EC587D7_DONE
