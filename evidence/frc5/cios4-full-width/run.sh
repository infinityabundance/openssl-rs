#!/bin/sh
# Execute the committed `cios4_equiv_full_width` harness under a bounded run.
#
# Invoked inside the court container (bucket A, 4 GiB cgroup cap, 4 GiB
# RLIMIT_DATA) as:
#
#   bash docker/openssl-rs-court.sh exec sh evidence/frc5/cios4-full-width/run.sh
#
# Kani 0.68.0 and the pinned nightly 2026-08-21 toolchain are copied into
# /opt in the court (the court script has no bind-mount option; see the
# receipt). `KANI_TIMEOUT` defaults to 600 s, the committed runner's default
# in evidence/frc/p256-harnesses/run.sh. The bound is not extended to force a
# verdict.
set -u

KC=${KANI_HOME:-/opt/kani-0.68.0}
TR=${KANI_TOOLCHAIN:-/opt/nightly-2026-08-21}
export KANI_HOME="$KC"
export LD_LIBRARY_PATH="$KC/lib:$KC/lib/rustlib/x86_64-unknown-linux-gnu/lib:$TR/lib"
export PATH="$KC/bin:$TR/bin:$PATH"

cd /work || exit 2
: "${KANI_TIMEOUT:=600}"
HARNESS=${HARNESS:-cios4_equiv_full_width}
LOG=${LOG:-/tmp/cios4.log}
PEAKF=/tmp/cios4.peak
: > "$LOG"
rm -f "$PEAKF"

# Observe the court's cgroup usage; memory.peak is not reset-able on this host
# (read-only cgroup file), so sample memory.current and keep the maximum.
(
  max=0
  while :; do
    v=$(cat /sys/fs/cgroup/memory.current 2>/dev/null || echo 0)
    if [ "$v" -gt "$max" ]; then
      max=$v
      echo "$max" > "$PEAKF"
    fi
    sleep 1
  done
) &
samp=$!

start=$(date +%s)
timeout -k 10 "$KANI_TIMEOUT" kani-driver \
  "evidence/frc5/cios4-full-width/cios4_extract.rs" \
  --harness "$HARNESS" >> "$LOG" 2>&1
status=$?
end=$(date +%s)

kill "$samp" 2>/dev/null || true
wait "$samp" 2>/dev/null || true

echo "COMMAND kani-driver evidence/frc5/cios4-full-width/cios4_extract.rs --harness $HARNESS"
echo "KANI_HOME $KC"
echo "TOOLCHAIN $TR"
echo "TIMEOUT $KANI_TIMEOUT s"
echo "WALL $((end - start)) s"
echo "PEAK_CURRENT $(cat "$PEAKF" 2>/dev/null || echo n/a) B"
echo "CGROUP_MAX $(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo n/a) B"
echo "STATUS $status"
echo "--- kani tail ---"
tail -n 60 "$LOG"
exit "$status"
