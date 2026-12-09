#!/bin/sh
# Host-side sampler: runs the gate in the court (one heavy command) while
# sampling the container cgroup's memory.current, then records the counters.
set -u
cd /home/user/openssl-rs || exit 70
NAME=${1:-first}
RUNLOG=evidence/release-split/runs/$NAME.log
JSON=evidence/release-split/runs/$NAME.json
META=evidence/release-split/runs/$NAME.meta
{
  echo "start_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "available_before_g=$(free -g | awk '/^Mem:/{print $7}')"
  echo "max_before=$(docker exec openssl-rs-court-58-tools awk '/^max /{print $2}' /sys/fs/cgroup/memory.events)"
  echo "cur_before=$(docker exec openssl-rs-court-58-tools cat /sys/fs/cgroup/memory.current)"
} > "$META"

OPENSSL_RS_COURT_NAME=openssl-rs-court-58-tools OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1 \
  bash docker/openssl-rs-court.sh exec sh evidence/release-split/runs/run_gate.sh "/work/$RUNLOG" --json "/work/$JSON" >/dev/null 2>&1 &
pid=$!
peak=0
while kill -0 "$pid" 2>/dev/null; do
  c=$(docker exec openssl-rs-court-58-tools cat /sys/fs/cgroup/memory.current 2>/dev/null || echo 0)
  case "$c" in ''|*[!0-9]*) c=0;; esac
  if [ "$c" -gt "$peak" ]; then peak=$c; fi
  sleep 2
done
wait "$pid"; rc=$?
{
  echo "gate_exit=$rc"
  echo "sampled_peak_bytes=$peak"
  echo "end_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "available_after_g=$(free -g | awk '/^Mem:/{print $7}')"
  echo "max_after=$(docker exec openssl-rs-court-58-tools awk '/^max /{print $2}' /sys/fs/cgroup/memory.events)"
  echo "oom_after=$(docker exec openssl-rs-court-58-tools awk '/^oom /{print $2}' /sys/fs/cgroup/memory.events)"
  echo "oom_kill_after=$(docker exec openssl-rs-court-58-tools awk '/^oom_kill /{print $2}' /sys/fs/cgroup/memory.events)"
  echo "cgroup_peak=$(docker exec openssl-rs-court-58-tools cat /sys/fs/cgroup/memory.peak)"
} >> "$META"
echo "DONE rc=$rc sampled_peak=$peak"
