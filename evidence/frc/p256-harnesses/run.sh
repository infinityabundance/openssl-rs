#!/bin/sh
# FRC-P256 Kani runner, for use *inside* a memory-capped court container.
#
# The venue is the recorded standalone Kani 0.68.0 tree mounted read-only at
# /kani and the patched rustup home at /kanienv, with the repository at /work.
# `cargo kani` is known-broken on this venue (it spawns an embedded
# /home/runner/.../cargo), so this uses the standalone `kani-driver <file>`.
#
# Invoke from the host, e.g.:
#
#   docker run --rm --memory=3g --memory-swap=3g --cpus=4 --pids-limit=2048 \
#     --ulimit data=4194304:4194304 \
#     -v /tmp/kani-dl:/kani:ro -v /tmp/kanienv:/kanienv:ro \
#     -v "$PWD":/work -w /work openssl-rs-court:1 \
#     sh evidence/frc/p256-harnesses/run.sh <harness.rs> [kani flags...]
#
# The memory cap is the §24.4 derivation min(4g, host available - 8g), floor 2g,
# measured immediately before the run; see evidence/frc/P256-INVARIANTS.md.
set -u

KC=/kani/kani-0.68.0
# `/tmp/kanienv` is a *symlink* tree; its `lib`/`bin` point into
# `~/.rustup/...`. Mount the real toolchain at its host path so those links
TR=/home/user/.rustup/toolchains/nightly-2026-08-21-x86_64-unknown-linux-gnu
export KANI_HOME="$KC"
export LD_LIBRARY_PATH="$KC/lib:$KC/lib/rustlib/x86_64-unknown-linux-gnu/lib:$TR/lib"
export PATH="$KC/bin:$TR/bin:$PATH"

cd /work
: "${KANI_TIMEOUT:=600}"
start=$(date +%s)
timeout -k 10 "$KANI_TIMEOUT" kani-driver "$@"
status=$?
end=$(date +%s)
echo "WALL $((end - start)) s"
echo "CGROUP_PEAK $(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo n/a) B"
echo "STATUS $status"
exit $status
