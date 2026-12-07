#!/bin/bash
# memguard — run Rust tooling inside an isolated, kernel-enforced cgroup.
#
# Installed as ~/.cargo/bin/{cargo,rustc,rustup}. Every PATH invocation is
# re-executed in a transient systemd user scope with a MemoryMax and
# MemorySwapMax=0. The scope is a *sibling* of the editor service, so a build
# spike cannot consume the editor's cgroup or the host's swap.
#
# Fail-closed: if a cap cannot be established, the command does not run.
# Exit 97 means "refused for lack of a memory cap", never "the tool failed".
#
# See docs/MEMORY-PROTECTION.md.

set -u

TOOL=${0##*/}
REAL=${MEMGUARD_REAL:-$HOME/.cargo/bin/rustup.real}
FLOOR=${MEMGUARD_FLOOR:-12}

# Already inside a memguard scope (cargo -> rustc) or a capped supervisor:
# pass straight through, preserving the argv[0] the rustup proxy dispatches on.
if [ "${OPENSSL_RS_MEMGUARDED:-0}" = "1" ]; then
    exec -a "$TOOL" "$REAL" "$@"
fi

if [ ! -x "$REAL" ]; then
    echo "memguard: REFUSED: real toolchain proxy missing at $REAL" >&2
    exit 97
fi

if ! command -v systemd-run >/dev/null 2>&1; then
    echo "memguard: REFUSED: systemd-run unavailable; refusing unprotected execution" >&2
    exit 97
fi

avail=$(free -g | awk '/^Mem:/{print $7}')
case "$avail" in
    ''|*[!0-9]*)
        echo "memguard: REFUSED: cannot read available memory" >&2
        exit 97
        ;;
esac

# Default cap 8 GiB: above the measured debug-test peak (4.88 GiB) and the
# release debug=2 peak (3.56 GiB). Shrink only when the host is tighter.
CAP=8
if [ "$avail" -lt "$FLOOR" ]; then
    echo "memguard: REFUSED: available=${avail}GiB < floor ${FLOOR}GiB" >&2
    exit 97
fi
if [ "$avail" -lt $((CAP + 12)) ]; then
    CAP=$((avail - 8))
    if [ "$CAP" -lt 2 ]; then
        echo "memguard: REFUSED: cannot establish a >=2GiB cap (available=${avail}GiB)" >&2
        exit 97
    fi
fi

# Never inherit an unbounded job count.
: "${CARGO_BUILD_JOBS:=4}"
export CARGO_BUILD_JOBS

# Serialize heavy commands: two concurrent 8 GiB scopes could still exhaust the
# host between them. The lock is held for the life of the scope (fd inherited)
# and released automatically if the process dies.
if ! command -v flock >/dev/null 2>&1; then
    echo "memguard: REFUSED: flock unavailable; cannot serialize heavy commands" >&2
    exit 97
fi
exec 9>"${MEMGUARD_LOCK:-$HOME/.cargo/memguard.lock}"
if ! flock -w 1800 9; then
    echo "memguard: REFUSED: another memguard command holds the lock" >&2
    exit 97
fi

exec systemd-run --user --scope --quiet --collect \
    -p MemoryAccounting=yes \
    -p "MemoryMax=${CAP}G" \
    -p MemorySwapMax=0 \
    -E OPENSSL_RS_MEMGUARDED=1 \
    -- /bin/bash -c 'exec -a "$1" "$2" "${@:3}"' _ "$TOOL" "$REAL" "$@"
