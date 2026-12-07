#!/bin/bash
# memguard — run Rust and Python tooling inside an isolated, kernel-enforced
# cgroup.
#
# Installed as ~/.cargo/bin/{cargo,rustc,rustup,python3,python}. Every PATH
# invocation is re-executed in a transient systemd user scope with a MemoryMax
# and MemorySwapMax=0. The scope is a *sibling* of the editor service, so a
# spike cannot consume the editor's cgroup or the host's swap.
#
# Fail-closed: if a cap cannot be established, the command does not run.
# Exit 97 means "refused for lack of a memory cap", never "the tool failed".
#
# See docs/MEMORY-PROTECTION.md.

set -u

TOOL=${0##*/}
FLOOR=${MEMGUARD_FLOOR:-12}

case "$TOOL" in
    python*)
        REAL=${MEMGUARD_PYTHON_REAL:-/usr/bin/python3}
        CAP=${MEMGUARD_PY_CAP:-6}
        ;;
    *)
        REAL=${MEMGUARD_REAL:-$HOME/.cargo/bin/rustup.real}
        CAP=${MEMGUARD_RUST_CAP:-8}
        ;;
esac

# Already inside a memguard scope: pass straight through, preserving argv[0].
# The environment marker alone is not trusted; the process must also actually
# be in a transient scope under app.slice.
if [ "${OPENSSL_RS_MEMGUARDED:-0}" = "1" ]; then
    case "$(cat /proc/self/cgroup 2>/dev/null)" in
        *"/app.slice/run-"*) exec -a "$TOOL" "$REAL" "$@" ;;
    esac
fi

if [ ! -x "$REAL" ]; then
    echo "memguard: REFUSED: real tool missing at $REAL" >&2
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

# Heavy project work is serialized; incidental Python (language servers,
# one-liners) keeps its own cap but does not hold the lock.
heavy=0
case "$TOOL" in
    python*)
        for arg in "$@"; do
            case "$arg" in
                *forensics/*|*evidence/*|*openssl-rs*|-m|-c) heavy=1 ;;
            esac
        done
        ;;
    *)
        heavy=1
        ;;
esac

if [ "$heavy" = 1 ]; then
    if ! command -v flock >/dev/null 2>&1; then
        echo "memguard: REFUSED: flock unavailable; cannot serialize heavy commands" >&2
        exit 97
    fi
    exec 9>"${MEMGUARD_LOCK:-$HOME/.cargo/memguard.lock}"
    if ! flock -w 1800 9; then
        echo "memguard: REFUSED: another memguard command holds the lock" >&2
        exit 97
    fi
fi

if [ "$TOOL" != "python3" ] && [ "$TOOL" != "python" ]; then
    : "${CARGO_BUILD_JOBS:=4}"
    export CARGO_BUILD_JOBS
fi

exec systemd-run --user --scope --quiet --collect \
    -p MemoryAccounting=yes \
    -p "MemoryMax=${CAP}G" \
    -p MemorySwapMax=0 \
    -E OPENSSL_RS_MEMGUARDED=1 \
    -- /bin/bash -c 'exec -a "$1" "$2" "${@:3}"' _ "$TOOL" "$REAL" "$@"
