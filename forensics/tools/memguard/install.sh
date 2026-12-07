#!/bin/bash
# memguard installer — fail-closed memory protection for Rust tooling.
#
# Installs the wrapper as ~/.cargo/bin/{cargo,rustc,rustup}, preserving the
# real rustup proxy as ~/.cargo/bin/rustup.real. Also writes the persistent
# editor swap cap. Idempotent; safe to re-run (notably after `rustup self
# update`, which can overwrite the rustup wrapper).
#
# See docs/MEMORY-PROTECTION.md.

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${CARGO_BIN_DIR:-$HOME/.cargo/bin}
UNIT_DIR=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
DROPIN_DIR=$UNIT_DIR/app-dev.zed.Zed@.service.d
DROPIN=$DROPIN_DIR/limits.conf

install -d "$BIN"

# Preserve the real rustup proxy exactly once.
if [ ! -x "$BIN/rustup.real" ]; then
    if [ -e "$BIN/rustup" ] || [ -L "$BIN/rustup" ]; then
        mv "$BIN/rustup" "$BIN/rustup.real"
    else
        echo "memguard: no rustup proxy to preserve at $BIN/rustup" >&2
        exit 1
    fi
fi

py_tools="python3 python"
for candidate in /usr/bin/python3.*; do
    [ -x "$candidate" ] || continue
    base=$(basename "$candidate")
    version=${base#python3.}
    case "$version" in
        ''|*[!0-9.]*) continue ;;
    esac
    py_tools="$py_tools $base"
done

for tool in cargo rustc rustup $py_tools; do
    if [ -L "$BIN/$tool" ] || { [ -f "$BIN/$tool" ] && ! grep -q 'memguard' "$BIN/$tool" 2>/dev/null; }; then
        rm -f "$BIN/$tool"
    fi
    install -m 0755 "$HERE/memguard-wrapper.sh" "$BIN/$tool"
done

install -d "$DROPIN_DIR"
cat > "$DROPIN" <<'EOF'
# Persistent resource caps for the Zed editor's systemd user scope.
# See docs/MEMORY-PROTECTION.md. MemoryMax alone bounds RAM only; the editor
# must not be able to exhaust host swap. Builds and project Python run in
# separate memguard scopes, so this budget belongs to the editor alone.
[Service]
MemoryMax=20G
MemorySwapMax=4G
# Throttle/reclaim before the hard max.
MemoryHigh=14G
# The editor must not be the kernel OOM killer's preferred victim: a child
# that escapes a scope should die first.
OOMScoreAdjust=-500
ManagedOOMPreference=avoid
EOF

systemctl --user daemon-reload

# Apply the new swap cap to the already-running instance when possible.
# This only lowers a bound; it cannot evict pages the instance is not using.
unit=$(systemctl --user list-units --type=service --all --no-legend 'app-dev.zed.Zed@*' 2>/dev/null | awk '{print $1; exit}')
if [ -n "${unit:-}" ]; then
    systemctl --user set-property "$unit" MemorySwapMax=4G 2>/dev/null || true
    systemctl --user set-property "$unit" MemoryHigh=14G 2>/dev/null || true
    systemctl --user set-property "$unit" OOMScoreAdjust=-500 2>/dev/null || true
    systemctl --user set-property "$unit" ManagedOOMPreference=avoid 2>/dev/null || true
fi

echo "memguard installed: $BIN/{cargo,rustc,rustup,python3,python} (real proxy: $BIN/rustup.real)"
echo "editor drop-in: $DROPIN"
