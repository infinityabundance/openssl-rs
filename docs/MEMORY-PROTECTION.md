# Memory protection — host-enforced, fail-closed

This document is **operational infrastructure**, not a property of the crate.
It exists because memory protection that lives only in prose was repeatedly
ignored: a build launched from the editor inherited the editor's systemd
service cgroup, shared its 20 GiB `MemoryMax`, and the resulting spike either
exhausted host swap or caused the kernel to OOM-kill the editor (the session).

Protection is therefore enforced in the kernel, not by agent discipline.

## Two mechanisms

### 1. Rust tooling runs in its own capped scope

`~/.cargo/bin/{cargo,rustc,rustup}` are wrappers. The real rustup proxy is
preserved at `~/.cargo/bin/rustup.real`.

Every non-nested invocation re-executes in a **transient systemd user scope**:

```
systemd-run --user --scope -p MemoryAccounting=yes \
    -p MemoryMax=<CAP>G -p MemorySwapMax=0 -E OPENSSL_RS_MEMGUARDED=1 ...
```

- The scope lives under `user@1000.service/app.slice/run-*.scope`, a sibling
  of the editor's `app-dev.zed.Zed@*.service`, so a build cannot consume the
  editor's cgroup.
- `MemorySwapMax=0`: a runaway build is killed inside its own cgroup and
  cannot touch host swap.
- `CAP` defaults to 8 GiB (debug-test peak measured at 4.88 GiB; release
  `debug=2` peak 3.56 GiB). It shrinks to `available - 8` only when the host is
  tighter.
- `CARGO_BUILD_JOBS` defaults to 4; `OPENSSL_RS_MEMGUARDED=1` prevents
  `cargo -> rustc` nesting from creating a scope per compiler invocation.
- **One heavy command at a time**, enforced: the wrapper holds an exclusive
  `flock` on `~/.cargo/memguard.lock` for the life of the scope, so two 8 GiB
  builds cannot run concurrently. The lock is released automatically if the
  process dies; waiting beyond 30 minutes refuses with exit 97.

**Fail-closed.** If `systemd-run` is unavailable, the real proxy is missing,
`free -g` is unreadable, `available < 12 GiB`, or no ≥ 2 GiB cap can be
established, the wrapper prints `REFUSED` and exits **97**. It never runs the
tool unprotected.

### 2. The editor's swap is bounded persistently

`~/.config/systemd/user/app-dev.zed.Zed@.service.d/limits.conf`:

```
[Service]
MemoryMax=20G
MemorySwapMax=4G
```

`MemoryMax` alone bounds RAM only; the earlier incident had
`MemorySwapMax=infinity`, 37 GiB in swap, and a dead host. The template drop-in
persists across restarts, and the installer also applies the cap to the
running instance with `systemctl --user set-property`.

## Install

```
bash forensics/tools/memguard/install.sh
```

Idempotent. Re-run after `rustup self update`, which can overwrite the
`rustup` wrapper.

## Verify

```
ls -l ~/.cargo/bin/{cargo,rustc,rustup,rustup.real}
cargo --version          # succeeds inside a scope
rustc --version          # passes through (OPENSSL_RS_MEMGUARDED=1)
MEMGUARD_FLOOR=999999 ~/.cargo/bin/cargo --version; echo $?   # 97, not run
systemctl --user show 'app-dev.zed.Zed@<id>.service' -p MemoryMax -p MemorySwapMax
```

A kernel-enforcement control (run only on an idle host):

```
systemd-run --user --scope -p MemoryMax=256M -p MemorySwapMax=0 -- \
  python3 -c 'b=bytearray(600<<20); [b.__setitem__(i,1) for i in range(0,len(b),4096)]'
echo $?    # 137: SIGKILL inside the scope; host unaffected
```

## Scope and caveats

- **Court container:** unaffected. Its PATH is `/usr/local/cargo/bin` and the
  launcher already caps its cgroup; inside the court the wrappers are not on
  `PATH`. The host wrappers still refuse an unprotected host invocation.
- **Absolute-path bypass:** invoking a toolchain binary by absolute path is not
  routed through the wrapper. This is a deliberate, audited escape hatch for
  maintenance; it is not used by the campaign.
- **Python tooling** is not wrapped (per-invocation scope creation would add
  latency to every subprocess). The evidence tools were bounded separately
  (256 MiB / 47 s for `docs_consistency`). Any Python tool that loads the full
  evidence corpus must be run under `systemd-run --user --scope` with the same
  properties.
- **This does not change any crate artifact or evidence record.** It changes
  how host commands are admitted.
