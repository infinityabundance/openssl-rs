# Memory protection — host-enforced, fail-closed

This document is **operational infrastructure**, not a property of the crate.
It exists because memory protection that lives only in prose was repeatedly
ignored. Two observed failures defined the mechanism:

- A build launched from the editor inherited the editor's systemd service
  cgroup and shared its 20 GiB `MemoryMax`.
- On 2026-12-07 at 11:32, an **unwrapped `python3` reached 11.93 GiB RSS inside
  the editor's own cgroup**; the cgroup hit its 20 GiB max and the kernel
  OOM-killed both the Python process and `zed-editor` (`oom_score_adj=200`).
  The user-session cgroup had peaked at 46.05 GB with 14 OOM kills.

Protection is enforced in the kernel, not by agent discipline. The mechanism
must be installed separately in every environment where sessions execute; see
"Install" below.

## Two mechanisms

### 1. Rust and Python tooling run in their own capped scopes

`~/.cargo/bin/{cargo,rustc,rustup,python3,python}` are wrappers. The real
rustup proxy is preserved at `~/.cargo/bin/rustup.real`; Python resolves to
`/usr/bin/python3`. The installer also wraps any `/usr/bin/python3.<version>`
it finds (e.g. `python3.14`), so a versioned interpreter name cannot bypass the
cap.

Every non-nested invocation re-executes in a **transient systemd user scope**:

```
systemd-run --user --scope --collect -p MemoryAccounting=yes \
    -p MemoryMax=<CAP>G -p MemorySwapMax=0 -E OPENSSL_RS_MEMGUARDED=1 ...
```

- Caps: Rust 8 GiB, Python 6 GiB. Both shrink to `available - 8` only when the
  host is tighter.
- The scope lives under `user@1000.service/app.slice/run-*.scope`, a sibling of
  the editor's `app-dev.zed.Zed@*.service`, so a spike cannot consume the
  editor's cgroup.
- `MemorySwapMax=0`: a runaway process is killed inside its own cgroup and
  cannot touch host swap.
- `CARGO_BUILD_JOBS` defaults to 4 for Rust.
- **One heavy command at a time:** all `cargo` invocations, and Python invoked
  on project evidence (`forensics/`, `evidence/`, `openssl-rs`, `-m`, `-c`),
  hold an exclusive `flock` on `~/.cargo/memguard.lock` for the life of the
  scope. Incidental Python (language servers, one-liners that do not match) is
  still capped but does not hold the lock.

**Pass-through is not env-trust.** The wrapper passes straight through only
when `OPENSSL_RS_MEMGUARDED=1` **and** `/proc/self/cgroup` shows
`/app.slice/run-`. The environment marker alone falls through to the cap path
and is refused if no cap can be established — a control test asserts this.

**Fail-closed.** If `systemd-run` is unavailable, the real tool is missing,
`free -g` is unreadable, `available < 12 GiB`, or no ≥ 2 GiB cap can be
established, the wrapper prints `REFUSED` and exits **97**. It never runs the
tool unprotected.

### 2. The editor cannot be the preferred OOM victim

`~/.config/systemd/user/app-dev.zed.Zed@.service.d/limits.conf`:

```
[Service]
MemoryMax=20G
MemorySwapMax=4G
MemoryHigh=14G
OOMScoreAdjust=-500
ManagedOOMPreference=avoid
```

- `MemoryHigh=14G` throttles and reclaims before the hard 20 GiB max.
- `OOMScoreAdjust=-500` makes the editor the **least** attractive target for
  the kernel OOM killer, so a child that escapes a scope dies first instead of
  taking the editor with it. (`OOMScoreAdjust` is a service property; it is not
  accepted on user scopes. It is supported for the editor's user service.)
- The template drop-in persists across restarts; the installer also applies the
  properties to the running instance with `systemctl --user set-property`.

## Install

```
bash forensics/tools/memguard/install.sh
```

**Mandatory in every environment where sessions execute.** This includes the
developer host, every VM or image used for verification, and any CI runner that
invokes project Python or Rust directly. Installing it on one host does not
protect another; each image/profile must run the installer. An environment
without the wrappers is unprotected and must establish the cap explicitly
(§ "Environment status" below).

Idempotent. Re-run after `rustup self update`, which can overwrite the `rustup`
wrapper.

## Verify

```
ls -l ~/.cargo/bin/{cargo,rustc,rustup,python3,python,rustup.real}
cargo --version                  # succeeds inside a scope
python3 -c 'print("pyok")'       # succeeds inside a scope
MEMGUARD_FLOOR=999999 ~/.cargo/bin/cargo --version; echo $?    # 97, not run
MEMGUARD_FLOOR=999999 ~/.cargo/bin/python3 -c 'print(1)'; echo $?  # 97
systemctl --user show 'app-dev.zed.Zed@<id>.service' \
  -p MemoryMax -p MemorySwapMax -p MemoryHigh -p OOMScoreAdjust
```

A kernel-enforcement control (run only on an idle host):

```
systemd-run --user --scope -p MemoryMax=256M -p MemorySwapMax=0 -- \
  python3 -c 'b=bytearray(600<<20); [b.__setitem__(i,1) for i in range(0,len(b),4096)]'
echo $?    # 137: SIGKILL inside the scope; host unaffected
```

## Environment status (measured 2026-12-08)

The wrappers described above are **not installed in this environment**. Measured
on 2026-12-08:

- `~/.cargo/bin/` holds plain symlinks (`cargo`, `rustc`, … → `rustup`) and no
  `rustup.real`; `cargo` resolves to `/home/user/.cargo/bin/rustup`.
- There is no `python3` wrapper; `python3` resolves to `/usr/bin/python3` →
  `/usr/bin/python3.14`.

Consequences:

- A PATH invocation of `cargo`, `rustc` or `python3` is **not capped** here. A
  command must establish the cap explicitly, by either
  - invoking the repo wrapper `forensics/tools/memguard/memguard-wrapper.sh`
    through a `python3`/`cargo`-named entry (the wrapper selects the real tool
    and the cap from `${0##*/}`); or
  - running under
    `systemd-run --user --scope -p MemoryMax=<cap>G -p MemorySwapMax=0 --
    /usr/bin/python3 …`. The bare scope is used when `sys.executable` must be
    the real interpreter, because a wrapper as `sys.executable` breaks
    subprocess-based tests (see
    `forensics/PHASE2-REEMISSION-E37A68DB3.md` §D).

Fail-closed behaviour was verified in this environment with the repo wrapper
exposed as a `python3`-named entry:

```
$ MEMGUARD_FLOOR=999999 <wrapper-as-python3> --version
memguard: REFUSED: available=46GiB < floor 999999GiB
$ echo $?
97
```

That is the §26 fail-closed contract: with no admissible cap, the tool is not
run. Installing the wrappers remains an infrastructure action and was **not**
performed here; this section records their absence, it does not claim an
installation. The installer requirement is met only when
`forensics/tools/memguard/install.sh` has been run in that environment and the
`MEMGUARD_FLOOR=999999` refusal above has been observed there; a repository copy
of the script is not an installation.

## Scope and caveats

- **Court container:** unaffected. Its `PATH` is `/usr/local/cargo/bin` and the
  launcher already caps its cgroup; inside the court the wrappers are not on
  `PATH`.
- **Absolute-path bypass:** invoking a toolchain or interpreter by absolute
  path is not routed through the wrapper. This is a deliberate,
  audited maintenance escape hatch; it is not a campaign path.
- **Docker:** `docker`/container memory is charged outside the user session and
  is governed by the court launcher's cgroup. A direct `docker run` outside the
  launcher is not covered here and must not be used.
- **This does not change any crate artifact or evidence record.** It changes
  how host commands are admitted.
